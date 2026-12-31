import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "builder"))
import audit
import build
import inputs
import refresh


class TempCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def put(self, name, content=b""):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path


class Inputs(TempCase):
    def test_pins_match_and_are_complete(self):
        lock = inputs.load_lock()
        for name in ("source", "metadata"):
            self.assertRegex(lock[name]["sha512"], r"^[a-f0-9]{128}$")
        self.assertIn("generic-amd64-20261217-2695.qcow2", lock["source"]["url"])
        for repo, provenance in lock["repositories"].items():
            self.assertEqual(provenance["signedBy"], refresh.REPOS[repo][3])
        for name in ("docker-ce", "docker-ce-cli", "containerd.io", "nftables", "hyperv-daemons", "sudo"):
            self.assertIn(name, lock["packages"])
        for package in lock["packages"].values():
            self.assertRegex(package["sha256"], r"^[a-f0-9]{64}$")
            self.assertTrue(package["url"].startswith(refresh.REPOS[package["repository"]][0] + "/"))

    def test_offline_cache_miss_and_tamper(self):
        item = {"url": "https://example.invalid/test.deb", "sha256": "0" * 64}
        with patch.dict(os.environ, MEMBRANE_OFFLINE="1"), patch("subprocess.run") as download:
            with self.assertRaisesRegex(ValueError, "Missing offline"):
                inputs.fetch(self.root, item)
            path = self.put("test.deb", b"verified")
            item["sha256"] = inputs.checksum(path)
            self.assertEqual(path, inputs.fetch(self.root, item))
            path.write_bytes(b"substituted")
            with self.assertRaisesRegex(ValueError, "sha256"):
                inputs.fetch(self.root, item)
            download.assert_not_called()

    def test_unverified_download_never_enters_cache(self):
        def bad_download(cmd, check):
            cmd[cmd.index("--output") + 1].write_bytes(b"corrupt")

        with patch.dict(os.environ, MEMBRANE_OFFLINE="0"), patch("subprocess.run", side_effect=bad_download):
            with self.assertRaisesRegex(ValueError, "sha512"):
                inputs.fetch(self.root, {"url": "https://example.invalid/a.qcow2", "sha512": "0" * 128})
            self.assertEqual(list(self.root.iterdir()), [])

    def test_guest_directory_is_code_only(self):
        for name in inputs.REQUIRED:
            self.put(name, b"# sample\n")
        self.assertEqual(set(inputs.guest_files(self.root)), inputs.REQUIRED)
        self.put(".env", b"SECRET")
        with self.assertRaisesRegex(ValueError, "Unexpected guest input"):
            inputs.guest_files(self.root)

    def test_staged_checksums_cover_pins_and_guest_copy(self):
        for name in inputs.REQUIRED:
            self.put(f"guest/{name}", name.encode())
        guest = self.root / "guest"
        hashes = inputs.guest_files(guest)
        files = {"wings": self.put("wings", b"binary"), "docker-ce": self.put("docker.deb", b"package")}
        lock = {"wings": {"sha256": inputs.checksum(files["wings"])},
                "packages": {"docker-ce": {"installedKiB": 1024, "sha256": inputs.checksum(files["docker-ce"])}}}
        payload = self.root / "membrane-build"
        needed = inputs.stage(payload, guest, hashes, files, lock)
        self.assertGreater(needed, 1024 * 1024)
        sums = (payload / "SHA256SUMS").read_text().splitlines()
        checked = {name: sha for sha, name in (row.split("  ") for row in sums)}
        self.assertEqual(set(checked), {"wings", "debs/docker-ce.deb", *(f"guest/{name}" for name in hashes)})
        self.assertEqual(checked, {name: inputs.checksum(payload / name) for name in checked})
        self.assertEqual((payload / "install.sh").read_bytes(), (inputs.HERE / "install.sh").read_bytes())

    def test_closed_inventory(self):
        expected = {"cloud-init": "1", "docker-ce": "5:1"}
        report = "cloud-init\t1\tall\ndocker-ce\t5:1\tamd64\n"
        inputs.verify_inventory(report, expected)
        for bad in ("", report + report, report.replace("5:1", "5:2"), report.replace("amd64", "arm64"),
                    report + "extra\t1\tamd64\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                inputs.verify_inventory(bad, expected)

    def test_index_requires_exact_version_and_arch(self):
        index = self.put("Packages.gz", gzip.compress(
            b"Package: example\nVersion: 1\nArchitecture: amd64\nInstalled-Size: 2\n"
            b"Filename: pool/example.deb\nSHA256: abc\n\nPackage: example\nVersion: 2\nArchitecture: arm64\n"))
        self.assertEqual(refresh.select("debian", index, {"example": "1"})["example"]["sha256"], "abc")
        with self.assertRaisesRegex(ValueError, "absent"):
            refresh.select("debian", index, {"example": "2"})

    def test_repository_trust_checks(self):
        _, suite, index, signer, _ = refresh.REPOS["docker"]
        digest = "a" * 64
        release = f"Suite: {suite}\nDate: today\nSHA256:\n {digest} 123 {index}\n"
        for fingerprint, body, reason in (
            ("0" * 40, release, "unapproved"),
            (signer, release.replace(suite, "wrong"), "wrong suite"),
            (signer, release + "Valid-Until: Wed, 01 Jan 2020 00:00:00 UTC\n", "expired"),
            (signer, release.replace(digest, "b" * 64), "index checksum"),
        ):
            # Supply only what gpgv would write to its verified output file
            # and status fd. No network, keyring, or system clock override.
            self.put("Release", body.encode())
            status = f"[GNUPG:] VALIDSIG subkey details {fingerprint}\n"
            with self.subTest(reason=reason), patch.object(refresh, "fetch", return_value=digest), \
                    patch("subprocess.run"), patch("subprocess.check_output", return_value=status), \
                    self.assertRaisesRegex(ValueError, reason):
                refresh.signed_index("docker", self.root)


class Audit(TempCase):
    def setUp(self):
        super().setUp()
        self.put("etc/machine-id", b"uninitialized\n")
        self.put("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
        self.put("etc/shadow", b"root:*:1:2:3\n")
        self.put("etc/fstab", b"LABEL=root / ext4 defaults 0 1\n")

    def test_clone_state_fails_closed(self):
        audit.no_state(self.root)
        for name in ("etc/ssh/ssh_host_ed25519_key", "root/.ssh/authorized_keys",
                     "var/lib/cloud/seed/nocloud/user-data", "var/lib/pelican/volumes/game",
                     "etc/pelican/config.yml", "var/lib/docker/containers/id", "var/lib/containerd/meta.db",
                     "usr/sbin/policy-rc.d", "var/lib/systemd/random-seed", "etc/apt/auth.conf"):
            with self.subTest(name=name):
                path = self.put(name, b"x")
                with self.assertRaises(ValueError):
                    audit.no_state(self.root)
                path.unlink()

    def test_user_and_network_records(self):
        for name, content in (("etc/netplan/private.yaml", b"    addresses: [10.0.0.2/28]"),
                              ("etc/machine-id", b"0123456789abcdef" * 2),
                              ("etc/passwd", b"phantom:x:1000:1000::/:/bin/bash\n"),
                              ("etc/shadow", b"root:$6$hash:1:2:3\n")):
            with self.subTest(name=name):
                path = self.root / name
                old = path.read_bytes() if path.exists() else None
                self.put(name, content)
                with self.assertRaises(ValueError):
                    audit.no_state(self.root)
                path.unlink() if old is None else path.write_bytes(old)

    def test_enrollment_markers_and_masks(self):
        self.put("etc/phantom-tools/image-version", b"0.1.0\n")
        self.put("etc/phantom-tools/image.sha256")
        expected = {"version": "0.1.0"}
        with self.assertRaisesRegex(ValueError, "not masked"):
            audit.check_seal(self.root, expected)
        self.put("etc/phantom-tools/bootstrap-complete")
        with self.assertRaisesRegex(ValueError, "unexpected enrollment"):
            audit.check_seal(self.root, expected)

    def test_boot_chain_preserved(self):
        for name in ("grub/grub.cfg", "vmlinuz-kernel", "initrd.img-kernel"):
            self.put("boot/" + name)
        with self.assertRaisesRegex(ValueError, "EFI"):
            audit.boot_digest(self.root)
        loader = self.put("boot/efi/EFI/BOOT/BOOTX64.EFI", b"shim")
        before = audit.boot_digest(self.root)
        loader.write_bytes(b"modified")
        self.assertNotEqual(before, audit.boot_digest(self.root))


class Output(TempCase):
    def test_guestfs_offline_sequence(self):
        guestfs = Mock()
        g = guestfs.GuestFS.return_value
        g.list_devices.return_value = ["/dev/sda"]
        report = "cloud-init\t1\tall\n"
        g.command.side_effect = ["boot-digest\n", "installed", report]
        disk = self.root / "working.raw"
        payload = self.root / "membrane-build"
        with patch.dict(sys.modules, {"guestfs": guestfs}):
            result = build.guestfs_customize(disk, payload, "0.1.0", 1024, "expected-json")
        self.assertEqual(result, report)
        g.assert_has_calls([call.set_network(False), call.add_drive_opts(str(disk), format="raw"),
                            call.launch(), call.list_devices(), call.mount("/dev/sda1", "/"),
                            call.mount_ro("/dev/sda15", "/boot/efi")])
        g.copy_in.assert_called_once_with(str(payload), "/opt")
        boot, install, audit_call = (c.args[0] for c in g.command.call_args_list)
        self.assertEqual(boot[-1], "boot")
        self.assertEqual(install[-4:], ["bash", "/opt/membrane-build/install.sh", "0.1.0", "1024"])
        self.assertEqual(audit_call[-3:], ["audit", "boot-digest", "expected-json"])
        g.assert_has_calls([call.umount_all(), call.shutdown(), call.close()])

    def test_loop_uses_private_namespaces_and_passes_errors(self):
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "unshare")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                build.loop_customize(self.root / "working.raw", self.root / "membrane-build",
                                     "0.1.0", 1024, "expected-json")
        args = run.call_args.args[0]
        self.assertEqual(args[0], "unshare")
        for option in ("--mount", "--pid", "--net", "--kill-child"):
            self.assertIn(option, args)
        self.assertEqual(args[args.index("--propagation") + 1], "private")
        self.assertTrue(run.call_args.kwargs["check"])

    def test_geometry_and_backing_file(self):
        info = {"format": "vhdx", "virtual-size": 4096}
        for change in ({"virtual-size": 8192}, {"backing-filename": "parent.vhdx"}, {"format": "qcow2"}):
            with patch.object(build, "output", return_value=json.dumps(info | change)):
                with self.assertRaisesRegex(ValueError, "Unexpected"):
                    build.validate_disk("path", "vhdx", 4096)

    @unittest.skipUnless(shutil.which("qemu-img") and shutil.which("gzip"), "Requires qemu-img and gzip")
    def test_real_dynamic_conversion_and_manifest(self):
        # Synthetic sparse file only. No appliance, mount or VM is required.
        size = 32 * 1024**2
        raw = self.put("test.raw", b"payload")
        with raw.open("ab") as stream:
            stream.truncate(size)
        disk = self.root / "membrane.vhdx"
        archive = self.root / "membrane.vhdx.gz"
        sha = build.convert(raw, disk, archive, size)
        self.assertLess(disk.stat().st_size, size)
        self.assertEqual(sha, inputs.checksum(disk))
        self.assertEqual(gzip.decompress(archive.read_bytes()), disk.read_bytes())
        self.assertEqual(archive.read_bytes()[4:8], b"\0" * 4)
        packages = self.put("packages.txt", b"hello\t1\tall\n")
        spec = inputs.load_lock()
        spec["source"]["virtualBytes"] = size
        with patch.object(build, "source_revision", return_value=("a" * 40, False)):
            data = build.manifest(spec, self.root, {}, {}, packages, archive, disk, sha)
        self.assertEqual(data["schema"], 1)
        self.assertEqual(data["guestApi"], 1)
        self.assertEqual(data["secureBootTemplate"], "MicrosoftUEFICertificateAuthority")
        self.assertEqual(data["vhdxBytes"], disk.stat().st_size)
        self.assertEqual(data["virtualBytes"], size)
        self.assertEqual(data["archiveSha256"], inputs.checksum(archive))
        self.assertEqual(data["packagesSha256"], inputs.checksum(packages))
        self.assertEqual(data["vhdxSha256"], sha)
        self.assertEqual(data["wingsSha256"], spec["wings"]["sha256"])
        raw.write_bytes(b"changed")
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run(["qemu-img", "compare", "-f", "raw", "-F", "vhdx", raw, disk], check=True)

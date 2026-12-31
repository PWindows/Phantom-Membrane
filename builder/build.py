"""Build an unsigned private candidate without booting the target OS."""
import argparse
from contextlib import closing
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from inputs import (HERE, checksum, digest, expected_inventory, fetch_all, guest_files,
                    load_lock, stage, verify_inventory)

ROOT = HERE.parent


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def tree_digest(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def source_revision(path):
    if not shutil.which("git"):
        return None, None
    try:
        sha = output("git", "-C", path, "rev-parse", "HEAD")
        dirty = output("git", "-C", path, "status", "--porcelain", "--", ".")
        return sha, bool(dirty)
    except subprocess.CalledProcessError:
        return None, None


def tools(backend):
    info = {"python": platform.python_version(), "backend": backend}
    for tool in ("qemu-img", "gzip", "curl", "mount" if backend == "loop" else "guestfish"):
        info[tool] = output(tool, "--version").splitlines()[0]
    return info


def guestfs_customize(raw, payload, version, needed, expected):
    import guestfs

    audit = (HERE / "audit.py").read_text()
    env = ["/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C"]
    with closing(guestfs.GuestFS(python_return_dict=True)) as g:
        g.set_backend("direct")
        g.set_network(False)
        g.add_drive_opts(str(raw), format="raw")
        g.launch()
        disk, = g.list_devices()
        g.mount(disk + "1", "/")
        g.mount_ro(disk + "15", "/boot/efi")
        before = g.command(env + ["python3", "-IB", "-c", audit, "boot"]).strip()
        g.mkdir_p("/opt")
        g.copy_in(str(payload), "/opt")
        print(g.command(env + ["bash", "/opt/membrane-build/install.sh", version, str(needed)]), flush=True)
        inventory = g.command(env + ["python3", "-IB", "-c", audit, "audit", before, expected])
        g.umount_all()
        g.shutdown()
        return inventory


def loop_customize(raw, payload, version, needed, expected):
    subprocess.run([
        "unshare", "--mount", "--propagation", "private", "--net", "--pid", "--fork", "--kill-child",
        "bash", HERE / "loop.sh", raw, payload, raw.parent / "root", version, str(needed),
        HERE / "audit.py", expected,
    ], check=True)
    return (raw.parent / "inventory").read_text()


def validate_disk(path, fmt, size):
    info = json.loads(output("qemu-img", "info", "--output=json", "-f", fmt, path))
    if (info["format"] != fmt or info["virtual-size"] != size or info.get("backing-filename")
            or info.get("encrypted") or info.get("snapshots")):
        raise ValueError(f"Unexpected {fmt} properties")


def convert(raw, vhdx, archive, size):
    subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "vhdx", "-o",
                    "subformat=dynamic,block_size=2097152", raw, vhdx], check=True)
    validate_disk(vhdx, "vhdx", size)
    subprocess.run(["qemu-img", "compare", "-f", "raw", "-F", "vhdx", raw, vhdx], check=True)
    with archive.open("xb") as compressed:
        subprocess.run(["gzip", "-n", "-1", "-c", vhdx], stdout=compressed, check=True)
    vhdx_hash = checksum(vhdx)
    with gzip.open(archive, "rb") as expanded:
        if digest(expanded) != vhdx_hash:
            raise ValueError("Expanded VHDX checksum mismatch")
    return vhdx_hash


def manifest(lock, guest, hashes, versions, packages, archive, vhdx, vhdx_hash):
    commit, dirty = source_revision(ROOT)
    guest_commit, guest_dirty = source_revision(guest)
    recipe = [ROOT / "build.sh", *HERE.glob("*.py"), *HERE.glob("*.sh"), *HERE.glob("*.json")]
    return {
        "schema": 1, "guestApi": 1, "version": lock["version"],
        "distro": "debian", "codename": "trixie", "arch": "amd64",
        "secureBootTemplate": "MicrosoftUEFICertificateAuthority",
        "virtualBytes": lock["source"]["virtualBytes"], "vhdxBytes": vhdx.stat().st_size,
        "archiveSha256": checksum(archive), "vhdxSha256": vhdx_hash,
        "packagesSha256": checksum(packages), "wingsSha256": lock["wings"]["sha256"],
        "source": lock["source"], "metadata": lock["metadata"], "wings": lock["wings"],
        "repositories": lock["repositories"], "packagePins": lock["packages"],
        "recipeCommit": commit, "recipeDirty": dirty, "buildTools": versions,
        "recipeSha256": tree_digest({p.relative_to(ROOT).as_posix(): checksum(p) for p in recipe}),
        "guestSha256": tree_digest(hashes), "guestFiles": hashes, "guestDirty": guest_dirty,
        "supportedTools": {"repository": "PWindows/Phantom-Tools", "commit": guest_commit, "guestApi": 1},
    }


def build(guest, out, cache, lock):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Build on Linux amd64")
    if not guest.is_absolute():
        raise ValueError("Pass an absolute path to Phantom-Tools/provision/guest")
    backend = os.getenv("MEMBRANE_BACKEND", "guestfs")
    if backend not in ("loop", "guestfs") or (backend == "loop" and os.geteuid() != 0):
        raise ValueError("Choose guestfs (default) or run the loop backend as root")
    guest = guest.resolve(strict=True)
    hashes = guest_files(guest)
    versions = tools(backend)
    out = out.resolve()
    cache = cache.resolve()
    if cache.is_relative_to(out) or out.is_relative_to(guest):
        raise ValueError("Keep the cache and guest sources outside the output directory")
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise ValueError("Expected an empty output directory")
    files = fetch_all(cache, lock)
    inventory = expected_inventory(files["metadata"], lock)
    size = lock["source"]["virtualBytes"]
    validate_disk(files["source"], "qcow2", size)
    if shutil.disk_usage(out).free < size * 2 + 1024**3:
        raise ValueError("Insufficient work space in output directory")
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        raw = work / "disk.raw"
        payload = work / "membrane-build"
        vhdx = work / "membrane.vhdx"
        archive = work / "membrane.vhdx.gz"
        packages = work / "packages.txt"
        needed = stage(payload, guest, hashes, files, lock)
        subprocess.run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", files["source"], raw], check=True)
        expected = json.dumps({"version": lock["version"], "guest": hashes, "wings": lock["wings"]["sha256"]})
        print(f"Customizing offline with {backend}", flush=True)
        customize = loop_customize if backend == "loop" else guestfs_customize
        report = customize(raw, payload, lock["version"], needed, expected)
        verify_inventory(report, inventory)
        packages.write_bytes((report.rstrip() + "\n").encode())
        vhdx_hash = convert(raw, vhdx, archive, size)
        data = manifest(lock, guest, hashes, versions, packages, archive, vhdx, vhdx_hash)
        record = work / "manifest.json"
        record.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())
        for file in (archive, packages, record):
            file.rename(out / file.name)
    print(f"Unsigned candidate {lock['version']} in {out}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("fetch")
    fetch.add_argument("cache", type=Path)
    image = commands.add_parser("build")
    image.add_argument("guest", type=Path)
    image.add_argument("output", type=Path)
    image.add_argument("cache", type=Path, nargs="?", default=Path.home() / ".cache" / "membrane")
    args = cli.parse_args()
    lock = load_lock()
    if args.command == "fetch":
        fetch_all(args.cache, lock)
        print("Verified all inputs")
    else:
        build(args.guest, args.output, args.cache, lock)


if __name__ == "__main__":
    main()

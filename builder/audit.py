"""Read-only checks run inside the offline target after the build payload is gone."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def boot_digest(root):
    boot = root / "boot"
    require((boot / "efi/EFI/BOOT/BOOTX64.EFI").is_file(), "Missing fallback EFI loader")
    require((boot / "grub/grub.cfg").is_file() and any(boot.glob("vmlinuz-*"))
            and any(boot.glob("initrd.img-*")), "Missing Debian boot files")
    files = [root / "etc/fstab", *sorted(boot.rglob("*"))]
    records = {str(p): sha256(p) for p in files if p.is_file()}
    return hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()


def no_state(root):
    for pattern in (
        "usr/sbin/policy-rc.d", "opt/membrane-build", "var/lib/cloud/*", "var/lib/dbus/machine-id",
        "var/lib/systemd/random-seed", "var/lib/systemd/credential.secret", "etc/machine-info",
        "etc/hostname", "etc/udev/rules.d/70-persistent-net.rules", "etc/ssh/ssh_host_*",
        "etc/ssh/authorized_keys*", "root/.ssh/*", "root/.bash_history", "root/.docker/*",
        "root/.netrc", "home/*", "etc/ssl/private/*", "etc/apt/auth.conf", "etc/apt/auth.conf.d/*",
        "etc/pelican/*", "var/lib/pelican/*", "var/lib/docker/*", "var/lib/containerd/*",
        "var/lib/dhcp/*", "var/lib/dhcpcd/*", "var/lib/systemd/network/*", "var/lib/hyperv/*",
        "var/cache/apt/*.bin", "var/cache/apt/archives/*.deb", "var/lib/apt/lists/*",
        "etc/cloud/cloud.cfg.d/*seed*", "etc/cloud/cloud.cfg.d/*network-config*",
        "etc/systemd/system/phantom-games.slice.d/*", "var/lib/phantom-tools/*",
    ):
        require(not any(root.glob(pattern)), f"Unexpected image state matching /{pattern}")
    require((root / "etc/machine-id").read_bytes() == b"uninitialized\n", "Machine ID is set")
    for line in (root / "etc/passwd").read_text().splitlines():
        user, _, uid, *_ = line.split(":")
        require(user != "phantom" and not 1000 <= int(uid) < 60000, "Unexpected local account")
    for line in (root / "etc/shadow").read_text().splitlines():
        password = line.split(":")[1]
        require(password in ("*", "!", "!!", "!*"), "Unexpected password credential")
    require("/var/lib/pelican" not in (root / "etc/fstab").read_text(), "Game mount already assigned")
    for pattern in ("etc/netplan/*", "etc/systemd/network/*", "etc/network/interfaces*",
                    "etc/network/interfaces.d/*", "etc/cloud/cloud.cfg.d/*.cfg"):
        for path in root.glob(pattern):
            if path.is_file():
                text = path.read_text()
                require(not re.search(r"(?im)^\s*(?:addresses?|macaddress|gateway[46]?|dns|"
                                      r"seedfrom|instance-id|ssh_authorized_keys|user-data)\s*[:=\s]", text),
                        f"Assigned connection or seed in {path}")


def check_seal(root, expected):
    state = root / "etc/phantom-tools"
    require({p.name for p in state.iterdir()} == {"image-version", "image.sha256"},
            "Missing seal or unexpected enrollment record")
    require((state / "image-version").read_text() == expected["version"] + "\n", "Image version mismatch")
    for name in ("docker.service", "docker.socket", "containerd.service", "wings.service"):
        mask = root / "etc/systemd/system" / name
        require(mask.is_symlink() and os.readlink(mask) == "/dev/null", f"{name} is not masked")
        require((root / "usr/lib/systemd/system" / name).is_file(), f"Missing {name}")
    require(sha256(root / "usr/local/bin/wings") == expected["wings"], "Wings checksum mismatch")
    guest = root / "usr/local/lib/phantom-tools/guest"
    require({p.name: sha256(p) for p in guest.iterdir()} == expected["guest"], "Guest payload mismatch")


def audit(before, expected):
    root = Path("/")
    require(boot_digest(root) == before, "Boot files or fstab changed")
    no_state(root)
    check_seal(root, expected)
    subprocess.run(["sha256sum", "--check", "--strict", "--quiet", "/etc/phantom-tools/image.sha256"], check=True)
    output = subprocess.check_output([
        "dpkg-query", "-W", "-f=" + "${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n"
    ], text=True)
    for row in sorted(output.splitlines()):
        entry, status = row.rsplit("\t", 1)
        if status == "installed":
            print(entry)


if __name__ == "__main__":
    if sys.argv[1] == "boot":
        print(boot_digest(Path("/")))
    elif sys.argv[1] == "audit":
        audit(sys.argv[2], json.loads(sys.argv[3]))
    else:
        sys.exit("Unknown audit command")

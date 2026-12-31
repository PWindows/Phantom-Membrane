"""Prepare and verify the complete build inputs without touching a disk image."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REQUIRED = {"bake.sh", "activate.sh", "membrane.py", "storage.py", "firewall.sh", "preflight.sh",
            "drain.py", "import-config.py"}
REQUIRED_PACKAGES = set("""
    cloud-init cloud-guest-utils netplan.io openssh-server sudo python3 python3-yaml
    uuid-runtime iptables nftables hyperv-daemons unattended-upgrades ca-certificates
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin
    linux-image-amd64 grub-efi-amd64-signed shim-signed
""".split())


def digest(stream, algorithm="sha256"):
    hasher = hashlib.new(algorithm)
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        hasher.update(block)
    return hasher.hexdigest()


def checksum(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return digest(stream, algorithm)


def load_lock():
    spec = json.loads((HERE / "inputs.json").read_bytes())
    lock = json.loads((HERE / "packages.lock.json").read_bytes())
    if not re.fullmatch(r"\d+\.\d+\.\d+", spec["version"]):
        raise ValueError("Invalid image version")
    if spec["packages"] != {name: {k: pkg[k] for k in ("repository", "version")}
                            for name, pkg in lock["packages"].items()}:
        raise ValueError("Stale packages.lock.json. Review pins and run builder/refresh.py")
    return spec | lock


def verify(path, item):
    algorithm = "sha512" if "sha512" in item else "sha256"
    if path.is_symlink() or not path.is_file() or checksum(path, algorithm) != item[algorithm]:
        raise ValueError(f"Invalid {algorithm} or non-regular file: {path}")


def fetch(cache, item):
    name = item["url"].rsplit("/", 1)[1]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+~-]*", name):
        raise ValueError(f"Invalid cache filename {name!r}")
    path = cache / name
    if not path.exists() and not path.is_symlink():
        if os.getenv("MEMBRANE_OFFLINE") == "1":
            raise ValueError(f"Missing offline input {path}")
        print("Downloading", name, flush=True)
        with tempfile.TemporaryDirectory(dir=cache) as temp:
            tmp = Path(temp) / name
            subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3",
                            "--connect-timeout", "30", "--output", tmp, item["url"]], check=True)
            verify(tmp, item)
            tmp.replace(path)
    else:
        verify(path, item)
    return path


def fetch_all(cache, lock):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    items = {k: lock[k] for k in ("source", "metadata", "wings")} | lock["packages"]
    return {key: fetch(cache, item) for key, item in items.items()}


def expected_inventory(metadata, lock):
    packages = json.loads(metadata.read_bytes())["items"][0]["data"]["packages"]
    inventory = {p["name"].split(":")[0]: p["version"] for p in packages}
    inventory.update({name: p["version"] for name, p in lock["packages"].items()})
    if REQUIRED_PACKAGES - inventory.keys():
        raise ValueError(f"Missing packages {REQUIRED_PACKAGES - inventory.keys()}")
    return inventory


def verify_inventory(report, expected):
    actual = {}
    for row in report.splitlines():
        name, version, arch = row.split("\t")
        if name in actual or arch not in ("amd64", "all"):
            raise ValueError(f"Unexpected package or architecture {name} {arch}")
        actual[name] = version
    if expected != actual:
        raise ValueError(f"Inventory mismatch {expected.items() ^ actual.items()}")


def guest_files(guest):
    # Never follow links or sweep up credentials, editor files or __pycache__.
    files = {}
    for path in sorted(guest.iterdir()):
        if (path.is_symlink() or not path.is_file() or
                not re.fullmatch(r"[\w.-]+\.(sh|py)", path.name) or path.name.startswith(".")):
            raise ValueError(f"Unexpected guest input {path}")
        if b"\r" in path.read_bytes():
            raise ValueError(f"Guest inputs must use LF line endings: {path}")
        files[path.name] = checksum(path)
    if REQUIRED - files.keys():
        raise ValueError(f"Missing guest files {REQUIRED - files.keys()}")
    return files


def stage(target, guest, hashes, files, lock):
    target.mkdir(mode=0o700)
    (target / "guest").mkdir()
    (target / "debs").mkdir()
    shutil.copyfile(HERE / "install.sh", target / "install.sh")
    sums = {"wings": lock["wings"]["sha256"]}
    shutil.copyfile(files["wings"], target / "wings")
    for name, package in lock["packages"].items():
        filename = f"debs/{name}.deb"
        sums[filename] = package["sha256"]
        shutil.copyfile(files[name], target / filename)
    for name, sha in hashes.items():
        sums[f"guest/{name}"] = sha
        shutil.copyfile(guest / name, target / "guest" / name)
    (target / "SHA256SUMS").write_bytes("".join(
        f"{sha}  {name}\n" for name, sha in sorted(sums.items())).encode())
    # Reserve space for unpacking, triggers, Wings and the staged inputs.
    needed = sum(pkg["installedKiB"] * 1024 for pkg in lock["packages"].values())
    return needed + files["wings"].stat().st_size + 384 * 1024**2

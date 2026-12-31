"""Regenerate the .deb lock from signed repository indexes after editing inputs.json."""
import datetime as dt
import email.utils
import gzip
import hashlib
import json
import lzma
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS = {
    "debian": ("https://deb.debian.org/debian", "trixie", "main/binary-amd64/Packages.xz",
               "04B54C3CDCA79751B16BC6B5225629DF75B188BD", ("archive-key-13", "archive-key-12", "release-13")),
    "security": ("https://deb.debian.org/debian-security", "trixie-security", "main/binary-amd64/Packages.xz",
                 "5E04A1E3223A19A20706E20F9904613D4CCE68C6", ("archive-key-13-security", "archive-key-12-security")),
    "docker": ("https://download.docker.com/linux/debian", "trixie", "stable/binary-amd64/Packages.gz",
               "9DC858229FC7DD38854AE2D88D81803C0EBFCD88", ("docker",)),
}


def fetch(url, path):
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3", "-o", path, url], check=True)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def signed_index(repo, tmp):
    base, suite, index, fingerprint, keys = REPOS[repo]
    url = f"{base}/dists/{suite}"
    keyrings = []
    for key in keys:
        key_url = base + "/gpg" if key == "docker" else f"https://ftp-master.debian.org/keys/{key}.asc"
        keyring = tmp / (key + ".gpg")
        fetch(key_url, tmp / key)
        subprocess.run(["gpg", "--no-options", "--batch", "--homedir", tmp, "--dearmor",
                        "--output", keyring, tmp / key], check=True)
        keyrings.extend(["--keyring", keyring])

    release = tmp / "InRelease"
    release_hash = fetch(f"{url}/InRelease", release)
    # Parse only gpgv's verified plaintext. Require the pinned primary even
    # when the archive is co-signed with additional Debian release keys.
    body = tmp / "Release"
    status = subprocess.check_output(["gpgv", "--homedir", tmp, *keyrings, "--status-fd", "1",
                                      "--output", body, release], text=True)
    if not re.search(r"^\[GNUPG:\] VALIDSIG .* " + fingerprint + "$", status, re.M):
        raise ValueError(f"{repo}: unapproved archive signer")
    contents = body.read_text(encoding="utf-8")
    fields = dict(re.findall(r"^([\w-]+): (.+)$", contents, re.M))
    if fields.get("Codename", fields["Suite"]) != suite:
        raise ValueError(f"{repo}: wrong suite")
    if "Valid-Until" in fields and email.utils.parsedate_to_datetime(fields["Valid-Until"]) < dt.datetime.now(dt.timezone.utc):
        raise ValueError(f"{repo}: expired release")
    hashes = dict(re.findall(r"^ ([a-f0-9]{64}) +[0-9]+ (\S+)$", contents, re.M))
    package_index = tmp / Path(index).name
    digest = fetch(f"{url}/{index}", package_index)
    if hashes.get(digest) != index:
        raise ValueError(f"{repo}: index checksum mismatch")
    return package_index, {"url": url, "signedBy": fingerprint, "date": fields["Date"],
                           "inReleaseSha256": release_hash, "indexSha256": digest}


def select(repo, index, wanted):
    found = {}
    opener = lzma.open if index.suffix == ".xz" else gzip.open
    with opener(index, "rt", encoding="utf-8") as stream:
        for entry in stream.read().split("\n\n"):
            name = entry.partition("\n")[0].removeprefix("Package: ")
            if name not in wanted:
                continue
            data = dict(re.findall(r"^([\w-]+): (.+)$", entry, re.M))
            if data["Version"] != wanted[name] or data["Architecture"] not in ("amd64", "all"):
                continue
            if name in found:
                raise ValueError(f"{repo}: duplicate package {name}")
            found[name] = {"version": data["Version"], "repository": repo,
                           "url": REPOS[repo][0] + "/" + data["Filename"],
                           "sha256": data["SHA256"], "installedKiB": int(data["Installed-Size"])}
    if found.keys() != wanted.keys():
        raise ValueError(f"{repo}: absent pins {wanted.keys() - found.keys()}")
    return found


def main():
    pins = json.loads((HERE / "inputs.json").read_bytes())["packages"]
    lock = {"repositories": {}, "packages": {}}
    for repo in REPOS:
        with tempfile.TemporaryDirectory() as temp:
            index, provenance = signed_index(repo, Path(temp))
            lock["repositories"][repo] = provenance
            wanted = {name: pin["version"] for name, pin in pins.items() if pin["repository"] == repo}
            lock["packages"].update(select(repo, index, wanted))
    if pins.keys() != lock["packages"].keys():
        raise ValueError("Unknown repository")
    (HERE / "packages.lock.json").write_bytes((json.dumps(lock, indent=2, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()

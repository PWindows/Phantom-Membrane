# Building a private Membrane candidate

Run from the Phantom-Membrane checkout on a disposable Linux amd64 builder.
Use a reviewed Phantom-Tools checkout with LF line endings and an unmodified
`provision/guest` directory. Keep the build cache private and reserve at least
7 GiB of free space on the output filesystem after filling the cache.
Use a new or empty output directory outside both checkouts.

## Default build with libguestfs

On Ubuntu 24.04, install the tools below. The builder account needs read
access to a kernel in `/boot` for the libguestfs appliance. The workflow
sets this up on its ephemeral runner. Use the distribution's Python so
it can load the packaged libguestfs bindings.

```bash
sudo apt-get update
sudo apt-get install --no-install-recommends ca-certificates curl git gzip \
  python3 python3-guestfs guestfish libguestfs-tools qemu-utils linux-image-generic
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
guest=$(realpath ../Phantom-Tools/provision/guest)
cache="$HOME/.cache/membrane"
python3 -B builder/build.py fetch "$cache"
MEMBRANE_OFFLINE=1 bash build.sh "$guest" "$HOME/candidate" "$cache"
```

The third build argument defaults to `$HOME/.cache/membrane`. Without
`MEMBRANE_OFFLINE=1`, the same entry point can fill missing cache entries
before customization. Every build verifies every input, including cache hits.
The guest always has networking disabled during customization.

To reuse existing downloads, copy them into the cache using their URL
basenames. For the current pins these are
`debian-13-generic-amd64-20261217-2695.qcow2`,
`debian-13-generic-amd64-20261217-2695.json`, `wings_linux_amd64` and the
nine `.deb` names in [packages.lock.json](packages.lock.json).
The fetch step also works with Python 3.11+ and curl on a separate machine.
Transfer the complete cache to the offline builder. A missing or altered
file stops an offline build. Replace stale entries explicitly on a pin change,
especially the unversioned Wings filename.

## Loop backend for a disposable WSL 2 distribution

Use a temporary Ubuntu 24.04 distribution with loop devices, ext4, VFAT,
and mount, network and PID namespaces. Run as root inside the disposable
distribution. Put the working files and output on its Linux filesystem.
This backend executes trusted package scripts and guest code as root in a
chroot that shares the builder kernel. Keep credentials and unrelated data
off the builder. Use libguestfs for isolation from the host kernel.

```bash
apt-get update
apt-get install --no-install-recommends ca-certificates curl git python3 \
  qemu-utils util-linux fdisk mount gzip tar coreutils
guest=$(realpath ../Phantom-Tools/provision/guest)
python3 -B builder/build.py fetch /root/cache
MEMBRANE_BACKEND=loop MEMBRANE_OFFLINE=1 \
  bash build.sh "$guest" /root/candidate /root/cache
```

The loop backend mounts only byte ranges from a disposable raw copy of
the verified QCOW2. Both backends mount partition 1 as root and partition
15 read-only at `/boot/efi`. Neither backend boots the release disk.
The legacy BusyBox WSL rootfs workflow is independent of this build method.

## Checks and outputs

Both backends run [install.sh](install.sh) in the target. It installs the
locked packages with service starts suppressed, installs Wings and the guest
directory, invokes `/usr/local/lib/phantom-tools/guest/bake.sh <version>`,
then removes the build payload, caches, host keys and machine identity.
[audit.py](audit.py) compares boot files and fstab with the original,
checks the service masks and guest seal, and rejects retained node state.
The installed package versions must match Debian's pinned cloud image
metadata with exactly the locked package changes applied.

The output contains three unsigned files.

* `membrane.vhdx.gz` contains a standalone dynamic VHDX. QEMU compares
  guest-visible bytes with the customized raw disk. The builder also checks
  the decompressed SHA-256 against the original VHDX.
* `packages.txt` lists installed package name, version and architecture as
  tab-separated columns.
* `manifest.json` records the contract, sizes, hashes, package provenance,
  build tools, source files and revisions. A local build from copied files
  can have null Git revisions. CI requires clean checkouts and exact commits.

The inputs and package versions are fixed. Filesystem timestamps and VHDX
identifiers can vary between builds. Retain the exact candidate for
independent signing, clone testing and promotion. Never boot the master.

## Private CI and maintenance

Dispatch [Private Debian image candidate](../.github/workflows/build-image.yml)
in a private repository with a reviewed, full lowercase Phantom-Tools commit
SHA. For a private Tools checkout, provide `PHANTOM_TOOLS_READ_TOKEN` with
read-only contents access to that repository. The job retains the three files
as a private artifact for seven days. It has no signing or publication step.

Run `python3 -B -m unittest discover -s tests -v` for lightweight checks.
Install QEMU and gzip to include the synthetic disk conversion test.

For a dependency refresh, review the base QCOW2 and metadata SHA-512 pins,
the Wings SHA-256 and exact package versions in [inputs.json](inputs.json).
Run `python3 -B builder/refresh.py` with curl, GnuPG and gpgv on a connected
machine. It verifies signed repository metadata against the pinned primary
fingerprints and checks the index hashes before selecting packages.
Review and retain the lock diff and verified downloads together. Mirrors may
remove older packages. The build never substitutes newer versions.

Version 0.1.0 preserves the tested Debian boot chain, including kernel
`6.12.122-1`. Review security updates and Wings compatibility before
promotion. For a kernel change, select and verify a new Debian generic base
and repeat the Secure Boot and clone tests.

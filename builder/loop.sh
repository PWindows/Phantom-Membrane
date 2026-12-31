#!/usr/bin/env bash
# Invoked by build.py in a new private mount, PID and network namespace.
# No partition nodes or udev are required. mount -o loop uses autoclear.
set -euo pipefail
[[ $EUID == 0 && $$ == 1 && $# == 7 ]]
disk=$1
payload=$2
root=$3
version=$4
needed=$5
audit=$6
expected=$7
[[ -f $disk && ! -L $disk && -d $payload && ! -e $root ]]

# Resolve partitions from this disposable regular file only. Never accept a
# block device from the caller or rely on the builder's device enumeration.
geometry=$(sfdisk --json "$disk" | python3 -c '
import json, sys
table = json.load(sys.stdin)["partitiontable"]
if table["label"] != "gpt" or table["unit"] != "sectors":
    sys.exit("Expected a GPT disk")
for number in (1, 15):
    part, = [p for p in table["partitions"] if p["node"] == table["device"] + str(number)]
    print(part["start"] * table["sectorsize"], part["size"] * table["sectorsize"])
')
read -r start size <<< "$geometry"
read -r esp espsize <<< "$(tail -1 <<< "$geometry")"

mkdir -m 700 "$root"
mount -t ext4 -o "loop,offset=$start,sizelimit=$size,discard" "$disk" "$root"
trap 'umount -R "$root"' EXIT
mount -t vfat -o "loop,ro,offset=$esp,sizelimit=$espsize" "$disk" "$root/boot/efi"
mount -t proc proc "$root/proc"
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$root/sys"
mount -t tmpfs -o nosuid,nodev,mode=755 tmpfs "$root/run"
mount -t tmpfs -o nosuid,mode=755 tmpfs "$root/dev"
for name in null zero full random urandom tty; do
    touch "$root/dev/$name"
    mount --bind "/dev/$name" "$root/dev/$name"
done
ln -s /proc/self/fd "$root/dev/fd"
mkdir -p "$root/opt"
[[ ! -e $root/opt/membrane-build ]]
cp -R "$payload" "$root/opt/membrane-build"
target=(chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C)
before=$("${target[@]}" python3 -IB -c "$(<"$audit")" boot)
"${target[@]}" bash /opt/membrane-build/install.sh "$version" "$needed"
"${target[@]}" python3 -IB -c "$(<"$audit")" audit "$before" "$expected" > "$(dirname "$root")/inventory"
sync -f "$root"
umount -R "$root"
trap - EXIT

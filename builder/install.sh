#!/usr/bin/env bash
# Run only in the disposable offline root. Both backends use this same payload.
set -euo pipefail
umask 022
cd /opt/membrane-build
. /etc/os-release
[[ $EUID == 0 && $# == 2 && $ID == debian && $VERSION_ID == 13 && $(dpkg --print-architecture) == amd64 ]]
[[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $2 =~ ^[0-9]+$ ]]
[[ ! -d /run/systemd/system && ! -e /etc/phantom-tools ]]
[[ $(df -B1 --output=avail / | tail -1) -ge $2 ]] || { echo "Insufficient space in target root" >&2; exit 1; }
sha256sum --check --strict SHA256SUMS

# No resolver or repository access is needed. dpkg configures the complete
# pinned set and fails if we missed a dependency. Never run a service here.
policy=/usr/sbin/policy-rc.d
[[ ! -e $policy && ! -L $policy ]]
trap 'rm -f -- "$policy"' EXIT
printf '#!/bin/sh\nexit 101\n' > "$policy"
chmod 755 "$policy"
export DEBIAN_FRONTEND=noninteractive SYSTEMD_OFFLINE=1
dpkg --force-confold -i debs/*.deb
apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- check
issues=$(dpkg --audit)
[[ -z $issues ]] || { echo "$issues" >&2; exit 1; }

install -D -m 755 wings /usr/local/bin/wings
base=/usr/local/lib/phantom-tools/guest
install -d -m 755 "$base"
install -m 755 guest/* "$base/"
bash /usr/local/lib/phantom-tools/guest/bake.sh "$1"
rm -f -- "$policy"
trap - EXIT

cloud-init clean --logs --machine-id --seed
rm -f /etc/ssh/ssh_host_* /var/lib/dbus/machine-id /var/lib/systemd/{random-seed,credential.secret} \
      /etc/machine-info /etc/hostname /etc/netplan/50-cloud-init.yaml /etc/udev/rules.d/70-persistent-net.rules
printf 'uninitialized\n' > /etc/machine-id
rm -rf /var/lib/cloud/* /var/lib/dhcp/* /var/lib/dhcpcd/* /var/lib/systemd/network/* \
       /var/lib/apt/lists/* /var/cache/apt/* /var/log/journal/*
find /var/log -xdev -type f -exec truncate -s 0 {} +
cd /
rm -rf /opt/membrane-build

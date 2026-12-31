#!/bin/bash
# Run in a disposable clone via the NoCloud per-boot unit.
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
trap 'sync; systemctl --no-block poweroff' EXIT
tag='@MARKER@'
version='@VERSION@'
udevadm settle --timeout=10
disk=
for candidate in /dev/sd?; do
    [[ -b $candidate ]] || continue
    [[ $(blockdev --getsize64 "$candidate") == 16777216 ]] || continue
    marker=$(dd if="$candidate" bs=64 count=1 skip=16384 status=none | tr -d '\000')
    [[ $marker =~ ^${tag}([0-9a-f]{32})$ ]] || continue
    [[ -z $disk ]] || exit 2
    disk=$candidate
    nonce=${BASH_REMATCH[1]}
done
[[ -n $disk ]] || exit 2

check_package() {
    if [[ $(dpkg-query -W -f='${Status}' "$1") == 'install ok installed' ]]; then
        printf 'package_%s=installed\n' "$1"
    else
        printf 'package_%s=missing\n' "$1"
    fi
}

check_runtime() {
    local unit state enabled processes inet unix
    for unit in docker.service docker.socket containerd.service wings.service; do
        state=$(systemctl show --property=ActiveState --value "$unit") || state=unknown
        enabled=$(systemctl is-enabled "$unit")
        printf 'unit_%s=%s/%s\n' "$unit" "${state:-unknown}" "${enabled:-unknown}"
    done

    if ! processes=$(ps -eo comm=); then
        echo 'runtime_processes=unavailable'
    elif grep -Eq '^[[:space:]]*(dockerd|docker-proxy|containerd[^[:space:]]*|wings)[[:space:]]*$' <<< "$processes"; then
        echo 'runtime_processes=present'
    else
        echo 'runtime_processes=absent'
    fi

    if ! inet=$(ss -H -lntup) || ! unix=$(ss -H -xap); then
        echo 'runtime_listeners=unavailable'
    elif awk '$5 ~ /:(2022|2375|2376|2377|4789|7946|8080|8443)$/ {found=1} END {exit !found}' <<< "$inet" ||
         grep -Eq '"(dockerd|docker-proxy|containerd[^" ]*|wings)"|[[:space:]](/var)?/run/(docker\.sock|docker/[^[:space:]]*|containerd/[^[:space:]]*)([[:space:]]|$)' <<< "$inet"$'\n'"$unix" ||
         [[ -S /run/docker.sock || -S /run/containerd/containerd.sock ]]; then
        echo 'runtime_listeners=present'
    else
        echo 'runtime_listeners=absent'
    fi
}

check_credentials() {
    local path credentials=absent keys=absent
    for path in /etc/{pelican,pterodactyl}/{config.yml,config.yaml,*.key,*.pem} \
                /etc/phantom-tools/{network,identity.json,node-uuid,volume-uuid,bootstrap-complete,credentials,token} \
                /var/lib/phantom-tools/{credentials,token} \
                /etc/docker/{key.pem,config.json,certs.d/*/*.key} /etc/containerd/certs.d/*/*.key \
                /{root,home/*}/.docker/{config.json,key.pem} /{root,home/*}/.dockercfg; do
        if [[ -e $path || -L $path ]]; then credentials=present; fi
    done
    for path in /etc/containerd/config.toml /etc/containerd/{conf.d/*.toml,certs.d/*/hosts.toml}; do
        [[ -f $path ]] || continue
        if grep -Eqi '^[[:space:]]*(username|password|auth|authorization|identitytoken|registrytoken)[[:space:]]*=' "$path"; then
            credentials=present
        fi
    done
    for path in /{root,home/*}/.ssh/authorized_keys{,2}; do
        if [[ -s $path || -L $path ]]; then keys=present; fi
    done
    printf 'node_credentials=%s\nprovisioning_ssh_keys=%s\n' "$credentials" "$keys"
}

timeout 35 cloud-init status --wait >/dev/null 2>&1
result=$?
{
    echo "probe=$tag"
    echo "nonce=$nonce"
    echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
    if [[ $(cat /etc/machine-id) =~ ^[0-9a-f]{32}$ ]] && [[ -s /etc/ssh/ssh_host_ed25519_key.pub ]]; then
        echo "machine_id_sha256=$(sha256sum /etc/machine-id | cut -d' ' -f1)"
        echo "ssh_public_sha256=$(sha256sum /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f1)"
    fi
    . /etc/os-release
    echo "os=$PRETTY_NAME"
    echo "kernel=$(uname -r)"
    echo "virt=$(systemd-detect-virt --vm)"
    echo "cloudinit_exit=$result"
    echo "cloud_id=$(cloud-id)"
    echo "efi_bits=$(cat /sys/firmware/efi/fw_platform_size)"
    for v in SecureBoot SetupMode; do
        echo "$v=$(od -An -t u1 -j4 -N1 /sys/firmware/efi/efivars/$v-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d ' ')"
    done
    if mokutil --sb-state | grep -qx 'SecureBoot enabled'; then echo 'mokutil=enabled'; else echo 'mokutil=unconfirmed'; fi
    echo "lockdown=$(cat /sys/kernel/security/lockdown)"
    for mod in hv_vmbus hv_storvsc hv_netvsc hv_balloon hv_utils; do
        if [[ -d /sys/module/$mod ]]; then echo "$mod=loaded"
        elif modinfo "$mod" >/dev/null; then echo "$mod=available"
        else echo "$mod=unknown"; fi
    done
    echo "root_bytes=$(df -B1 --output=size / | tail -n 1 | tr -d ' ')"
    echo "failed_units=$(systemctl --failed --no-legend --no-pager | wc -l | tr -d ' ')"
    if cmp -s /etc/phantom-tools/image-version <(printf '%s\n' "$version"); then
        echo "image_version=$version"
    else
        echo 'image_version=mismatch'
    fi
    if [[ -f /usr/local/lib/phantom-tools/guest/activate.sh && -s /usr/local/lib/phantom-tools/guest/activate.sh && -x /usr/local/lib/phantom-tools/guest/activate.sh ]]; then
        echo 'guest_activate=installed'
    else
        echo 'guest_activate=missing'
    fi
    if [[ -f /usr/local/bin/wings && -s /usr/local/bin/wings && -x /usr/local/bin/wings ]]; then
        echo 'wings_binary=installed'
    else
        echo 'wings_binary=missing'
    fi
    for package in docker-ce docker-ce-cli containerd.io hyperv-daemons; do check_package "$package"; done
    check_runtime
    check_credentials
    echo "done=$tag"
} >/run/membrane-probe.txt 2>/dev/null
dd if=/run/membrane-probe.txt of="$disk" bs=65536 count=1 seek=32 conv=notrunc,fsync status=none

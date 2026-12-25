# What `install.sh --starter` computes and writes (docs/proposals/0017, section 5): the
# sizing and the text of the files, as functions of their arguments alone. Sourced by
# install.sh, by scripts/test_install.sh and by crates/check/tests/starter.rs; it runs
# nothing by itself.

STARTER_GIB=1073741824
# The least disk for guests, and the least memory budget, a starter will set up.
STARTER_DISKS_MIN_GIB=4
STARTER_MEM_BUDGET_MIN=1024
# The first uid of each range the runner hands out: guests, proxies and capability fronts.
# Two places: the second is used, all three together, only where an id of the first is taken.
# It is above systemd's container ranges (to 1879048191) and below 2^31.
STARTER_FIRST_BASES="900000 910000 920000"
STARTER_SECOND_BASES="1900000000 1910000000 1920000000"

# starter_use_bases "VM PROXY CAP": the bases the functions below go by.
starter_use_bases() {
    read -r STARTER_VM_UID_BASE STARTER_PROXY_UID_BASE STARTER_CAP_UID_BASE <<< "$1"
}
starter_use_bases "$STARTER_FIRST_BASES"

# starter_sizing MEM_MIB CPUS FREE_BYTES
# MEM_MIB: the machine's memory; FREE_BYTES: free on the filesystem of the runner's state.
# Prints the values as NAME=NUMBER lines (disk_mib_max only when it is written). Fails,
# printing nothing: 1 when fewer than STARTER_DISKS_MIN_GIB are left for guests, 2 when half
# of the memory is under STARTER_MEM_BUDGET_MIN.
starter_sizing() {
    local mem_mib=$1 cpus=$2 free_gib=$(($3 / STARTER_GIB))
    local budget mem_max slots vcpus reserve disks
    reserve=$((free_gib / 8))
    if [ "$reserve" -lt 2 ]; then reserve=2; fi
    if [ "$reserve" -gt 10 ]; then reserve=10; fi
    # 2 GiB for the kernel, the image and the programs.
    disks=$((free_gib - reserve - 2))
    if [ "$disks" -gt 100 ]; then disks=100; fi
    if [ "$disks" -lt "$STARTER_DISKS_MIN_GIB" ]; then
        return 1
    fi
    budget=$((mem_mib / 2 / 128 * 128))
    if [ "$budget" -gt 5632 ]; then budget=5632; fi
    if [ "$budget" -lt "$STARTER_MEM_BUDGET_MIN" ]; then
        return 2
    fi
    # 224: what the runner counts beside a guest, a capability front (32) included.
    mem_max=$((budget - 224))
    if [ "$mem_max" -gt 2048 ]; then mem_max=2048; fi
    # 704: a default guest (512) and what the runner counts beside it (128 + 64).
    slots=$((budget / 704))
    if [ "$slots" -lt 1 ]; then slots=1; fi
    if [ "$slots" -gt 12 ]; then slots=12; fi
    vcpus=2
    if [ "$cpus" -lt 2 ]; then vcpus=1; fi
    printf 'slots=%s\nvcpus_max=%s\nmem_budget_mib=%s\nmem_mib_max=%s\n' "$slots" "$vcpus" "$budget" "$mem_max"
    printf 'disks_gib=%s\nreserve_gib=%s\n' "$disks" "$reserve"
    if [ "$disks" -lt 16 ]; then
        printf 'disk_mib_max=%s\n' $((disks * 1024))
    fi
}

# starter_value NAME SIZED: NAME's number in starter_sizing's output, or nothing.
starter_value() {
    printf '%s\n' "$2" | sed -n "s/^$1=//p"
}

# starter_broker_config USER
starter_broker_config() {
    cat <<TOML
# Written by install.sh --starter. Yours now: no later run changes it.
db_path = "/var/lib/hostside/broker.db"

[runners.main]
socket = "/run/hostside-runner/api.sock"

[clients.$1]
listen = { uid = "$1" }
trusted = true
TOML
}

# starter_gateway_config: a gateway with nothing on its menu. It serves what a trusted client
# brings itself (docs/capabilities-file.md): `[own] allow_private` and `[own] sockets` are left
# out, so that is https to public addresses alone.
starter_gateway_config() {
    cat <<TOML
# Written by install.sh --starter. Yours now: no later run changes it.
# It offers nothing of its own: what you list in ~/.config/hostside/capabilities.toml is
# reached through it, over https and at public addresses alone (docs/cap.md, [own]).
db_path = "/var/lib/hostside-gateway/audit.db"
conf_dir = "/etc/hostside-gateway/conf.d"

[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
runner_uid = "root"
TOML
}

# starter_runner_config KERNEL_NAME IMAGE_NAME MEM_MIB CPUS FREE_BYTES [gateway]
# With a last argument `gateway`, capabilities are on; without it the file needs no gateway.
starter_runner_config() {
    local sized disks reserve disk_mib_max
    sized=$(starter_sizing "$3" "$4" "$5") || return
    disks=$(starter_value disks_gib "$sized")
    reserve=$(starter_value reserve_gib "$sized")
    disk_mib_max=$(starter_value disk_mib_max "$sized")
    cat <<TOML
# Written by install.sh --starter, sized to this machine. Yours now.
listen = { path = "/run/hostside-runner/api.sock", uid = "hostside" }
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/$1"
image = "/var/lib/hostside-runner/images/$2"
vm_uid_base = $STARTER_VM_UID_BASE
proxy_uid_base = $STARTER_PROXY_UID_BASE
slots = $(starter_value slots "$sized")
TOML
    if [ "${6:-}" = gateway ]; then
        printf 'cap_service_uid = "hostside-gateway"\n'
        # The runner's own default is the first place's, so only the second is written.
        if [ "$STARTER_CAP_UID_BASE" != "${STARTER_FIRST_BASES##* }" ]; then
            printf 'cap_uid_base = %s\n' "$STARTER_CAP_UID_BASE"
        fi
    fi
    cat <<TOML

[limits]
vcpus_max = $(starter_value vcpus_max "$sized")
mem_budget_mib = $(starter_value mem_budget_mib "$sized")
mem_mib_max = $(starter_value mem_mib_max "$sized")
TOML
    if [ -n "$disk_mib_max" ]; then
        printf 'disk_mib_max = %s\n' "$disk_mib_max"
    fi
    printf '%-34s # %s GiB\n' "disks_max_bytes = $((disks * STARTER_GIB))" "$disks"
    printf '%-34s # %s GiB\n' "state_reserve_bytes = $((reserve * STARTER_GIB))" "$reserve"
}

# starter_client_line USER GROUP: the client's socket directory, for tmpfiles.
starter_client_line() {
    printf 'd /run/hostside/%s  2750 hostside %s -\n' "$1" "$2"
}

# starter_range_overlaps FILE SLOTS: prints each line of a subuid or subgid FILE
# (name:start:count) whose range meets one of the runner's.
starter_range_overlaps() {
    local name start count rest base
    [ -r "$1" ] || return 0
    while IFS=: read -r name start count rest || [ -n "$name" ]; do
        case "$name" in "#"* | "") continue ;; esac
        [[ "$start" =~ ^[0-9]{1,10}$ && "$count" =~ ^[0-9]{1,10}$ ]] || continue
        for base in "$STARTER_VM_UID_BASE" "$STARTER_PROXY_UID_BASE" "$STARTER_CAP_UID_BASE"; do
            if ((10#$start < base + $2 && base < 10#$start + 10#$count)); then
                printf '%s:%s:%s\n' "$name" "$start" "$count"
                break
            fi
        done
    done < "$1"
}

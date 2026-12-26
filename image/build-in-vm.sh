#!/usr/bin/env bash
# The guest image of a release download, built without Docker: a temporary Firecracker guest boots Canonical's minimal image
# and carries out image/Dockerfile on a new disk (image/guest/), which becomes the image. scripts/install.sh runs this:
#
#   build-in-vm.sh fetch CACHE                         Ubuntu's two files into CACHE/builder, as whoever runs it
#   build-in-vm.sh problems CACHE OUT                  a line for each reason a build could not be done now; changes nothing
#   build-in-vm.sh build CACHE OUT VM_UID PROXY_UID    as root: the image, at OUT; the two uids are nobody's
#
# WITHOUT=rust in the environment leaves Rust out. CACHE also holds what image/fetch-kernel.sh fetched.
# The network is this host's own, by its DNS and routes, and no HTTP proxy: the guest's connections are made by
# hostside-proxy, to the hosts named in guest/pins.sh alone. What the Dockerfile's steps fetch, they check as under Docker.
set -euo pipefail
umask 022
here=$(cd "$(dirname "$0")" && pwd)
bin=$here/../target/release
WITHOUT=${WITHOUT:-}
# shellcheck source=image/guest/pins.sh
. "$here/guest/pins.sh"
# Where root works: the cache and the download may be another user's to change. As the runner's own directory, it must be
# on a filesystem that holds device nodes and programs.
W=/var/lib/hostside-image-build
MEM_MIN=1024      # MiB of guest memory that a full build needs
MEM_BESIDE=256    # and what Firecracker, the proxy and the host want beside it
IMAGE_MIB=2048    # what the image takes on the disk, at most
[ "$WITHOUT" != rust ] || IMAGE_MIB=1280

say() { printf 'error: %s\n' "$*" >&2; }
is() { [ -f "$1" ] && [ "$(sha256sum < "$1" | cut -d' ' -f1)" = "$2" ]; }

fetch_one() { # URL SHA FILE
    local rc=0 host=${1#https://}
    host=${host%%/*}
    ! is "$3" "$2" || return 0
    curl --proto '=https' -fsSL --retry 3 --connect-timeout 20 --speed-limit 1000 --speed-time 60 -o "$3.part" "$1" || rc=$?
    if [ "$rc" -ne 0 ]; then
        rm -f "$3.part"
        say "$1 could not be fetched from $host (curl's exit $rc)"
        return 1
    fi
    if ! is "$3.part" "$2"; then
        rm -f "$3.part"
        say "$1 is not the file expected (SHA-256)"
        return 1
    fi
    mv -f "$3.part" "$3"
}

# The nearest directory there is, for a path that may not be there yet.
near() { local d=$1; while [ ! -d "$d" ]; do d=$(dirname "$d"); done; printf '%s\n' "$d"; }
free_mib() { echo $(($(df -B1 --output=avail "$(near "$1")" | tail -n 1 | tr -d ' ') / 1048576)); }
# The guest's memory: what the machine has free, less what is wanted beside it, and no more than 4 GiB.
guest_mib() {
    local mib
    mib=$(($(sed -n 's/^MemAvailable:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/meminfo) / 1024 - MEM_BESIDE))
    [ "$mib" -le 4096 ] || mib=4096
    echo $((mib / 64 * 64))
}

problems() { # CACHE OUT MIB: MIB is what the VM would be given
    local mib=$3 need free
    if [ "$mib" -lt "$MEM_MIN" ]; then
        printf 'the guest image is built in a VM, which needs %s MiB of free memory, and %s MiB are free: stop something, or add memory\n' \
            $((MEM_MIN + MEM_BESIDE)) $((mib + MEM_BESIDE))
    fi
    # The disk and the build's own files; and the installed copy, where the download is on this filesystem too.
    need=$((IMAGE_MIB + 512))
    if [ "$(stat -c %d "$(near "$W")")" = "$(stat -c %d "$(near "$2")")" ]; then
        need=$((need + IMAGE_MIB))
    elif free=$(free_mib "$2") && [ "$free" -lt "$IMAGE_MIB" ]; then
        printf 'too little free disk for the guest image at %s: %s MiB are needed there and %s MiB are free\n' "$2" "$IMAGE_MIB" "$free"
    fi
    free=$(free_mib "$W")
    if [ "$free" -lt "$need" ]; then
        printf 'too little free disk to build the guest image: %s MiB are needed on the filesystem of %s and %s MiB are free\n' "$need" "$(near "$W")" "$free"
    fi
    if [ ! -f "$1/builder/$SQUASH" ] && free=$(free_mib "$1") && [ "$free" -lt 256 ]; then
        printf 'too little free disk at %s for what is fetched: 256 MiB are needed and %s MiB are free\n' "$1" "$free"
    fi
}

# A line for each of the build's hosts that cannot be reached from here, all asked at once. Any answer to HTTPS will do.
unreached() {
    local n
    for n in $NAMES; do
        curl --noproxy '*' --proto '=https' -sS -o /dev/null --retry 2 --connect-timeout 10 --max-time 30 "https://$n/" 2>/dev/null \
            || printf 'no way to https://%s from this host (curl exit %s); the build fetches from it, by the DNS and routes of this host and not through an HTTP proxy\n' "$n" "$?" &
    done
    wait
}

pid=""
made=""
out=""
clean() {
    trap '' HUP INT TERM
    if [ -n "$pid" ]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    [ -z "$made" ] || rm -rf "${W:?}" "${out:?}.part"
}

take() { # FROM SHA NAME: root's own copy, judged after it was made
    cp -- "$1" "$W/$3"
    is "$W/$3" "$2" || { say "$1 is not the file expected (SHA-256): run this again, which fetches it anew"; exit 1; }
}

build() { # CACHE OUT VM_UID PROXY_UID
    local cache=$1 found mem n rel sum rc=0
    local -a allow=()
    out=$2
    [ "$(id -u)" -eq 0 ] || { say 'build: as root'; exit 1; }
    trap clean EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # One at a time: the lock is on the directory, and goes with this process. What a killed run left goes first.
    mkdir -p "$W"
    exec 9< "$W"
    flock -n 9 || { say "another build is at work in $W"; exit 1; }
    made=1
    find "$W" -mindepth 1 -delete
    mem=$(guest_mib)    # judged here, and what the VM is given
    found=$(problems "$cache" "$out" "$mem")
    [ -n "$found" ] || found=$(unreached)
    if [ -n "$found" ]; then
        while IFS= read -r n; do say "$n"; done <<< "$found"
        exit 1
    fi
    chmod 0711 "$W"    # the proxy is started from here, as its own uid
    while read -r sum rel; do
        case "$rel" in
            kernel/*) take "$cache/$rel" "$sum" kernel ;;
            */jailer-*) take "$cache/$rel" "$sum" jailer ;;
            */firecracker-*) take "$cache/$rel" "$sum" firecracker ;;
        esac
    done <<< "$(bash "$here/fetch-kernel.sh" --sums)"
    take "$cache/builder/$SQUASH" "$SQUASH_SHA" builder.squashfs
    mkdir "$W/kit"
    take "$cache/builder/$BASE" "$BASE_SHA" "kit/$BASE"
    cp -- "$bin/hostside-proxy" "$W/"
    chmod 0755 "$W/jailer" "$W/firecracker" "$W/hostside-proxy"
    cp -- "$here"/guest/* "$here/Dockerfile" "$here/guest_net" "$W/kit/"
    for n in $(sed -n 's/^COPY --chmod=0755 \([^ ]*\) .*/\1/p' "$here/Dockerfile"); do cp -- "$here/$n" "$W/kit/"; done
    chmod 0755 "$W/kit/guest_net"
    printf 'export WITHOUT=%q BASE=%q\n' "$WITHOUT" "$BASE" > "$W/kit/vars"
    # A tar is whole sectors, so the guest reads it as a disk.
    tar --format ustar -C "$W/kit" -cf "$W/kit.tar" .
    rm -r "${W:?}/kit"
    for n in $NAMES; do allow+=(--allow "$n"); done
    n=$(nproc)
    # In the background, for bash runs a trap only between commands and in `wait`.
    "$bin/image-build" --jailer "$W/jailer" --firecracker "$W/firecracker" --proxy "$W/hostside-proxy" \
        --kernel "$W/kernel" --root "$W/builder.squashfs" --kit "$W/kit.tar" --dir "$W/vm" --out "$W/image" \
        --size-mib 4096 --cpus $((n < 4 ? n : 4)) --mem "$mem" --uid "$3" --proxy-uid "$4" "${allow[@]}" 9<&- &
    pid=$!
    wait "$pid" || rc=$?
    pid=""
    if [ "$rc" -ne 0 ]; then
        say 'the build in the VM failed; what failed is said above'
        [ "$(free_mib "$W")" -ge 256 ] || say "the filesystem of $W is full"
        found=$(unreached)
        [ -z "$found" ] || while IFS= read -r n; do say "$n"; done <<< "$found"
        exit 1
    fi
    # Holes for the zeros. Where the filesystem makes none, the image takes a little more room.
    fallocate --dig-holes "$W/image" 2>/dev/null || true
    mkdir -p "$(dirname "$out")"
    mv -fT "$W/image" "$out.part"
    mv -fT "$out.part" "$out"
    printf 'image: %s, %s on disk\n' "$out" "$(du -h "$out" | cut -f1)"
}

case "${1:-} $#" in
    'fetch 2')
        mkdir -p "$2/builder"
        fetch_one "$SQUASH_URL" "$SQUASH_SHA" "$2/builder/$SQUASH"
        fetch_one "$BASE_URL" "$BASE_SHA" "$2/builder/$BASE" ;;
    'problems 3') problems "$2" "$3" "$(guest_mib)" ;;
    'build 5') build "$2" "$3" "$4" "$5" ;;
    *) echo "usage: build-in-vm.sh fetch CACHE | problems CACHE OUT | build CACHE OUT VM_UID PROXY_UID" >&2; exit 2 ;;
esac

#!/bin/bash
# build-image.sh OUT: the guest image, on a Mac without Docker: a guest boots Canonical's minimal image and carries out
# Dockerfile (beside this script in the download) on a new disk. All that this script fetches is checked against a SHA-256 pinned here;
# what the Dockerfile's steps fetch, they check as they do under Docker.
#   From the environment: BIN (a directory with image-build, hostside-vm, hostside-proxy), KERNEL, CACHE (a directory of
#   the caller's, whose files the guest's uid can read), WITHOUT=rust; WORK (a directory to be made, for the guest's
#   disk; the caller removes what a cut run leaves of it); as root also UID_VM and UID_PROXY.
set -euo pipefail; umask 022
here=$(cd "$(dirname "$0")" && pwd); out=$1
# Canonical's own files, unmodified: the builder's root, and the base the image starts from (what Docker calls ubuntu:24.04).
SQUASH_URL=https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/ubuntu-24.04-minimal-cloudimg-arm64.squashfs
SQUASH_SHA=16b3e058ba6bc29ff9e5fc36489ad201fd1af573ce7a1e8fcfe316c8f984298e
BASE=ubuntu-base-24.04.5-base-arm64.tar.gz
BASE_URL=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/$BASE
BASE_SHA=a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2
is() { [ -f "$1" ] && [ "$(/usr/bin/shasum -a 256 "$1" | cut -d' ' -f1)" = "$2" ]; }
fetch() { # URL SHA FILE
    ! is "$3" "$2" || return 0
    /usr/bin/curl --proto '=https' -fsSL --retry 3 --connect-timeout 20 --speed-limit 1000 --speed-time 60 -o "$3.part" "$1"
    is "$3.part" "$2" || { echo "build-image: $1 is not the file expected (SHA-256)" >&2; exit 1; }
    mv -f "$3.part" "$3"
}
fetch $SQUASH_URL $SQUASH_SHA "$CACHE/builder.squashfs"
fetch $BASE_URL $BASE_SHA "$CACHE/$BASE"
mkdir "$CACHE/kit"
cp "$here"/guest/* "$here/Dockerfile" "$CACHE/$BASE" "$CACHE/kit/"
printf 'export WITHOUT=%q BASE=%q\n' "${WITHOUT:-}" "$BASE" > "$CACHE/kit/vars"
# A tar is whole sectors, so the guest reads it as a disk.
COPYFILE_DISABLE=1 /usr/bin/tar --format ustar --no-xattrs -C "$CACHE/kit" -cf "$CACHE/kit.tar" .
"$BIN/image-build" --helper "$BIN/hostside-vm" --proxy "$BIN/hostside-proxy" --kernel "$KERNEL" \
    --root "$CACHE/builder.squashfs" --kit "$CACHE/kit.tar" --out "$out" --size-mib 4096 \
    --allow ports.ubuntu.com --allow static.rust-lang.org --allow nodejs.org --allow registry.npmjs.org \
    ${WORK:+--dir "$WORK"} ${UID_VM:+--uid "$UID_VM" --proxy-uid "$UID_PROXY"}

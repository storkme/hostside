#!/usr/bin/env bash
#
# Fetches the guest kernel, Firecracker's CI kernel 6.18.62, into
# ~/.cache/hostside/kernel/ (not into the repository: 28 MB), and
# checks it against the SHA-256 pinned here, which is the file's that both
# trials of 2026-11-28 used (the CI bucket publishes none). Also the pinned
# Firecracker release: its two programs are checked against the SHA-256s pinned
# here (the release's own SHA256SUMS), on every run, cached or not. Nothing else.
#
# The architecture is the host's (`uname -m`: x86_64, or aarch64 as arm64
# Linux reports it). The aarch64 kernel's SHA-256 was taken from the file on
# 2026-12-22 and has not been booted yet; the x86_64 one is the one both
# trials used.
set -euo pipefail
V=v1.18.0
ARCH=$(uname -m)
case "$ARCH" in
    arm64) ARCH=aarch64 ;;
    amd64) ARCH=x86_64 ;;
esac
case "$ARCH" in
    x86_64)
        KERNEL_SHA256=a05918a04e7e6a62b09d7ba6a5cc5c192c6b6cf3bbc8a7278906dc93bf066ddc
        FC_SHA256=b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba
        JAILER_SHA256=ddadbaa15b5c942271a83b7040ca7259c8ccf92a9e08d44cce0b86fa407ba460 ;;
    aarch64)
        KERNEL_SHA256=26e902eac6afa7ccb53ae42d1f27417751578618a5ccf6ee0ade3bb660ad0398
        FC_SHA256=6f9e08df0a0072e3e7086c51ff434c034d705845e349175a01beb3f9cc025ce3
        JAILER_SHA256=7ea8f46abdc6f1d1a0b58ce89ce6ca38be8a292a43d7e61cf88275318263c540 ;;
    *) echo "fetch-kernel: unsupported architecture '$ARCH' (x86_64 or aarch64)" >&2; exit 2 ;;
esac
KEY=firecracker-ci/20261125-454a9e84e707-0/$ARCH/vmlinux-6.18.62
# --sums: the three files' SHA-256s and their places in the cache, and nothing is fetched. For image/build-in-vm.sh, whose
# root's copies are judged by them.
if [ "${1:-}" = --sums ]; then
    printf '%s %s\n' "$KERNEL_SHA256" kernel/vmlinux-6.18.62 \
        "$FC_SHA256" "firecracker-$V/release/release-$V-$ARCH/firecracker-$V-$ARCH" \
        "$JAILER_SHA256" "firecracker-$V/release/release-$V-$ARCH/jailer-$V-$ARCH"
    exit 0
fi
# HOSTSIDE_CACHE_DIR names the directory itself. Internal, between our own scripts and not a
# setting for a user: install.sh, from a release download, hands over
# the one it will read (its --cache).
CACHE=${HOSTSIDE_CACHE_DIR:-}
if [ -z "$CACHE" ]; then CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/hostside; fi
mkdir -p "$CACHE/kernel" "$CACHE/firecracker-$V"
k="$CACHE/kernel/vmlinux-6.18.62"   # the same name for both: the cache is per host
if [ ! -s "$k" ] || ! echo "$KERNEL_SHA256  $k" | sha256sum -c --quiet >/dev/null 2>&1; then
    curl -fSL -o "$k" "https://s3.amazonaws.com/spec.ccfc.min/$KEY"
    echo "$KERNEL_SHA256  $k" | sha256sum -c
fi
d="$CACHE/firecracker-$V"
r="$d/release/release-$V-$ARCH"
fc_sums() { printf '%s  %s\n' "$FC_SHA256" "$r/firecracker-$V-$ARCH" "$JAILER_SHA256" "$r/jailer-$V-$ARCH"; }
if ! fc_sums | sha256sum -c --quiet >/dev/null 2>&1; then
    curl -fsSL -o "$d/fc.tgz" "https://github.com/firecracker-microvm/firecracker/releases/download/$V/firecracker-$V-$ARCH.tgz"
    mkdir -p "$d/release" && tar -xzf "$d/fc.tgz" -C "$d/release"
    fc_sums | sha256sum -c
fi
chmod 755 "$r/firecracker-$V-$ARCH" "$r/jailer-$V-$ARCH"
"$d/release/release-$V-$ARCH/firecracker-$V-$ARCH" --version
ls -la "$k"

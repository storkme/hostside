#!/usr/bin/env bash
#
# Fetches the guest kernel, Firecracker's CI kernel 6.18.62, into
# ~/.cache/hostside/kernel/ (not into the repository: 28 MB), and
# checks it against the SHA-256 pinned here, which is the file's that both
# trials of 2026-11-28 used (the CI bucket publishes none). Also the pinned
# Firecracker release, checked against the published sum. Nothing else.
set -euo pipefail
V=v1.18.0
KEY=firecracker-ci/20261125-454a9e84e707-0/x86_64/vmlinux-6.18.62
KERNEL_SHA256=a05918a04e7e6a62b09d7ba6a5cc5c192c6b6cf3bbc8a7278906dc93bf066ddc
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/hostside
# compat(HS-36): the cache of the last release was named `sandbox-broker`; used while the new one is not there.
if [ ! -d "$CACHE" ] && [ -d "${XDG_CACHE_HOME:-$HOME/.cache}/sandbox-broker" ]; then CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/sandbox-broker; fi
mkdir -p "$CACHE/kernel" "$CACHE/firecracker-$V"
k="$CACHE/kernel/vmlinux-6.18.62"
if [ ! -s "$k" ] || ! echo "$KERNEL_SHA256  $k" | sha256sum -c --quiet >/dev/null 2>&1; then
    curl -fSL -o "$k" "https://s3.amazonaws.com/spec.ccfc.min/$KEY"
    echo "$KERNEL_SHA256  $k" | sha256sum -c
fi
d="$CACHE/firecracker-$V"
if [ ! -x "$d/release/release-$V-x86_64/firecracker-$V-x86_64" ]; then
    curl -fsSL -o "$d/fc.tgz" "https://github.com/firecracker-microvm/firecracker/releases/download/$V/firecracker-$V-x86_64.tgz"
    curl -fsSL -o "$d/fc.tgz.sha256.txt" "https://github.com/firecracker-microvm/firecracker/releases/download/$V/firecracker-$V-x86_64.tgz.sha256.txt"
    sed 's/  .*/  fc.tgz/' "$d/fc.tgz.sha256.txt" | (cd "$d" && sha256sum -c)
    mkdir -p "$d/release" && tar -xzf "$d/fc.tgz" -C "$d/release"
    (cd "$d/release/release-$V-x86_64" && grep -E "firecracker-$V-x86_64$|jailer-$V-x86_64$" SHA256SUMS | sha256sum -c && chmod 755 "firecracker-$V-x86_64" "jailer-$V-x86_64")
fi
"$d/release/release-$V-x86_64/firecracker-$V-x86_64" --version
ls -la "$k"

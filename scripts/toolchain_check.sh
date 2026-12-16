#!/usr/bin/env bash
# The pinned toolchain is one version in two places: rust-toolchain.toml, which
# rustup reads on a host, and image/Dockerfile's RUST_VERSION, which the guest
# image installs. A sandbox cannot fetch a toolchain, so a checkout whose pin
# is not the image's cannot build in one. This fails when the two differ.
#
# Exit 0 when they are equal; 1 when they differ; 2 when either cannot be read.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

# A version is three numbers, as 1.100.1: nothing looser is a pin.
v='[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*'
pin=$(sed -n "s/^channel = \"\($v\)\"\$/\1/p" rust-toolchain.toml 2>/dev/null)
image=$(sed -n "s/^ARG RUST_VERSION=\($v\)\$/\1/p" image/Dockerfile 2>/dev/null)
if [ -z "$pin" ]; then
  echo "toolchain_check: rust-toolchain.toml has no channel that is a version (channel = \"1.2.3\")" >&2
  exit 2
fi
if [ -z "$image" ]; then
  echo "toolchain_check: image/Dockerfile has no ARG RUST_VERSION=1.2.3" >&2
  exit 2
fi
if [ "$pin" != "$image" ]; then
  echo "toolchain_check: rust-toolchain.toml pins $pin and image/Dockerfile installs $image: move them together" >&2
  exit 1
fi
echo "toolchain_check: ok ($pin, here and in the guest image)"

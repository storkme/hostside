# Sourced by image/build-in-vm.sh (Linux) and image/mac/build-image.sh: what the image's build in a guest starts from, for
# this machine's architecture. Canonical's own files, unmodified: the builder's root (SQUASH), and the base that the image
# starts from (BASE), which is what Docker calls ubuntu:24.04. NAMES: the hosts that the steps of image/Dockerfile fetch from.
case "$(uname -m)" in
    x86_64)
        SQUASH=ubuntu-24.04-minimal-cloudimg-amd64.squashfs
        SQUASH_SHA=681f7e5e4c51f4317ca032805c838c6f5130354794f1ef302e16e0a949303764
        BASE=ubuntu-base-24.04.5-base-amd64.tar.gz
        BASE_SHA=e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86
        NAMES="archive.ubuntu.com security.ubuntu.com" ;;
    aarch64 | arm64)
        SQUASH=ubuntu-24.04-minimal-cloudimg-arm64.squashfs
        SQUASH_SHA=16b3e058ba6bc29ff9e5fc36489ad201fd1af573ce7a1e8fcfe316c8f984298e
        BASE=ubuntu-base-24.04.5-base-arm64.tar.gz
        BASE_SHA=a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2
        NAMES=ports.ubuntu.com ;;
    *) echo "the guest image: unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac
SQUASH_URL=https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/$SQUASH
BASE_URL=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/$BASE
NAMES="$NAMES nodejs.org registry.npmjs.org"
[ "${WITHOUT:-}" = rust ] || NAMES="$NAMES static.rust-lang.org"

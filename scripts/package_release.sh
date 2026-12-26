#!/usr/bin/env bash
#
# Builds a release download for this machine's architecture:
#   OUT_DIR/hostside-<version>-<arch>.tar.gz
#
#   scripts/package_release.sh OUT_DIR
#
# The archive mirrors the checkout's paths, so scripts/install.sh runs from it: VERSION, the
# seven host programs and image-build in target/release/, the six static guest helpers, guest_net,
# Dockerfile and what carries it out in a VM in image/, deploy/, examples/, docs, licences. No third-party program:
# install.sh fetches and builds those on the host (docs/proposals/0017).
#
# Needs cargo with the host's musl target, git, python3, curl, strip and GNU tar. The tree must be
# the commit's: VERSION names it, and the programs are stamped with it.
set -euo pipefail
umask 022

[ "$#" -eq 1 ] || { echo "usage: scripts/package_release.sh OUT_DIR" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "${BASH_SOURCE[0]}")/.."

case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) echo "package_release: unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac
host=${arch}-unknown-linux-gnu
musl=${arch}-unknown-linux-musl
if [ -n "$(git status --porcelain)" ]; then
    echo "package_release: the tree is not the commit's (git status): nothing was built" >&2
    exit 1
fi
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
# Exactly seven characters on every clone (crates/build_stamp.rs).
commit=$(git rev-parse HEAD | cut -c1-7)
target=${CARGO_TARGET_DIR:-target}

HOSTSIDE_BUILD_COMMIT=$commit cargo build --release --locked
cargo build --release --locked -p hostside-image-build --bin image_build
export HOSTSIDE_AGENT_BUILD=$commit
cargo build --release --locked -p hostside-agent --target "$musl"
cargo build --release --locked -p hostside-cap-mcp --target "$musl"
cargo build --release --locked -p hostside --bin hostside-pty --target "$musl"
cargo build --release --locked -p hostside-image-build --bin guest_net --target "$musl"

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
name=hostside-${version}-${arch}
top=$work/$name
mkdir -p "$top/target/release" "$top/image"
printf '%s %s\n' "$version" "$commit" > "$top/VERSION"
for p in hostsided hostside-runner hostside-proxy hostside-gateway-front hostside-gateway hostside-check hostside; do
    install -m 0755 "$target/release/$p" "$top/target/release/$p"
done
install -m 0755 "$target/release/image_build" "$top/target/release/image-build"
for p in guest_net hostside-agent git-remote-cap hostside-bundle hostside-gateway-relay hostside-cap-mcp hostside-pty; do
    install -m 0755 "$target/$musl/release/$p" "$top/image/$p"
    strip "$top/image/$p"
done
# The repository's own files, by git's list: nothing untracked comes along.
git ls-files -z -- image/Dockerfile image/guest image/build-in-vm.sh image/fetch-kernel.sh image/README.md \
    scripts/install.sh scripts/starter.sh deploy examples ':(glob)docs/*.md' \
    README.md SPEC.md CHANGELOG.md LICENSE-APACHE LICENSE-MIT \
    | xargs -0 -I{} cp -P --parents {} "$top/"
# musl's own notice, from its release, by a pinned SHA-256: the version Rust's musl targets link.
# Debian's copy of the same file is asked if musl's own site does not answer (it has not, at times).
musl_ok=0
for url in https://musl.libc.org/releases/musl-1.2.5.tar.gz https://deb.debian.org/debian/pool/main/m/musl/musl_1.2.5.orig.tar.gz; do
    if curl -sSfL --connect-timeout 10 --max-time 60 -o "$work/musl.tar.gz" "$url"; then musl_ok=1; break; fi
done
[ "$musl_ok" -eq 1 ] || { echo "package_release: musl's release could not be fetched" >&2; exit 1; }
echo "a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4  $work/musl.tar.gz" | sha256sum -c --quiet
tar -xzf "$work/musl.tar.gz" -C "$work" musl-1.2.5/COPYRIGHT
python3 scripts/third_party_licenses.py "$host" "$musl" "$work/musl-1.2.5/COPYRIGHT" > "$top/THIRD-PARTY-LICENSES"
std=$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html
cp "$std" "$top/THIRD-PARTY-RUST-STD.html"

tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(git log -1 --format=%ct)" \
    -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"
echo "$out/$name.tar.gz"

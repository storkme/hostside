#!/bin/bash
# package.sh OUTDIR: a Mac download, from programs already built (docs/mac.md has the commands). The environment names them: HOST (a directory with hostside
#   hostsided hostside-runner hostside-proxy hostside-gateway hostside-gateway-front), HELPER (hostside-vm), BUILDER (image_build), GUEST (a directory with guest_net and
#   the six guest programs), VERSION_LINE ("<version> <commit>"). OUTDIR/<name> must not be there yet.
#   and MUSL_COPYRIGHT (musl's own notice, as scripts/package_release.sh fetches it). The seven host programs must say that
#   they are of that version and commit, and the agent must hold the commit; the others do not say, so build them all together.
# Every program is signed ad hoc here, at build time: the user's Mac signs nothing.
set -euo pipefail; umask 022
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd); n=hostside-${VERSION_LINE%% *}-macos-arm64
for p in "$HOST"/{hostside,hostsided,hostside-runner,hostside-proxy,hostside-gateway,hostside-gateway-front} "$HELPER"; do
    [ "$("$p" --version)" = "$(basename "$p") ${VERSION_LINE%% *} (${VERSION_LINE##* })" ] || { echo "package.sh: $p is not of $VERSION_LINE" >&2; exit 1; }
done
grep -qaF "${VERSION_LINE##* }" "$GUEST/hostside-agent" || { echo "package.sh: the guest's programs are not of $VERSION_LINE" >&2; exit 1; }
mkdir -p "$1"; mkdir "$1/$n"; t=$(cd "$1/$n" && pwd); mkdir "$t/bin" "$t/share" "$t/scripts" "$t/image" "$t/image/guest"
for p in hostside hostsided hostside-runner hostside-proxy hostside-gateway hostside-gateway-front; do cp "$HOST/$p" "$t/bin/"; done
cp "$HELPER" "$t/bin/hostside-vm"; cp "$BUILDER" "$t/bin/image-build"
strip -S "$t"/bin/* 2> /dev/null
sign() { codesign --sign - --force --options runtime --identifier "dev.$1" "${@:3}" "$t/bin/$2"; }
for p in hostside hostsided hostside-runner hostside-proxy hostside-gateway hostside-gateway-front image-build; do sign "hostside.$p" $p; done
sign hostside.vm hostside-vm --entitlements "$repo/crates/vm/hv.entitlements"
cp "$repo/scripts/starter.sh" "$t/share/"
cp "$repo/image/Dockerfile" "$repo/image/mac/build-image.sh" "$t/image/"; cp "$repo"/image/guest/{init.sh,recipe.py,pins.sh} "$GUEST"/* "$t/image/guest/"
cp "$here/install.sh" "$t/scripts/"; cp "$here/install.sh" "$t/"; cp "$repo"/LICENSE-* "$t/"
python3 "$here/licences.py" "$MUSL_COPYRIGHT" > "$t/THIRD-PARTY-LICENSES"; cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$t/THIRD-PARTY-RUST-STD.html"
chmod 755 "$t"/bin/* "$t"/image/build-image.sh "$t"/install.sh "$t"/scripts/install.sh "$t"/image/guest/*
printf '%s\n' "$VERSION_LINE" > "$t/VERSION"; xattr -cr "$t"
(cd "$t" && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS)
COPYFILE_DISABLE=1 tar --no-xattrs --uid 0 --gid 0 -C "$1" -czf "$1/$n.tar.gz" "$n"
ls -l "$1/$n.tar.gz"; shasum -a 256 "$1/$n.tar.gz"

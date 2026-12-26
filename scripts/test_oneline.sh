#!/usr/bin/env bash
# Test site/install.sh, the one-line installer, as `curl | sh` runs it: the script on sh's
# stdin, with stand-ins for curl, sudo, uname, id and the release. Unprivileged, no network.
# The absolute paths the script looks at are rewritten into a temporary directory. It runs
# once with the host's sh, once with bash as sh and once with busybox sh, where they are there.
#
#   scripts/test_oneline.sh
set -euo pipefail
umask 022

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SRC=$REPO/site/install.sh
# ONELINE_SH is this script's own, for its runs of itself.
if [ -z "${ONELINE_SH:-}" ]; then
    # A busybox built as a standalone shell (Debian's busybox-static) runs its own id and uname
    # whatever PATH has, so the stand-ins below would not be asked.
    P=$(mktemp -d)
    trap 'rm -rf "${P:?}"' EXIT
    printf '#!/bin/sh\necho stand-in\n' > "$P/id"
    chmod +x "$P/id"
    for s in sh bash busybox; do
        if ! command -v "$s" >/dev/null; then
            echo "== $s: not installed, not run"
            continue
        fi
        ln -sf "$(command -v "$s")" "$P/sh"
        if [ "$(echo id | PATH=$P "$P/sh")" != stand-in ]; then
            [ "$s" = busybox ] || { echo "FAIL: $s runs an id of its own" >&2; exit 1; }
            echo "== $s: runs its own id, not the stand-in: not run"
            continue
        fi
        echo "== $s"
        ONELINE_SH=$s "${BASH_SOURCE[0]}"
    done
    if command -v shellcheck >/dev/null; then
        shellcheck "$SRC"
        echo "shellcheck: ok"
    else
        echo "shellcheck: not installed, not run"
    fi
    echo "test_oneline: all passed"
    exit 0
fi
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    [ ! -f "$T/out" ] || sed 's/^/  | /' "$T/out" >&2
    exit 1
}
has() { grep -qF -- "$2" "$T/$1" || fail "$1 lacks: $2"; }
lacks() { [ ! -f "$T/$1" ] || ! grep -qF -- "$2" "$T/$1" || fail "$1 has: $2"; }

sed -e "s|/dev/kvm|$T/dev/kvm|g" -e "s|/run/systemd/system|$T/run/systemd|g" \
    -e "s|/etc/hostside|$T/etc/hostside|g" -e "s|/etc/tmpfiles.d|$T/etc/tmpfiles.d|g" \
    -e "s|/dev/tty|$T/dev/tty|g" "$SRC" > "$T/install.sh"

# The commands the script may use, and no others: PATH is this directory alone.
mkdir -p "$T/tools" "$T/bin"
for t in cat cp rm mv mkdir mktemp grep awk sha256sum tar gzip; do
    ln -s "$(command -v "$t")" "$T/tools/$t"
done
ln -s "$(command -v "$ONELINE_SH")" "$T/tools/sh"

# The real installer's argument parsing and checks, and nothing after them.
mkdir -p "$T/real/scripts"
grep -q '^# Normalize ROOT' "$REPO/scripts/install.sh" || fail "install.sh: the end of its argument checks has moved"
{ sed '/^# Normalize ROOT/,$d' "$REPO/scripts/install.sh"; echo 'echo args-ok'; } > "$T/real/scripts/install.sh"
cp "$REPO/scripts/starter.sh" "$T/real/scripts/"
echo "1.2.3 abcdef1" > "$T/real/VERSION"
# real_accepts: the arguments the stand-in installer was last given.
real_accepts() {
    local args
    read -r -a args <<< "$(sed -n 's/^installer [^ ]*//p' "$T/installer" | tail -n 1)"
    bash "$T/real/scripts/install.sh" ${args[@]+"${args[@]}"} > "$T/real.out" 2>&1 ||
        fail "scripts/install.sh refuses '${args[*]}': $(head -n 1 "$T/real.out")"
}

cat > "$T/tools/uname" <<EOF
#!/bin/sh
echo uname >> $T/calls
case \$1 in -s) echo "\${FAKE_OS:-Linux}" ;; -m) echo "\${FAKE_ARCH:-x86_64}" ;; esac
EOF
cat > "$T/tools/id" <<EOF
#!/bin/sh
echo "\${FAKE_UID:-1000}"
EOF
# The release page and its files: $T/release/vX.Y.Z/NAME. LATEST is where /latest redirects.
cat > "$T/tools/curl" <<EOF
#!/bin/sh
echo "curl \$*" >> $T/calls
case " \$* " in *" --proto =https "*) ;; *) echo "curl without --proto =https" >> $T/bad ;; esac
out= url=
while [ \$# -gt 0 ]; do
    case \$1 in -o) out=\$2; shift ;; -w | --proto) shift ;; https://*) url=\$1 ;; esac
    shift
done
case \$url in
    */releases/latest) [ -n "\${LATEST-x}" ] || exit 22
        printf '%s' "\${LATEST:-https://github.com/storkme/hostside/releases/tag/v1.2.3}" ;;
    *) f=$T/release/\${url##*/download/}; [ -f "\$f" ] || exit 22; cp "\$f" "\$out" ;;
esac
EOF
# As sudo: SUDO_USER is set for what it runs. What it was given on stdin is kept.
cat > "$T/tools/sudo" <<EOF
#!/bin/sh
echo "sudo \$*" >> $T/calls
cat >> $T/sudo-stdin
[ -z "\${SUDO_FAILS:-}" ] || exit 1
SUDO_USER=tester exec "\$@"
EOF
chmod +x "$T/tools/uname" "$T/tools/id" "$T/tools/curl" "$T/tools/sudo"

# release VERSION ARCH: a download whose installer only records how it was run.
release() {
    local name=hostside-$1-$2 d=$T/release/v$1
    mkdir -p "$T/make/$name/scripts" "$d"
    echo "$1 abcdef1" > "$T/make/$name/VERSION"
    cat > "$T/make/$name/scripts/install.sh" <<EOF
#!/bin/sh
echo "installer \$0 \$*" >> $T/installer
echo "SUDO_USER=\${SUDO_USER:-}" >> $T/installer
cat >> $T/installer-stdin
exit \${FAKE_RC:-0}
EOF
    chmod +x "$T/make/$name/scripts/install.sh"
    tar -C "$T/make" -czf "$d/$name.tar.gz" "$name"
    (cd "$d" && sha256sum ./*.tar.gz | sed 's| \./| |' > SHA256SUMS)
}
release 1.2.3 x86_64
release 1.2.3 aarch64
release 0.9.0 x86_64

# A fresh host: KVM, systemd, no hostside, no terminal, nothing downloaded.
reset() {
    rm -rf "${T:?}"/{dev,run,etc,home,xdg,bin}
    rm -f "$T/calls" "$T/bad" "$T/installer" "$T/installer-stdin" "$T/sudo-stdin" "$T/out"
    mkdir -p "$T/dev" "$T/run/systemd" "$T/etc" "$T/home" "$T/bin"
    ln -s /dev/null "$T/dev/kvm"
    cp -P "$T/tools/"* "$T/bin/"
    touch "$T/calls"
}
# run [VAR=value ...] [-- ARG ...]: the script on stdin, as `curl | sh -s -- ARG` does. Sets RC.
run() {
    local vars=()
    while [ $# -gt 0 ] && [ "$1" != -- ]; do vars+=("$1"); shift; done
    [ $# -eq 0 ] || shift
    RC=0
    env -i PATH="$T/bin" HOME="$T/home" ${vars[@]+"${vars[@]}"} "$T/bin/sh" -s -- "$@" \
        < "$T/install.sh" > "$T/out" 2>&1 || RC=$?
    [ ! -f "$T/bad" ] || fail "curl was called without --proto =https"
}
ok() { [ "$RC" -eq 0 ] || fail "$1: exit $RC"; }
# refused TEXT: it failed, saying TEXT, and ran no installer and no sudo.
refused() {
    [ "$RC" -ne 0 ] || fail "accepted, expected: $1"
    has out "$1"
    [ ! -f "$T/installer" ] || fail "ran the installer: $1"
}
dir() { echo "$T/home/.local/share/hostside/hostside-${1:-1.2.3}-${2:-x86_64}"; }
nothing_kept() {
    [ -z "$(find "$T/home" -name 'hostside-*' -o -name '.download.*' -o -name '*.tar.gz')" ] ||
        fail "$1: left a download behind"
}

echo "1. a fresh host"
reset
run -- --without rust
ok fresh
has installer "installer $(dir)/scripts/install.sh --starter --without rust"
has installer "SUDO_USER=tester"
has calls "sudo $(dir)/scripts/install.sh --starter --without rust"
has out "Now running, as root: $(dir)/scripts/install.sh --starter --without rust"
has out "commands above run from $(dir)"
has out "Keep that directory while hostside is installed: it is what removes it."
lacks out "Running services keep the old programs"
lacks out "--starter follows"
[ -z "$(find "$T/home" -name '.download.*')" ] || fail "the download directory stayed"
[ "$(grep -c '^sudo ' "$T/calls")" -eq 1 ] || fail "sudo ran more than once on a fresh host"

echo "2. a second run uses the download; a broken one is refused and left"
rm "$T/calls" "$T/installer"
run
ok again
has out "Using the download already at $(dir)"
lacks calls "/download/"
rm "$(dir)/scripts/install.sh" "$T/installer"
run
refused "is there but is not a whole download"
[ -f "$(dir)/VERSION" ] || fail "the directory was removed"

echo "3. XDG_DATA_HOME, when absolute"
reset
run XDG_DATA_HOME="$T/xdg"
ok xdg
has installer "installer $T/xdg/hostside/hostside-1.2.3-x86_64/scripts/install.sh"
reset
run XDG_DATA_HOME=relative
ok "relative xdg"
has installer "installer $(dir)/scripts/install.sh"

echo "4. versions"
reset
run HOSTSIDE_VERSION=0.9.0
ok "a named version"
has installer "$(dir 0.9.0)/scripts/install.sh"
lacks calls "/releases/latest"
for v in v1.2.3 1.2 1.2.3.1000 1..3 .1.2 1.2. '1.2.3/../x' '1.2.3 ' $'1.2.3\nx' latest; do
    reset
    run "HOSTSIDE_VERSION=$v"
    refused "not a version"
    lacks calls "/download/"
done
reset
run LATEST=https://github.com/storkme/hostside/releases
refused "not a version"
reset
run LATEST=
refused "could not reach"
reset
run HOSTSIDE_VERSION=9.9.9
refused "could not download hostside-9.9.9-x86_64.tar.gz"
nothing_kept "no such release"

echo "5. a download that does not match"
reset
cp "$T/release/v1.2.3/SHA256SUMS" "$T/sums"
sed -i 's/^[0-9a-f]\{8\}/00000000/' "$T/release/v1.2.3/SHA256SUMS"
run
refused "does not match SHA256SUMS"
nothing_kept mismatch
lacks calls "sudo"
reset
: > "$T/release/v1.2.3/SHA256SUMS"
run
refused "does not match SHA256SUMS"
nothing_kept "no line in SHA256SUMS"
cp "$T/sums" "$T/release/v1.2.3/SHA256SUMS"

echo "6. a host that is set up gets a plain install.sh"
for c in hostside/config.toml hostside/runner.toml hostside-gateway/config.toml; do
    reset
    mkdir -p "$T/etc/${c%/*}"
    touch "$T/etc/$c"
    run -- --verbose
    ok "upgrade, $c"
    has installer "install.sh --verbose"
    lacks installer "--starter"
    has out "sudo is asked whether it holds a config"
    has out "Running services keep the old programs until you restart them"
    lacks out "--starter follows"
    real_accepts
done
reset
mkdir "$T/etc/hostside"
ln -s nowhere "$T/etc/hostside/config.toml"
run
ok "a dangling config"
lacks installer "--starter"
reset
mkdir "$T/etc/tmpfiles.d"
printf '# a comment\n\nd /run/hostside/x 2750 hostside x -\n' > "$T/etc/tmpfiles.d/hostside-clients.conf"
run
ok "client lines of the operator's"
lacks installer "--starter"
for kind in dangling directory; do
    reset
    mkdir "$T/etc/tmpfiles.d"
    if [ $kind = dangling ]; then
        ln -s nowhere "$T/etc/tmpfiles.d/hostside-clients.conf"
    else
        mkdir "$T/etc/tmpfiles.d/hostside-clients.conf"
    fi
    run
    ok "a $kind hostside-clients.conf"
    lacks installer "--starter"
done
reset
mkdir "$T/etc/tmpfiles.d" "$T/etc/hostside"
printf '# a comment\n\n' > "$T/etc/tmpfiles.d/hostside-clients.conf"
run
ok "an /etc/hostside without a config"
has installer "install.sh --starter"
has out "so nothing is set up: --starter follows"
real_accepts
reset
mkdir "$T/etc/hostside"
run SUDO_FAILS=1
refused "could not look for a config"
lacks calls "/download/"

echo "7. from a root shell"
for u in '' root; do
    reset
    run FAKE_UID=0 "SUDO_USER=$u"
    refused "a first install needs a user"
    lacks calls "/download/"
done
reset
mkdir "$T/etc/hostside"
run FAKE_UID=0
refused "a first install needs a user"
lacks out "--starter follows"
reset
run FAKE_UID=0 SUDO_USER=tester
refused "without sudo"
lacks calls "/download/"
for u in '' tester; do
    reset
    mkdir "$T/etc/hostside"
    touch "$T/etc/hostside/config.toml"
    rm "$T/bin/sudo"
    run FAKE_UID=0 "SUDO_USER=$u"
    ok "a root upgrade, SUDO_USER=$u, no sudo on the host"
    has installer "install.sh"
    lacks installer "--starter"
done

echo "8. systems and what is missing"
reset
run FAKE_OS=Darwin FAKE_ARCH=arm64
refused "on Linux, x86_64 or aarch64; this machine is Darwin aarch64"
lacks calls curl
reset
run FAKE_ARCH=riscv64
refused "this machine is Linux riscv64"
for a in aarch64 arm64; do
    reset
    run FAKE_ARCH=$a
    ok "$a"
    has installer "$(dir 1.2.3 aarch64)/scripts/install.sh"
done
reset
rm "$T/dev/kvm"
run
refused "no /"
has out "kvm: turn on virtualisation"
lacks calls curl
reset
rmdir "$T/run/systemd"
run
refused "systemd is not running"
for t in curl tar gzip sha256sum sudo; do
    reset
    rm "$T/bin/$t"
    run
    refused "no $t"
    [ "$(wc -l < "$T/out")" -eq 1 ] || fail "no $t: more than one line"
    lacks calls "/download/"
done

echo "9. an installer that fails, and runs that install nothing"
reset
run FAKE_RC=3
[ "$RC" -ne 0 ] || fail "the installer's failure was lost"
has out "Run the same command again: the download is reused."
lacks out "Keep that directory"
# On a fresh host, with the arguments --starter does not take: it is left out.
for a in --check --uninstall '--uninstall --purge --yes' '--root /x' --root=/x --dry-run --help \
    '--without rust' '--dry-run --verbose'; do
    reset
    read -r -a args <<< "$a"
    run -- "${args[@]}"
    ok "$a"
    real_accepts
    has out "Keep that directory"
    lacks out "Running services keep the old programs"
    case "$a" in
        --check | --uninstall* | --root*) lacks installer "--starter" ;;
        *) has installer "--starter" ;;
    esac
done

for a in --check --uninstall --dry-run --help '--root /x'; do
    reset
    mkdir "$T/etc/hostside"
    touch "$T/etc/hostside/config.toml"
    read -r -a args <<< "$a"
    run -- "${args[@]}"
    ok "set up, $a"
    lacks out "Running services keep the old programs"
done

echo "9b. a download left empty is not used, and HOME is needed"
for f in VERSION scripts/install.sh; do
    reset
    run
    : > "$(dir)/$f"
    rm "$T/installer"
    run
    refused "is there but is not a whole download"
done
for h in '' . relative/home; do
    reset
    run "HOME=$h"
    refused "HOME is not set to an absolute path"
    lacks calls curl
done

echo "10. what runs as root reads the terminal, never the script"
reset
run
ok "no terminal"
[ ! -s "$T/sudo-stdin" ] || fail "sudo was given something on stdin"
[ ! -s "$T/installer-stdin" ] || fail "the installer was given something on stdin"
reset
echo "typed at the terminal" > "$T/dev/tty"
run
ok "a terminal"
has sudo-stdin "typed at the terminal"
lacks sudo-stdin "main"

echo "11. a script cut off anywhere runs nothing"
reset
size=$(wc -c < "$T/install.sh")
# size - 1 is the whole script without its last newline.
for ((n = 0; n < size - 1; n++)); do
    head -c "$n" "$T/install.sh" | env -i PATH="$T/bin" HOME="$T/home" "$T/bin/sh" >/dev/null 2>&1 || true
    [ ! -s "$T/calls" ] || fail "the first $n bytes ran something: $(head -n 3 "$T/calls")"
done
[ -z "$(ls -A "$T/home")" ] || fail "a cut-off script wrote into HOME"
run
ok "the whole script"
[ -s "$T/calls" ] || fail "the stand-ins record nothing"


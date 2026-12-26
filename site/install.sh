#!/bin/sh
# Installs hostside from a release download:
#   curl -fsSL https://hostside.dev/install.sh | sh
#   curl -fsSL https://hostside.dev/install.sh | sh -s -- --without rust
# It downloads the latest release (or HOSTSIDE_VERSION=X.Y.Z), checks it against the release's
# SHA256SUMS, unpacks it under ~/.local/share/hostside and runs its installer with sudo.
# It installs no package and edits no shell profile.
set -eu
umask 022

RELEASES=https://github.com/storkme/hostside/releases
TMP=

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
fetch() { curl --proto '=https' -fsS "$@"; }
cleanup() { if [ -n "$TMP" ]; then rm -rf "$TMP"; fi; }

# As root, with sudo where we are not. Under `curl | sh` stdin is this script, so what runs
# here reads the terminal, or nothing where there is none.
as_root() {
    if [ "$(id -u)" -ne 0 ]; then set -- sudo "$@"; fi
    if (: </dev/tty) 2>/dev/null; then "$@" </dev/tty; else "$@" </dev/null; fi
}

check_machine() {
    os=$(uname -s) arch=$(uname -m)
    case "$arch" in arm64) arch=aarch64 ;; esac
    case "$os $arch" in "Linux x86_64" | "Linux aarch64") ;;
        *) die "this installs hostside on Linux, x86_64 or aarch64; this machine is $os $arch" ;;
    esac
    missing=0
    miss() { printf 'error: %s\n' "$*" >&2; missing=1; }
    [ -c /dev/kvm ] || miss "no /dev/kvm: turn on virtualisation (in a VM, nested virtualisation) and load kvm"
    [ -d /run/systemd/system ] || miss "systemd is not running: hostside needs a host booted with it"
    for tool in curl tar gzip sha256sum; do
        command -v "$tool" >/dev/null || miss "no $tool: install it with your package manager"
    done
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null || miss "no sudo: install it, or run this from a root shell"
    fi
    case "${HOME:-}" in /*) ;; *) miss "HOME is not set to an absolute path: set it to your home directory" ;; esac
    [ "$missing" -eq 0 ] || exit 1
}

# Sets VERSION: HOSTSIDE_VERSION, or where the "latest release" page redirects to.
find_version() {
    VERSION=${HOSTSIDE_VERSION:-}
    if [ -z "$VERSION" ]; then
        url=$(fetch -o /dev/null -w '%{redirect_url}' "$RELEASES/latest") || die "could not reach $RELEASES"
        VERSION=${url#"$RELEASES/tag/v"}
    fi
    case "$VERSION" in
        *[!0-9.]* | .* | *. | *..* | *.*.*.*) die "not a version (X.Y.Z): $VERSION" ;;
        *.*.*) ;;
        *) die "not a version (X.Y.Z): $VERSION" ;;
    esac
}

# A host that --starter would refuse as set up already gets a plain install.sh, an upgrade. The
# config directories are closed to other users, so where one is there, root has to look.
configured() {
    f=/etc/tmpfiles.d/hostside-clients.conf
    if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; } || grep -qsvE '^[[:space:]]*(#|$)' "$f"; then return 0; fi
    [ -d /etc/hostside ] || [ -d /etc/hostside-gateway ] || return 1
    say "hostside's directory in /etc is closed to users: sudo is asked whether it holds a config."
    # shellcheck disable=SC2016 # $f is for the shell that root runs.
    found=$(as_root sh -c 'for f in /etc/hostside/config.toml /etc/hostside/runner.toml /etc/hostside-gateway/config.toml; do
        if [ -e "$f" ] || [ -L "$f" ]; then echo yes; exit; fi; done; echo no') || die "could not look for a config"
    [ "$found" = yes ]
}

# Puts the release at $DIR. It is moved there whole, after its checksum matched.
download() {
    if [ -s "$DIR/VERSION" ] && [ -s "$DIR/scripts/install.sh" ]; then
        say "Using the download already at $DIR"
        return
    fi
    [ ! -e "$DIR" ] || die "$DIR is there but is not a whole download: remove it and run this again"
    mkdir -p "$BASE"
    TMP=$(mktemp -d "$BASE/.download.XXXXXXXX")
    say "Downloading hostside $VERSION for $arch..."
    for f in "$NAME.tar.gz" SHA256SUMS; do
        fetch -L -o "$TMP/$f" "$RELEASES/download/v$VERSION/$f" || die "could not download $f of release $VERSION"
    done
    want=$(awk -v f="$NAME.tar.gz" '$2 == f { print $1 }' "$TMP/SHA256SUMS")
    got=$(sha256sum "$TMP/$NAME.tar.gz")
    [ "$want" = "${got%% *}" ] || die "$NAME.tar.gz does not match SHA256SUMS; deleted it"
    tar -xzf "$TMP/$NAME.tar.gz" -C "$TMP"
    mv "$TMP/$NAME" "$DIR"
}

main() {
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    check_machine
    find_version
    data=${XDG_DATA_HOME:-}
    case "$data" in /*) ;; *) data=$HOME/.local/share ;; esac
    BASE=$data/hostside NAME=hostside-$VERSION-$arch
    DIR=$BASE/$NAME
    starter=yes real=yes upgrade='' found=''
    for a in "$@"; do
        case "$a" in
            --check | --uninstall | --root | --root=*) starter='' real='' ;; # --starter takes none
            --dry-run | --help | -h) real='' ;;
        esac
    done
    if [ -n "$starter" ] && configured; then
        upgrade=$real
    elif [ -n "$starter" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            [ "${SUDO_USER:-root}" = root ] || die "run this as yourself, without sudo: it calls sudo itself"
            die "a first install needs a user to set up for: run this as that user, not from a root shell"
        fi
        [ "$found" != no ] || say "No config there, so nothing is set up: --starter follows."
        set -- --starter "$@"
    fi
    download
    say "Now running, as root: $DIR/scripts/install.sh $*"
    as_root "$DIR/scripts/install.sh" "$@" ||
        die "the installer failed (above). Run the same command again: the download is reused."
    say "The installer's commands above run from $DIR"
    say "Keep that directory while hostside is installed: it is what removes it."
    [ -z "$upgrade" ] || say "Running services keep the old programs until you restart them, as said above."
}

# One line, in braces: a script cut off anywhere runs nothing.
{ main "$@" </dev/null; }

#!/usr/bin/env bash
# Install hostside (hostsided, hostside-runner, hostside-gateway, hostside-check and helpers)
# from a built checkout onto a systemd Linux host.
#
# Usage:
#   sudo scripts/install.sh [--root DIR] [--cache DIR] [--without rust | --with rust]
#                           [--dry-run] [--skip-host-preflight]
#   sudo scripts/install.sh --starter [--cache DIR] [--without rust | --with rust] [--verbose]
#                           [--dry-run] [--skip-host-preflight]
#   sudo scripts/install.sh --check [--dry-run] [--skip-host-preflight]
#   sudo scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]
#
# Installs system users (sysusers.d), binaries, kernel, guest image, systemd
# units, tmpfiles snippets and config directories. Re-runs replace project-owned
# files (binaries, kernel, image, units, sysusers and project tmpfiles snippets),
# while never overwriting config files, keys, databases, state directories,
# /etc/tmpfiles.d/hostside-clients.conf or /etc/tmpfiles.d/hostside-gateway-callers.conf,
# and never enabling or starting services (--starter is the exception: an install, then a
# small config for the user who ran sudo, and the units started). An install on the live / whose broker config is
# there ends with hostside-check over the three configs, whose findings it does not fail on.
# A checksum record at
# /usr/local/lib/hostside/hostside.sha256 marks which /usr/local/bin/hostside the
# script installed, and one at /usr/local/lib/hostside/hostside-check.sha256 which
# /usr/local/bin/hostside-check: a foreign one (a file it did not install, or that differs
# from its record) is left alone under all modes. A run that finds something of an earlier
# install or of the operator's (a unit, a binary, a snippet, the kernel or the image,
# a config file already there) ends with an upgrade's summary instead of a first
# install's: "Upgraded an existing install" when a unit was there, "Installed over a
# kept configuration" when none was but a config file was (after an --uninstall, or over
# configs written by hand first), "Installed over files left from an earlier install"
# when a project file alone was. Every path a summary names is the one this run saw,
# under --root DIR too; every command it prints for the operator is the host's, never
# the staging root's. A host still on the names of before 0.3 (sandbox-broker), or whose own
# files use one, is refused before anything changes.
set -euo pipefail
umask 022

FC_VERSION="v1.18.0"
KERNEL_NAME="vmlinux-6.18.62"
# Firecracker's build for this host (image/fetch-kernel.sh fetches the same one). Anything else is
# refused by run_install, so that --uninstall and the like still work elsewhere.
case "$(uname -m)" in
    x86_64) FC_ARCH="x86_64" ;;
    aarch64 | arm64) FC_ARCH="aarch64" ;;
    *) FC_ARCH="" ;;
esac
IMAGE_NAME="sandbox-base.ext4"

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# A release download has a VERSION file at its top, "<version> <commit>". It holds the project's
# programs and none of the kernel, Firecracker or the guest image: an install from it fetches the
# first two and builds the third in a temporary VM (image/build-in-vm.sh), after every check and before the first change to the host (run_install).
RELEASE_VERSION=""
RELEASE_COMMIT=""
if [ -f "${REPO_ROOT}/VERSION" ]; then
    read -r RELEASE_VERSION RELEASE_COMMIT < "${REPO_ROOT}/VERSION" || true
fi

MODE="install"
MODE_SET=0
ROOT=""
CACHE=""
DRY_RUN=0
SKIP_HOST_PREFLIGHT=0
PURGE=0
ASSUME_YES=0
VERBOSE=0
STARTER=0
STARTER_PHASE=""
WANT_RUST=""  # yes (--with rust), no (--without rust), or not asked
TMP_FILES=()
QUIET=0  # 1 while the output goes to LOG (quiet_start)
LOG=""
LOG_FROM=0
TICK=""
BUILD=""  # the image build of a release download, while it runs

cleanup() {
    local f
    # A second signal (a terminal's, or one to the whole process group) must not cut this short.
    [ -z "${STARTER_PHASE:-}${BUILD}" ] || trap '' HUP INT TERM
    # It ends its VM and removes what it made.
    if [ -n "$BUILD" ]; then
        kill -TERM "$BUILD" 2>/dev/null || true
        wait "$BUILD" 2>/dev/null || true
    fi
    # No more dots among what follows.
    tick_stop
    # --starter, stopped by a failure or a signal: before the temporary files go, as the
    # ones it published are told by them.
    case "${STARTER_PHASE:-}" in
        publishing) starter_undo ;;
        # The phase is cleared by a run that ends well, so whatever ends it here did not:
        # on a signal bash may come here with a status of 0.
        published) printf '%s\n' "$STARTER_LEFT" >&2 ;;
    esac
    if [ "${#TMP_FILES[@]}" -gt 0 ]; then
        for f in "${TMP_FILES[@]}"; do
            rm -f "$f"
        done
    fi
    # Last, so that what was said above is in the log: a run that ends here still quiet did
    # not end well, whatever status bash has for it.
    if [ "$QUIET" -eq 1 ]; then
        quiet_failed
    fi
}
trap cleanup EXIT

# --starter says one line a step, with dots as a sign of life, and sends everything else to
# a log: quiet_start ... step ... quiet_end. Not under --verbose or --dry-run.
quiet_start() {
    if [ "$QUIET" -eq 1 ] || [ "$VERBOSE" -eq 1 ] || [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    if [ -z "$LOG" ]; then
        # mktemp: a name nobody can guess, made anew, root's alone (0600). Where it cannot
        # be made, the output stays on the terminal.
        LOG=$(mktemp /var/log/hostside-install.XXXXXXXXXX 2>/dev/null) || { LOG=""; return 0; }
        printf 'Full output: %s (root only; --verbose shows it here).\n' "$LOG"
    fi
    LOG_FROM=$(wc -l < "$LOG")
    exec 3>&1 4>&2 >>"$LOG" 2>&1
    QUIET=1
}

tick_stop() {
    [ -n "$TICK" ] || return 0
    kill "$TICK" 2>/dev/null || true
    wait "$TICK" 2>/dev/null || true
    TICK=""
    printf '\n' >&3
}

# step TEXT: the line a quiet run shows for what comes next; nothing otherwise.
step() {
    [ "$QUIET" -eq 1 ] || return 0
    tick_stop
    printf '%s ' "$1" >&3
    printf '\n== %s\n' "$1"
    (
        while kill -0 "$$" 2>/dev/null; do
            sleep 3 >/dev/null 2>&1 3>&- 4>&-
            printf '.' >&3
        done
    ) &
    TICK=$!
}

# announce TEXT: a line that is said either way; in a quiet run it is a step.
announce() {
    if [ "$QUIET" -eq 1 ]; then step "$1"; else printf '%s\n' "$1"; fi
}

# Back to the terminal, with the warnings and errors of the quiet part.
quiet_end() {
    [ "$QUIET" -eq 1 ] || return 0
    tick_stop
    exec 1>&3 2>&4 3>&- 4>&-
    QUIET=0
    tail -n "+$((LOG_FROM + 1))" "$LOG" | quiet_findings
}

# The warnings and errors among stdin's lines, each once.
quiet_findings() {
    grep -E '^(warning:|error:|note: hostside-runner|note: the new guest image)' | awk '!seen[$0]++' || true
}

quiet_failed() {
    tick_stop
    exec 1>&3 2>&4 3>&- 4>&-
    QUIET=0
    # All of them, wherever they are: one among the last lines is then said twice.
    tail -n "+$((LOG_FROM + 1))" "$LOG" | quiet_findings >&2
    printf '\nThe run stopped. The last lines of its output:\n' >&2
    tail -n 30 "$LOG" >&2
    printf 'The whole of it: %s\n' "$LOG" >&2
}

usage() {
    cat <<'EOF'
Usage:
  scripts/install.sh [--root DIR] [--cache DIR] [--without rust | --with rust]
                       [--dry-run] [--skip-host-preflight]
  scripts/install.sh --starter [--cache DIR] [--without rust | --with rust] [--verbose]
                       [--dry-run] [--skip-host-preflight]
  scripts/install.sh --check [--dry-run] [--skip-host-preflight]
  scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]

Options:
  --starter    Install, then write a small config for the user who ran sudo, sized to this
               machine, and enable and start hostside-gateway, hostside-runner and hostsided.
               The gateway offers nothing of its own, only what that user lists in
               ~/.config/hostside/capabilities.toml. Refuses, before any change, where a config already is. That user's sandboxes
               have no network unless the user names hosts: the client is `trusted`.
  --check      Run --check-config for hostside-runner (as root), hostside-gateway (as hostside-gateway,
               skipped when /etc/hostside-gateway/config.toml does not exist) and
               hostsided (as hostside), then hostside-check (as root): the three configs
               against each other, what no --check-config of theirs sees.
  --uninstall  Stop and disable hostsided, hostside-gateway and hostside-runner, remove
               installed binaries, empty /opt directories, units, and managed
               tmpfiles/sysusers snippets. Keeps configs, keys, client/caller
               tmpfiles, state directories and users.
  --purge      With --uninstall: also delete configs, keys, client/caller
               tmpfiles, state directories, the two /run directories the tmpfiles
               snippets make, an empty /etc/sysusers.d, and the hostside
               and hostside-gateway users and groups. Prompts for 'yes'.
  --yes        With --uninstall --purge: skip the confirmation prompt.
  --verbose    With --starter: show everything, instead of a line a step with the
               rest in a log under /var/log (whose name the run prints).
               With --uninstall: list every file, directory, unit, user and group
               that was already absent, instead of one line with their count.
               With an install from a release download: show the fetch and the
               image build, as with --starter.
               Exit 2 with the other modes.
  --root DIR   Operate on DIR as if it were / (prefixes paths, passes --root
               to systemd-sysusers/systemd-tmpfiles and --prefix to
               userdel/groupdel, skips systemctl).
  --cache DIR  Override the kernel/Firecracker cache directory (default:
               $XDG_CACHE_HOME/hostside or ~/.cache/hostside for
               SUDO_USER when run under sudo).
  --without rust
               A guest image without the Rust toolchain, about 640 MB smaller. A release
               download builds it so, and an upgrade from a later one keeps the choice; in
               a checkout image/build.sh --without rust builds it, and this refuses another.
  --with rust  A guest image with Rust, where the installed one is without.
  --dry-run    Print each action without making changes. Needs neither root
               nor systemd (a real run's checks of them are skipped), so it can
               preview on a host that has neither.
  --skip-host-preflight
               Install and --check look for /dev/kvm and cgroups v2 and refuse
               without them; this skips that look. Under --root it is not run.
               The other modes accept the flag and ignore it.

A checksum record at /usr/local/lib/hostside/hostside.sha256 marks the
/usr/local/bin/hostside the script installed, and one at
/usr/local/lib/hostside/hostside-check.sha256 the /usr/local/bin/hostside-check
(both put the command on PATH; the copy in /opt/hostside is the one the script
itself runs): --uninstall and --purge leave a foreign one alone (a file it did
not install, or that differs from its record), and install overwrites only its
own or a byte-identical file.
  -h, --help   Show this help.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check)
            if [ "$MODE_SET" -eq 1 ] && [ "$MODE" != "check" ]; then
                printf 'error: --check cannot be combined with --%s\n' "$MODE" >&2
                usage >&2
                exit 2
            fi
            MODE="check"
            MODE_SET=1
            shift
            ;;
        --uninstall)
            if [ "$MODE_SET" -eq 1 ] && [ "$MODE" != "uninstall" ]; then
                printf 'error: --uninstall cannot be combined with --%s\n' "$MODE" >&2
                usage >&2
                exit 2
            fi
            MODE="uninstall"
            MODE_SET=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --yes)
            ASSUME_YES=1
            shift
            ;;
        --verbose)
            VERBOSE=1
            shift
            ;;
        --starter)
            STARTER=1
            shift
            ;;
        --with | --without)
            if [ "${2:-}" != rust ]; then
                printf 'error: %s takes one word, rust\n' "$1" >&2
                usage >&2
                exit 2
            fi
            if [ -n "$WANT_RUST" ]; then
                printf 'error: --with rust and --without rust: give one, once\n' >&2
                usage >&2
                exit 2
            fi
            if [ "$1" = --with ]; then WANT_RUST=yes; else WANT_RUST=no; fi
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --skip-host-preflight)
            SKIP_HOST_PREFLIGHT=1
            shift
            ;;
        --root)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'error: --root requires a directory argument\n' >&2
                usage >&2
                exit 2
            fi
            ROOT="$2"
            shift 2
            ;;
        --root=*)
            ROOT="${1#--root=}"
            if [ -z "$ROOT" ]; then
                printf 'error: --root requires a directory argument\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        --cache)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'error: --cache requires a directory argument\n' >&2
                usage >&2
                exit 2
            fi
            CACHE="$2"
            shift 2
            ;;
        --cache=*)
            CACHE="${1#--cache=}"
            if [ -z "$CACHE" ]; then
                printf 'error: --cache requires a directory argument\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$PURGE" -eq 1 ] && [ "$MODE" != "uninstall" ]; then
    printf 'error: --purge requires --uninstall\n' >&2
    usage >&2
    exit 2
fi
if [ "$ASSUME_YES" -eq 1 ] && { [ "$MODE" != "uninstall" ] || [ "$PURGE" -ne 1 ]; }; then
    printf 'error: --yes requires --uninstall --purge\n' >&2
    usage >&2
    exit 2
fi
if [ -n "$WANT_RUST" ] && [ "$MODE" != "install" ]; then
    printf 'error: --with and --without belong to an install, not to --%s\n' "$MODE" >&2
    usage >&2
    exit 2
fi
if [ "$STARTER" -eq 1 ] && { [ "$MODE" != "install" ] || [ -n "$ROOT" ]; }; then
    printf 'error: --starter is an install on this host: it cannot be combined with --check, --uninstall or --root\n' >&2
    usage >&2
    exit 2
fi
if [ "$STARTER" -eq 1 ] || { [ -n "$RELEASE_VERSION" ] && [ "$MODE" = install ]; }; then
    # Read for --starter, and for a release download's image build, which runs under uids that must
    # be nobody's: every other mode runs from this file by itself.
    if [ ! -f "${REPO_ROOT}/scripts/starter.sh" ]; then
        printf 'error: this needs %s, which is not there\n' "${REPO_ROOT}/scripts/starter.sh" >&2
        exit 1
    fi
    # shellcheck source=scripts/starter.sh
    . "${REPO_ROOT}/scripts/starter.sh"
    # A signal ends the run by an ordinary exit, so that cleanup says or takes back what it must.
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
fi
if [ "$VERBOSE" -eq 1 ] && [ "$MODE" != "uninstall" ] && [ "$STARTER" -ne 1 ] \
    && { [ "$MODE" != "install" ] || [ -z "$RELEASE_VERSION" ]; }; then
    printf 'error: --verbose requires --uninstall or --starter (or an install from a release download)\n' >&2
    usage >&2
    exit 2
fi
if [ "$MODE" = "check" ] && [ -n "$ROOT" ]; then
    printf 'error: --check cannot be combined with --root (binaries validate paths and users against the live host /)\n' >&2
    usage >&2
    exit 2
fi

# Normalize ROOT: strip trailing slashes; "/" is equivalent to the live root ("").
if [ -n "$ROOT" ]; then
    while [ "$ROOT" != "/" ] && [ "${ROOT%/}" != "$ROOT" ]; do
        ROOT="${ROOT%/}"
    done
    if [ "$ROOT" = "/" ]; then
        ROOT=""
    fi
fi

# Match image/fetch-kernel.sh's default cache path, using SUDO_USER's home when
# invoked via sudo so root finds what the unprivileged user fetched.
resolve_default_cache() {
    local user_home="" base=""
    if [ -n "${XDG_CACHE_HOME:-}" ]; then
        base="${XDG_CACHE_HOME}"
    else
        if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
            user_home=$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)
        fi
        if [ -z "$user_home" ]; then
            user_home="${HOME:-/root}"
        fi
        base="${user_home}/.cache"
    fi
    printf '%s\n' "${base}/hostside"
}

if [ -z "$CACHE" ]; then
    CACHE=$(resolve_default_cache)
fi

resolve_uid() {
    local name="$1"
    if [ "$name" = "root" ]; then
        printf '0\n'
        return 0
    fi
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/passwd" ] || return 0
        awk -F: -v n="$name" '$1 == n { print $3; exit }' "${ROOT}/etc/passwd"
    else
        getent passwd "$name" | cut -d: -f3 || true
    fi
}

resolve_gid() {
    local name="$1"
    if [ "$name" = "root" ]; then
        printf '0\n'
        return 0
    fi
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/group" ] || return 0
        awk -F: -v n="$name" '$1 == n { print $3; exit }' "${ROOT}/etc/group"
    else
        getent group "$name" | cut -d: -f3 || true
    fi
}

user_exists() {
    local name="$1"
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/passwd" ] && awk -F: -v n="$name" '$1 == n { found=1; exit } END { exit !found }' "${ROOT}/etc/passwd"
    else
        getent passwd "$name" >/dev/null 2>&1
    fi
}

group_exists() {
    local name="$1"
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/group" ] && awk -F: -v n="$name" '$1 == n { found=1; exit } END { exit !found }' "${ROOT}/etc/group"
    else
        getent group "$name" >/dev/null 2>&1
    fi
}

find_sbin_cmd() {
    local name="$1"
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
    elif [ -x "/usr/sbin/${name}" ]; then
        printf '/usr/sbin/%s\n' "$name"
    elif [ -x "/sbin/${name}" ]; then
        printf '/sbin/%s\n' "$name"
    else
        return 1
    fi
}

# True when a path is there, a symlink included (one whose target is gone too).
path_present() {
    [ -e "$1" ] || [ -L "$1" ]
}

# True when directory $1 has an entry whose name is not among the names given after
# it. A hidden entry counts, and so does a link to a directory: rmdir refuses it too.
has_other_entries() {
    local dir="$1"
    shift
    (
        shopt -s nullglob dotglob
        local entry name excluded
        for entry in "${dir}"/*; do
            name="${entry##*/}"
            for excluded in "$@"; do
                if [ "$name" = "$excluded" ]; then
                    continue 2
                fi
            done
            exit 0
        done
        exit 1
    )
}

# The same, the names given as one space-separated list.
dir_has_unmanaged() {
    local -a names
    read -r -a names <<< "$2"
    has_other_entries "$1" "${names[@]}"
}

# The programs this script puts on PATH in /usr/local/bin, each with its own checksum record
# in /usr/local/lib/hostside (NAME.sha256).
PATH_LINKS=(hostside hostside-check)

# True when /usr/local/bin/NAME ($1) is the one this script installed: the record exists as a
# regular file (not a symlink), its hash equals the binary's, and the binary itself is a regular
# file. Read-only, safe in a --dry-run.
path_link_is_ours() {
    local dst="${ROOT}/usr/local/bin/$1"
    local rec="${ROOT}/usr/local/lib/hostside/$1.sha256"
    [ -f "$rec" ] && [ ! -L "$rec" ] || return 1
    [ -f "$dst" ] && [ ! -L "$dst" ] || return 1
    local recorded_sha current_sha
    recorded_sha=$(<"$rec") || return 1
    [ -n "$recorded_sha" ] || return 1
    current_sha=$(sha256sum "$dst" | cut -d' ' -f1)
    [ "$current_sha" = "$recorded_sha" ]
}

# True when $1 (a managed path, relative to the root) is one of PATH_LINKS and something is there
# that this script did not install: $2 is that path under the root. Read-only.
path_link_is_foreign() {
    local name
    case "$1" in
        /usr/local/bin/*) name="${1##*/}" ;;
        *) return 1 ;;
    esac
    case " ${PATH_LINKS[*]} " in *" ${name} "*) ;; *) return 1 ;; esac
    { [ -L "$2" ] || [ -e "$2" ]; } && ! path_link_is_ours "$name"
}

# Joins phrases in English: "a", "a and b", "a, b and c".
join_and() {
    local n=$# out="" item i=0
    for item in "$@"; do
        i=$((i + 1))
        if [ -z "$out" ]; then
            out="$item"
        elif [ "$i" -eq "$n" ]; then
            out="${out} and ${item}"
        else
            out="${out}, ${item}"
        fi
    done
    printf '%s\n' "$out"
}

# "1 path", "3 paths": a count before a noun that takes its plural with an s.
counted() {
    if [ "$1" -eq 1 ]; then
        printf '%s %s\n' "$1" "$2"
    else
        printf '%s %ss\n' "$1" "$2"
    fi
}

# "the ten binaries" when all of a group was there, "5 of the ten binaries"
# when part was, nothing when none was.
part_there() {
    local label="$1" total="$2" there="$3"
    if [ "$there" -eq "$total" ]; then
        printf '%s\n' "$label"
    elif [ "$there" -gt 0 ]; then
        printf '%s of %s\n' "$there" "$label"
    fi
}

# The same for what was absent before this run and is installed now.
part_absent() {
    local phrase
    phrase=$(part_there "$1" "$2" "$(( $2 - $3 ))")
    if [ -n "$phrase" ]; then
        printf '%s\n' "$phrase"
    fi
}

ensure_dir() {
    local mode="$1" owner="$2" group="$3" rel="$4"
    local dst="${ROOT}${rel}"
    if [ -d "$dst" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] keep existing directory %s\n' "$dst"
        fi
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] install -d -o %s -g %s -m %s %s\n' "$owner" "$group" "$mode" "$dst"
        return 0
    fi
    local uid gid
    uid=$(resolve_uid "$owner")
    gid=$(resolve_gid "$group")
    if [ -z "$uid" ] || [ -z "$gid" ]; then
        printf 'error: could not resolve %s:%s for %s\n' "$owner" "$group" "$dst" >&2
        return 1
    fi
    install -d -o "$uid" -g "$gid" -m "$mode" "$dst"
}

# Always install or upgrade in place, atomically via a sibling temporary file so
# running services and hard-linked jail files are never modified in place.
install_upgrade() {
    local mode="$1" src="$2" rel="$3"
    local dst="${ROOT}${rel}"
    if [ -d "$dst" ]; then
        printf 'error: destination is a directory (or symlink to one): %s\n' "$dst" >&2
        return 1
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] install -o root -g root -m %s %s %s\n' "$mode" "$src" "$dst"
        return 0
    fi
    local tmp="${dst}.install.tmp.$$"
    TMP_FILES+=("$tmp")
    rm -f "$tmp"
    install -o 0 -g 0 -m "$mode" "$src" "$tmp"
    mv -fT "$tmp" "$dst"
}

# Like install_upgrade, but preserves holes in sparse files (guest image, kernel).
install_upgrade_sparse() {
    local mode="$1" src="$2" rel="$3"
    local dst="${ROOT}${rel}"
    if [ -d "$dst" ]; then
        printf 'error: destination is a directory (or symlink to one): %s\n' "$dst" >&2
        return 1
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] cp --sparse=always %s %s (0:0 %s)\n' "$src" "$dst" "$mode"
        return 0
    fi
    local tmp="${dst}.install.tmp.$$"
    TMP_FILES+=("$tmp")
    rm -f "$tmp"
    cp --sparse=always "$src" "$tmp"
    chown 0:0 "$tmp"
    chmod "$mode" "$tmp"
    mv -fT "$tmp" "$dst"
}

# Create the operator-managed client tmpfiles snippet ONCE, if absent, as a
# commented template showing one client's line. Never replaces an existing file.
install_clients_tmpfiles() {
    local rel="/etc/tmpfiles.d/hostside-clients.conf"
    local dst="${ROOT}${rel}"
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] keep existing file %s\n' "$dst"
        fi
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] create template %s (root:root 0644; add client socket directories here)\n' "$dst"
        return 0
    fi
    local staged tmp
    staged=$(mktemp)
    tmp="${dst}.install.tmp.$$"
    TMP_FILES+=("$staged" "$tmp")
    cat <<'EOF' > "$staged"
# Operator-managed client socket directories for hostside.
# Created once by scripts/install.sh and never overwritten. Apply changes with:
#   systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf
#
# One directory per unix-socket client: owner hostside, group = that
# client's configured group, setgid so the socket inside takes the group. The
# socket itself is 0660, and the broker also checks the peer's uid. A client
# whose jails must not see the broker's other sockets masks
# /run/hostside and binds back its own directory only (a drop-in on
# the client's unit, kept with the client's deployment).
#
# Uncomment and adapt one line per client:
#d /run/hostside/assistant  2750 hostside assistant-watch -
EOF
    rm -f "$tmp"
    install -o 0 -g 0 -m 0644 "$staged" "$tmp"
    mv -fT "$tmp" "$dst"
    rm -f "$staged"
    printf 'Created %s (add your client socket directories there; never overwritten).\n' "$dst"
}

# Create the operator-managed hostside-gateway host-caller tmpfiles snippet ONCE, if
# absent, as a commented template. Never replaces an existing file.
install_cap_callers_tmpfiles() {
    local rel="/etc/tmpfiles.d/hostside-gateway-callers.conf"
    local dst="${ROOT}${rel}"
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] keep existing file %s\n' "$dst"
        fi
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] create template %s (root:root 0644; add host-caller socket directories here)\n' "$dst"
        return 0
    fi
    local staged tmp
    staged=$(mktemp)
    tmp="${dst}.install.tmp.$$"
    TMP_FILES+=("$staged" "$tmp")
    cat <<'EOF' > "$staged"
# Operator-managed host-caller socket directories for hostside-gateway.
# Created once by scripts/install.sh and never overwritten. Apply changes with:
#   systemd-tmpfiles --create /etc/tmpfiles.d/hostside-gateway-callers.conf
#
# One directory per caller on the host that calls the gateway itself ([host_callers.<name>]
# in its config): setgid, the caller's group, so the socket inside takes the group.
# The gateway also checks the peer's uid.
#
# Uncomment and adapt for each host caller that calls hostside-gateway directly:
#d /run/hostside-gateway/agents          0755 root   root    -
#d /run/hostside-gateway/agents/agent-b  2750 hostside-gateway agent-b -
EOF
    rm -f "$tmp"
    install -o 0 -g 0 -m 0644 "$staged" "$tmp"
    mv -fT "$tmp" "$dst"
    rm -f "$staged"
    printf 'Created %s (add host-caller socket directories there; never overwritten).\n' "$dst"
}

run_cmd() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run]'
        printf ' %s' "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

# Waits until what this run wrote is on the disk: ext4 gives a new file its name some seconds
# before its content, so a power cut soon after an install left units of 0 bytes (HS-281). Each
# filesystem written to is synced, once, and no other: a plain sync waits for every mount of the
# host, a dead network one included.
sync_written() {
    local dir dev seen=" "
    # Every directory this script, systemd-sysusers, systemd-tmpfiles or systemctl enable writes
    # in, and the parents of those it makes: any may be a filesystem of its own.
    # Not --starter's log in /var/log: nothing needs it to start.
    for dir in /etc /etc/sysusers.d /etc/tmpfiles.d /etc/systemd /etc/systemd/system \
        /etc/systemd/system/multi-user.target.wants /etc/hostside \
        /etc/hostside-gateway /etc/hostside-gateway/conf.d /etc/hostside-gateway/keys \
        /opt /opt/hostside /opt/hostside-runner /opt/hostside-gateway \
        /usr/local /usr/local/bin /usr/local/lib /usr/local/lib/hostside \
        /var/lib /var/lib/hostside /var/lib/hostside-gateway \
        /var/lib/hostside-runner /var/lib/hostside-runner/images; do
        dir="${ROOT}${dir}"
        [ -d "$dir" ] || continue
        dev=$(stat -L -c %d "$dir")
        case "$seen" in *" ${dev} "*) continue ;; esac
        seen+="${dev} "
        if ! run_cmd sync -f "$dir"; then
            printf 'error: the files written under %s could not be put safely on the disk; run the install again.\n' "$dir" >&2
            return 1
        fi
    done
}

# The host's KVM and cgroups v2, as a list of problems, one line each. Each line
# names its cause and says how to go on. Prints nothing on a host that passes.
host_preflight_problems() {
    local suffix=" (or pass --skip-host-preflight to install anyway)"
    local flags="" fs="" found=""

    if [ ! -c /dev/kvm ]; then
        flags=$(sed -n 's/^flags[[:space:]]*:[[:space:]]*//p' /proc/cpuinfo 2>/dev/null | head -n 1 || true)
        case " ${flags} " in
            *" vmx "*|*" svm "*)
                if [ ! -d /sys/module/kvm_intel ] && [ ! -d /sys/module/kvm_amd ]; then
                    printf 'no /dev/kvm: the kvm module is not loaded (try: modprobe kvm_intel, or modprobe kvm_amd on AMD)%s\n' "$suffix"
                else
                    printf 'no /dev/kvm although kvm is loaded: the device node is missing (check devtmpfs and udev)%s\n' "$suffix"
                fi
                ;;
            *)
                printf 'no /dev/kvm: the CPU offers no hardware virtualisation (no vmx or svm in /proc/cpuinfo); enable it in the firmware, or ask the provider for nested virtualisation%s\n' "$suffix"
                ;;
        esac
    fi

    fs=$(stat -fc %T /sys/fs/cgroup 2>/dev/null) || fs=""
    if [ "$fs" != "cgroup2fs" ]; then
        found="${fs:-nothing}"
        printf 'cgroups v2 is not mounted at /sys/fs/cgroup (found: %s); the runner refuses to start without it (boot with systemd.unified_cgroup_hierarchy=1)%s\n' "$found" "$suffix"
    fi
}

run_check() {
    # Binary paths, config paths and users taken from deploy/*.service:
    #   hostside-runner.service:      root,           /opt/hostside-runner/hostside-runner,          /etc/hostside/runner.toml
    #   hostside-gateway.service:         hostside-gateway,         /opt/hostside-gateway/hostside-gateway,                /etc/hostside-gateway/config.toml
    #   hostsided.service:              hostside, /opt/hostside/hostsided, /etc/hostside/config.toml
    #   hostside-check (root's, no unit): /opt/hostside/hostside-check, the three files above
    local runner_bin="/opt/hostside-runner/hostside-runner"
    local runner_cfg="/etc/hostside/runner.toml"
    local cap_bin="/opt/hostside-gateway/hostside-gateway"
    local cap_cfg="/etc/hostside-gateway/config.toml"
    local broker_bin="/opt/hostside/hostsided"
    local broker_cfg="/etc/hostside/config.toml"
    local check_bin="/opt/hostside/hostside-check"
    local problems=()

    if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        problems+=("must run as root for --check (try: sudo $0 --check; or pass --dry-run)")
    fi
    if ! command -v setpriv >/dev/null 2>&1; then
        problems+=("missing required command: setpriv")
    fi
    # The host's KVM and cgroups v2: a problem under --check, a warning under --check --dry-run
    # (as for an install's --dry-run, so a preview runs on any host).
    if [ "$SKIP_HOST_PREFLIGHT" -eq 0 ]; then
        local hp
        while IFS= read -r hp; do
            if [ -z "$hp" ]; then
                continue
            fi
            if [ "$DRY_RUN" -eq 1 ]; then
                printf '[dry-run] warning: a real run would refuse: %s\n' "$hp" >&2
            else
                problems+=("$hp")
            fi
        done <<<"$(host_preflight_problems)"
    fi
    if [ ! -x "$runner_bin" ]; then
        problems+=("missing executable: ${runner_bin} (run scripts/install.sh first)")
    fi
    if [ ! -x "$broker_bin" ]; then
        problems+=("missing executable: ${broker_bin} (run scripts/install.sh first)")
    fi
    if [ -e "$cap_cfg" ] && [ ! -x "$cap_bin" ]; then
        problems+=("missing executable: ${cap_bin} (run scripts/install.sh first)")
    fi
    if [ ! -x "$check_bin" ]; then
        problems+=("missing executable: ${check_bin} (run scripts/install.sh first)")
    fi

    # Before the return below: a host that never moved has none of these programs, and the
    # old names are what its operator must hear of.
    local failed=0
    old_names_check || failed=1

    if [ "${#problems[@]}" -gt 0 ]; then
        local p
        for p in "${problems[@]}"; do
            printf 'error: %s\n' "$p" >&2
        done
        return 1
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] %s --check-config %s\n' "$runner_bin" "$runner_cfg"
    else
        printf '== checking hostside-runner (%s) as root\n' "$runner_cfg"
        if ! "$runner_bin" --check-config "$runner_cfg"; then
            failed=1
        fi
    fi

    if [ ! -e "$cap_cfg" ]; then
        printf '== skipping hostside-gateway: %s does not exist\n' "$cap_cfg"
    elif [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] setpriv --reuid hostside-gateway --regid hostside-gateway --init-groups %s --check-config %s\n' "$cap_bin" "$cap_cfg"
    else
        printf '== checking hostside-gateway (%s) as hostside-gateway\n' "$cap_cfg"
        if ! setpriv --reuid hostside-gateway --regid hostside-gateway --init-groups "$cap_bin" --check-config "$cap_cfg"; then
            failed=1
        fi
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] setpriv --reuid hostside --regid hostside --init-groups %s --check-config %s\n' "$broker_bin" "$broker_cfg"
    else
        printf '== checking hostsided (%s) as hostside\n' "$broker_cfg"
        if ! setpriv --reuid hostside --regid hostside --init-groups "$broker_bin" --check-config "$broker_cfg"; then
            failed=1
        fi
    fi

    # The three against each other (HS-8): what passes each --check-config above and fails
    # at the first create. It takes the three default paths, says when a file is not there,
    # and judges the broker's file, which must be.
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] %s\n' "$check_bin"
    else
        printf '== checking the three configs against each other (hostside-check) as root\n'
        if ! "$check_bin"; then
            failed=1
        fi
    fi

    return "$failed"
}

# hostside-check at the end of an install on the live / (HS-8): the broker's, the runner's and
# the gateway's configs against each other, as root, when the broker's is there. It reads the
# live host's users and files, so it is not run under --root DIR (the commands the summary
# prints are for the host once DIR is its /, --check among them). Its findings do not fail
# the install: nothing is started here, and a line tells the operator to fix them first.
run_hostside_check() {
    local check_bin="/opt/hostside/hostside-check"
    if [ -n "$ROOT" ]; then
        if [ -e "${ROOT}/etc/hostside/config.toml" ]; then
            printf '== hostside-check is not run under --root DIR: it judges the configs against the live host. Run scripts/install.sh --check on the host once it is its /\n'
        fi
        return 0
    fi
    if [ ! -e /etc/hostside/config.toml ]; then
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] %s\n' "$check_bin"
        return 0
    fi
    printf '== hostside-check: the three configs against each other, as root\n'
    local rc=0
    "$check_bin" || rc=$?
    if [ "$rc" -ne 0 ]; then
        printf 'hostside-check exited %s: fix what it reported before you start the units. Each of its errors fails a create at runtime, and no --check-config of the three sees it.\n' "$rc"
    fi
}

# Whether a unit is enabled, as far as this run can tell, for the summary's advice: on
# a live /, systemctl says; under --root DIR, where systemctl is not run, the unit's
# link in multi-user.target.wants says (each of the three units is
# WantedBy=multi-user.target, and that link is what systemctl enable makes and
# disable removes). Prints "enabled" or "not-enabled"; prints nothing and fails when
# neither can be read (a live / without systemctl).
unit_enabled_state() {
    local unit="$1" state
    if [ -n "$ROOT" ]; then
        if path_present "${ROOT}/etc/systemd/system/multi-user.target.wants/${unit}"; then
            printf 'enabled\n'
        else
            printf 'not-enabled\n'
        fi
    elif command -v systemctl >/dev/null 2>&1; then
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        case "$state" in
            enabled|enabled-runtime) printf 'enabled\n' ;;
            *) printf 'not-enabled\n' ;;
        esac
    else
        return 1
    fi
}

# The commands that enable and start the units named in $1 (space-separated), in the
# first install's two forms when the gateway is among them: without it, then with it.
enable_commands() {
    local units="$1" u without_cap=""
    local -a list
    read -r -a list <<< "$units"
    for u in "${list[@]}"; do
        if [ "$u" != "hostside-gateway" ]; then
            without_cap="${without_cap:+$without_cap }$u"
        fi
    done
    if [ -z "$without_cap" ]; then
        printf '       sudo systemctl enable --now hostside-gateway\n'
    elif [ "$without_cap" = "$units" ]; then
        printf '       sudo systemctl enable --now %s\n' "$units"
    else
        printf '       sudo systemctl enable --now %s\n' "$without_cap"
        printf '     or, with the capability gateway:\n'
        printf '       sudo systemctl enable --now %s\n' "$units"
    fi
}

# One sentence in the summary of a --root DIR run: the paths are the staged ones, the
# commands are for the host once DIR is its /.
staged_note() {
    if [ -n "$ROOT" ]; then
        printf 'Staged under %s: the paths below are under it; the commands are for the host once it is its /.\n' "$ROOT"
    fi
}

# A summary's step "Write your configs", the first install's, with its number: no
# config file exists, so --check and a start would fail until they do. The paths are
# named as this run sees them (under --root DIR, the staged ones); the commands are
# the host's, to be run once DIR is its /: they name no path of the staging root.
config_step() {
    cat <<EOF
  $1. Write your configs (see docs/quickstart.md and examples/):
       ${ROOT}/etc/hostside/config.toml   (root:hostside, 0640)
       ${ROOT}/etc/hostside/runner.toml   (root:root, 0644)
       ${ROOT}/etc/hostside-gateway/config.toml           (optional; root:hostside-gateway, 0640, keys in ${ROOT}/etc/hostside-gateway/keys/ as hostside-gateway 0400)
     If enabling capabilities in runner.toml, set cap_service_uid to \`id -u hostside-gateway\`.
     Add your client socket directories to ${ROOT}/etc/tmpfiles.d/hostside-clients.conf and run:
       sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf
     If host callers call hostside-gateway directly, add their socket directories to ${ROOT}/etc/tmpfiles.d/hostside-gateway-callers.conf and run:
       sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-gateway-callers.conf

EOF
}

# The last lines of a run that found something before it wrote anything: an earlier
# install's files, or a config file (the operator's own, or what an --uninstall kept).
# What it replaced, what it kept, what it made, and what is left to do. A first
# install's summary says other things. Nothing here names a path that was absent before
# the run: what the run made is under "Created now".
#
# Arguments: the first path that was found; how many of each group of the project's
# files were there before the run (binaries, kernel, guest image, units, sysusers
# snippet, program tmpfiles files); how many of the three units changed (new, or not
# the content that was there); how many of the three config files were there; the kept
# items, one per line, each there before the run; what the run made that is not the
# project's own (the two operator tmpfiles templates, a config directory), one per
# line; whether the units' enabled state is known (1) or not (0); the units that are
# enabled and those that are not, both space-separated, in the order hostside-gateway,
# hostside-runner, hostsided.
upgrade_summary() {
    local existing="$1" n_binaries="$2" n_kernel="$3" n_image="$4" n_units="$5"
    local n_sysusers="$6" n_tmpfiles="$7" units_changed="$8" n_configs="$9" foreign_links="${10:-}"
    shift 10
    local kept_items="$1" created_items="$2" units_state_known="$3" enabled_units="$4" other_units="$5"

    # No unit was there: not an install to upgrade, but this run's, made over what an
    # --uninstall or the operator kept (the configs, the kernel and the image, the
    # operator tmpfiles files). The units are new to systemd here, so none is enabled.
    # A configuration was kept only when a config file is there to keep: over the
    # kernel and the image alone (an --uninstall before any config was written), or a
    # leftover binary or snippet, the heading says that, as the step that follows is
    # the first install's "Write your configs".
    local heading="Upgraded an existing install"
    if [ "$n_units" -eq 0 ]; then
        if [ "$n_configs" -gt 0 ]; then
            heading="Installed over a kept configuration"
        else
            heading="Installed over files left from an earlier install"
        fi
    fi

    local groups=(
        "the ten binaries:10:${n_binaries}"
        "the kernel file:1:${n_kernel}"
        "the guest image:1:${n_image}"
        "the three units:3:${n_units}"
        "the sysusers snippet:1:${n_sysusers}"
        "the two program tmpfiles files:2:${n_tmpfiles}"
    )
    local g label total there phrase foreign_count=0 name
    for name in $foreign_links; do
        foreign_count=$((foreign_count + 1))
    done
    local replaced=() added=()
    for g in "${groups[@]}"; do
        label=${g%%:*}
        total=${g#*:}
        there=${total##*:}
        total=${total%%:*}
        phrase=$(part_there "$label" "$total" "$there")
        if [ -n "$phrase" ]; then
            replaced+=("$phrase")
        fi
        # When a foreign (kept) hostside or hostside-check is present, it must not be counted
        # as absent: the foreign path was there (kept).  Add it to the
        # "there" count so part_absent excludes it from the absent total.
        if [ "$foreign_count" -gt 0 ] && [ "$label" = "the ten binaries" ]; then
            phrase=$(part_absent "$label" "$total" "$((there + foreign_count))")
        else
            phrase=$(part_absent "$label" "$total" "$there")
        fi
        if [ -n "$phrase" ]; then
            added+=("$phrase")
        fi
    done

    local units_phrase="the 3 units are as they were"
    if [ "$units_changed" -eq 1 ]; then
        units_phrase="1 of the 3 units changed"
    elif [ "$units_changed" -gt 1 ]; then
        units_phrase="${units_changed} of the 3 units changed"
    fi
    local reload_line
    if [ -n "$ROOT" ]; then
        reload_line="systemctl is not run with --root DIR: once the staged files are the host's, run systemctl daemon-reload there (${units_phrase})."
    else
        reload_line="systemctl daemon-reload was run (${units_phrase})."
    fi

    printf '\n%s (found: %s).\n' "$heading" "$existing"
    if [ "${#replaced[@]}" -gt 0 ]; then
        printf 'Replaced: %s.\n' "$(join_and "${replaced[@]}")"
        # The "Installed anew" line comes only when something was replaced as well (else
        # the Replaced line says it).
        if [ "${#added[@]}" -gt 0 ]; then
            printf 'Installed anew (absent before): %s.\n' "$(join_and "${added[@]}")"
        fi
    else
        if [ "$foreign_count" -gt 0 ]; then
            local foreign_paths=() foreign_were="was"
            for name in $foreign_links; do
                foreign_paths+=("/usr/local/bin/${name}")
            done
            if [ "$foreign_count" -gt 1 ]; then
                foreign_were="were"
            fi
            printf "Replaced: nothing, as none of the project's files was there; every one is installed anew except %s, which %s not this script's and %s left.\n" \
                "$(join_and "${foreign_paths[@]}")" "$foreign_were" "$foreign_were"
        else
            printf "Replaced: nothing, as none of the project's files was there; all of them are installed anew.\n"
        fi
    fi

    # Each item of a list on its own line (the strings end with a newline, which a
    # here-string would read as one empty item more).
    local item
    if [ -n "$kept_items" ]; then
        printf 'Kept, untouched:\n'
        while IFS= read -r item; do
            printf '  %s\n' "$item"
        done < <(printf '%s' "$kept_items")
    fi
    if [ -n "$created_items" ]; then
        printf 'Created now:\n'
        while IFS= read -r item; do
            printf '  %s\n' "$item"
        done < <(printf '%s' "$created_items")
    fi
    printf 'The script enables, starts and restarts nothing.\n%s\n' "$reload_line"
    staged_note

    printf 'Next:\n'
    local step=1
    if [ "$n_configs" -eq 0 ]; then
        config_step "$step"
        step=$((step + 1))
    fi
    printf '  %d. Validate the configs against the new binaries:\n' "$step"
    printf '       sudo scripts/install.sh --check\n'
    step=$((step + 1))

    # The advice fits what is enabled, where this run can tell (nothing is enabled or
    # restarted here): a restart gives an enabled service its new binary and starts a
    # stopped one; a unit that is not enabled starts with enable --now, and stays so.
    local note="(a stopped one starts"
    case " ${enabled_units} " in
        *" hostside-runner "*) note="${note}; a restart of hostside-runner ends every guest" ;;
    esac
    note="${note})"
    if [ "$units_state_known" -eq 1 ]; then
        if [ -n "$enabled_units" ]; then
            printf '  %d. Restart each enabled service when it may take its new binary %s:\n' "$step" "$note"
            printf '       sudo systemctl restart %s\n' "$enabled_units"
            step=$((step + 1))
        fi
        if [ -n "$other_units" ]; then
            local -a others
            read -r -a others <<< "$other_units"
            if [ -z "$enabled_units" ]; then
                printf '  %d. None of the three units is enabled. Enable and start the ones you use:\n' "$step"
            else
                printf '  %d. Not enabled: %s. Enable and start the ones you use, when you use them:\n' "$step" "$(join_and "${others[@]}")"
            fi
            enable_commands "$other_units"
        fi
    else
        printf '  %d. Could not ask systemctl which units are enabled. For each service you use that is enabled, restart it when it may take its new binary (a stopped one starts; a restart of hostside-runner ends every guest):\n' "$step"
        printf '       sudo systemctl restart hostside-runner hostsided\n'
        printf '     or, with the capability gateway:\n       sudo systemctl restart hostside-gateway hostside-runner hostsided\n'
        printf '     and enable and start each one that is not enabled (as none is after an --uninstall, which disabled the units):\n'
        printf '       sudo systemctl enable --now hostside-runner hostsided\n'
        printf '     or, with the capability gateway:\n       sudo systemctl enable --now hostside-gateway hostside-runner hostsided\n'
    fi
}

# ---- The names of before 0.3 (sandbox-broker, sb-runner, sb-cap).
# Deliberate, not compat left over: a host that never moved is refused, an upgrade of a moved one
# removes what 0.3's `install.sh --migrate` left, and --uninstall must still clean up either.
OLD_UNITS=(sandbox-broker.service sb-cap.service sb-runner.service)
# `old:new`, the second name the move left for a user and its group.
OLD_USERS=(
    "sandbox-broker:hostside"
    "sb-cap:hostside-gateway"
)
# The links the move left: `path:target`, the target as the move wrote it.
OLD_LINKS=(
    "/etc/sandbox-broker:hostside"
    "/etc/sb-cap:hostside-gateway"
    "/var/lib/sandbox-broker:hostside"
    "/var/lib/sb-runner:hostside-runner"
    "/var/lib/sb-cap:hostside-gateway"
    "/run/sandbox-broker:hostside"
    "/run/sb-cap:hostside-gateway"
    "/run/sb-runner:hostside-runner"
    "/opt/sandbox-broker:hostside"
    "/opt/sb-runner:hostside-runner"
    "/opt/sb-cap:hostside-gateway"
    "/opt/hostside/sandbox-broker:hostsided"
    "/opt/hostside-runner/sb-runner:hostside-runner"
    "/opt/hostside-runner/sb-proxy:hostside-proxy"
    "/opt/hostside-runner/sb-cap-front:hostside-gateway-front"
    "/opt/hostside-gateway/sb-cap:hostside-gateway"
    "/etc/systemd/system/sandbox-broker.service:hostsided.service"
    "/etc/systemd/system/sb-cap.service:hostside-gateway.service"
    "/etc/systemd/system/sb-runner.service:hostside-runner.service"
)
# The project-owned files of an install under the old names.
OLD_FILES=(
    /etc/systemd/system/sandbox-broker.service
    /etc/systemd/system/sb-runner.service
    /etc/systemd/system/sb-cap.service
    /etc/sysusers.d/sandbox-broker.conf
    /etc/tmpfiles.d/sandbox-broker.conf
    /etc/tmpfiles.d/sb-cap.conf
    /opt/sandbox-broker/sandbox-broker
    /opt/sb-runner/sb-runner
    /opt/sb-runner/sb-proxy
    /opt/sb-runner/sb-cap-front
    /opt/sb-runner/jailer
    /opt/sb-runner/firecracker
    /opt/sb-cap/sb-cap
)
# What a `--migrate` that stopped part way leaves.
OLD_STATE=/var/lib/hostside-migrate.state
LEGACY_FOUND=()
OLD_REFS=()
OLD_NOTES=()

passwd_gid() {
    local name="$1"
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/passwd" ] || return 0
        awk -F: -v n="$name" '$1 == n { print $4; exit }' "${ROOT}/etc/passwd"
    else
        getent passwd "$name" | cut -d: -f4 || true
    fi
}

group_members() {
    local name="$1"
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/group" ] || return 0
        awk -F: -v n="$name" '$1 == n { print $4; exit }' "${ROOT}/etc/group"
    else
        getent group "$name" | cut -d: -f4 || true
    fi
}

# What says that this host never moved. A moved host has links at the old paths, and what else
# the operator may have put there is theirs: it is not counted. Nothing under /run is (a boot
# can make a directory there on a moved host, from an old initramfs).
legacy_scan() {
    LEGACY_FOUND=()
    local p pair old new
    for p in "${OLD_FILES[@]}"; do
        # Not through a linked directory: /opt/sb-runner/jailer on a moved host is the new jailer.
        if [ -f "${ROOT}${p}" ] && [ ! -L "${ROOT}${p}" ] && [ ! -L "$(dirname "${ROOT}${p}")" ]; then
            LEGACY_FOUND+=("${ROOT}${p}")
        fi
    done
    for pair in "${OLD_LINKS[@]}"; do
        old=${pair%%:*}
        case "$old" in /etc/sandbox-broker|/etc/sb-cap|/var/lib/*) ;; *) continue ;; esac
        new="$(dirname "$old")/${pair#*:}"
        if [ -d "${ROOT}${old}" ] && [ ! -L "${ROOT}${old}" ] && ! path_present "${ROOT}${new}"; then
            LEGACY_FOUND+=("${ROOT}${old}")
        fi
    done
    for pair in "${OLD_USERS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        if user_exists "$old" && ! user_exists "$new"; then
            LEGACY_FOUND+=("user ${old}")
        fi
    done
    if [ -f "${ROOT}${OLD_STATE}" ]; then
        LEGACY_FOUND+=("an unfinished --migrate (${ROOT}${OLD_STATE})")
    fi
}

legacy_refusal() {
    local f
    printf 'error: this host has an install under the old names (sandbox-broker, sb-runner, sb-cap), which this release does not move:\n' >&2
    for f in "${LEGACY_FOUND[@]}"; do
        printf '  %s\n' "$f" >&2
    done
    printf 'Install the last 0.3.x release and run its scripts/install.sh --migrate, then this one (docs/install.md, "Upgrading").\n' >&2
}

# Reads one file and prints `LINE<tab>ref|optional<tab>WHAT` for each old name in it that is not in a
# comment. $1 is the kind: toml, broker (the broker's config.toml), tmpfiles or unit.
old_names_in_file() {
    local kind="$1" file="$2" paths="" pair
    for pair in "${OLD_LINKS[@]}"; do
        case "$pair" in /etc/systemd/*) ;; *) paths+="${pair%%:*} " ;; esac
    done
    awk -v kind="$kind" -v paths="$paths" '
        function hit(cls, what) { printf "%d\t%s\t%s\n", NR, cls, what }
        # True when p is in s as a whole path, or a directory above one.
        function has_path(s, p,   i, at, before, after) {
            at = 1
            while ((i = index(substr(s, at), p)) > 0) {
                i += at - 1
                before = i > 1 ? substr(s, i - 1, 1) : ""
                after = substr(s, i + length(p), 1)
                if (before !~ /[A-Za-z0-9_.]/ && after !~ /[A-Za-z0-9_.-]/) return 1
                at = i + 1
            }
            return 0
        }
        function old_user(s) { gsub(/["\047]/, "", s); sub(/^:/, "", s); return (s == "sandbox-broker" || s == "sb-cap") ? s : "" }
        # A TOML line without its comment: a # outside a string.
        function uncomment(s,   i, c, q) {
            q = ""
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                if (q != "") {
                    if (c == "\\" && q == "\"") i++
                    else if (c == q) q = ""
                } else if (c == "\"" || c == "\047") q = c
                else if (c == "#") return substr(s, 1, i - 1)
            }
            return s
        }
        BEGIN { n = split(paths, path, " ") }
        {
            line = $0
            sub(/\r$/, "", line)
            if (kind == "toml" || kind == "broker") line = uncomment(line)
            else if (line ~ /^[ \t]*#/ || (kind == "unit" && line ~ /^[ \t]*;/)) next
            key = ""
            if (kind == "unit" && index(line, "=")) {
                key = substr(line, 1, index(line, "=") - 1)
                gsub(/[ \t]/, "", key)
                value = substr(line, index(line, "=") + 1)
            }
            optional_key = key ~ /^(ReadWritePaths|ReadOnlyPaths|InaccessiblePaths|ExecPaths|NoExecPaths|BindPaths|BindReadOnlyPaths|EnvironmentFile|WorkingDirectory|ReadWriteDirectories|ReadOnlyDirectories|InaccessibleDirectories)$/
            for (p = 1; p <= n; p++) {
                if (!has_path(line, path[p])) continue
                cls = "ref"
                if (optional_key) {
                    cls = "optional"
                    m = split(value, tok, /[ \t]+/)
                    for (t = 1; t <= m; t++) {
                        v = tok[t]
                        gsub(/["\047]/, "", v)
                        if (has_path(v, path[p]) && v !~ /^\+?-/) cls = "ref"
                    }
                }
                hit(cls, path[p])
            }
            if (kind == "tmpfiles") {
                m = split(line, tok, /[ \t]+/)
                first = tok[1] == "" ? 2 : 1
                for (t = first + 3; t <= first + 4 && t <= m; t++)
                    if (old_user(tok[t]) != "") hit("ref", "user or group " old_user(tok[t]))
            }
            if (key ~ /^(User|Group|SupplementaryGroups|SocketUser|SocketGroup)$/) {
                m = split(value, tok, /[ \t]+/)
                for (t = 1; t <= m; t++)
                    if (old_user(tok[t]) != "") hit("ref", key "=" old_user(tok[t]))
            }
            if (key ~ /^(After|Before|Wants|Requires|Requisite|BindsTo|PartOf|Upholds|Conflicts)$/) {
                m = split(value, tok, /[ \t]+/)
                for (t = 1; t <= m; t++)
                    if (tok[t] == "sandbox-broker.service" || tok[t] == "sb-cap.service" || tok[t] == "sb-runner.service") hit("ref", "unit " tok[t])
            }
            if (kind == "toml" || kind == "broker") {
                if (line ~ /(uid|gid|user|group)["\047]?[ \t]*=[ \t]*["\047](sandbox-broker|sb-cap)["\047]/)
                    hit("ref", "an old user or group name")
            }
            if (kind == "broker") {
                # The table, or the same as a dotted or inline key, which is only that above the first header.
                if (line ~ /^[ \t]*\[\[?[ \t]*agents[ \t]*[].]/ || (!in_table && line ~ /^[ \t]*agents[ \t]*[.=]/)) hit("ref", "[agents.<name>], now [clients.<name>]")
                if (line ~ /^[ \t]*\[/) in_table = 1
                if (line ~ /(^|[ \t{,.])share_agent_uid[ \t]*=/) hit("ref", "share_agent_uid, now share_client_uid")
            }
        }
    ' < "$file"
}

# True when the unit is disabled and not running, as far as this run can tell: what it names
# then does no harm. Under --root DIR nothing runs; a unit nothing wants, with an [Install]
# section to be enabled by, counts as disabled. A template's instances cannot be told: never.
old_unit_idle() {
    local unit="$1" state f
    case "$unit" in *@*|service) return 1 ;; esac
    if [ -n "$ROOT" ]; then
        for f in "${ROOT}/etc/systemd/system/"*.wants/"$unit" "${ROOT}/etc/systemd/system/"*.requires/"$unit"; do
            if path_present "$f"; then
                return 1
            fi
        done
        for f in "${ROOT}/etc/systemd/system/${unit}" "${ROOT}/usr/lib/systemd/system/${unit}"; do
            if [ -f "$f" ]; then
                grep -q '^\[Install\]' "$f"
                return
            fi
        done
        return 1
    fi
    command -v systemctl >/dev/null 2>&1 || return 1
    state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
    [ "$state" = "disabled" ] || return 1
    state=$(systemctl show -p ActiveState --value "$unit" 2>/dev/null || true)
    [ "$state" = "inactive" ] || [ "$state" = "failed" ]
}

# One file into OLD_REFS and OLD_NOTES. $3, a unit's name, when the file is a unit's.
old_names_collect() {
    local kind="$1" file="$2" unit="${3:-}" line cls what idle=0 read_from="$2"
    # An absolute link under --root DIR is that root's file, not the host's.
    if [ -n "$ROOT" ] && [ -L "$file" ]; then
        local target
        target=$(readlink "$file")
        case "$target" in /*) read_from="${ROOT}${target}" ;; esac
    fi
    [ -f "$read_from" ] && [ -r "$read_from" ] || return 0
    if [ -n "$unit" ] && old_unit_idle "$unit"; then
        idle=1
    fi
    while IFS=$'\t' read -r line cls what; do
        if [ "$cls" = "optional" ]; then
            OLD_NOTES+=("${file}:${line}: ${what} (optional: the path starts with -)")
        elif [ "$idle" -eq 1 ]; then
            OLD_NOTES+=("${file}:${line}: ${what} (${unit} is disabled and not running)")
        else
            OLD_REFS+=("${file}:${line}: ${what}")
        fi
    done < <(old_names_in_file "$kind" "$read_from")
}

# The operator's own files that still use an old name, before anything is changed.
old_names_scan() {
    OLD_REFS=()
    OLD_NOTES=()
    local f dir unit name
    for dir in "${ROOT}/etc/hostside"*/; do
        [ -d "$dir" ] || continue
        while IFS= read -r f; do
            if [ "$f" = "${ROOT}/etc/hostside/config.toml" ]; then
                old_names_collect broker "$f"
            else
                old_names_collect toml "$f"
            fi
        done < <(find -L "$dir" -type f -name '*.toml' 2>/dev/null | LC_ALL=C sort)
    done
    for f in "${ROOT}/etc/tmpfiles.d/"*.conf; do
        case "${f##*/}" in
            # This run replaces the first two; the third is the move's, judged where it is removed.
            hostside.conf|hostside-gateway.conf|hostside-compat.conf) continue ;;
        esac
        old_names_collect tmpfiles "$f"
    done
    for f in "${ROOT}/etc/systemd/system/"*; do
        name="${f##*/}"
        case "$name" in
            hostsided.service|hostside-runner.service|hostside-gateway.service) continue ;;
            *.service|*.socket|*.mount|*.automount|*.timer|*.path|*.target|*.slice|*.scope|*.swap) ;;
            *) continue ;;
        esac
        old_names_collect unit "$f" "$name"
    done
    for dir in "${ROOT}/etc/systemd/system/"*.d; do
        [ -d "$dir" ] || continue
        unit="${dir##*/}"
        unit="${unit%.d}"
        for f in "$dir"/*.conf; do
            [ -e "$f" ] || [ -L "$f" ] || continue
            # The move took the drop-ins along; one still under an old name applies only
            # through the alias link, which goes.
            case " ${OLD_UNITS[*]} " in
                *" ${unit} "*) OLD_REFS+=("${f}:1: a drop-in of the old unit name ${unit}: move it to the new name's directory") ;;
                *) old_names_collect unit "$f" "$unit" ;;
            esac
        done
    done
}

# Prints what old_names_scan found; fails when something must be changed first.
old_names_report() {
    local item
    if [ "${#OLD_NOTES[@]}" -gt 0 ]; then
        printf 'note: old names that do no harm, left as they are:\n' >&2
        for item in "${OLD_NOTES[@]}"; do
            printf '  %s\n' "$item" >&2
        done
    fi
    [ "${#OLD_REFS[@]}" -gt 0 ] || return 0
    printf 'error: these files still use a name that this release does not read:\n' >&2
    for item in "${OLD_REFS[@]}"; do
        printf '  %s\n' "$item" >&2
    done
    printf 'Change each to the new name (docs/install.md, "Upgrading"), then run this again.\n' >&2
    return 1
}

# What stops an upgrade: a host that never moved, or else the operator's files that still use an
# old name. Says which, and fails.
old_names_check() {
    legacy_scan
    if [ "${#LEGACY_FOUND[@]}" -gt 0 ]; then
        legacy_refusal
        return 1
    fi
    old_names_scan
    old_names_report
}

# True when the file is a compat snippet as hostside shipped it (L lines at first, L+ later):
# those three lines and nothing else but comments.
old_snippet_is_shipped() {
    local got want
    got=$(sed -e '/^[[:space:]]*#/d' -e 's/[[:space:]]\{1,\}/ /g' -e 's/^ //' -e 's/ $//' -e '/^$/d' -e 's/^L+ /L /' "$1" | LC_ALL=C sort)
    want=$(printf '%s\n' 'L /run/sandbox-broker - - - - hostside' 'L /run/sb-cap - - - - hostside-gateway' 'L /run/sb-runner - - - - hostside-runner' | LC_ALL=C sort)
    [ "$got" = "$want" ]
}

old_removed() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'Would remove %s (left by the move from the old names).\n' "$1"
    else
        printf 'Removed %s (left by the move from the old names).\n' "$1"
    fi
}

old_left() {
    printf 'Left alone, yours: %s.\n' "$1"
}

# Removes what the move left, and nothing else: a link only with the move's own target, the
# snippet only as shipped, a second name only for the same uid or gid. No home directory and no
# file of a user's goes with it, and nothing is removed recursively. Each step looks before it
# acts, so a run that stopped part way is finished by the next one.
old_names_remove() {
    local pair rel dst target old new snippet="${ROOT}/etc/tmpfiles.d/hostside-compat.conf"
    local userdel_bin="" groupdel_bin="" abs_root="" pfx=()
    if [ -n "$ROOT" ] && [ -d "$ROOT" ]; then
        abs_root=$(cd "$ROOT" && pwd)
        pfx=(--prefix "$abs_root")
    fi

    # The snippet first: it would make the /run links again.
    if [ -f "$snippet" ] && [ ! -L "$snippet" ] && old_snippet_is_shipped "$snippet"; then
        run_cmd rm -f "$snippet"
        old_removed "$snippet"
    elif path_present "$snippet"; then
        old_left "${snippet} is not as hostside shipped it"
    fi

    for pair in "${OLD_LINKS[@]}"; do
        rel=${pair%%:*}
        target=${pair#*:}
        dst="${ROOT}${rel}"
        if [ -L "$dst" ] && [ "$(readlink "$dst")" = "$target" ]; then
            run_cmd rm -f "$dst"
            old_removed "the link ${dst} -> ${target}"
        elif path_present "$dst"; then
            old_left "${dst} is not the link the move made"
        fi
    done

    for pair in "${OLD_USERS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        local new_gid="" old_gid="" group_is_second=0
        if group_exists "$old"; then
            old_gid=$(resolve_gid "$old")
            new_gid=$(resolve_gid "$new")
            if [ -n "$new_gid" ] && [ "$old_gid" = "$new_gid" ]; then
                group_is_second=1
            fi
        fi
        if user_exists "$old"; then
            if ! user_exists "$new" || [ "$(resolve_uid "$old")" != "$(resolve_uid "$new")" ]; then
                old_left "the user ${old} does not have the uid of ${new}"
            elif [ -n "$old_gid" ] && [ "$group_is_second" -eq 0 ] && [ "$(passwd_gid "$old")" = "$old_gid" ]; then
                # userdel takes a user's own group with it, and this one is not a second name.
                old_left "the user ${old}, whose group ${old} does not have the gid of ${new}"
            elif ! userdel_bin=$(find_sbin_cmd userdel); then
                old_left "the user ${old}: userdel is not installed"
            # -f: the uid is in use by the running services, and userdel refuses a busy one.
            # Only the name goes; without -r no file does.
            elif run_cmd "$userdel_bin" "${pfx[@]}" -f "$old"; then
                old_removed "the user name ${old}, a second name for ${new}"
            else
                old_left "the user ${old}: userdel failed"
            fi
        fi
        if [ -n "$old_gid" ]; then
            if [ "$group_is_second" -eq 0 ]; then
                old_left "the group ${old} does not have the gid of ${new}"
            elif [ -n "$(group_members "$old")" ]; then
                old_left "the group ${old} has members ($(group_members "$old")), who reach ${new}'s files through it: add them to ${new}, take them out of ${old}, and run this again"
            elif ! group_exists "$old"; then
                old_removed "the group name ${old}, a second name for ${new}"
            elif ! groupdel_bin=$(find_sbin_cmd groupdel); then
                old_left "the group ${old}: groupdel is not installed"
            # -f: the gid is the primary group of the new user, which stays.
            elif run_cmd "$groupdel_bin" "${pfx[@]}" -f "$old"; then
                old_removed "the group name ${old}, a second name for ${new}"
            else
                old_left "the group ${old}: groupdel failed"
            fi
        fi
    done

    for rel in "${OLD_UNITS[@]}"; do
        dst="${ROOT}/etc/systemd/system/${rel}.d"
        if path_present "$dst"; then
            old_left "${dst} is a drop-in directory of an old unit name"
        fi
    done
}
# ---- end of the names of before 0.3

# ---- --starter (docs/proposals/0017, section 5)

STARTER_USER=""
STARTER_GROUP=""
STARTER_MEM_MIB=0
STARTER_CPUS=0
STARTER_FREE_BYTES=0
STARTER_MOVED=""
STARTER_WAIT_SECS=30
STARTER_READY_SECS=120

# Prints one line for each reason --starter refuses, and sets the STARTER_ values. Changes
# nothing. Called before anything is, beside run_install's own preflight.
starter_preflight() {
    local user="${SUDO_USER:-}" uid="" f
    if [ -n "$user" ]; then
        uid=$(id -u "$user" 2>/dev/null || true)
    fi
    if [ -z "$user" ] || [ "$user" = "root" ] || [ "$uid" = "0" ]; then
        printf -- '--starter: run it with sudo from your own user (SUDO_USER is unset or root): there is no user to give the socket to\n'
    elif [ -z "$uid" ]; then
        printf -- '--starter: SUDO_USER names no user of this host: %s\n' "$user"
    elif ! [[ "$user" =~ ^[A-Za-z0-9_-]+$ ]]; then
        printf -- '--starter: the user name %s cannot be a client name (letters, digits, _ and - only); write the config by hand (docs/quickstart.md)\n' "$user"
    else
        STARTER_USER="$user"
        # The primary group, which the user is in already. By number: tmpfiles reads a name of
        # digits as a gid, and a name may hold what its lines cannot.
        STARTER_GROUP=$(id -g "$user")
    fi
    for f in /etc/hostside/config.toml /etc/hostside/runner.toml /etc/hostside-gateway/config.toml; do
        if path_present "$f"; then
            printf -- '--starter: %s is there, and --starter never edits a config: run install.sh without --starter\n' "$f"
        fi
    done
    f=/etc/tmpfiles.d/hostside-clients.conf
    if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then
        printf -- '--starter: %s is not a regular file: run install.sh without --starter\n' "$f"
    elif [ -f "$f" ] && grep -qvE '^[[:space:]]*(#|$)' "$f"; then
        printf -- '--starter: %s already has a line of yours: run install.sh without --starter\n' "$f"
    fi
    if ! command -v setpriv >/dev/null 2>&1; then
        printf -- '--starter: missing required command: setpriv\n'
    fi
    for f in /etc/hostside /etc/hostside-gateway /etc/tmpfiles.d /etc/tmpfiles.d/hostside-clients.conf; do
        if [ -e "$f" ] && { [ "$(stat -L -c %u "$f")" != 0 ] || ((8#$(stat -L -c %a "$f") & 8#022)); }; then
            printf -- '--starter: %s must be owned by root and writable by no one else (it is uid %s, mode %s)\n' \
                "$f" "$(stat -L -c %u "$f")" "$(stat -L -c %a "$f")"
        fi
    done

    STARTER_MEM_MIB=$(($(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/meminfo) / 1024))
    STARTER_CPUS=$(nproc)
    starter_size_problems
}

# The sizing's refusals, from the free disk as it is now. Asked by the preflight, and again after
# a release download's image is built, which takes several GiB.
starter_size_problems() {
    # The filesystem the runner's state will be on: of the nearest directory that exists.
    local at=/var/lib/hostside-runner
    while [ ! -d "$at" ]; do
        at=$(dirname "$at")
    done
    STARTER_FREE_BYTES=$(df -B1 --output=avail "$at" | tail -n 1 | tr -d ' ')
    local sized="" rc=0
    sized=$(starter_sizing "$STARTER_MEM_MIB" "$STARTER_CPUS" "$STARTER_FREE_BYTES") || rc=$?
    case "$rc" in
        0) starter_id_problems "$(starter_value slots "$sized")" ;;
        1) printf -- '--starter: too little free disk for guests on the filesystem of %s: %s GiB free, and %s GiB for guests are needed beside the reserve and the images\n' \
            "$at" "$((STARTER_FREE_BYTES / STARTER_GIB))" "$STARTER_DISKS_MIN_GIB" ;;
        *) printf -- '--starter: too little memory: %s MiB, and at least %s MiB are needed\n' \
            "$STARTER_MEM_MIB" "$((STARTER_MEM_BUDGET_MIN * 2))" ;;
    esac
}

# The ids the guests, proxies and fronts of SLOTS slots will run as must be nobody's: whoever
# holds one could signal those processes. Chooses the first of starter.sh's two places that
# is free; STARTER_MOVED says why it is not the first. Where neither is, prints the reasons.
starter_id_problems() {
    local slots="$1" first second
    STARTER_MOVED=""
    starter_use_bases "$STARTER_FIRST_BASES"
    first=$(starter_id_conflicts "$slots")
    [ -n "$first" ] || return 0
    starter_use_bases "$STARTER_SECOND_BASES"
    second=$(starter_id_conflicts "$slots")
    if [ -z "$second" ]; then
        STARTER_MOVED="Sandbox ids start at ${STARTER_VM_UID_BASE}, not ${STARTER_FIRST_BASES%% *}, because ${first%%$'\n'*}."
        return 0
    fi
    # One range can cover both places: its line is said once.
    printf '%s\n' "$first" "$second" | awk '!seen[$0]++ { print "--starter: " $0 }'
    printf -- '--starter: the ids for sandboxes are taken both from %s and from %s: free one of the two, or write the config by hand with uid bases nobody has (docs/quickstart.md)\n' \
        "${STARTER_FIRST_BASES%% *}" "${STARTER_SECOND_BASES%% *}"
    starter_use_bases "$STARTER_FIRST_BASES"
}

# Prints a line for each holder of an id that SLOTS slots would use from the bases now set.
# getent is asked id by id, which a directory service that does not list its users still answers.
starter_id_conflicts() {
    local slots="$1" base n id line file
    for base in "$STARTER_VM_UID_BASE" "$STARTER_PROXY_UID_BASE" "$STARTER_CAP_UID_BASE"; do
        for ((n = 0; n < slots; n++)); do
            id=$((base + n))
            if line=$(getent passwd "$id"); then
                printf 'uid %s, which a sandbox would run as, is the user %s\n' "$id" "${line%%:*}"
            fi
            if line=$(getent group "$id"); then
                printf 'gid %s, which a sandbox would run as, is the group %s\n' "$id" "${line%%:*}"
            fi
        done
    done
    for file in /etc/subuid /etc/subgid; do
        while IFS= read -r line; do
            printf '%s gives ids that sandboxes would run as (%s)\n' "$file" "$line"
        done < <(starter_range_overlaps "$file" "$slots")
    done
}

# What a --starter run has staged, and so what starter_undo may take back.
STARTER_STAGED=""
STARTER_CONFIG_STAGED=""
STARTER_RUNNER_STAGED=""
STARTER_GATEWAY_STAGED=""
STARTER_CLIENTS_NEW=""
STARTER_CLIENTS_OLD=""
STARTER_RUN_DIR=""

# starter_stage MODE GROUP DEST: stdin's text into a sibling of DEST (root's), whose name it
# leaves in STARTER_STAGED.
starter_stage() {
    local mode="$1" group="$2" staged
    STARTER_STAGED="${3:?}.starter.tmp.$$"
    staged=$(mktemp)
    TMP_FILES+=("$staged" "$STARTER_STAGED")
    cat > "$staged"
    rm -f "${STARTER_STAGED:?}"
    install -o 0 -g "$group" -m "$mode" "$staged" "$STARTER_STAGED"
}

# starter_publish_config STAGED DEST: a second name for the staged file, which fails where
# something is at DEST already: a config is never replaced.
starter_publish_config() {
    ln -T "$1" "$2"
    printf 'Wrote %s.\n' "$2"
}

# starter_take_back STAGED DEST: removes DEST where it is the very file this run staged.
starter_take_back() {
    if [ -n "$1" ] && [ "$2" -ef "$1" ] && rm -f "${2:?}"; then
        STARTER_REMOVED+=("$2")
    fi
}

# Takes back what this run published, and nothing else.
starter_undo() {
    STARTER_PHASE=""
    STARTER_REMOVED=()
    local clients=/etc/tmpfiles.d/hostside-clients.conf
    starter_take_back "$STARTER_CONFIG_STAGED" /etc/hostside/config.toml
    starter_take_back "$STARTER_RUNNER_STAGED" /etc/hostside/runner.toml
    starter_take_back "$STARTER_GATEWAY_STAGED" /etc/hostside-gateway/config.toml
    if [ -n "$STARTER_CLIENTS_NEW" ] && [ "$clients" -ef "$STARTER_CLIENTS_NEW" ]; then
        if [ -z "$STARTER_CLIENTS_OLD" ]; then
            starter_take_back "$STARTER_CLIENTS_NEW" "$clients"
        elif mv -fT "$STARTER_CLIENTS_OLD" "$clients"; then
            STARTER_REMOVED+=("the line added to ${clients}")
        fi
    fi
    if [ -n "$STARTER_RUN_DIR" ] && [ -d "$STARTER_RUN_DIR" ] && rmdir "$STARTER_RUN_DIR"; then
        STARTER_REMOVED+=("$STARTER_RUN_DIR")
    fi
    printf 'error: --starter could not put its configs in place, and nothing was started.\n' >&2
    if [ "${#STARTER_REMOVED[@]}" -gt 0 ]; then
        printf 'Removed again, as this run had made it: %s\n' "${STARTER_REMOVED[@]}" >&2
    fi
    printf 'The programs, image and units stay installed. Fix the cause above and run --starter again.\n' >&2
}

# The four files: all staged beside their places first, then published, then applied. A
# failure or a signal before the end takes back what was published (cleanup, starter_undo).
starter_publish() {
    local broker_text="$1" runner_text="$2" gateway_text="$3" clients=/etc/tmpfiles.d/hostside-clients.conf
    local run_dir="/run/hostside/${STARTER_USER}"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] write /etc/hostside/config.toml (root:hostside 0640):\n'
        printf '%s\n' "$broker_text" | sed 's/^/    /'
        printf '[dry-run] write /etc/hostside/runner.toml (root:root 0644):\n'
        printf '%s\n' "$runner_text" | sed 's/^/    /'
        printf '[dry-run] write /etc/hostside-gateway/config.toml (root:hostside-gateway 0640):\n'
        printf '%s\n' "$gateway_text" | sed 's/^/    /'
        # A dry run of a host with no install yet has no template to add the line to.
        printf '[dry-run] write %s (root:root 0644), adding:\n' "$clients"
        starter_client_line "$STARTER_USER" "$STARTER_GROUP" | sed 's/^/    /'
        run_cmd systemd-tmpfiles --create "$clients"
        return 0
    fi

    STARTER_PHASE=publishing
    starter_stage 0640 hostside /etc/hostside/config.toml <<< "$broker_text"
    STARTER_CONFIG_STAGED=$STARTER_STAGED
    starter_stage 0644 root /etc/hostside/runner.toml <<< "$runner_text"
    STARTER_RUNNER_STAGED=$STARTER_STAGED
    starter_stage 0640 hostside-gateway /etc/hostside-gateway/config.toml <<< "$gateway_text"
    STARTER_GATEWAY_STAGED=$STARTER_STAGED
    if [ -f "$clients" ]; then
        STARTER_CLIENTS_OLD="${clients}.old.tmp.$$"
        TMP_FILES+=("$STARTER_CLIENTS_OLD")
        cp -p "$clients" "$STARTER_CLIENTS_OLD"
    fi
    starter_stage 0644 root "$clients" < <(
        if [ -f "$clients" ]; then
            cat "$clients"
            # A last line with no newline would take ours into itself.
            if [ -n "$(tail -c 1 "$clients")" ]; then echo; fi
        fi
        starter_client_line "$STARTER_USER" "$STARTER_GROUP"
    )
    # A second name for the new file, by which starter_undo knows it once it is moved.
    STARTER_CLIENTS_NEW="${clients}.new.tmp.$$"
    TMP_FILES+=("$STARTER_CLIENTS_NEW")
    ln -fT "$STARTER_STAGED" "$STARTER_CLIENTS_NEW"

    starter_publish_config "$STARTER_CONFIG_STAGED" /etc/hostside/config.toml
    starter_publish_config "$STARTER_RUNNER_STAGED" /etc/hostside/runner.toml
    starter_publish_config "$STARTER_GATEWAY_STAGED" /etc/hostside-gateway/config.toml
    mv -fT "$STARTER_STAGED" "$clients"
    printf 'Wrote %s.\n' "$clients"
    if [ ! -e "$run_dir" ]; then
        STARTER_RUN_DIR=$run_dir
    fi
    systemd-tmpfiles --create "$clients"
    STARTER_PHASE=published
}

# The part of an install that --starter adds, after the files and directories are in place.
run_starter() {
    local broker_text runner_text gateway_text staged rc=0
    step 'Writing the config, and checking it.'
    broker_text=$(starter_broker_config "$STARTER_USER")
    runner_text=$(starter_runner_config "$KERNEL_NAME" "$IMAGE_NAME" "$STARTER_MEM_MIB" "$STARTER_CPUS" "$STARTER_FREE_BYTES" gateway)
    gateway_text=$(starter_gateway_config)

    # The three files are checked aside first: an error here leaves no config behind.
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] check the three config files aside with /opt/hostside/hostside-check\n'
    else
        staged=$(mktemp -d)
        TMP_FILES+=("${staged}/config.toml" "${staged}/runner.toml" "${staged}/gateway.toml")
        printf '%s\n' "$broker_text" > "${staged}/config.toml"
        printf '%s\n' "$runner_text" > "${staged}/runner.toml"
        printf '%s\n' "$gateway_text" > "${staged}/gateway.toml"
        printf '== hostside-check: the files to be written\n'
        /opt/hostside/hostside-check --broker "${staged}/config.toml" --runner "${staged}/runner.toml" \
            --gateway "${staged}/gateway.toml" || rc=$?
        rm -f "${staged}/config.toml" "${staged}/runner.toml" "${staged}/gateway.toml"
        rmdir "$staged"
        if [ "$rc" -ne 0 ]; then
            printf 'error: hostside-check found an error, so no config was written and nothing was started.\n' >&2
            return 1
        fi
    fi

    starter_publish "$broker_text" "$runner_text" "$gateway_text"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] /opt/hostside/hostside-check\n'
        printf '[dry-run] setpriv --reuid hostside --regid hostside --init-groups /opt/hostside/hostsided --check-config /etc/hostside/config.toml\n'
        printf '[dry-run] setpriv --reuid hostside-gateway --regid hostside-gateway --init-groups /opt/hostside-gateway/hostside-gateway --check-config /etc/hostside-gateway/config.toml\n'
    else
        printf '== hostside-check: the configs against each other, as root\n'
        # The broker's own check and the gateway's, each as its user, see what root's does
        # not: a file or a directory that user may not read.
        if ! /opt/hostside/hostside-check \
            || ! setpriv --reuid hostside --regid hostside --init-groups /opt/hostside/hostsided --check-config /etc/hostside/config.toml \
            || ! setpriv --reuid hostside-gateway --regid hostside-gateway --init-groups /opt/hostside-gateway/hostside-gateway --check-config /etc/hostside-gateway/config.toml; then
            printf 'error: a check of the installed configs failed, so nothing was started.\n' >&2
            return 1
        fi
    fi
    sync_written
    step 'Starting hostside-gateway, hostside-runner and hostsided.'
    if ! run_cmd systemctl enable --now hostside-gateway hostside-runner hostsided; then
        printf 'error: the units did not start (journalctl -u hostside-gateway -u hostside-runner -u hostsided).\n' >&2
        return 1
    fi

    # The runner's socket and the gateway's two: the broker's can be there before those are
    # ready, or without them.
    local socks=(/run/hostside-gateway/front.sock /run/hostside-gateway/register.sock /run/hostside-runner/api.sock "/run/hostside/${STARTER_USER}/api.sock") sock
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] wait up to %s s for %s\n' "$STARTER_WAIT_SECS" "${socks[*]}"
        printf '[dry-run] wait up to %s s for hostside-runner to answer\n' "$STARTER_READY_SECS"
        printf '\n[dry-run] nothing was done; a real run would end with this summary:\n'
    else
        local waited=0
        for sock in "${socks[@]}"; do
            while [ ! -S "$sock" ]; do
                if [ "$waited" -ge "$STARTER_WAIT_SECS" ]; then
                    printf 'error: %s did not appear in %s s (journalctl -u hostside-gateway -u hostside-runner -u hostsided).\n' "$sock" "$STARTER_WAIT_SECS" >&2
                    return 1
                fi
                sleep 1
                waited=$((waited + 1))
            done
        done
        starter_wait_ready
    fi
    # The links that enable the three units.
    sync_written
    STARTER_PHASE=""
    quiet_end
    starter_summary
}

# The runner binds its socket before it has hashed the guest image, and answers nothing until it
# has: without this the first sandbox is what waits. Asked of the runner itself, as the one user
# it answers ('hostside status' does not ask it of a client with no sandbox). A runner still
# busy at the end is not an error: the install is done.
starter_wait_ready() {
    command -v curl >/dev/null 2>&1 || return 0
    local waiting='Waiting for hostside-runner to answer: it first reads the whole guest image, as at every start.'
    announce "$waiting"
    local until_secs=$((SECONDS + STARTER_READY_SECS)) left
    # Neither a question nor a pause runs past the bound.
    while left=$((until_secs - SECONDS)) && [ "$left" -gt 0 ]; do
        if setpriv --reuid hostside --regid hostside --init-groups \
            curl -s -o /dev/null --max-time "$((left < 5 ? left : 5))" \
            --unix-socket /run/hostside-runner/api.sock http://runner/v1/health; then
            return 0
        fi
        if [ "$SECONDS" -lt "$until_secs" ]; then sleep 1; fi
    done
    printf 'note: hostside-runner has not answered in %s s; the first sandbox will wait for it (journalctl -u hostside-runner).\n' "$STARTER_READY_SECS"
}

STARTER_LEFT="The configs are written and stay: fix the cause, then 'sudo ./scripts/install.sh --check' and 'sudo systemctl enable --now hostside-gateway hostside-runner hostsided', or remove everything with 'sudo ./scripts/install.sh --uninstall --purge'."

starter_summary() {
    local version="" sized
    if [ -n "$RELEASE_VERSION" ]; then
        version=" ${RELEASE_VERSION}"
    elif [ -f "${REPO_ROOT}/Cargo.toml" ]; then
        version=$(sed -n 's/^version = "\(.*\)"$/ \1/p' "${REPO_ROOT}/Cargo.toml" | head -n 1)
    fi
    sized=$(starter_sizing "$STARTER_MEM_MIB" "$STARTER_CPUS" "$STARTER_FREE_BYTES")
    cat <<EOF

Installed hostside${version} and started it for user ${STARTER_USER}.
  sandboxes at once: $(starter_value slots "$sized") of 512 MiB     guest disks: $(starter_value disks_gib "$sized") GiB in all
  network in a sandbox: none, unless you name a host: hostside new --allow api.example.com
  keys: list a service in ~/.config/hostside/capabilities.toml, and its key stays out of
  the sandbox (docs/capabilities-file.md)
  ${STARTER_USER} may open any host and change a running sandbox: do not hand this
  socket to an agent that takes instructions from strangers.
Written (yours; never replaced):
  /etc/hostside/config.toml  /etc/hostside/runner.toml
  /etc/hostside-gateway/config.toml  /etc/tmpfiles.d/hostside-clients.conf
${STARTER_MOVED:+${STARTER_MOVED}
}Try:    box=\$(hostside new) && hostside run "\$box" -- uname -a
Remove: sudo ./scripts/install.sh --uninstall --purge   (deletes these files and every workspace)
EOF
}

# Whether a guest image has Rust: yes or no, by its ext4 label (image/build.sh), the 16 bytes at
# 1144. An image from before the label is a full one.
image_rust() {
    local label
    label=$(dd if="$1" bs=1 skip=1144 count=16 2>/dev/null | tr -d '\0')
    if [ "$label" = without-rust ]; then echo no; else echo yes; fi
}

# The guest image is to be built: there is none, or the one there is not the one asked for.
release_needs_build() {
    local image="${REPO_ROOT}/image/out/${IMAGE_NAME}"
    [ ! -f "$image" ] || { [ -n "$WANT_RUST" ] && [ "$(image_rust "$image")" != "$WANT_RUST" ]; }
}

# What a release download still lacks of the three things an install copies.
release_needs_fetch() {
    local d="${CACHE}/firecracker-${FC_VERSION}/release/release-${FC_VERSION}-${FC_ARCH}"
    [ ! -f "${CACHE}/kernel/${KERNEL_NAME}" ] || [ ! -x "${d}/jailer-${FC_VERSION}-${FC_ARCH}" ] \
        || [ ! -x "${d}/firecracker-${FC_VERSION}-${FC_ARCH}" ]
}

# One line for each reason the fetch or the build could not be done. Changes nothing.
release_problems() {
    local f need rust whole=1
    for f in target/release/image-build image/{build-in-vm.sh,fetch-kernel.sh,Dockerfile} \
        image/guest/{init.sh,recipe.py,pins.sh} image/{guest_net,hostside-agent,git-remote-cap} \
        image/{hostside-bundle,hostside-gateway-relay,hostside-cap-mcp,hostside-pty}; do
        if [ ! -f "${REPO_ROOT}/${f}" ]; then
            printf 'the download is incomplete: %s is not there; unpack it again\n' "${REPO_ROOT}/${f}"
            whole=0
        fi
    done
    if release_needs_fetch || release_needs_build; then
        for need in curl tar; do
            command -v "$need" >/dev/null 2>&1 || printf 'missing required command: %s (to fetch the kernel and Firecracker, and build the guest image)\n' "$need"
        done
    fi
    if release_needs_build && [ "$whole" -eq 1 ]; then
        command -v flock >/dev/null 2>&1 || printf 'missing required command: flock (to build the guest image)\n'
        # Where the host's preflight did not look (run_install).
        if [ ! -c /dev/kvm ] && { [ -n "$ROOT" ] || [ "$SKIP_HOST_PREFLIGHT" -eq 1 ]; }; then
            printf 'no /dev/kvm: the guest image is built in a VM, so an install from a release download needs KVM on the host that runs it\n'
        fi
        rust=$(release_rust)
        WITHOUT=$([ "$rust" = yes ] || echo rust) bash "${REPO_ROOT}/image/build-in-vm.sh" problems "$CACHE" "${REPO_ROOT}/image/out/${IMAGE_NAME}"
        need=$(release_builder_ids) || printf '%s\n' "$need"
    fi
}

# Whether the guest image to be built has Rust: as asked, else as the installed one, so an upgrade
# does not bring Rust back.
release_rust() {
    local installed="${ROOT}/var/lib/hostside-runner/images/${IMAGE_NAME}"
    if [ -n "$WANT_RUST" ] || [ ! -f "$installed" ]; then
        printf '%s\n' "${WANT_RUST:-yes}"
    else
        image_rust "$installed"
    fi
}

# Prints the uids, which are the gids too, of the image build's guest and of its proxy: near the top
# of the room between starter.sh's ranges, in the first of its two places where both are nobody's.
# Where neither is, prints the reasons and fails.
release_builder_ids() {
    local bases vm proxy found all=""
    for bases in "$STARTER_FIRST_BASES" "$STARTER_SECOND_BASES"; do
        read -r vm proxy _ <<< "$bases"
        vm=$((vm + 9999))
        proxy=$((proxy + 9999))
        starter_use_bases "$vm $proxy $proxy"
        found=$(starter_id_conflicts 1; release_ids_of_sandboxes "$vm" "$proxy")
        if [ -z "$found" ]; then
            printf '%s %s\n' "$vm" "$proxy"
            return 0
        fi
        all+="${found}"$'\n'
    done
    printf '%s' "$all" | awk '!seen[$0]++ { print "the VM that builds the guest image: " $0 }'
    printf 'the VM that builds the guest image has no uid to run as: free the ones above, of one place or of the other\n'
    return 1
}

# Prints a line for each of the two ids that a process of the host runs as, or that the installed
# runner may give a sandbox at any time.
release_ids_of_sandboxes() {
    cat /proc/[0-9]*/status 2>/dev/null | awk -v a="$1" -v b="$2" '
        /^[UG]id:/ { for (i = 2; i <= 5; i++) if ($i == a || $i == b) held[$i] = 1 }
        END { for (id in held) print "a process is running with the id " id }'
    [ -r /etc/hostside/runner.toml ] || return 0
    awk -v a="$1" -v b="$2" '
        { sub(/#.*/, ""); at = index($0, "="); key = substr($0, 1, at - 1); value = substr($0, at + 1)
          gsub(/[ \t"]/, "", key); gsub(/[ \t_]/, "", value) }
        key ~ /^(vm|proxy|cap)_uid_base$/ { base[key] = value + 0 }
        key == "slots" { slots = value + 0 }
        END { for (key in base) {
            if (a >= base[key] && a < base[key] + slots) print "uid " a " is in the runner\047s " key " range (/etc/hostside/runner.toml)"
            if (b >= base[key] && b < base[key] + slots) print "uid " b " is in the runner\047s " key " range (/etc/hostside/runner.toml)"
        } }' /etc/hostside/runner.toml
}

# The kernel, Firecracker and what the image starts from, from their publishers, as the user who ran
# sudo (into that user's cache), then the guest image, in a temporary VM. Nothing of the host's install
# is touched here.
release_prepare() {
    local why="" without="" ids="" rc=0
    local -a build=()
    local image="${REPO_ROOT}/image/out/${IMAGE_NAME}" home="${HOME:-/root}" uid="" gid=""
    local -a as=()
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && [ "$(id -u)" -eq 0 ]; then
        uid=$(id -u "$SUDO_USER")
        gid=$(id -g "$SUDO_USER")
        home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
        as=(setpriv --reuid "$uid" --regid "$gid" --init-groups)
    fi
    # Run every time: it checks what the cache holds against the pinned SHA-256s, and fetches
    # only what is missing or does not match.
    announce "The kernel and Firecracker, checked or fetched in ${CACHE}."
    if ! run_cmd "${as[@]}" env HOME="$home" HOSTSIDE_CACHE_DIR="$CACHE" bash "${REPO_ROOT}/image/fetch-kernel.sh"; then
        printf 'error: the fetch failed; nothing of hostside was installed or changed. Run this again.\n' >&2
        return 1
    fi
    if release_needs_build; then
        if ! run_cmd "${as[@]}" env HOME="$home" bash "${REPO_ROOT}/image/build-in-vm.sh" fetch "$CACHE"; then
            printf 'error: the fetch failed; nothing of hostside was installed or changed. Run this again.\n' >&2
            return 1
        fi
        if [ "$(release_rust)" = no ]; then
            without=rust
            [ -n "$WANT_RUST" ] || why=", as the installed one is (--with rust puts it back)"
            announce "Building the guest image without Rust${why}, in a temporary VM (several minutes)."
        else
            announce 'Building the guest image in a temporary VM (several minutes).'
        fi
        if ! ids=$(release_builder_ids); then
            printf '%s\n' "$ids" | sed 's/^/error: /' >&2
            rc=1
        fi
        # shellcheck disable=SC2206  # two numbers
        build=(env WITHOUT="$without" bash "${REPO_ROOT}/image/build-in-vm.sh" build "$CACHE" "$image" $ids)
        if [ "$DRY_RUN" -eq 1 ]; then
            [ "$rc" -ne 0 ] || run_cmd "${build[@]}"
            rc=0
        elif [ "$rc" -eq 0 ]; then
            # In the background: bash runs a trap only between commands and in `wait`, and a signal
            # must end the build (cleanup).
            "${build[@]}" &
            BUILD=$!
            wait "$BUILD" || rc=$?
            BUILD=""
        fi
        if [ "$rc" -ne 0 ]; then
            printf 'error: the image build failed; nothing of hostside was installed or changed. Run this again.\n' >&2
            return 1
        fi
        # The unpacked download stays its user's, to remove without sudo.
        if [ -n "$uid" ] && [ "$DRY_RUN" -eq 0 ]; then
            chown -h "${uid}:${gid}" "${REPO_ROOT}/image/out" "$image"
        fi
    fi
}

# The release's fetch and build, then what they may have changed is asked again.
release_ready() {
    local installed="" sized_problems
    if [ -z "$ROOT" ] && [ -x /opt/hostside/hostsided ]; then
        installed=$(/opt/hostside/hostsided --version 2>/dev/null || true)
        installed=${installed#hostsided }
    fi
    printf 'Installing hostside %s (%s)%s.\n' "$RELEASE_VERSION" "$RELEASE_COMMIT" \
        "${installed:+, replacing ${installed}}"
    quiet_start
    release_prepare || return 1
    if [ "$STARTER" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
        sized_problems=$(mktemp)
        TMP_FILES+=("$sized_problems")
        starter_size_problems > "$sized_problems"
        if [ -s "$sized_problems" ]; then
            sed 's/^/error: /' "$sized_problems" >&2
            printf 'error: with the image built, --starter no longer fits; nothing of hostside was installed or changed.\n' >&2
            return 1
        fi
    fi
    # --starter stays quiet to its summary; a plain install says the rest as it always has.
    [ "$STARTER" -eq 1 ] || quiet_end
}

run_install() {
    local target_release="${REPO_ROOT}/target/release"
    local fc_dir="${CACHE}/firecracker-${FC_VERSION}/release/release-${FC_VERSION}-${FC_ARCH}"
    local kernel_src="${CACHE}/kernel/${KERNEL_NAME}"
    local image_src="${REPO_ROOT}/image/out/${IMAGE_NAME}"
    local deploy_dir="${REPO_ROOT}/deploy"

    local problems=()

    if [ -z "$FC_ARCH" ]; then
        problems+=("unsupported architecture $(uname -m): Firecracker is installed for x86_64 and aarch64 hosts")
    fi

    # Under --dry-run nothing of systemd is run (its tools are printed, systemctl is
    # asked only where it is there), so a host without it can preview an install: the
    # checks of systemd are a real run's alone. cmp is used by a --dry-run too (the
    # units are compared to say which changed).
    if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        problems+=("must run as root (try: sudo $0; or pass --dry-run)")
    fi
    if [ "$DRY_RUN" -eq 0 ]; then
        if ! command -v systemd-sysusers >/dev/null 2>&1; then
            problems+=("systemd-sysusers not found: this host does not appear to have systemd")
        fi
        if ! command -v systemd-tmpfiles >/dev/null 2>&1; then
            problems+=("systemd-tmpfiles not found: this host does not appear to have systemd")
        fi
        if [ -z "$ROOT" ]; then
            if ! command -v systemctl >/dev/null 2>&1; then
                problems+=("systemctl not found: this host does not appear to have systemd")
            elif [ ! -d /run/systemd/system ]; then
                problems+=("/run/systemd/system not found: this host is not booted with systemd (use --root DIR to stage)")
            fi
        fi
    fi
    # The host's KVM and cgroups v2. A --dry-run still previews on a host that fails them:
    # each problem is a warning there. Under --root the host is not the target, so not checked.
    if [ -z "$ROOT" ] && [ "$SKIP_HOST_PREFLIGHT" -eq 0 ]; then
        local hp
        while IFS= read -r hp; do
            if [ -z "$hp" ]; then
                continue
            fi
            if [ "$DRY_RUN" -eq 1 ]; then
                printf '[dry-run] warning: a real run would refuse: %s\n' "$hp" >&2
            else
                problems+=("$hp")
            fi
        done <<<"$(host_preflight_problems)"
    fi
    if ! command -v cmp >/dev/null 2>&1; then
        problems+=("missing required command: cmp")
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
        problems+=("missing required command: sha256sum")
    fi

    local bin
    for bin in hostsided hostside-runner hostside-proxy hostside-gateway-front hostside-gateway hostside-check hostside; do
        if [ ! -f "${target_release}/${bin}" ]; then
            if [ -n "$RELEASE_VERSION" ]; then
                problems+=("the download is incomplete: ${target_release}/${bin} is not there; unpack it again")
            else
                problems+=("missing ${target_release}/${bin} (build with: cargo build --release --locked)")
            fi
        elif [ ! -x "${target_release}/${bin}" ]; then
            problems+=("not executable: ${target_release}/${bin} (rebuild with: cargo build --release --locked)")
        fi
    done

    local fc_bin
    # From a release download these three are made after the checks (release_prepare).
    if [ -z "$RELEASE_VERSION" ]; then
    for fc_bin in "jailer-${FC_VERSION}-${FC_ARCH}" "firecracker-${FC_VERSION}-${FC_ARCH}"; do
        if [ ! -f "${fc_dir}/${fc_bin}" ]; then
            problems+=("missing ${fc_dir}/${fc_bin} (fetch with: image/fetch-kernel.sh; or pass --cache DIR)")
        elif [ ! -x "${fc_dir}/${fc_bin}" ]; then
            problems+=("not executable: ${fc_dir}/${fc_bin} (fetch with: image/fetch-kernel.sh)")
        fi
    done

    if [ ! -f "$kernel_src" ]; then
        problems+=("missing ${kernel_src} (fetch with: image/fetch-kernel.sh; or pass --cache DIR)")
    fi
    if [ ! -f "$image_src" ]; then
        problems+=("missing ${image_src} (build with: image/build.sh)")
    elif [ "$WANT_RUST" = no ] && [ "$(image_rust "$image_src")" = yes ]; then
        problems+=("${image_src} has Rust, and --without rust was asked (build with: image/build.sh --without rust)")
    elif [ "$WANT_RUST" = yes ] && [ "$(image_rust "$image_src")" = no ]; then
        problems+=("${image_src} is without Rust, and --with rust was asked (build with: image/build.sh)")
    fi
    else
        local rp
        while IFS= read -r rp; do
            if [ -n "$rp" ]; then
                if [ "$DRY_RUN" -eq 1 ]; then
                    printf '[dry-run] warning: a real run would refuse: %s\n' "$rp" >&2
                else
                    problems+=("$rp")
                fi
            fi
        done <<<"$(release_problems)"
    fi

    local deploy_file
    for deploy_file in \
        hostside.sysusers.conf \
        hostsided.service \
        hostside-runner.service \
        hostside-gateway.service \
        hostside.tmpfiles.conf \
        hostside-gateway.tmpfiles.conf; do
        if [ ! -f "${deploy_dir}/${deploy_file}" ]; then
            problems+=("missing ${deploy_dir}/${deploy_file} (expected in repository checkout)")
        fi
    done

    if [ "$STARTER" -eq 1 ]; then
        # Through a file: a command substitution's subshell would lose what the preflight sets.
        local sp found_file
        found_file=$(mktemp)
        TMP_FILES+=("$found_file")
        starter_preflight > "$found_file"
        while IFS= read -r sp; do
            problems+=("$sp")
        done < "$found_file"
    fi

    if [ "${#problems[@]}" -gt 0 ]; then
        local p
        for p in "${problems[@]}"; do
            printf 'error: %s\n' "$p" >&2
        done
        return 1
    fi

    # Before anything is changed, or fetched.
    old_names_check || exit 2
    if [ -n "$RELEASE_VERSION" ]; then
        release_ready || return 1
    fi
    # After the fetch and the build: a run that stops there has made nothing.
    if [ -n "$ROOT" ] && [ ! -d "$ROOT" ]; then
        run_cmd install -d -o 0 -g 0 -m 0755 "$ROOT"
    fi

    # What was there before this run writes anything: it decides between a first
    # install's summary and an upgrade's, and fills the latter. Any of the project's
    # files, or a config file, makes the run one over something found; the first found
    # is named. The config directories and the operator tmpfiles files alone do not
    # count (an install over them is a first install's), but are kept items when there.
    local existing="" p unit
    local n_binaries=0 n_kernel=0 n_image=0 n_units=0 n_sysusers=0 n_tmpfiles=0 n_configs=0
    local broker_dir_there=0 cap_dir_there=0 clients_there=0 callers_there=0
    local runner_state_there=0 broker_state_there=0 cap_state_there=0
    local foreign_links=""  # the names in /usr/local/bin that are not this script's, space-separated
    local name
    for p in \
        /etc/systemd/system/hostsided.service \
        /etc/systemd/system/hostside-runner.service \
        /etc/systemd/system/hostside-gateway.service \
        /opt/hostside/hostsided \
        /opt/hostside/hostside-check \
        /opt/hostside-runner/hostside-runner \
        /opt/hostside-runner/hostside-proxy \
        /opt/hostside-runner/hostside-gateway-front \
        /opt/hostside-runner/jailer \
        /opt/hostside-runner/firecracker \
        /opt/hostside-gateway/hostside-gateway \
        /usr/local/bin/hostside \
        /usr/local/bin/hostside-check \
        /etc/sysusers.d/hostside.conf \
        /etc/tmpfiles.d/hostside.conf \
        /etc/tmpfiles.d/hostside-gateway.conf \
        "/var/lib/hostside-runner/images/${KERNEL_NAME}" \
        "/var/lib/hostside-runner/images/${IMAGE_NAME}" \
        /etc/hostside/config.toml \
        /etc/hostside/runner.toml \
        /etc/hostside-gateway/config.toml; do
        if path_present "${ROOT}${p}"; then
            if [ -z "$existing" ]; then
                existing="${ROOT}${p}"
            fi
            case "$p" in
                /opt/*) n_binaries=$((n_binaries + 1)) ;;
                /usr/local/bin/*)
                    name="${p##*/}"
                    if path_link_is_ours "$name"; then
                        n_binaries=$((n_binaries + 1))  # ours
                    elif [ -f "${ROOT}${p}" ] && [ ! -L "${ROOT}${p}" ] \
                        && cmp -s "${target_release}/${name}" "${ROOT}${p}" 2>/dev/null; then
                        n_binaries=$((n_binaries + 1))  # byte-identical
                    else
                        foreign_links+="${foreign_links:+ }${name}"  # foreign or not a regular file — leave
                    fi
                    ;;
                "/var/lib/hostside-runner/images/${KERNEL_NAME}") n_kernel=1 ;;
                "/var/lib/hostside-runner/images/${IMAGE_NAME}") n_image=1 ;;
                /etc/systemd/*) n_units=$((n_units + 1)) ;;
                /etc/sysusers.d/*) n_sysusers=1 ;;
                /etc/tmpfiles.d/*) n_tmpfiles=$((n_tmpfiles + 1)) ;;
                *.toml) n_configs=$((n_configs + 1)) ;;
            esac
        fi
    done
    if path_present "${ROOT}/etc/hostside"; then
        broker_dir_there=1
    fi
    if path_present "${ROOT}/etc/hostside-gateway"; then
        cap_dir_there=1
    fi
    if path_present "${ROOT}/etc/tmpfiles.d/hostside-clients.conf"; then
        clients_there=1
    fi
    if path_present "${ROOT}/etc/tmpfiles.d/hostside-gateway-callers.conf"; then
        callers_there=1
    fi
    if path_present "${ROOT}/var/lib/hostside-runner"; then
        runner_state_there=1
    fi
    if path_present "${ROOT}/var/lib/hostside"; then
        broker_state_there=1
    fi
    if path_present "${ROOT}/var/lib/hostside-gateway"; then
        cap_state_there=1
    fi

    # For the summary of a run that found something: what it keeps, each item there
    # now, and what it makes that is not the project's own (each absent now).
    local kept_items="" created_items=""
    local -a config_dirs=() other_state_dirs=()
    if [ "$broker_dir_there" -eq 1 ]; then
        config_dirs+=("${ROOT}/etc/hostside")
    fi
    if [ "$cap_dir_there" -eq 1 ]; then
        config_dirs+=("${ROOT}/etc/hostside-gateway")
    fi
    if [ "${#config_dirs[@]}" -gt 0 ]; then
        kept_items+="everything under $(join_and "${config_dirs[@]}") (configs, fragments, keys)"$'\n'
    fi
    if [ "$clients_there" -eq 1 ]; then
        kept_items+="${ROOT}/etc/tmpfiles.d/hostside-clients.conf (yours, never replaced)"$'\n'
    else
        created_items+="${ROOT}/etc/tmpfiles.d/hostside-clients.conf (a commented template, never to be replaced)"$'\n'
    fi
    if [ "$callers_there" -eq 1 ]; then
        kept_items+="${ROOT}/etc/tmpfiles.d/hostside-gateway-callers.conf (yours, never replaced)"$'\n'
    else
        created_items+="${ROOT}/etc/tmpfiles.d/hostside-gateway-callers.conf (a commented template, never to be replaced)"$'\n'
    fi
    if [ "$broker_dir_there" -eq 0 ]; then
        created_items+="${ROOT}/etc/hostside (a directory, empty: no config file is written)"$'\n'
    fi
    if [ "$cap_dir_there" -eq 0 ]; then
        created_items+="${ROOT}/etc/hostside-gateway (a directory; its conf.d/ and keys/ are empty: no config file is written)"$'\n'
    fi
    if [ "$runner_state_there" -eq 1 ]; then
        kept_items+="everything under ${ROOT}/var/lib/hostside-runner but the kernel file and the guest image"$'\n'
    fi
    if [ "$broker_state_there" -eq 1 ]; then
        other_state_dirs+=("${ROOT}/var/lib/hostside")
    fi
    if [ "$cap_state_there" -eq 1 ]; then
        other_state_dirs+=("${ROOT}/var/lib/hostside-gateway")
    fi
    if [ "${#other_state_dirs[@]}" -gt 0 ]; then
        kept_items+="everything under $(join_and "${other_state_dirs[@]}")"$'\n'
    fi
    for name in $foreign_links; do
        kept_items+="${ROOT}/usr/local/bin/${name} (not this script's install)"$'\n'
    done
    local units_changed=0

    # 1. Users (sysusers.d; project-owned snippet replaced on every run).
    if [ "$STARTER" -eq 1 ]; then
        quiet_start
        step 'Installing the programs, the guest image and the units.'
    fi

    ensure_dir 0755 root root /etc/sysusers.d
    install_upgrade 0644 "${deploy_dir}/hostside.sysusers.conf" /etc/sysusers.d/hostside.conf
    if [ -n "$ROOT" ]; then
        run_cmd systemd-sysusers --root "$ROOT" "${ROOT}/etc/sysusers.d/hostside.conf"
    else
        run_cmd systemd-sysusers /etc/sysusers.d/hostside.conf
    fi

    # 2. Binaries (always upgraded in place).
    ensure_dir 0755 root root /opt/hostside
    ensure_dir 0755 root root /opt/hostside-runner
    ensure_dir 0755 root root /opt/hostside-gateway
    ensure_dir 0755 root root /usr/local/bin
    install_upgrade 0755 "${target_release}/hostsided" /opt/hostside/hostsided
    install_upgrade 0755 "${target_release}/hostside-check" /opt/hostside/hostside-check
    install_upgrade 0755 "${target_release}/hostside-runner" /opt/hostside-runner/hostside-runner
    install_upgrade 0755 "${target_release}/hostside-proxy" /opt/hostside-runner/hostside-proxy
    install_upgrade 0755 "${target_release}/hostside-gateway-front" /opt/hostside-runner/hostside-gateway-front
    install_upgrade 0755 "${fc_dir}/jailer-${FC_VERSION}-${FC_ARCH}" /opt/hostside-runner/jailer
    install_upgrade 0755 "${fc_dir}/firecracker-${FC_VERSION}-${FC_ARCH}" /opt/hostside-runner/firecracker
    install_upgrade 0755 "${target_release}/hostside-gateway" /opt/hostside-gateway/hostside-gateway
    for name in "${PATH_LINKS[@]}"; do
        case " ${foreign_links} " in
            *" ${name} "*)
                if [ "$DRY_RUN" -eq 0 ]; then
                    printf '%s was left because this script did not install it (remove it and re-run, or copy target/release/%s there by hand).\n' "${ROOT}/usr/local/bin/${name}" "$name"
                else
                    printf '[dry-run] %s would be left because this script did not install it\n' "${ROOT}/usr/local/bin/${name}"
                fi
                ;;
            *)
                install_upgrade 0755 "${target_release}/${name}" "/usr/local/bin/${name}"
                ensure_dir 0755 root root /usr/local/lib/hostside
                if [ "$DRY_RUN" -eq 1 ]; then
                    printf '[dry-run] write sha256sum of %s to %s\n' \
                        "${target_release}/${name}" "${ROOT}/usr/local/lib/hostside/${name}.sha256"
                else
                    local hash_tmp
                    hash_tmp=$(mktemp)
                    TMP_FILES+=("$hash_tmp")
                    sha256sum "${target_release}/${name}" | cut -d' ' -f1 > "$hash_tmp"
                    install_upgrade 0644 "$hash_tmp" "/usr/local/lib/hostside/${name}.sha256"
                fi
                ;;
        esac
    done

    # 3. Kernel and guest image (under runner's state_dir so hard links share one filesystem).
    # Unlike other existing directories, the runner's state directory holds private guest disks,
    # so it is always set to root:root 0700 even when it already exists.
    if [ -d "${ROOT}/var/lib/hostside-runner" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] set runner state directory %s to root:root 0700\n' "${ROOT}/var/lib/hostside-runner"
        else
            chown root:root "${ROOT}/var/lib/hostside-runner"
            chmod 0700 "${ROOT}/var/lib/hostside-runner"
            printf 'Set runner state directory %s to root:root 0700.\n' "${ROOT}/var/lib/hostside-runner"
        fi
    else
        ensure_dir 0700 root root /var/lib/hostside-runner
    fi
    ensure_dir 0755 root root /var/lib/hostside-runner/images
    install_upgrade_sparse 0444 "$kernel_src" "/var/lib/hostside-runner/images/${KERNEL_NAME}"
    # Kept sandboxes boot the new image at their next start, so a change of what it holds is said.
    local image_dst="${ROOT}/var/lib/hostside-runner/images/${IMAGE_NAME}"
    if [ -f "$image_dst" ] && [ -f "$image_src" ] && [ "$(image_rust "$image_dst")" != "$(image_rust "$image_src")" ]; then
        if [ "$(image_rust "$image_src")" = no ]; then
            printf 'note: the new guest image is without Rust, and the installed one has it: kept sandboxes lose it at their next start.\n'
        else
            printf 'note: the new guest image has Rust, and the installed one is without it.\n'
        fi
    fi
    install_upgrade_sparse 0444 "$image_src" "/var/lib/hostside-runner/images/${IMAGE_NAME}"

    # 4. Systemd units and tmpfiles snippets (project-owned files replaced on every run;
    #    operator client/caller tmpfiles templates created once if absent).
    ensure_dir 0755 root root /etc/systemd/system
    for unit in hostsided.service hostside-runner.service hostside-gateway.service; do
        # A unit that is a regular file equal to deploy/'s is replaced by its own content.
        if [ ! -f "${ROOT}/etc/systemd/system/${unit}" ] \
            || [ -L "${ROOT}/etc/systemd/system/${unit}" ] \
            || ! cmp -s "${deploy_dir}/${unit}" "${ROOT}/etc/systemd/system/${unit}"; then
            units_changed=$((units_changed + 1))
        fi
        install_upgrade 0644 "${deploy_dir}/${unit}" "/etc/systemd/system/${unit}"
    done

    ensure_dir 0755 root root /etc/tmpfiles.d
    install_upgrade 0644 "${deploy_dir}/hostside.tmpfiles.conf" /etc/tmpfiles.d/hostside.conf
    install_upgrade 0644 "${deploy_dir}/hostside-gateway.tmpfiles.conf" /etc/tmpfiles.d/hostside-gateway.conf
    install_clients_tmpfiles
    install_cap_callers_tmpfiles
    # After the new files are in, and before anything is started.
    old_names_remove

    if [ -n "$ROOT" ]; then
        run_cmd systemd-tmpfiles --root "$ROOT" --create \
            "${ROOT}/etc/tmpfiles.d/hostside.conf" \
            "${ROOT}/etc/tmpfiles.d/hostside-gateway.conf"
    else
        run_cmd systemd-tmpfiles --create \
            /etc/tmpfiles.d/hostside.conf \
            /etc/tmpfiles.d/hostside-gateway.conf
        run_cmd systemctl daemon-reload
    fi

    # 5. Config directories (never writes config files or alters existing directories).
    ensure_dir 0750 root hostside /etc/hostside
    ensure_dir 0750 root hostside-gateway /etc/hostside-gateway
    ensure_dir 0750 root hostside-gateway /etc/hostside-gateway/conf.d
    ensure_dir 0700 hostside-gateway hostside-gateway /etc/hostside-gateway/keys

    # The last of an install's own writes; --starter's are synced where it makes them.
    sync_written

    if [ "$STARTER" -eq 1 ]; then
        run_starter
        return
    fi

    # 6. The three configs against each other (HS-8), on the live / when the broker's is there.
    run_hostside_check

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '\n[dry-run] nothing was done; a real run would end with this summary:\n'
    fi
    if [ -n "$existing" ]; then
        # Which units are enabled, for the advice: known on a live / (systemctl) and
        # under --root DIR (the wants link); unknown only without systemctl on a live
        # /, where a --dry-run alone runs (the preflight refuses a real run there).
        local enabled_units="" other_units="" units_state_known=1 u state
        for u in hostside-gateway hostside-runner hostsided; do
            if state=$(unit_enabled_state "${u}.service"); then
                case "$state" in
                    enabled) enabled_units+="${enabled_units:+ }${u}" ;;
                    *) other_units+="${other_units:+ }${u}" ;;
                esac
            else
                units_state_known=0
            fi
        done
        upgrade_summary "$existing" "$n_binaries" "$n_kernel" "$n_image" "$n_units" "$n_sysusers" "$n_tmpfiles" \
            "$units_changed" "$n_configs" "$foreign_links" "$kept_items" "$created_items" \
            "$units_state_known" "$enabled_units" "$other_units"
        return 0
    fi

    cat <<EOF

Installed hostside binaries, images, users, units, tmpfiles and config directories.
No config files were written and no services were enabled or started.
Units, sysusers and project tmpfiles snippets are replaced on every install;
customize a unit via a drop-in (\`sudo systemctl edit <unit>\`).

EOF
    staged_note
    printf 'Next steps:\n'
    config_step 1
    cat <<EOF
  2. Validate the configs:
       sudo scripts/install.sh --check

  3. Enable and start the units you use:
       sudo systemctl enable --now hostside-runner hostsided
     or, with the capability gateway:
       sudo systemctl enable --now hostside-gateway hostside-runner hostsided
EOF
}

run_uninstall() {
    local problems=()
    local userdel_bin=""
    local groupdel_bin=""

    if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        problems+=("must run as root for --uninstall (try: sudo $0 --uninstall; or pass --dry-run)")
    fi
    # Under --dry-run systemctl is asked only where it is there, and its calls are
    # printed: the checks of systemd are a real run's alone, as for an install.
    if [ "$DRY_RUN" -eq 0 ] && [ -z "$ROOT" ]; then
        if ! command -v systemctl >/dev/null 2>&1; then
            problems+=("systemctl not found: this host does not appear to have systemd (use --root DIR to uninstall from a staged root)")
        elif [ ! -d /run/systemd/system ]; then
            problems+=("/run/systemd/system not found: this host is not booted with systemd (use --root DIR to uninstall from a staged root)")
        fi
    fi
    if [ "$PURGE" -eq 1 ]; then
        if ! userdel_bin=$(find_sbin_cmd userdel); then
            problems+=("missing required command for --purge: userdel")
        fi
        if ! groupdel_bin=$(find_sbin_cmd groupdel); then
            problems+=("missing required command for --purge: groupdel")
        fi
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
        problems+=("missing required command: sha256sum")
    fi

    if [ "${#problems[@]}" -gt 0 ]; then
        local p
        for p in "${problems[@]}"; do
            printf 'error: %s\n' "$p" >&2
        done
        return 1
    fi

    # Stop/disable order: broker, cap, then runner (stopping hostside-runner ends
    # every guest: the runner halts them first, and the unit leaves no process of its cgroup).
    local units=(
        hostsided.service
        hostside-gateway.service
        hostside-runner.service
    )
    local managed_files=(
        /opt/hostside/hostsided
        /opt/hostside/hostside-check
        /opt/hostside-runner/hostside-runner
        /opt/hostside-runner/hostside-proxy
        /opt/hostside-runner/hostside-gateway-front
        /opt/hostside-runner/jailer
        /opt/hostside-runner/firecracker
        /opt/hostside-gateway/hostside-gateway
        /usr/local/bin/hostside
        /usr/local/bin/hostside-check
        /usr/local/lib/hostside/hostside.sha256
        /usr/local/lib/hostside/hostside-check.sha256
        /etc/systemd/system/hostsided.service
        /etc/systemd/system/hostside-runner.service
        /etc/systemd/system/hostside-gateway.service
        /etc/tmpfiles.d/hostside.conf
        /etc/tmpfiles.d/hostside-gateway.conf
        /etc/sysusers.d/hostside.conf
    )
    local managed_opt_dirs=(
        /opt/hostside
        /opt/hostside-runner
        /opt/hostside-gateway
    )
    # The managed files in each of them, space-separated, in the same order: the
    # directory goes once nothing else is in it.
    local managed_opt_names=(
        "hostsided hostside-check"
        "hostside-runner hostside-proxy hostside-gateway-front jailer firecracker"
        "hostside-gateway"
    )
    local kept_paths=(
        /etc/hostside
        /etc/hostside-gateway
        /etc/tmpfiles.d/hostside-clients.conf
        /etc/tmpfiles.d/hostside-gateway-callers.conf
        /var/lib/hostside-runner
        /var/lib/hostside
        /var/lib/hostside-gateway
    )
    # The two /run directories the tmpfiles snippets make. /run/hostside-runner is not among
    # them: it is the runner unit's RuntimeDirectory=, which systemd removes when the
    # unit stops, so this script neither keeps nor deletes it (one line says so below).
    local runtime_dirs=(
        /run/hostside
        /run/hostside-gateway
    )
    local program_users=(
        hostside
        hostside-gateway
    )

    # Deliberate, not compat: the old names, when any of them is there, so that a host that never
    # moved, or one with what the move left, can be cleaned up.
    local compat_there=0 cpath pair
    for cpath in /etc/systemd/system/sandbox-broker.service /etc/systemd/system/sb-runner.service /etc/systemd/system/sb-cap.service \
        /etc/tmpfiles.d/hostside-compat.conf /etc/sandbox-broker /etc/sb-cap /var/lib/sandbox-broker /var/lib/sb-runner /var/lib/sb-cap \
        /opt/sandbox-broker /opt/sb-runner /opt/sb-cap /run/sandbox-broker /run/sb-cap /run/sb-runner; do
        if [ -e "${ROOT}${cpath}" ] || [ -L "${ROOT}${cpath}" ]; then
            compat_there=1
        fi
    done
    if user_exists sandbox-broker || user_exists sb-cap; then
        compat_there=1
    fi
    if [ "$compat_there" -eq 1 ]; then
        units+=(sandbox-broker.service sb-cap.service sb-runner.service)
        # The inner links first, the files of an old install, then the links that stand for its directories.
        managed_files+=(/opt/hostside/sandbox-broker /opt/hostside-runner/sb-runner /opt/hostside-runner/sb-proxy
            /opt/hostside-runner/sb-cap-front /opt/hostside-gateway/sb-cap)
        managed_opt_names[0]="hostsided hostside-check sandbox-broker"
        managed_opt_names[1]="hostside-runner hostside-proxy hostside-gateway-front jailer firecracker sb-runner sb-proxy sb-cap-front"
        managed_opt_names[2]="hostside-gateway sb-cap"
        managed_files+=("${OLD_FILES[@]}" /etc/tmpfiles.d/hostside-compat.conf)
        for cpath in /opt/sandbox-broker /opt/sb-runner /opt/sb-cap; do
            if [ -L "${ROOT}${cpath}" ]; then
                managed_files+=("$cpath")
            else
                case "$cpath" in
                    /opt/sandbox-broker) managed_opt_dirs+=("$cpath"); managed_opt_names+=("sandbox-broker") ;;
                    /opt/sb-runner) managed_opt_dirs+=("$cpath"); managed_opt_names+=("sb-runner sb-proxy sb-cap-front jailer firecracker") ;;
                    *) managed_opt_dirs+=("$cpath"); managed_opt_names+=("sb-cap") ;;
                esac
            fi
        done
        if [ -L "${ROOT}/run/sb-runner" ]; then
            managed_files+=(/run/sb-runner)
        fi
        kept_paths+=(/etc/sandbox-broker /etc/sb-cap /var/lib/sandbox-broker /var/lib/sb-runner /var/lib/sb-cap
            /etc/tmpfiles.d/sandbox-broker-clients.conf /etc/tmpfiles.d/sb-cap-callers.conf)
        runtime_dirs+=(/run/sandbox-broker /run/sb-cap)
        # The second names first: they share the uid and gid of the new ones.
        program_users=(sandbox-broker sb-cap hostside hostside-gateway)
    fi

    local rel dst u unit load_state item link_target i name
    local runner_unit_there=0

    # For --purge, print the full list of what will be deleted and confirm
    # BEFORE stopping services or deleting anything.
    if [ "$PURGE" -eq 1 ]; then
        local purge_plan=()
        for rel in "${managed_files[@]}"; do
            dst="${ROOT}${rel}"
            if path_link_is_foreign "$rel" "$dst"; then
                :  # foreign or not ours — leave out of the plan
            elif [ -L "$dst" ]; then
                link_target=$(readlink "$dst" || true)
                purge_plan+=("${dst} -> ${link_target} (link only, target kept)")
            elif [ -e "$dst" ]; then
                purge_plan+=("$dst")
            fi
        done
        # The /opt directories and /etc/sysusers.d, each "(if empty)", and only when
        # nothing but what this run deletes is in it: with anything else there (an
        # operator's file, another package's snippet) the directory stays, so it is not
        # in the plan but under Kept (not empty) once the run is done. /etc/sysusers.d is
        # here because the install makes it on a host that has none (a fresh Ubuntu
        # cloud image).
        for i in "${!managed_opt_dirs[@]}"; do
            dst="${ROOT}${managed_opt_dirs[$i]}"
            if [ -d "$dst" ] && [ ! -L "$dst" ] \
                && ! dir_has_unmanaged "$dst" "${managed_opt_names[$i]}"; then
                purge_plan+=("${dst} (if empty)")
            fi
        done
        dst="${ROOT}/etc/sysusers.d"
        if [ -d "$dst" ] && [ ! -L "$dst" ] && ! dir_has_unmanaged "$dst" hostside.conf; then
            purge_plan+=("${dst} (if empty)")
        fi
        dst="${ROOT}/usr/local/lib/hostside"
        if [ -d "$dst" ] && [ ! -L "$dst" ] && ! dir_has_unmanaged "$dst" "hostside.sha256 hostside-check.sha256"; then
            purge_plan+=("${dst} (if empty)")
        fi
        for rel in "${kept_paths[@]}" "${runtime_dirs[@]}"; do
            dst="${ROOT}${rel}"
            if [ -L "$dst" ]; then
                link_target=$(readlink "$dst" || true)
                purge_plan+=("${dst} -> ${link_target} (link only, target kept)")
            elif [ -e "$dst" ]; then
                purge_plan+=("$dst")
            fi
        done
        for u in "${program_users[@]}"; do
            if user_exists "$u"; then
                purge_plan+=("user: ${u}")
            fi
            if group_exists "$u"; then
                purge_plan+=("group: ${u}")
            fi
        done

        if [ "${#purge_plan[@]}" -gt 0 ]; then
            printf 'The following will be permanently deleted:\n'
            for item in "${purge_plan[@]}"; do
                printf '  %s\n' "$item"
            done
            if [ "$DRY_RUN" -eq 0 ] && [ "$ASSUME_YES" -eq 0 ]; then
                local answer=""
                if { : <> /dev/tty; } 2>/dev/null; then
                    printf "Type 'yes' to permanently delete everything listed above: " >/dev/tty
                    if ! IFS= read -r answer </dev/tty; then
                        answer=""
                        # Ctrl-D: nothing echoed the end of an answer that did not come,
                        # so the prompt's line is ended here.
                        { printf '\n' >/dev/tty; } 2>/dev/null || true
                    fi
                else
                    printf "Type 'yes' to permanently delete everything listed above: " >&2
                    if ! IFS= read -r answer; then
                        answer=""
                    fi
                    # Nothing echoed the answer's end, so the prompt's line is ended here.
                    printf '\n' >&2
                fi
                if [ "$answer" != "yes" ]; then
                    printf 'Aborted; nothing was deleted.\n'
                    return 1
                fi
            fi
        fi
    fi

    local not_found=()
    local kept_nonempty_dirs=()
    local unlinked_symlinks=()
    local failures=()
    # What a --migrate of 0.3 that stopped part way left is not for a host without the install.
    if [ "$DRY_RUN" -eq 0 ]; then
        rm -f "${ROOT}${OLD_STATE}" "${ROOT}${OLD_STATE}.tmp"
    fi

    # 1. Stop and disable units (skipped when --root DIR is set).
    if [ -z "$ROOT" ]; then
        for unit in "${units[@]}"; do
            load_state=$(systemctl show -p LoadState --value "$unit" 2>/dev/null || true)
            if [ -e "/etc/systemd/system/${unit}" ] || [ -L "/etc/systemd/system/${unit}" ] || { [ -n "$load_state" ] && [ "$load_state" != "not-found" ]; }; then
                if [ "$unit" = "hostside-runner.service" ]; then
                    runner_unit_there=1
                fi
                run_cmd systemctl stop "$unit"
                if [ -e "/etc/systemd/system/${unit}" ] || [ -L "/etc/systemd/system/${unit}" ] || systemctl is-enabled "$unit" >/dev/null 2>&1; then
                    run_cmd systemctl disable "$unit"
                fi
            else
                not_found+=("unit: ${unit}")
            fi
        done
    else
        if path_present "${ROOT}/etc/systemd/system/hostside-runner.service"; then
            runner_unit_there=1
        fi
    fi

    local foreign_kept=""  # the names in /usr/local/bin that were left alone, space-separated

    # 2. Remove managed binaries, units, tmpfiles and sysusers snippets.
    for rel in "${managed_files[@]}"; do
        dst="${ROOT}${rel}"
        # For hostside at /usr/local/bin, verify it is the one we installed
        # (not a foreign binary placed there by the operator or another package).
        if path_link_is_foreign "$rel" "$dst"; then
            # Foreign binary or no install record — leave it alone
            foreign_kept+="${foreign_kept:+ }${rel##*/}"
            if [ "$VERBOSE" -eq 1 ]; then
                printf '  %s (foreign binary, left alone)\n' "$dst"
            fi
            continue
        fi
        if [ -L "$dst" ]; then
            link_target=$(readlink "$dst" || true)
            if ! run_cmd rm -f "$dst"; then
                failures+=("$dst")
            elif [ "$PURGE" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
                unlinked_symlinks+=("${dst} -> ${link_target} (link only, target kept)")
            fi
        elif [ -e "$dst" ]; then
            if ! run_cmd rm -f "$dst"; then
                failures+=("$dst")
            fi
        else
            not_found+=("$dst")
        fi
    done

    # 3. Remove installed /opt directories once empty. What will be left in them once
    #    the managed files are gone decides, so a --dry-run, which removes nothing,
    #    comes to the same list as the real run: something else there, and it stays.
    for i in "${!managed_opt_dirs[@]}"; do
        rel="${managed_opt_dirs[$i]}"
        dst="${ROOT}${rel}"
        if [ -d "$dst" ] && [ ! -L "$dst" ]; then
            if [ "$DRY_RUN" -eq 1 ]; then
                printf '[dry-run] rmdir %s (if empty)\n' "$dst"
            fi
            if dir_has_unmanaged "$dst" "${managed_opt_names[$i]}"; then
                kept_nonempty_dirs+=("$dst")
            elif [ "$DRY_RUN" -eq 0 ] && ! rmdir "$dst" 2>/dev/null; then
                kept_nonempty_dirs+=("$dst")
            fi
        elif [ -e "$dst" ] || [ -L "$dst" ]; then
            kept_nonempty_dirs+=("$dst")
        else
            not_found+=("$dst")
        fi
    done
    # Remove /usr/local/lib/hostside directory once its tracking file is gone.
    dst="${ROOT}/usr/local/lib/hostside"
    if [ -d "$dst" ] && [ ! -L "$dst" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] rmdir %s (if empty)\n' "$dst"
        fi
        if dir_has_unmanaged "$dst" "hostside.sha256 hostside-check.sha256"; then
            kept_nonempty_dirs+=("$dst")
        elif [ "$DRY_RUN" -eq 0 ] && ! rmdir "$dst" 2>/dev/null; then
            kept_nonempty_dirs+=("$dst")
        fi
    elif [ -e "$dst" ] || [ -L "$dst" ]; then
        kept_nonempty_dirs+=("$dst")
    else
        not_found+=("$dst")
    fi

    # 4. Reload systemd so removed units are forgotten.
    if [ -z "$ROOT" ]; then
        if ! run_cmd systemctl daemon-reload; then
            failures+=("systemctl daemon-reload")
        fi
    fi

    # 5. If --purge: delete configs, keys, client/caller tmpfiles, state dirs,
    #    /run dirs, and the two program users and their groups. Continue past
    #    any failed deletion so a re-run can finish.
    if [ "$PURGE" -eq 1 ]; then
        for rel in "${kept_paths[@]}" "${runtime_dirs[@]}"; do
            dst="${ROOT}${rel}"
            if [ -L "$dst" ]; then
                link_target=$(readlink "$dst" || true)
                if ! run_cmd rm -f "$dst"; then
                    failures+=("$dst")
                elif [ "$DRY_RUN" -eq 0 ]; then
                    unlinked_symlinks+=("${dst} -> ${link_target} (link only, target kept)")
                fi
            elif [ -e "$dst" ]; then
                if ! run_cmd rm -rf "$dst"; then
                    failures+=("$dst")
                fi
            else
                not_found+=("$dst")
            fi
        done

        # /etc/sysusers.d, which the install makes on a host that had none: removed
        # when empty, kept when anything else is in it (another package's snippet),
        # decided the same way in a --dry-run as in the real run.
        dst="${ROOT}/etc/sysusers.d"
        if [ -d "$dst" ] && [ ! -L "$dst" ]; then
            if [ "$DRY_RUN" -eq 1 ]; then
                printf '[dry-run] rmdir %s (if empty)\n' "$dst"
            fi
            if dir_has_unmanaged "$dst" hostside.conf; then
                kept_nonempty_dirs+=("$dst")
            elif [ "$DRY_RUN" -eq 0 ] && ! rmdir "$dst" 2>/dev/null; then
                kept_nonempty_dirs+=("$dst")
            fi
        fi
        local abs_root=""
        if [ -n "$ROOT" ] && [ -d "$ROOT" ]; then
            abs_root=$(cd "$ROOT" && pwd)
        fi

        # The users first, all of them, then the groups: the old names and the new
        # name share a uid and a gid, and a group is not deleted while a user has it.
        local -A had_group=()
        for u in "${program_users[@]}"; do
            had_group[$u]=0
            if group_exists "$u"; then
                had_group[$u]=1
            fi
            if user_exists "$u"; then
                if [ -n "$ROOT" ]; then
                    if ! run_cmd "$userdel_bin" --prefix "$abs_root" "$u"; then
                        failures+=("user: ${u}")
                    fi
                else
                    if ! run_cmd "$userdel_bin" "$u"; then
                        failures+=("user: ${u}")
                    fi
                fi
            else
                not_found+=("user: ${u}")
            fi
        done
        for u in "${program_users[@]}"; do
            if [ "${had_group[$u]}" -eq 0 ]; then
                not_found+=("group: ${u}")
            elif group_exists "$u"; then
                if [ -n "$ROOT" ]; then
                    if ! run_cmd "$groupdel_bin" --prefix "$abs_root" "$u"; then
                        failures+=("group: ${u}")
                    fi
                else
                    if ! run_cmd "$groupdel_bin" "$u"; then
                        failures+=("group: ${u}")
                    fi
                fi
            fi
        done
    fi

    if [ "${#not_found[@]}" -gt 0 ]; then
        if [ "$VERBOSE" -eq 1 ]; then
            printf 'Not found (already absent):\n'
            for item in "${not_found[@]}"; do
                printf '  %s\n' "$item"
            done
        else
            # One line with the count: paths, units, users and groups, each when it is not 0.
            local n_paths=0 n_units=0 n_users=0 n_groups=0 counts=() verb="were" pronoun="them"
            for item in "${not_found[@]}"; do
                case "$item" in
                    "unit: "*) n_units=$((n_units + 1)) ;;
                    "user: "*) n_users=$((n_users + 1)) ;;
                    "group: "*) n_groups=$((n_groups + 1)) ;;
                    *) n_paths=$((n_paths + 1)) ;;
                esac
            done
            if [ "$n_paths" -gt 0 ]; then counts+=("$(counted "$n_paths" path)"); fi
            if [ "$n_units" -gt 0 ]; then counts+=("$(counted "$n_units" unit)"); fi
            if [ "$n_users" -gt 0 ]; then counts+=("$(counted "$n_users" user)"); fi
            if [ "$n_groups" -gt 0 ]; then counts+=("$(counted "$n_groups" group)"); fi
            if [ "${#not_found[@]}" -eq 1 ]; then
                verb="was"
                pronoun="it"
            fi
            printf '%s %s already absent (--verbose lists %s).\n' "$(join_and "${counts[@]}")" "$verb" "$pronoun"
        fi
    fi

    if [ "$PURGE" -eq 0 ]; then
        local kept_items=()
        for rel in "${kept_paths[@]}" "${runtime_dirs[@]}"; do
            dst="${ROOT}${rel}"
            if [ -e "$dst" ] || [ -L "$dst" ]; then
                kept_items+=("$dst")
            fi
        done
        if [ "${#kept_nonempty_dirs[@]}" -gt 0 ]; then
            for item in "${kept_nonempty_dirs[@]}"; do
                kept_items+=("${item} (not empty)")
            done
        fi
        for u in "${program_users[@]}"; do
            if user_exists "$u"; then
                kept_items+=("user: ${u}")
            fi
            if group_exists "$u"; then
                kept_items+=("group: ${u}")
            fi
        done

        for name in $foreign_kept; do
            kept_items+=("${ROOT}/usr/local/bin/${name} (foreign binary)")
        done
        if [ "${#kept_items[@]}" -gt 0 ]; then
            printf 'Kept (re-run with --uninstall --purge to remove):\n'
            for item in "${kept_items[@]}"; do
                printf '  %s\n' "$item"
            done
        else
            printf 'Kept: (none)\n'
        fi
    else
        if [ "${#kept_nonempty_dirs[@]}" -gt 0 ]; then
            printf 'Kept (not empty):\n'
            for item in "${kept_nonempty_dirs[@]}"; do
                printf '  %s\n' "$item"
            done
        fi
        if [ -n "$foreign_kept" ]; then
            printf 'Kept (foreign binary, left alone):\n'
            for name in $foreign_kept; do
                printf '  %s\n' "${ROOT}/usr/local/bin/${name}"
            done
        fi
        if [ "${#unlinked_symlinks[@]}" -gt 0 ]; then
            printf 'Symlinks removed (link only, target kept):\n'
            for item in "${unlinked_symlinks[@]}"; do
                printf '  %s\n' "$item"
            done
        fi
    fi

    # Said once, and only when the runner's unit was this run's to remove: the same
    # line in a --dry-run, an --uninstall and a --purge, so the three agree on it.
    if [ "$runner_unit_there" -eq 1 ]; then
        printf '%s is the RuntimeDirectory= of the runner unit: systemd removes it when the unit stops, so it is neither kept nor deleted here.\n' "${ROOT}/run/hostside-runner"
    fi

    if [ "${#failures[@]}" -gt 0 ]; then
        printf 'Failed to remove:\n' >&2
        for item in "${failures[@]}"; do
            printf '  %s\n' "$item" >&2
        done
        return 1
    fi
}

# A --dry-run on the live / without root cannot read what only root may (the configs under
# /etc/hostside and /etc/hostside-gateway, the runner's images and state): those look absent, so
# its actions and its summary can call a file new, or missing, that is there. Said on stderr before
# the run and again after it, so the stdout of a dry run stays the real run's.
nonroot_dry_run_note() {
    if [ "$DRY_RUN" -eq 1 ] && [ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ]; then
        printf '[dry-run] not run as root: what only root can read (the configs, the runner'"'"'s images and state) looks absent to this run, so it may list a file as new or missing that is there. For an exact preview, run it with sudo.\n' >&2
    fi
}

if [ "$MODE" = "check" ]; then
    run_check
elif [ "$MODE" = "uninstall" ]; then
    nonroot_dry_run_note
    run_uninstall
    nonroot_dry_run_note
else
    nonroot_dry_run_note
    run_install
    nonroot_dry_run_note
fi

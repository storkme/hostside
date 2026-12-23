#!/usr/bin/env bash
# Install hostside (hostsided, hostside-runner, hostside-gateway, hostside-check and helpers)
# from a built checkout onto a systemd Linux host.
#
# Usage:
#   sudo scripts/install.sh [--root DIR] [--cache DIR] [--migrate] [--dry-run] [--skip-host-preflight]
#   sudo scripts/install.sh --starter [--cache DIR] [--dry-run] [--skip-host-preflight]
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
# the staging root's.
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
# programs and none of the kernel, Firecracker or the guest image: an install from it fetches and
# builds those, after every check and before the first change to the host (run_install).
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
MIGRATE=0
STARTER=0
STARTER_PHASE=""
TMP_FILES=()
QUIET=0  # 1 while the output goes to LOG (quiet_start)
LOG=""
LOG_FROM=0
TICK=""

cleanup() {
    local f
    # A second signal (a terminal's, or one to the whole process group) must not cut this short.
    [ -z "${STARTER_PHASE:-}" ] || trap '' HUP INT TERM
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
    grep -E '^(warning:|error:|note: hostside-runner)' | awk '!seen[$0]++' || true
}

quiet_failed() {
    tick_stop
    exec 1>&3 2>&4 3>&- 4>&-
    QUIET=0
    # All of them, wherever they are: one among the last lines is then said twice.
    tail -n "+$((LOG_FROM + 1))" "$LOG" | quiet_findings >&2
    printf '\nThe run stopped. The last lines of its output:\n' >&2
    # Without a failed docker build's listing of the Dockerfile, and with the command it says
    # again left out (between the quotes of 'process "..." did not complete', and the middle
    # of its ' > [step] RUN ...' line): either would push the cause out of these. Nothing
    # else is cut.
    { grep -vE '^[[:space:]]*[0-9]+ \|' "$LOG" || true; } | tail -n 30 \
        | sed -E 's/(process ").{100,}(" did not complete successfully)/\1[...]\2/' \
        | awk '/^ > \[/ && length($0) > 200 { $0 = substr($0, 1, 120) " [...] " substr($0, length($0) - 69) } 1' >&2
    printf 'The whole of it: %s\n' "$LOG" >&2
}

usage() {
    cat <<'EOF'
Usage:
  scripts/install.sh [--root DIR] [--cache DIR] [--migrate] [--dry-run] [--skip-host-preflight]
  scripts/install.sh --starter [--cache DIR] [--verbose] [--dry-run] [--skip-host-preflight]
  scripts/install.sh --check [--dry-run] [--skip-host-preflight]
  scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]

Options:
  --starter    Install, then write a small config for the user who ran sudo, sized to this
               machine, and enable and start hostside-runner and hostsided (no gateway).
               Refuses, before any change, where a config already is. That user's sandboxes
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
  --migrate    Move an install made under the old names (sandbox-broker, sb-runner,
               sb-cap) to the hostside names: stop the three units (this ends every
               guest), rename the users and groups (same uid), move the state, config
               and runtime directories, install the new files, remove the old, leave
               links for the old paths and unit names, and enable and start what was
               enabled and running. Without it, a host with the old names is refused.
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
        --migrate)
            MIGRATE=1
            shift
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
if [ "$MIGRATE" -eq 1 ] && [ "$MODE" != "install" ]; then
    printf 'error: --migrate belongs to an install, not to --%s\n' "$MODE" >&2
    usage >&2
    exit 2
fi
if [ "$STARTER" -eq 1 ] && { [ "$MODE" != "install" ] || [ -n "$ROOT" ] || [ "$MIGRATE" -eq 1 ]; }; then
    printf 'error: --starter is an install on this host: it cannot be combined with --check, --uninstall, --migrate or --root\n' >&2
    usage >&2
    exit 2
fi
if [ "$STARTER" -eq 1 ]; then
    # Read for --starter alone: every other mode runs from this file by itself.
    if [ ! -f "${REPO_ROOT}/scripts/starter.sh" ]; then
        printf 'error: --starter needs %s, which is not there\n' "${REPO_ROOT}/scripts/starter.sh" >&2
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
    # compat(HS-36): the cache of the last release was named `sandbox-broker`; it is used while the new one is not there.
    if [ ! -d "${base}/hostside" ] && [ -d "${base}/sandbox-broker" ]; then
        printf '%s\n' "${base}/sandbox-broker"
        return 0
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

    if [ "${#problems[@]}" -gt 0 ]; then
        local p
        for p in "${problems[@]}"; do
            printf 'error: %s\n' "$p" >&2
        done
        return 1
    fi

    local failed=0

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

    # compat(HS-36): the initramfs warning, as the end of --migrate (a warning only; never fails --check).
    compat_initramfs_warning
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

# ---- compat(HS-36): the move from the sandbox-broker names. Remove this block, its three calls in
# run_install and the old names in run_uninstall's lists with the compat release (git grep 'compat(HS-36)').
#
# The three units, the two users, the directories, and the links that keep the old paths and names
# working until 0.4.0. Every `old:new` pair is "old name : new name".
MIG_UNITS=(
    "sandbox-broker.service:hostsided.service"
    "sb-cap.service:hostside-gateway.service"
    "sb-runner.service:hostside-runner.service"
)
MIG_USERS=(
    "sandbox-broker:hostside:/var/lib/hostside"
    "sb-cap:hostside-gateway:/var/lib/hostside-gateway"
)
MIG_DIRS=(
    "/etc/sandbox-broker:/etc/hostside"
    "/etc/sb-cap:/etc/hostside-gateway"
    "/var/lib/sandbox-broker:/var/lib/hostside"
    "/var/lib/sb-runner:/var/lib/hostside-runner"
    "/var/lib/sb-cap:/var/lib/hostside-gateway"
    "/run/sandbox-broker:/run/hostside"
    "/run/sb-cap:/run/hostside-gateway"
)
# The links left behind: `path:target` (the target is relative to the link's directory).
MIG_LINKS=(
    "/etc/sandbox-broker:hostside"
    "/etc/sb-cap:hostside-gateway"
    "/var/lib/sandbox-broker:hostside"
    "/var/lib/sb-runner:hostside-runner"
    "/var/lib/sb-cap:hostside-gateway"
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
# The old project-owned files: removed once the new ones are in.
MIG_OLD_FILES=(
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
MIG_OLD_OPT_DIRS=(/opt/sandbox-broker /opt/sb-runner /opt/sb-cap)
LEGACY_FOUND=()
MIG_PROBLEMS=()
MIG_LOG=()
MIG_WAS_ENABLED=()
MIG_WAS_ACTIVE=()
MIG_FAILED=()
MIG_STATE_USERS=()
# What the move must remember if it stops part way (HS-48): which units were enabled and running, and which
# users it set out to rename. A file in /var/lib (not a directory: the new state directory must be empty
# when the old one moves), written before the first unit is stopped, read back by a re-run, removed when
# the move is done. While it is there, a host counts as one with an unfinished move.
MIG_STATE=/var/lib/hostside-migrate.state

mlog() { MIG_LOG+=("$1"); }

# TEST HOOK, not a feature: with HOSTSIDE_TEST_MIGRATE_FAIL_AT=<point> in the environment a real (not
# --dry-run) --migrate exits 1 when it reaches that point, so scripts/test_install.sh can stop a move
# part way and re-run it. Points: mid-stop (after the first unit is stopped), after-stop, after-groupmod,
# after-usermod, after-opt-rmdir.
migrate_fail_point() {
    if [ "$DRY_RUN" -eq 0 ] && [ "${HOSTSIDE_TEST_MIGRATE_FAIL_AT:-}" = "$1" ]; then
        printf 'install.sh: test hook: failing --migrate at %s\n' "$1" >&2
        exit 1
    fi
}

# Write the state (units enabled and running, users to rename) atomically; read it back.
migrate_state_save() {
    local f="${ROOT}${MIG_STATE}" u
    [ "$DRY_RUN" -eq 0 ] || return 0
    install -d -m 0755 "$(dirname "$f")"
    rm -f "${f}.tmp"
    {
        printf '# hostside --migrate state: removed when the move is done\n'
        for u in "${MIG_WAS_ENABLED[@]}"; do printf 'enabled %s\n' "$u"; done
        for u in "${MIG_WAS_ACTIVE[@]}"; do printf 'active %s\n' "$u"; done
        for u in "${MIG_STATE_USERS[@]}"; do printf 'user %s\n' "$u"; done
    } > "${f}.tmp"
    mv -f "${f}.tmp" "$f"
}

migrate_state_load() {
    local kind val
    while read -r kind val; do
        case "$kind" in
            enabled) MIG_WAS_ENABLED+=("$val") ;;
            active) MIG_WAS_ACTIVE+=("$val") ;;
            user) MIG_STATE_USERS+=("$val") ;;
        esac
    done < "${ROOT}${MIG_STATE}"
}

# What is wrong with the state file, one line each: it is read as root and acted on, so only the
# names this move knows are accepted.
migrate_state_problems() {
    local f="${ROOT}${MIG_STATE}" kind val line n=0 ok pair
    [ -f "$f" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        case "$line" in ''|'#'*) continue ;; esac
        kind=${line%% *}
        val=${line#* }
        ok=0
        case "$kind" in
            enabled|active)
                for pair in "${MIG_UNITS[@]}"; do [ "${pair#*:}" = "$val" ] && ok=1; done ;;
            user)
                for pair in "${MIG_USERS[@]}"; do [ "${pair%%:*}" = "$val" ] && ok=1; done ;;
        esac
        if [ "$ok" -eq 0 ]; then
            printf '%s line %d is not one this move wrote (%s): not acted on; read it, fix or remove the file, and re-run\n' "$f" "$n" "$line"
        fi
    done < "$f"
}

migrate_state_has_user() {
    case " ${MIG_STATE_USERS[*]:-} " in *" $1 "*) return 0 ;; esac
    return 1
}

passwd_gid() {
    local name="$1"
    if [ -n "$ROOT" ]; then
        [ -f "${ROOT}/etc/passwd" ] || return 0
        awk -F: -v n="$name" '$1 == n { print $4; exit }' "${ROOT}/etc/passwd"
    else
        getent passwd "$name" | cut -d: -f4 || true
    fi
}

# True when something of the old install is there that is not a link this migration made: what
# decides whether a host has the old names. A user counts when it has no new name yet.
legacy_scan() {
    LEGACY_FOUND=()
    local p pair old new
    for p in /etc/systemd/system/sandbox-broker.service /etc/systemd/system/sb-runner.service /etc/systemd/system/sb-cap.service \
        /opt/sandbox-broker /opt/sb-runner /opt/sb-cap /etc/sandbox-broker /etc/sb-cap \
        /var/lib/sandbox-broker /var/lib/sb-runner /var/lib/sb-cap /run/sandbox-broker /run/sb-cap; do
        if [ -e "${ROOT}${p}" ] && [ ! -L "${ROOT}${p}" ]; then
            LEGACY_FOUND+=("$p")
        fi
    done
    for pair in "${MIG_USERS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        new=${new%%:*}
        if user_exists "$old" && ! user_exists "$new"; then
            LEGACY_FOUND+=("user ${old}")
        fi
    done
    if [ -f "${ROOT}${MIG_STATE}" ]; then
        LEGACY_FOUND+=("an unfinished --migrate (${MIG_STATE})")
    fi
}

migrate_refusal() {
    if [ "${#LEGACY_FOUND[@]}" -eq 1 ] && [ "${LEGACY_FOUND[0]#an unfinished}" != "${LEGACY_FOUND[0]}" ]; then
        printf 'error: an earlier --migrate stopped part way (%s is left): finish it by running the same command again with --migrate\n' "${ROOT}${MIG_STATE}" >&2
        printf '(add --dry-run first to see every step); docs/install.md, "Upgrading from sandbox-broker".\n' >&2
        return 0
    fi
    printf 'error: this host has an install under the old names (sandbox-broker, sb-runner, sb-cap):\n' >&2
    local f
    for f in "${LEGACY_FOUND[@]}"; do
        printf '  %s\n' "$f" >&2
    done
    printf 'Moving it to the hostside names stops the three units, which ends every guest. Re-run with --migrate\n(add --dry-run first to see every step); docs/install.md, "Upgrading from sandbox-broker".\n' >&2
}

# The checks that need nothing changed: all of them before the first change, none after.
migrate_preflight() {
    MIG_PROBLEMS=()
    local pair old new uid_o uid_n t mounts
    for pair in "${MIG_DIRS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        if [ -d "${ROOT}${old}" ] && [ ! -L "${ROOT}${old}" ] && { [ -L "${ROOT}${new}" ] || [ -e "${ROOT}${new}" ]; }; then
            if [ -L "${ROOT}${new}" ] || [ ! -d "${ROOT}${new}" ] || [ -n "$(ls -A "${ROOT}${new}")" ]; then
                MIG_PROBLEMS+=("both ${old} and ${new} are there, and ${new} is not an empty directory: a half-made move? Put one aside and re-run")
            fi
        fi
    done
    for pair in "${MIG_USERS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        new=${new%%:*}
        if user_exists "$old"; then
            if user_exists "$new"; then
                uid_o=$(resolve_uid "$old")
                uid_n=$(resolve_uid "$new")
                if [ "$uid_o" != "$uid_n" ]; then
                    MIG_PROBLEMS+=("a user ${new} (uid ${uid_n}) is there, and it is not ${old} (uid ${uid_o}): it is not the install's to take over; rename or remove it and re-run")
                fi
            elif group_exists "$new" && ! { ! group_exists "$old" && [ "$(resolve_gid "$new")" = "$(passwd_gid "$old")" ]; }; then
                # (A group already renamed to the new name with the old gid, and the old group gone, is
                # this move's own, stopped between groupmod and usermod: the re-run finishes it.)
                MIG_PROBLEMS+=("a group ${new} is there and no user ${new}: it is not the install's to take over; rename or remove it and re-run")
            fi
        fi
    done
    local sp
    while IFS= read -r sp; do
        [ -n "$sp" ] && MIG_PROBLEMS+=("$sp")
    done < <(migrate_state_problems)
    if [ "$DRY_RUN" -eq 0 ]; then
        for t in usermod groupmod useradd groupadd; do
            if ! find_sbin_cmd "$t" >/dev/null; then
                MIG_PROBLEMS+=("missing required command for --migrate: ${t}")
            fi
        done
        if [ -z "$ROOT" ] && command -v findmnt >/dev/null 2>&1; then
            mounts=$(findmnt -rn -o TARGET 2>/dev/null | grep -E '^/var/lib/(sb-runner|sandbox-broker|sb-cap)(/|$)' || true)
            if [ -n "$mounts" ]; then
                MIG_PROBLEMS+=("something is mounted under the old state directories (a guest's jail?): $(printf '%s' "$mounts" | tr '\n' ' ')")
            fi
        fi
    fi
}

# Step 1 to 3 of the move: stop, rename the users, move the directories. All of them with
# the services stopped, each one idempotent (a directory moves only while the old one is a
# real directory), so a run that stopped half way is finished by the same command again.
migrate_apply() {
    local pair old new home unit_state abs_root="" pfx=() uid gid
    if [ -n "$ROOT" ] && [ -d "$ROOT" ]; then
        abs_root=$(cd "$ROOT" && pwd)
        pfx=(--prefix "$abs_root")
    fi
    MIG_WAS_ENABLED=()
    MIG_WAS_ACTIVE=()
    MIG_STATE_USERS=()
    if [ -f "${ROOT}${MIG_STATE}" ]; then
        # A move that stopped part way: the units are stopped and disabled by now, so what they were
        # is what the first run wrote down, not what is asked now.
        migrate_state_load
        mlog "finishing a move that stopped part way: state read from ${ROOT}${MIG_STATE}, written $(stat -c %y "${ROOT}${MIG_STATE}" 2>/dev/null || echo '?'); will enable: ${MIG_WAS_ENABLED[*]:-nothing}; will start: ${MIG_WAS_ACTIVE[*]:-nothing}"
    else
        for pair in "${MIG_UNITS[@]}"; do
            old=${pair%%:*}
            new=${pair#*:}
            if [ ! -e "${ROOT}/etc/systemd/system/${old}" ] || [ -L "${ROOT}/etc/systemd/system/${old}" ]; then
                continue
            fi
            unit_state=$(unit_enabled_state "$old" || true)
            if [ "$unit_state" = "enabled" ]; then
                MIG_WAS_ENABLED+=("$new")
            fi
            if [ -z "$ROOT" ] && systemctl is-active --quiet "$old" 2>/dev/null; then
                MIG_WAS_ACTIVE+=("$new")
            fi
        done
        for pair in "${MIG_USERS[@]}"; do
            old=${pair%%:*}
            new=${pair#*:}
            new=${new%%:*}
            if user_exists "$old" && ! user_exists "$new"; then
                MIG_STATE_USERS+=("$old")
            fi
        done
        migrate_state_save
    fi
    for pair in "${MIG_UNITS[@]}"; do
        old=${pair%%:*}
        if [ ! -e "${ROOT}/etc/systemd/system/${old}" ] || [ -L "${ROOT}/etc/systemd/system/${old}" ]; then
            continue
        fi
        unit_state=$(unit_enabled_state "$old" || true)
        if [ -z "$ROOT" ]; then
            run_cmd systemctl stop "$old"
            if [ "$unit_state" = "enabled" ]; then
                run_cmd systemctl disable "$old"
            fi
        else
            run_cmd rm -f "${ROOT}/etc/systemd/system/multi-user.target.wants/${old}"
        fi
        mlog "stopped and disabled ${old}"
        migrate_fail_point mid-stop
    done
    migrate_fail_point after-stop
    for pair in "${MIG_USERS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        home=${new#*:}
        new=${new%%:*}
        local renamed=0
        if user_exists "$old" && ! user_exists "$new"; then
            uid=$(resolve_uid "$old")
            gid=$(passwd_gid "$old")
            if group_exists "$old" && ! group_exists "$new"; then
                run_cmd groupmod "${pfx[@]}" -n "$new" "$old"
            fi
            migrate_fail_point after-groupmod
            run_cmd usermod "${pfx[@]}" -l "$new" -d "$home" "$old"
            migrate_fail_point after-usermod
            renamed=1
        elif migrate_state_has_user "$old" && user_exists "$new"; then
            # Renamed by the run that stopped: only the second name may be missing.
            uid=$(resolve_uid "$new")
            gid=$(passwd_gid "$new")
            renamed=1
        fi
        if [ "$renamed" -eq 1 ]; then
            # The old names stay as a second name for the same uid and gid until 0.4.0: the
            # operator's own files (runner.toml `uid = "sandbox-broker"`, tmpfiles lines naming
            # the user) still resolve. The new name is first in /etc/passwd, so a uid is shown as it.
            if ! group_exists "$old"; then
                run_cmd groupadd "${pfx[@]}" -o -g "$gid" "$old"
            fi
            if ! user_exists "$old"; then
                run_cmd useradd "${pfx[@]}" -o -u "$uid" -g "$gid" -M -N -d /nonexistent -s /usr/sbin/nologin -c "compat(HS-36) the old name of ${new}" "$old"
            fi
            mlog "user and group ${old} are now ${new} (uid ${uid}, gid ${gid} kept); ${old} stays as a second name for them through 0.3.x and is removed in 0.4.0"
        fi
    done
    for pair in "${MIG_DIRS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        if [ -d "${ROOT}${old}" ] && [ ! -L "${ROOT}${old}" ]; then
            if [ -d "${ROOT}${new}" ] && [ ! -L "${ROOT}${new}" ]; then
                run_cmd rmdir "${ROOT}${new}"
            fi
            run_cmd mv -T "${ROOT}${old}" "${ROOT}${new}"
            mlog "moved ${ROOT}${old} to ${ROOT}${new}"
        fi
    done
}

# After the new files are in: drop the old ones, leave the links, bring back what ran.
# Under --dry-run nothing has moved yet: a path that the move would take away (an old directory it
# moves, an old file it deletes, an old /opt directory it empties and removes) is gone for what comes
# after it, as it is in the real run, so the dry run lists the same links.
migrate_removes() {
    local rel="$1" x names
    [ "$DRY_RUN" -eq 1 ] || return 1
    [ -L "${ROOT}${rel}" ] && return 1
    for x in "${MIG_DIRS[@]}"; do
        [ "${x%%:*}" = "$rel" ] && [ -d "${ROOT}${rel}" ] && return 0
    done
    for x in "${MIG_OLD_FILES[@]}"; do
        [ "$x" = "$rel" ] && [ -f "${ROOT}${rel}" ] && return 0
    done
    for x in "${MIG_OLD_OPT_DIRS[@]}"; do
        if [ "$x" = "$rel" ] && [ -d "${ROOT}${rel}" ]; then
            case "$rel" in
                /opt/sandbox-broker) names="sandbox-broker" ;;
                /opt/sb-runner) names="sb-runner sb-proxy sb-cap-front jailer firecracker" ;;
                *) names="sb-cap" ;;
            esac
            dir_has_unmanaged "${ROOT}${rel}" "$names" || return 0
        fi
    done
    return 1
}

migrate_finish() {
    local pair old new rel dst target u opt names
    # An operator's drop-in is keyed by the unit's name: it goes with the unit.
    for pair in "${MIG_UNITS[@]}"; do
        old=${pair%%:*}
        new=${pair#*:}
        if [ -d "${ROOT}/etc/systemd/system/${old}.d" ] && [ ! -L "${ROOT}/etc/systemd/system/${old}.d" ] && [ ! -e "${ROOT}/etc/systemd/system/${new}.d" ]; then
            run_cmd mv -T "${ROOT}/etc/systemd/system/${old}.d" "${ROOT}/etc/systemd/system/${new}.d"
            mlog "moved the drop-ins of ${old} to ${new}.d (in ${ROOT}/etc/systemd/system)"
        fi
    done
    for rel in "${MIG_OLD_FILES[@]}"; do
        dst="${ROOT}${rel}"
        # Never through a link of the old directory's: that is the new file.
        if [ -f "$dst" ] && [ ! -L "$dst" ] && [ ! -L "$(dirname "$dst")" ]; then
            run_cmd rm -f "$dst"
        fi
    done
    for opt in "${MIG_OLD_OPT_DIRS[@]}"; do
        if [ -d "${ROOT}${opt}" ] && [ ! -L "${ROOT}${opt}" ]; then
            case "$opt" in
                /opt/sandbox-broker) names="sandbox-broker" ;;
                /opt/sb-runner) names="sb-runner sb-proxy sb-cap-front jailer firecracker" ;;
                *) names="sb-cap" ;;
            esac
            if dir_has_unmanaged "${ROOT}${opt}" "$names"; then
                mlog "kept ${ROOT}${opt}: something of yours is in it"
            else
                run_cmd rmdir "${ROOT}${opt}"
            fi
        fi
    done
    migrate_fail_point after-opt-rmdir
    for pair in "${MIG_LINKS[@]}"; do
        rel=${pair%%:*}
        target=${pair#*:}
        dst="${ROOT}${rel}"
        if { [ -e "$dst" ] || [ -L "$dst" ]; } && ! migrate_removes "$rel"; then
            continue
        fi
        if [ -e "$(dirname "$dst")" ] || [ "$DRY_RUN" -eq 1 ]; then
            run_cmd ln -s "$target" "$dst"
        fi
    done
    mlog "links for the old names of the paths, the units and the binaries (compat(HS-36)), kept through 0.3.x and removed in 0.4.0"
    ensure_dir 0755 root root /etc/tmpfiles.d
    install_upgrade 0644 "${REPO_ROOT}/deploy/hostside-compat.tmpfiles.conf" /etc/tmpfiles.d/hostside-compat.conf
    if [ -n "$ROOT" ]; then
        run_cmd systemd-tmpfiles --root "$ROOT" --create "${ROOT}/etc/tmpfiles.d/hostside-compat.conf"
    else
        run_cmd systemd-tmpfiles --create /etc/tmpfiles.d/hostside-compat.conf
        run_cmd systemctl daemon-reload
    fi
    for u in "${MIG_WAS_ENABLED[@]}"; do
        if [ -n "$ROOT" ]; then
            run_cmd ln -sf "/etc/systemd/system/${u}" "${ROOT}/etc/systemd/system/multi-user.target.wants/${u}"
        else
            run_cmd systemctl enable "$u"
        fi
        mlog "enabled ${u}"
    done
    local -a started=()
    for u in hostside-gateway.service hostside-runner.service hostsided.service; do
        case " ${MIG_WAS_ACTIVE[*]:-} " in
            *" ${u} "*)
                run_cmd systemctl start "$u"
                mlog "started ${u} (it was running)"
                started+=("$u")
                ;;
        esac
    done
    # A unit that was running and is not running now is the one thing the move cannot undo for
    # you: say so, with what to look at, and end non-zero once the summary is out.
    # HOSTSIDE_MIGRATE_WAIT is the seconds to wait for each (20 by default).
    if [ "$DRY_RUN" -eq 0 ] && [ -z "$ROOT" ]; then
        local waited wait_max=${HOSTSIDE_MIGRATE_WAIT:-20}
        # A value that is not a whole number of seconds would make `-ge` fail on
        # every pass, and the wait would never end: take the default and say so.
        case "$wait_max" in
            ''|*[!0-9]*)
                echo "install.sh: HOSTSIDE_MIGRATE_WAIT is not a whole number of seconds ('$wait_max'); waiting 20 s for each unit" >&2
                wait_max=20 ;;
        esac
        for u in "${started[@]}"; do
            waited=0
            until systemctl is-active --quiet "$u" 2>/dev/null; do
                if [ "$waited" -ge "$wait_max" ]; then
                    MIG_FAILED+=("$u")
                    break
                fi
                sleep 1
                waited=$((waited + 1))
            done
        done
    fi
    # The move is done: what it remembered for a re-run is not needed.
    if [ "$DRY_RUN" -eq 0 ]; then
        rm -f "${ROOT}${MIG_STATE}" "${ROOT}${MIG_STATE}.tmp"
    fi
}

# What a unit that did not come up gets: its journal, and the way on. The files stay moved.
migrate_failed_report() {
    local u
    [ "${#MIG_FAILED[@]}" -gt 0 ] || return 0
    for u in "${MIG_FAILED[@]}"; do
        printf 'error: %s was running before the move and is not running now.\n' "$u" >&2
        printf '  journalctl -u %s -n 20 --no-pager:\n' "$u" >&2
        journalctl -u "$u" -n 20 --no-pager >&2 2>&1 || true
    done
    printf 'The move itself is done and is not rolled back: the files, users and links are under the new names.\n' >&2
    printf 'Read the journal above, fix what it says (a config that names an old path or user is the likely cause: --check says which), then:\n' >&2
    for u in "${MIG_FAILED[@]}"; do
        printf '       sudo systemctl restart %s\n' "$u" >&2
    done
    return 1
}

# The closing summary of a migration, the same in a --dry-run and in the real run: what the move did
# to the configs, the keys and the state, and which units it enabled and started again. It stands in
# for the first-install and upgrade summaries, which speak of configs to write and units to enable.
migrate_summary() {
    local u kept="" off="" started=""
    for u in hostside-gateway.service hostside-runner.service hostsided.service; do
        case " ${MIG_WAS_ENABLED[*]:-} " in
            *" ${u} "*) kept+="${kept:+, }${u%.service}" ;;
            *) off+="${off:+, }${u%.service}" ;;
        esac
        case " ${MIG_WAS_ACTIVE[*]:-} " in
            *" ${u} "*) started+="${started:+, }${u%.service}" ;;
        esac
    done
    cat <<EOF
Installed hostside over the install under the old names. No config file was written:
your configs, keys and state were moved to ${ROOT}/etc/hostside, ${ROOT}/etc/hostside-gateway,
${ROOT}/var/lib/hostside, ${ROOT}/var/lib/hostside-runner and ${ROOT}/var/lib/hostside-gateway, and the old paths link there.
Units, sysusers and project tmpfiles snippets are replaced on every install;
customize a unit via a drop-in (\`sudo systemctl edit <unit>\`).
EOF
    printf 'Enabled again: %s.\n' "${kept:-none}"
    if [ -n "$started" ]; then
        printf 'Started again (they were running): %s.\n' "$started"
    else
        printf 'Nothing was started: none of the units was running (or the units cannot be asked under --root).\n'
    fi
    if [ -n "$off" ]; then
        printf 'Not enabled before, and left so: %s. Enable and start those you use, when you use them.\n' "$off"
    fi
    printf 'Check the configs: sudo scripts/install.sh --check\n'
}

migrate_report() {
    local l
    if [ "${#MIG_LOG[@]}" -gt 0 ]; then
        printf 'Moved from the old names (sandbox-broker, sb-runner, sb-cap):\n'
        for l in "${MIG_LOG[@]}"; do
            printf '  %s\n' "$l"
        done
        printf 'Your own files that still name an old path or user (tmpfiles lines, configs) keep working through 0.3.x and stop in 0.4.0; --check says which.\n\n'
    fi
}

# compat(HS-36), HS-70: the running kernel's initramfs, built before the move, still carries the old
# tmpfiles snippets. Its systemd-tmpfiles runs at boot, before the root's, and makes the old /run
# directories first. A warning only: the rebuild is named, never run. Live / only (under --root DIR
# the image is not the one that boots that root), and quiet when lsinitramfs or the image is absent.
compat_initramfs_warning() {
    local img list
    if [ -n "$ROOT" ] || ! command -v lsinitramfs >/dev/null 2>&1; then
        return 0
    fi
    img="/boot/initrd.img-$(uname -r)"
    if [ ! -f "$img" ]; then
        return 0
    fi
    list=$(lsinitramfs "$img" 2>/dev/null) || return 0
    if grep -Fxq -e 'etc/tmpfiles.d/sandbox-broker.conf' -e 'etc/tmpfiles.d/sb-cap.conf' <<<"$list"; then
        printf 'warning: the initramfs of the running kernel (%s) still carries the old tmpfiles snippets (etc/tmpfiles.d/sandbox-broker.conf or sb-cap.conf), from before the move. At boot it makes the old /run directories before the root'"'"'s snippets run. Rebuild it (sudo update-initramfs -u on Debian and Ubuntu), then reboot when you can. install.sh did not rebuild it.\n' "$img" >&2
    fi
}
# compat(HS-70): a host migrated before HS-70 has the old `L` snippet, and migrate_finish (the only
# writer) does not run again once no old path is left. A plain install refreshes a snippet that is
# there and differs from this release's copy, and makes none where there is none (a fresh install
# that never migrated gets no compat links). Called only with no legacy path found: a run that
# migrates leaves the snippet to migrate_finish, after the old paths are gone.
compat_snippet_refresh() {
    local src="${REPO_ROOT}/deploy/hostside-compat.tmpfiles.conf"
    local dst="${ROOT}/etc/tmpfiles.d/hostside-compat.conf"
    # A regular file only: a link, a directory or nothing is left as it is.
    if [ ! -f "$dst" ] || [ -L "$dst" ] || cmp -s "$src" "$dst"; then
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] /etc/tmpfiles.d/hostside-compat.conf differs from this release: a real run refreshes it\n'
    else
        printf 'refreshed /etc/tmpfiles.d/hostside-compat.conf: it differed from this release'"'"'s copy (deploy/hostside-compat.tmpfiles.conf)\n'
    fi
    install_upgrade 0644 "$src" /etc/tmpfiles.d/hostside-compat.conf
    if [ -n "$ROOT" ]; then
        run_cmd systemd-tmpfiles --root "$ROOT" --create "$dst"
    else
        run_cmd systemd-tmpfiles --create /etc/tmpfiles.d/hostside-compat.conf
    fi
}
# ---- end of compat(HS-36)

# ---- --starter (docs/proposals/0017, section 5)

STARTER_USER=""
STARTER_GROUP=""
STARTER_MEM_MIB=0
STARTER_CPUS=0
STARTER_FREE_BYTES=0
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
    for f in /etc/hostside /etc/tmpfiles.d /etc/tmpfiles.d/hostside-clients.conf; do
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
# holds one could signal those processes. getent is asked id by id, which a directory service
# that does not list its users still answers.
starter_id_problems() {
    local slots="$1" base n id line file
    for base in "$STARTER_VM_UID_BASE" "$STARTER_PROXY_UID_BASE" "$STARTER_CAP_UID_BASE"; do
        for ((n = 0; n < slots; n++)); do
            id=$((base + n))
            if line=$(getent passwd "$id"); then
                printf -- '--starter: uid %s, which a sandbox would run as, is the user %s\n' "$id" "${line%%:*}"
            fi
            if line=$(getent group "$id"); then
                printf -- '--starter: gid %s, which a sandbox would run as, is the group %s\n' "$id" "${line%%:*}"
            fi
        done
    done
    for file in /etc/subuid /etc/subgid; do
        while IFS= read -r line; do
            printf -- '--starter: %s gives ids that sandboxes would run as (%s): write the config by hand with other uid bases\n' "$file" "$line"
        done < <(starter_range_overlaps "$file" "$slots")
    done
}

# What a --starter run has staged, and so what starter_undo may take back.
STARTER_STAGED=""
STARTER_CONFIG_STAGED=""
STARTER_RUNNER_STAGED=""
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

# The three files: all staged beside their places first, then published, then applied. A
# failure or a signal before the end takes back what was published (cleanup, starter_undo).
starter_publish() {
    local broker_text="$1" runner_text="$2" clients=/etc/tmpfiles.d/hostside-clients.conf
    local run_dir="/run/hostside/${STARTER_USER}"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] write /etc/hostside/config.toml (root:hostside 0640):\n'
        printf '%s\n' "$broker_text" | sed 's/^/    /'
        printf '[dry-run] write /etc/hostside/runner.toml (root:root 0644):\n'
        printf '%s\n' "$runner_text" | sed 's/^/    /'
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
    local broker_text runner_text staged rc=0
    step 'Writing the config, and checking it.'
    broker_text=$(starter_broker_config "$STARTER_USER")
    runner_text=$(starter_runner_config "$KERNEL_NAME" "$IMAGE_NAME" "$STARTER_MEM_MIB" "$STARTER_CPUS" "$STARTER_FREE_BYTES")

    # The two files are checked aside first: an error here leaves no config behind.
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] check the two config files aside with /opt/hostside/hostside-check\n'
    else
        staged=$(mktemp -d)
        TMP_FILES+=("${staged}/config.toml" "${staged}/runner.toml")
        printf '%s\n' "$broker_text" > "${staged}/config.toml"
        printf '%s\n' "$runner_text" > "${staged}/runner.toml"
        printf '== hostside-check: the files to be written\n'
        /opt/hostside/hostside-check --broker "${staged}/config.toml" --runner "${staged}/runner.toml" || rc=$?
        rm -f "${staged}/config.toml" "${staged}/runner.toml"
        rmdir "$staged"
        if [ "$rc" -ne 0 ]; then
            printf 'error: hostside-check found an error, so no config was written and nothing was started.\n' >&2
            return 1
        fi
    fi

    starter_publish "$broker_text" "$runner_text"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] /opt/hostside/hostside-check\n'
        printf '[dry-run] setpriv --reuid hostside --regid hostside --init-groups /opt/hostside/hostsided --check-config /etc/hostside/config.toml\n'
    else
        printf '== hostside-check: the configs against each other, as root\n'
        # The broker's own check, as its user, sees what root's does not: a file or a
        # directory that user may not read.
        if ! /opt/hostside/hostside-check \
            || ! setpriv --reuid hostside --regid hostside --init-groups /opt/hostside/hostsided --check-config /etc/hostside/config.toml; then
            printf 'error: a check of the installed configs failed, so nothing was started.\n' >&2
            return 1
        fi
    fi
    step 'Starting hostside-runner and hostsided.'
    if ! run_cmd systemctl enable --now hostside-runner hostsided; then
        printf 'error: the units did not start (journalctl -u hostside-runner -u hostsided).\n' >&2
        return 1
    fi

    # The runner's socket too: the broker's can be there before the runner is ready, or without it.
    local socks=(/run/hostside-runner/api.sock "/run/hostside/${STARTER_USER}/api.sock") sock
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] wait up to %s s for %s\n' "$STARTER_WAIT_SECS" "${socks[*]}"
        printf '[dry-run] wait up to %s s for hostside-runner to answer\n' "$STARTER_READY_SECS"
        printf '\n[dry-run] nothing was done; a real run would end with this summary:\n'
    else
        local waited=0
        for sock in "${socks[@]}"; do
            while [ ! -S "$sock" ]; do
                if [ "$waited" -ge "$STARTER_WAIT_SECS" ]; then
                    printf 'error: %s did not appear in %s s (journalctl -u hostside-runner -u hostsided).\n' "$sock" "$STARTER_WAIT_SECS" >&2
                    return 1
                fi
                sleep 1
                waited=$((waited + 1))
            done
        done
        starter_wait_ready
    fi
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

STARTER_LEFT="The configs are written and stay: fix the cause, then 'sudo ./scripts/install.sh --check' and 'sudo systemctl enable --now hostside-runner hostsided', or remove everything with 'sudo ./scripts/install.sh --uninstall --purge'."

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
  ${STARTER_USER} may open any host and change a running sandbox: do not hand this
  socket to an agent that takes instructions from strangers.
Written (yours; never replaced):
  /etc/hostside/config.toml  /etc/hostside/runner.toml  /etc/tmpfiles.d/hostside-clients.conf
Try:    box=\$(hostside new) && hostside run "\$box" -- uname -a
Remove: sudo ./scripts/install.sh --uninstall --purge   (deletes these files and every workspace)
EOF
}

# What a release download still lacks of the three things an install copies.
release_needs_fetch() {
    local d="${CACHE}/firecracker-${FC_VERSION}/release/release-${FC_VERSION}-${FC_ARCH}"
    [ ! -f "${CACHE}/kernel/${KERNEL_NAME}" ] || [ ! -x "${d}/jailer-${FC_VERSION}-${FC_ARCH}" ] \
        || [ ! -x "${d}/firecracker-${FC_VERSION}-${FC_ARCH}" ]
}

# One line for each reason the fetch or the build could not be done. Changes nothing.
release_problems() {
    local f need
    for f in build.sh fetch-kernel.sh Dockerfile .dockerignore hostside-agent git-remote-cap \
        hostside-bundle hostside-gateway-relay hostside-cap-mcp hostside-pty; do
        if [ ! -f "${REPO_ROOT}/image/${f}" ]; then
            printf 'the download is incomplete: %s is not there; unpack it again\n' "${REPO_ROOT}/image/${f}"
        fi
    done
    if release_needs_fetch; then
        for need in curl tar; do
            command -v "$need" >/dev/null 2>&1 || printf 'missing required command: %s (to fetch the kernel and Firecracker)\n' "$need"
        done
    fi
    if [ ! -f "${REPO_ROOT}/image/out/${IMAGE_NAME}" ]; then
        if ! command -v docker >/dev/null 2>&1; then
            printf "docker with buildx is needed to build the guest image (Ubuntu: sudo apt-get install docker.io docker-buildx)\n"
        elif ! docker buildx version >/dev/null 2>&1; then
            printf "docker's buildx is needed to build the guest image (Ubuntu: sudo apt-get install docker-buildx)\n"
        elif ! docker info >/dev/null 2>&1; then
            printf 'docker is not running, or this user may not ask it: the guest image cannot be built (try: sudo systemctl start docker)\n'
        fi
    fi
}

# The kernel and Firecracker, from their publishers, as the user who ran sudo (into that user's
# cache), then the guest image, with docker. Nothing of the host's install is touched here.
release_prepare() {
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
    if [ ! -f "$image" ]; then
        announce 'Building the guest image with docker (several minutes).'
        if ! run_cmd bash "${REPO_ROOT}/image/build.sh"; then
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

    # compat(HS-36): a host with the old names is moved with --migrate, and refused without it.
    legacy_scan
    if [ "${#LEGACY_FOUND[@]}" -gt 0 ]; then
        if [ "$MIGRATE" -eq 0 ]; then
            migrate_refusal
            exit 2
        fi
        migrate_preflight
        if [ "${#MIG_PROBLEMS[@]}" -gt 0 ]; then
            local mp
            for mp in "${MIG_PROBLEMS[@]}"; do
                printf 'error: %s\n' "$mp" >&2
            done
            exit 2
        fi
        if [ -n "$RELEASE_VERSION" ]; then
            release_ready || return 1
        fi
        migrate_apply
    elif [ "$MIGRATE" -eq 1 ]; then
        printf 'note: --migrate: no install under the old names was found; this is an ordinary install\n'
    fi
    if [ -n "$RELEASE_VERSION" ] && [ "${#LEGACY_FOUND[@]}" -eq 0 ]; then
        release_ready || return 1
    fi
    # After the fetch and the build: a run that stops there has made nothing. (A root that is
    # not there yet holds no old install for --migrate to have moved.)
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
    if [ "${#LEGACY_FOUND[@]}" -eq 0 ]; then
        compat_snippet_refresh
    fi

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

    if [ "$STARTER" -eq 1 ]; then
        run_starter
        return
    fi

    # 6. The three configs against each other (HS-8), on the live / when the broker's is there.
    run_hostside_check

    if [ "${#LEGACY_FOUND[@]}" -gt 0 ]; then
        migrate_finish
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '\n[dry-run] nothing was done; a real run would end with this summary:\n'
    fi
    migrate_report
    if [ "${#LEGACY_FOUND[@]}" -gt 0 ]; then
        migrate_summary
        staged_note
        return 0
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

    # compat(HS-36): the old names, when any of them is there: an install not yet moved by
    # --migrate, or what a move leaves until 0.4.0 (links, aliases, one tmpfiles file).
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
        managed_files+=("${MIG_OLD_FILES[@]}" /etc/tmpfiles.d/hostside-compat.conf)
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
    # compat(HS-48): what a --migrate that stopped part way left (its state file) is not for a host without the install.
    if [ "$DRY_RUN" -eq 0 ]; then
        rm -f "${ROOT}${MIG_STATE}" "${ROOT}${MIG_STATE}.tmp"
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

        # The users first, all of them, then the groups: with compat(HS-36) the old and the new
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
    # compat(HS-36): the initramfs warning at the end of --migrate (every path of it, dry run too)
    if [ "$MIGRATE" -eq 1 ]; then
        compat_initramfs_warning
    fi
    # compat(HS-36): a unit the migration started that did not come up
    migrate_failed_report
    nonroot_dry_run_note
fi

#!/usr/bin/env bash
# Install hostside (sandbox-broker, sb-runner, sb-cap and helpers) from a built
# checkout onto a systemd Linux host.
#
# Usage:
#   sudo scripts/install.sh [--root DIR] [--cache DIR] [--dry-run]
#   sudo scripts/install.sh --check [--dry-run]
#   sudo scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]
#
# Installs system users (sysusers.d), binaries, kernel, guest image, systemd
# units, tmpfiles snippets and config directories. Re-runs replace project-owned
# files (binaries, kernel, image, units, sysusers and project tmpfiles snippets),
# while never overwriting config files, keys, databases, state directories,
# /etc/tmpfiles.d/sandbox-broker-clients.conf or /etc/tmpfiles.d/sb-cap-callers.conf,
# and never enabling or starting services. A checksum record at
# /usr/local/lib/hostside/hostside.sha256 marks which /usr/local/bin/hostside the
# script installed: a foreign hostside (one it did not install, or that differs from
# the record) is left alone under all modes. A run that finds something of an earlier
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
IMAGE_NAME="sandbox-base.ext4"

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

MODE="install"
MODE_SET=0
ROOT=""
CACHE=""
DRY_RUN=0
PURGE=0
ASSUME_YES=0
VERBOSE=0
TMP_FILES=()

cleanup() {
    local f
    if [ "${#TMP_FILES[@]}" -gt 0 ]; then
        for f in "${TMP_FILES[@]}"; do
            rm -f "$f"
        done
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage:
  scripts/install.sh [--root DIR] [--cache DIR] [--dry-run]
  scripts/install.sh --check [--dry-run]
  scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]

Options:
  --check      Run --check-config for sb-runner (as root), sb-cap (as sb-cap,
               skipped when /etc/sb-cap/config.toml does not exist) and
               sandbox-broker (as sandbox-broker).
  --uninstall  Stop and disable sandbox-broker, sb-cap and sb-runner, remove
               installed binaries, empty /opt directories, units, and managed
               tmpfiles/sysusers snippets. Keeps configs, keys, client/caller
               tmpfiles, state directories and users.
  --purge      With --uninstall: also delete configs, keys, client/caller
               tmpfiles, state directories, the two /run directories the tmpfiles
               snippets make, an empty /etc/sysusers.d, and the sandbox-broker
               and sb-cap users and groups. Prompts for 'yes'.
  --yes        With --uninstall --purge: skip the confirmation prompt.
  --verbose    With --uninstall only (exit 2 with the other modes): list every file,
               directory, unit, user and group that was already absent, instead of
               one line with their count.
  --root DIR   Operate on DIR as if it were / (prefixes paths, passes --root
               to systemd-sysusers/systemd-tmpfiles and --prefix to
               userdel/groupdel, skips systemctl).
  --cache DIR  Override the kernel/Firecracker cache directory (default:
               $XDG_CACHE_HOME/sandbox-broker or ~/.cache/sandbox-broker for
               SUDO_USER when run under sudo).
  --dry-run    Print each action without making changes. Needs neither root
               nor systemd (a real run's checks of them are skipped), so it can
               preview on a host that has neither.

A checksum record at /usr/local/lib/hostside/hostside.sha256 marks the
/usr/local/bin/hostside the script installed: --uninstall and --purge leave a
foreign hostside alone (one it did not install, or that differs from the
record), and install overwrites only its own or a byte-identical file.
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
        --dry-run)
            DRY_RUN=1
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
if [ "$VERBOSE" -eq 1 ] && [ "$MODE" != "uninstall" ]; then
    printf 'error: --verbose requires --uninstall\n' >&2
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
    local user_home=""
    if [ -n "${XDG_CACHE_HOME:-}" ]; then
        printf '%s\n' "${XDG_CACHE_HOME}/sandbox-broker"
        return 0
    fi
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        user_home=$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)
    fi
    if [ -z "$user_home" ]; then
        user_home="${HOME:-/root}"
    fi
    printf '%s\n' "${user_home}/.cache/sandbox-broker"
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

# True when /usr/local/bin/hostside is the one this script installed: the record exists as a regular
# file (not a symlink), its hash equals the binary's, and the binary itself is a regular file.
# Read-only, safe in a --dry-run.
hostside_is_ours() {
    local dst="${ROOT}/usr/local/bin/hostside"
    local rec="${ROOT}/usr/local/lib/hostside/hostside.sha256"
    [ -f "$rec" ] && [ ! -L "$rec" ] || return 1
    [ -f "$dst" ] && [ ! -L "$dst" ] || return 1
    local recorded_sha current_sha
    recorded_sha=$(<"$rec") || return 1
    [ -n "$recorded_sha" ] || return 1
    current_sha=$(sha256sum "$dst" | cut -d' ' -f1)
    [ "$current_sha" = "$recorded_sha" ]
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

# "the eight binaries" when all of a group was there, "5 of the eight binaries"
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
    local rel="/etc/tmpfiles.d/sandbox-broker-clients.conf"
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
# Operator-managed client socket directories for sandbox-broker.
# Created once by scripts/install.sh and never overwritten. Apply changes with:
#   systemd-tmpfiles --create /etc/tmpfiles.d/sandbox-broker-clients.conf
#
# One directory per unix-socket agent: owner sandbox-broker, group = that
# agent's configured group, setgid so the socket inside takes the group. The
# socket itself is 0660, and the broker also checks the peer's uid. A client
# whose jails must not see the broker's other sockets masks
# /run/sandbox-broker and binds back its own directory only (a drop-in on
# the client's unit, kept with the client's deployment).
#
# Uncomment and adapt one line per client agent:
#d /run/sandbox-broker/assistant  2750 sandbox-broker assistant-watch -
EOF
    rm -f "$tmp"
    install -o 0 -g 0 -m 0644 "$staged" "$tmp"
    mv -fT "$tmp" "$dst"
    rm -f "$staged"
    printf 'Created %s (add your client socket directories there; never overwritten).\n' "$dst"
}

# Create the operator-managed sb-cap host-caller tmpfiles snippet ONCE, if
# absent, as a commented template. Never replaces an existing file.
install_cap_callers_tmpfiles() {
    local rel="/etc/tmpfiles.d/sb-cap-callers.conf"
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
# Operator-managed host-caller socket directories for sb-cap.
# Created once by scripts/install.sh and never overwritten. Apply changes with:
#   systemd-tmpfiles --create /etc/tmpfiles.d/sb-cap-callers.conf
#
# One directory per agent on the host that calls the gateway itself ([host_callers.<name>]
# in its config): setgid, the agent's group, so the socket inside takes the group.
# The gateway also checks the peer's uid.
#
# Uncomment and adapt for each host agent that calls sb-cap directly:
#d /run/sb-cap/agents          0755 root   root    -
#d /run/sb-cap/agents/agent-b  2750 sb-cap agent-b -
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

run_check() {
    # Binary paths, config paths and users taken from deploy/*.service:
    #   sb-runner.service:      root,           /opt/sb-runner/sb-runner,          /etc/sandbox-broker/runner.toml
    #   sb-cap.service:         sb-cap,         /opt/sb-cap/sb-cap,                /etc/sb-cap/config.toml
    #   sandbox-broker.service: sandbox-broker, /opt/sandbox-broker/sandbox-broker, /etc/sandbox-broker/config.toml
    local runner_bin="/opt/sb-runner/sb-runner"
    local runner_cfg="/etc/sandbox-broker/runner.toml"
    local cap_bin="/opt/sb-cap/sb-cap"
    local cap_cfg="/etc/sb-cap/config.toml"
    local broker_bin="/opt/sandbox-broker/sandbox-broker"
    local broker_cfg="/etc/sandbox-broker/config.toml"
    local problems=()

    if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        problems+=("must run as root for --check (try: sudo $0 --check; or pass --dry-run)")
    fi
    if ! command -v setpriv >/dev/null 2>&1; then
        problems+=("missing required command: setpriv")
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
        printf '== checking sb-runner (%s) as root\n' "$runner_cfg"
        if ! "$runner_bin" --check-config "$runner_cfg"; then
            failed=1
        fi
    fi

    if [ ! -e "$cap_cfg" ]; then
        printf '== skipping sb-cap: %s does not exist\n' "$cap_cfg"
    elif [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] setpriv --reuid sb-cap --regid sb-cap --init-groups %s --check-config %s\n' "$cap_bin" "$cap_cfg"
    else
        printf '== checking sb-cap (%s) as sb-cap\n' "$cap_cfg"
        if ! setpriv --reuid sb-cap --regid sb-cap --init-groups "$cap_bin" --check-config "$cap_cfg"; then
            failed=1
        fi
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] setpriv --reuid sandbox-broker --regid sandbox-broker --init-groups %s --check-config %s\n' "$broker_bin" "$broker_cfg"
    else
        printf '== checking sandbox-broker (%s) as sandbox-broker\n' "$broker_cfg"
        if ! setpriv --reuid sandbox-broker --regid sandbox-broker --init-groups "$broker_bin" --check-config "$broker_cfg"; then
            failed=1
        fi
    fi

    return "$failed"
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
        if [ "$u" != "sb-cap" ]; then
            without_cap="${without_cap:+$without_cap }$u"
        fi
    done
    if [ -z "$without_cap" ]; then
        printf '       sudo systemctl enable --now sb-cap\n'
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
       ${ROOT}/etc/sandbox-broker/config.toml   (root:sandbox-broker, 0640)
       ${ROOT}/etc/sandbox-broker/runner.toml   (root:root, 0644)
       ${ROOT}/etc/sb-cap/config.toml           (optional; root:sb-cap, 0640, keys in ${ROOT}/etc/sb-cap/keys/ as sb-cap 0400)
     If enabling capabilities in runner.toml, set cap_service_uid to \`id -u sb-cap\`.
     Add your client agent socket directories to ${ROOT}/etc/tmpfiles.d/sandbox-broker-clients.conf and run:
       sudo systemd-tmpfiles --create /etc/tmpfiles.d/sandbox-broker-clients.conf
     If host agents call sb-cap directly, add their socket directories to ${ROOT}/etc/tmpfiles.d/sb-cap-callers.conf and run:
       sudo systemd-tmpfiles --create /etc/tmpfiles.d/sb-cap-callers.conf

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
# enabled and those that are not, both space-separated, in the order sb-cap,
# sb-runner, sandbox-broker.
upgrade_summary() {
    local existing="$1" n_binaries="$2" n_kernel="$3" n_image="$4" n_units="$5"
    local n_sysusers="$6" n_tmpfiles="$7" units_changed="$8" n_configs="$9" foreign_hostside="${10:-0}"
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
        "the eight binaries:8:${n_binaries}"
        "the kernel file:1:${n_kernel}"
        "the guest image:1:${n_image}"
        "the three units:3:${n_units}"
        "the sysusers snippet:1:${n_sysusers}"
        "the two program tmpfiles files:2:${n_tmpfiles}"
    )
    local g label total there phrase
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
        # When a foreign (kept) hostside is present, it must not be counted
        # as absent: the foreign path was there (kept).  Add it to the
        # "there" count so part_absent excludes it from the absent total.
        if [ "$foreign_hostside" -eq 1 ] && [ "$label" = "the eight binaries" ]; then
            phrase=$(part_absent "$label" "$total" "$((there + foreign_hostside))")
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
        if [ "$foreign_hostside" -eq 1 ]; then
            printf "Replaced: nothing, as none of the project's files was there; every one is installed anew except /usr/local/bin/hostside, which was not this script's and was left.\n"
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
        *" sb-runner "*) note="${note}; a restart of sb-runner ends every guest" ;;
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
        printf '  %d. Could not ask systemctl which units are enabled. For each service you use that is enabled, restart it when it may take its new binary (a stopped one starts; a restart of sb-runner ends every guest):\n' "$step"
        printf '       sudo systemctl restart sb-runner sandbox-broker\n'
        printf '     or, with the capability gateway:\n       sudo systemctl restart sb-cap sb-runner sandbox-broker\n'
        printf '     and enable and start each one that is not enabled (as none is after an --uninstall, which disabled the units):\n'
        printf '       sudo systemctl enable --now sb-runner sandbox-broker\n'
        printf '     or, with the capability gateway:\n       sudo systemctl enable --now sb-cap sb-runner sandbox-broker\n'
    fi
}

run_install() {
    local target_release="${REPO_ROOT}/target/release"
    local fc_dir="${CACHE}/firecracker-${FC_VERSION}/release/release-${FC_VERSION}-x86_64"
    local kernel_src="${CACHE}/kernel/${KERNEL_NAME}"
    local image_src="${REPO_ROOT}/image/out/${IMAGE_NAME}"
    local deploy_dir="${REPO_ROOT}/deploy"

    local problems=()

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
    if ! command -v cmp >/dev/null 2>&1; then
        problems+=("missing required command: cmp")
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
        problems+=("missing required command: sha256sum")
    fi

    local bin
    for bin in sandbox-broker sb-runner sb-proxy sb-cap-front sb-cap hostside; do
        if [ ! -f "${target_release}/${bin}" ]; then
            problems+=("missing ${target_release}/${bin} (build with: cargo build --release --locked)")
        elif [ ! -x "${target_release}/${bin}" ]; then
            problems+=("not executable: ${target_release}/${bin} (rebuild with: cargo build --release --locked)")
        fi
    done

    local fc_bin
    for fc_bin in "jailer-${FC_VERSION}-x86_64" "firecracker-${FC_VERSION}-x86_64"; do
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

    local deploy_file
    for deploy_file in \
        sandbox-broker.sysusers.conf \
        sandbox-broker.service \
        sb-runner.service \
        sb-cap.service \
        sandbox-broker.tmpfiles.conf \
        sb-cap.tmpfiles.conf; do
        if [ ! -f "${deploy_dir}/${deploy_file}" ]; then
            problems+=("missing ${deploy_dir}/${deploy_file} (expected in repository checkout)")
        fi
    done

    if [ "${#problems[@]}" -gt 0 ]; then
        local p
        for p in "${problems[@]}"; do
            printf 'error: %s\n' "$p" >&2
        done
        return 1
    fi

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
    local foreign_hostside=0
    for p in \
        /etc/systemd/system/sandbox-broker.service \
        /etc/systemd/system/sb-runner.service \
        /etc/systemd/system/sb-cap.service \
        /opt/sandbox-broker/sandbox-broker \
        /opt/sb-runner/sb-runner \
        /opt/sb-runner/sb-proxy \
        /opt/sb-runner/sb-cap-front \
        /opt/sb-runner/jailer \
        /opt/sb-runner/firecracker \
        /opt/sb-cap/sb-cap \
        /usr/local/bin/hostside \
        /etc/sysusers.d/sandbox-broker.conf \
        /etc/tmpfiles.d/sandbox-broker.conf \
        /etc/tmpfiles.d/sb-cap.conf \
        "/var/lib/sb-runner/images/${KERNEL_NAME}" \
        "/var/lib/sb-runner/images/${IMAGE_NAME}" \
        /etc/sandbox-broker/config.toml \
        /etc/sandbox-broker/runner.toml \
        /etc/sb-cap/config.toml; do
        if path_present "${ROOT}${p}"; then
            if [ -z "$existing" ]; then
                existing="${ROOT}${p}"
            fi
            case "$p" in
                /opt/*) n_binaries=$((n_binaries + 1)) ;;
                /usr/local/bin/hostside)
                    if hostside_is_ours; then
                        n_binaries=$((n_binaries + 1))  # ours
                    elif [ -f "${ROOT}/usr/local/bin/hostside" ] && [ ! -L "${ROOT}/usr/local/bin/hostside" ] \
                        && cmp -s "${target_release}/hostside" "${ROOT}/usr/local/bin/hostside" 2>/dev/null; then
                        n_binaries=$((n_binaries + 1))  # byte-identical
                    else
                        foreign_hostside=1  # foreign or not a regular file — leave
                    fi
                    ;;
                "/var/lib/sb-runner/images/${KERNEL_NAME}") n_kernel=1 ;;
                "/var/lib/sb-runner/images/${IMAGE_NAME}") n_image=1 ;;
                /etc/systemd/*) n_units=$((n_units + 1)) ;;
                /etc/sysusers.d/*) n_sysusers=1 ;;
                /etc/tmpfiles.d/*) n_tmpfiles=$((n_tmpfiles + 1)) ;;
                *.toml) n_configs=$((n_configs + 1)) ;;
            esac
        fi
    done
    if path_present "${ROOT}/etc/sandbox-broker"; then
        broker_dir_there=1
    fi
    if path_present "${ROOT}/etc/sb-cap"; then
        cap_dir_there=1
    fi
    if path_present "${ROOT}/etc/tmpfiles.d/sandbox-broker-clients.conf"; then
        clients_there=1
    fi
    if path_present "${ROOT}/etc/tmpfiles.d/sb-cap-callers.conf"; then
        callers_there=1
    fi
    if path_present "${ROOT}/var/lib/sb-runner"; then
        runner_state_there=1
    fi
    if path_present "${ROOT}/var/lib/sandbox-broker"; then
        broker_state_there=1
    fi
    if path_present "${ROOT}/var/lib/sb-cap"; then
        cap_state_there=1
    fi

    # For the summary of a run that found something: what it keeps, each item there
    # now, and what it makes that is not the project's own (each absent now).
    local kept_items="" created_items=""
    local -a config_dirs=() other_state_dirs=()
    if [ "$broker_dir_there" -eq 1 ]; then
        config_dirs+=("${ROOT}/etc/sandbox-broker")
    fi
    if [ "$cap_dir_there" -eq 1 ]; then
        config_dirs+=("${ROOT}/etc/sb-cap")
    fi
    if [ "${#config_dirs[@]}" -gt 0 ]; then
        kept_items+="everything under $(join_and "${config_dirs[@]}") (configs, fragments, keys)"$'\n'
    fi
    if [ "$clients_there" -eq 1 ]; then
        kept_items+="${ROOT}/etc/tmpfiles.d/sandbox-broker-clients.conf (yours, never replaced)"$'\n'
    else
        created_items+="${ROOT}/etc/tmpfiles.d/sandbox-broker-clients.conf (a commented template, never to be replaced)"$'\n'
    fi
    if [ "$callers_there" -eq 1 ]; then
        kept_items+="${ROOT}/etc/tmpfiles.d/sb-cap-callers.conf (yours, never replaced)"$'\n'
    else
        created_items+="${ROOT}/etc/tmpfiles.d/sb-cap-callers.conf (a commented template, never to be replaced)"$'\n'
    fi
    if [ "$broker_dir_there" -eq 0 ]; then
        created_items+="${ROOT}/etc/sandbox-broker (a directory, empty: no config file is written)"$'\n'
    fi
    if [ "$cap_dir_there" -eq 0 ]; then
        created_items+="${ROOT}/etc/sb-cap (a directory; its conf.d/ and keys/ are empty: no config file is written)"$'\n'
    fi
    if [ "$runner_state_there" -eq 1 ]; then
        kept_items+="everything under ${ROOT}/var/lib/sb-runner but the kernel file and the guest image"$'\n'
    fi
    if [ "$broker_state_there" -eq 1 ]; then
        other_state_dirs+=("${ROOT}/var/lib/sandbox-broker")
    fi
    if [ "$cap_state_there" -eq 1 ]; then
        other_state_dirs+=("${ROOT}/var/lib/sb-cap")
    fi
    if [ "${#other_state_dirs[@]}" -gt 0 ]; then
        kept_items+="everything under $(join_and "${other_state_dirs[@]}")"$'\n'
    fi
    if [ "$foreign_hostside" -eq 1 ]; then
        kept_items+="${ROOT}/usr/local/bin/hostside (not this script's install)"$'\n'
    fi
    local units_changed=0

    # 1. Users (sysusers.d; project-owned snippet replaced on every run).
    ensure_dir 0755 root root /etc/sysusers.d
    install_upgrade 0644 "${deploy_dir}/sandbox-broker.sysusers.conf" /etc/sysusers.d/sandbox-broker.conf
    if [ -n "$ROOT" ]; then
        run_cmd systemd-sysusers --root "$ROOT" "${ROOT}/etc/sysusers.d/sandbox-broker.conf"
    else
        run_cmd systemd-sysusers /etc/sysusers.d/sandbox-broker.conf
    fi

    # 2. Binaries (always upgraded in place).
    ensure_dir 0755 root root /opt/sandbox-broker
    ensure_dir 0755 root root /opt/sb-runner
    ensure_dir 0755 root root /opt/sb-cap
    ensure_dir 0755 root root /usr/local/bin
    install_upgrade 0755 "${target_release}/sandbox-broker" /opt/sandbox-broker/sandbox-broker
    install_upgrade 0755 "${target_release}/sb-runner" /opt/sb-runner/sb-runner
    install_upgrade 0755 "${target_release}/sb-proxy" /opt/sb-runner/sb-proxy
    install_upgrade 0755 "${target_release}/sb-cap-front" /opt/sb-runner/sb-cap-front
    install_upgrade 0755 "${fc_dir}/jailer-${FC_VERSION}-x86_64" /opt/sb-runner/jailer
    install_upgrade 0755 "${fc_dir}/firecracker-${FC_VERSION}-x86_64" /opt/sb-runner/firecracker
    install_upgrade 0755 "${target_release}/sb-cap" /opt/sb-cap/sb-cap
    if [ "$foreign_hostside" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 0 ]; then
            printf '%s was left because this script did not install it (remove it and re-run, or copy target/release/hostside there by hand).\n' "${ROOT}/usr/local/bin/hostside"
        else
            printf '[dry-run] %s would be left because this script did not install it\n' "${ROOT}/usr/local/bin/hostside"
        fi
    else
        install_upgrade 0755 "${target_release}/hostside" /usr/local/bin/hostside
        ensure_dir 0755 root root /usr/local/lib/hostside
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] write sha256sum of %s to %s\n' \
                "${target_release}/hostside" "${ROOT}/usr/local/lib/hostside/hostside.sha256"
        else
            local hash_tmp
            hash_tmp=$(mktemp)
            TMP_FILES+=("$hash_tmp")
            sha256sum "${target_release}/hostside" | cut -d' ' -f1 > "$hash_tmp"
            install_upgrade 0644 "$hash_tmp" /usr/local/lib/hostside/hostside.sha256
        fi
    fi

    # 3. Kernel and guest image (under runner's state_dir so hard links share one filesystem).
    ensure_dir 0700 root root /var/lib/sb-runner
    ensure_dir 0755 root root /var/lib/sb-runner/images
    install_upgrade_sparse 0444 "$kernel_src" "/var/lib/sb-runner/images/${KERNEL_NAME}"
    install_upgrade_sparse 0444 "$image_src" "/var/lib/sb-runner/images/${IMAGE_NAME}"

    # 4. Systemd units and tmpfiles snippets (project-owned files replaced on every run;
    #    operator client/caller tmpfiles templates created once if absent).
    ensure_dir 0755 root root /etc/systemd/system
    for unit in sandbox-broker.service sb-runner.service sb-cap.service; do
        # A unit that is a regular file equal to deploy/'s is replaced by its own content.
        if [ ! -f "${ROOT}/etc/systemd/system/${unit}" ] \
            || [ -L "${ROOT}/etc/systemd/system/${unit}" ] \
            || ! cmp -s "${deploy_dir}/${unit}" "${ROOT}/etc/systemd/system/${unit}"; then
            units_changed=$((units_changed + 1))
        fi
        install_upgrade 0644 "${deploy_dir}/${unit}" "/etc/systemd/system/${unit}"
    done

    ensure_dir 0755 root root /etc/tmpfiles.d
    install_upgrade 0644 "${deploy_dir}/sandbox-broker.tmpfiles.conf" /etc/tmpfiles.d/sandbox-broker.conf
    install_upgrade 0644 "${deploy_dir}/sb-cap.tmpfiles.conf" /etc/tmpfiles.d/sb-cap.conf
    install_clients_tmpfiles
    install_cap_callers_tmpfiles

    if [ -n "$ROOT" ]; then
        run_cmd systemd-tmpfiles --root "$ROOT" --create \
            "${ROOT}/etc/tmpfiles.d/sandbox-broker.conf" \
            "${ROOT}/etc/tmpfiles.d/sb-cap.conf"
    else
        run_cmd systemd-tmpfiles --create \
            /etc/tmpfiles.d/sandbox-broker.conf \
            /etc/tmpfiles.d/sb-cap.conf
        run_cmd systemctl daemon-reload
    fi

    # 5. Config directories (never writes config files or alters existing directories).
    ensure_dir 0750 root sandbox-broker /etc/sandbox-broker
    ensure_dir 0750 root sb-cap /etc/sb-cap
    ensure_dir 0750 root sb-cap /etc/sb-cap/conf.d
    ensure_dir 0700 sb-cap sb-cap /etc/sb-cap/keys

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '\n[dry-run] nothing was done; a real run would end with this summary:\n'
    fi
    if [ -n "$existing" ]; then
        # Which units are enabled, for the advice: known on a live / (systemctl) and
        # under --root DIR (the wants link); unknown only without systemctl on a live
        # /, where a --dry-run alone runs (the preflight refuses a real run there).
        local enabled_units="" other_units="" units_state_known=1 u state
        for u in sb-cap sb-runner sandbox-broker; do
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
            "$units_changed" "$n_configs" "$foreign_hostside" "$kept_items" "$created_items" \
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
       sudo systemctl enable --now sb-runner sandbox-broker
     or, with the capability gateway:
       sudo systemctl enable --now sb-cap sb-runner sandbox-broker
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

    # Stop/disable order: broker, cap, then runner (stopping sb-runner ends
    # every guest because sb-runner.service uses KillMode=control-group).
    local units=(
        sandbox-broker.service
        sb-cap.service
        sb-runner.service
    )
    local managed_files=(
        /opt/sandbox-broker/sandbox-broker
        /opt/sb-runner/sb-runner
        /opt/sb-runner/sb-proxy
        /opt/sb-runner/sb-cap-front
        /opt/sb-runner/jailer
        /opt/sb-runner/firecracker
        /opt/sb-cap/sb-cap
        /usr/local/bin/hostside
        /usr/local/lib/hostside/hostside.sha256
        /etc/systemd/system/sandbox-broker.service
        /etc/systemd/system/sb-runner.service
        /etc/systemd/system/sb-cap.service
        /etc/tmpfiles.d/sandbox-broker.conf
        /etc/tmpfiles.d/sb-cap.conf
        /etc/sysusers.d/sandbox-broker.conf
    )
    local managed_opt_dirs=(
        /opt/sandbox-broker
        /opt/sb-runner
        /opt/sb-cap
    )
    # The managed files in each of them, space-separated, in the same order: the
    # directory goes once nothing else is in it.
    local managed_opt_names=(
        "sandbox-broker"
        "sb-runner sb-proxy sb-cap-front jailer firecracker"
        "sb-cap"
    )
    local kept_paths=(
        /etc/sandbox-broker
        /etc/sb-cap
        /etc/tmpfiles.d/sandbox-broker-clients.conf
        /etc/tmpfiles.d/sb-cap-callers.conf
        /var/lib/sb-runner
        /var/lib/sandbox-broker
        /var/lib/sb-cap
    )
    # The two /run directories the tmpfiles snippets make. /run/sb-runner is not among
    # them: it is the runner unit's RuntimeDirectory=, which systemd removes when the
    # unit stops, so this script neither keeps nor deletes it (one line says so below).
    local runtime_dirs=(
        /run/sandbox-broker
        /run/sb-cap
    )
    local program_users=(
        sandbox-broker
        sb-cap
    )

    local rel dst u unit load_state item link_target i
    local runner_unit_there=0

    # For --purge, print the full list of what will be deleted and confirm
    # BEFORE stopping services or deleting anything.
    if [ "$PURGE" -eq 1 ]; then
        local purge_plan=()
        for rel in "${managed_files[@]}"; do
            dst="${ROOT}${rel}"
            if [ "$rel" = "/usr/local/bin/hostside" ] && { [ -L "$dst" ] || [ -e "$dst" ]; } && ! hostside_is_ours; then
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
        if [ -d "$dst" ] && [ ! -L "$dst" ] && ! dir_has_unmanaged "$dst" sandbox-broker.conf; then
            purge_plan+=("${dst} (if empty)")
        fi
        dst="${ROOT}/usr/local/lib/hostside"
        if [ -d "$dst" ] && [ ! -L "$dst" ] && ! dir_has_unmanaged "$dst" hostside.sha256; then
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

    # 1. Stop and disable units (skipped when --root DIR is set).
    if [ -z "$ROOT" ]; then
        for unit in "${units[@]}"; do
            load_state=$(systemctl show -p LoadState --value "$unit" 2>/dev/null || true)
            if [ -e "/etc/systemd/system/${unit}" ] || [ -L "/etc/systemd/system/${unit}" ] || { [ -n "$load_state" ] && [ "$load_state" != "not-found" ]; }; then
                if [ "$unit" = "sb-runner.service" ]; then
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
        if path_present "${ROOT}/etc/systemd/system/sb-runner.service"; then
            runner_unit_there=1
        fi
    fi

    local foreign_hostside_kept=0

    # 2. Remove managed binaries, units, tmpfiles and sysusers snippets.
    for rel in "${managed_files[@]}"; do
        dst="${ROOT}${rel}"
        # For hostside at /usr/local/bin, verify it is the one we installed
        # (not a foreign binary placed there by the operator or another package).
        if [ "$rel" = "/usr/local/bin/hostside" ] && ! hostside_is_ours; then
            if { [ -L "$dst" ] || [ -e "$dst" ]; }; then
                # Foreign binary or no install record — leave it alone
                foreign_hostside_kept=1
                if [ "$VERBOSE" -eq 1 ]; then
                    printf '  %s (foreign binary, left alone)\n' "$dst"
                fi
                continue
            fi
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
        if dir_has_unmanaged "$dst" hostside.sha256; then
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
            if dir_has_unmanaged "$dst" sandbox-broker.conf; then
                kept_nonempty_dirs+=("$dst")
            elif [ "$DRY_RUN" -eq 0 ] && ! rmdir "$dst" 2>/dev/null; then
                kept_nonempty_dirs+=("$dst")
            fi
        fi
        local abs_root=""
        if [ -n "$ROOT" ] && [ -d "$ROOT" ]; then
            abs_root=$(cd "$ROOT" && pwd)
        fi

        local had_group
        for u in "${program_users[@]}"; do
            had_group=0
            if group_exists "$u"; then
                had_group=1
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
            if [ "$had_group" -eq 0 ]; then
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

        if [ "$foreign_hostside_kept" -eq 1 ]; then
            kept_items+=("${ROOT}/usr/local/bin/hostside (foreign binary)")
        fi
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
        if [ "$foreign_hostside_kept" -eq 1 ]; then
            printf 'Kept (foreign binary, left alone):\n'
            printf '  %s\n' "${ROOT}/usr/local/bin/hostside"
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
        printf '%s is the RuntimeDirectory= of the runner unit: systemd removes it when the unit stops, so it is neither kept nor deleted here.\n' "${ROOT}/run/sb-runner"
    fi

    if [ "${#failures[@]}" -gt 0 ]; then
        printf 'Failed to remove:\n' >&2
        for item in "${failures[@]}"; do
            printf '  %s\n' "$item" >&2
        done
        return 1
    fi
}

if [ "$MODE" = "check" ]; then
    run_check
elif [ "$MODE" = "uninstall" ]; then
    run_uninstall
else
    run_install
fi

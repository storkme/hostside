#!/usr/bin/env bash
# Test scripts/install.sh against temporary --root directories and (inside a
# throwaway container) against live / using fake built files created in a
# temporary checkout copy (no cargo build, kernel fetch or guest image build
# needed). 19 sections.
#
# A --dry-run must print the lists the real run prints right after it (Kept (not empty)
# included), every path a --root run's summary names must be under the root while every
# command it prints for the operator is the host's (no staging root in it), each summary
# names only what the run found, kept or made, and a --dry-run must run on a host without
# systemd; the sections say so where they check it. Every --purge call without --yes runs
# under setsid -w, or on a pseudo-terminal on purpose: with a controlling tty (docker
# run -t) a prompt that should not come would hang there instead of failing.
#
# Run as root inside a throwaway Debian container with systemd installed (SYS_PTRACE lets userdel
# see other users' processes, as on a real host):
#   docker run --rm --cap-add SYS_PTRACE -v "$PWD:/src:ro" debian:stable bash -c \
#     'apt-get update -qq && apt-get install -y -qq systemd >/dev/null && bash /src/scripts/test_install.sh'
set -euo pipefail

FC_VERSION="v1.18.0"
KERNEL_NAME="vmlinux-6.18.62"
# install.sh uses the Firecracker build of the host's architecture, so the fake cache holds that one.
case "$(uname -m)" in
    aarch64 | arm64) FC_ARCH="aarch64" ;;
    *) FC_ARCH="x86_64" ;;
esac
IMAGE_NAME="sandbox-base.ext4"

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

SRC_REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
    printf 'error: scripts/test_install.sh must run as root (see header comment for docker command)\n' >&2
    exit 1
fi

# Guard: later sections test --check and live uninstall without --root against /.
# Refuse to run outside a throwaway container.
PID1_COMM=""
if [ -r /proc/1/comm ]; then
    PID1_COMM=$(< /proc/1/comm)
fi
if [ -f /.dockerenv ]; then
    CONTAINER_REASON="/.dockerenv present"
elif [ -n "$PID1_COMM" ] && [ "$PID1_COMM" != "systemd" ]; then
    CONTAINER_REASON="PID 1 is '${PID1_COMM}', not systemd"
else
    printf 'error: refusing to run outside a container (/.dockerenv absent and PID 1 is %s)\n' "${PID1_COMM:-unknown}" >&2
    exit 1
fi

for cmd in systemd-sysusers systemd-tmpfiles install stat sha256sum userdel groupdel setpriv setsid script timeout truncate cmp diff awk comm; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        printf 'error: missing required command: %s\n' "$cmd" >&2
        exit 1
    fi
done

TMP_DIR=$(mktemp -d)
CREATED_SYSTEMD_DIR=0
cleanup() {
    if [ "$CREATED_SYSTEMD_DIR" -eq 1 ]; then
        rmdir /run/systemd/system 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

FAKE_REPO="${TMP_DIR}/repo"
FAKE_CACHE="${TMP_DIR}/cache"
STAGE="${TMP_DIR}/stage"
DRY_STAGE="${TMP_DIR}/dry-stage"
EMPTY_CACHE="${TMP_DIR}/empty-cache"

mkdir -p \
    "${FAKE_REPO}/scripts" \
    "${FAKE_REPO}/deploy" \
    "${FAKE_REPO}/target/release" \
    "${FAKE_REPO}/image/out" \
    "${FAKE_CACHE}/kernel" \
    "${FAKE_CACHE}/firecracker-${FC_VERSION}/release/release-${FC_VERSION}-${FC_ARCH}" \
    "$STAGE" \
    "$DRY_STAGE" \
    "$EMPTY_CACHE"

install -m 0755 "${SRC_REPO}/scripts/install.sh" "${FAKE_REPO}/scripts/install.sh"
install -m 0644 "${SRC_REPO}/scripts/starter.sh" "${FAKE_REPO}/scripts/starter.sh"

# A directory for PATH with every executable of the usual directories but cmp: an install
# run with it must stop at the preflight, naming cmp.
NOCMP_BIN="${TMP_DIR}/nocmp-bin"
mkdir -p "$NOCMP_BIN"
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        if [ -f "$f" ] && [ -x "$f" ] && [ "${f##*/}" != "cmp" ]; then
            ln -sf "$f" "${NOCMP_BIN}/${f##*/}"
        fi
    done
done
[ ! -e "${NOCMP_BIN}/cmp" ] || fail "nocmp-bin holds a cmp"
command -v cmp >/dev/null 2>&1 || fail "cmp is missing for the test itself"
# The same without systemd's three tools (systemd-sysusers, systemd-tmpfiles, systemctl):
# an install run with it, on the live /, must stop at the preflight under --dry-run alone
# not at all (section 1, and section 15's fallback).
NOSYS_BIN="${TMP_DIR}/nosys-bin"
mkdir -p "$NOSYS_BIN"
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        if [ -f "$f" ] && [ -x "$f" ]; then
            case "${f##*/}" in
                systemd-sysusers|systemd-tmpfiles|systemctl) continue ;;
            esac
            ln -sf "$f" "${NOSYS_BIN}/${f##*/}"
        fi
    done
done
for tool in systemd-sysusers systemd-tmpfiles systemctl; do
    if [ -e "${NOSYS_BIN}/${tool}" ]; then
        fail "nosys-bin holds ${tool}"
    fi
    command -v "$tool" >/dev/null 2>&1 || fail "${tool} is missing for the test itself"
done
for f in \
    hostside.sysusers.conf \
    hostsided.service \
    hostside-runner.service \
    hostside-gateway.service \
    hostside.tmpfiles.conf \
    hostside-gateway.tmpfiles.conf; do
    install -m 0644 "${SRC_REPO}/deploy/${f}" "${FAKE_REPO}/deploy/${f}"
done

SPARSE_IMAGE_BYTES=16777216
SPARSE_KERNEL_BYTES=2097152

write_fake_artifacts() {
    local tag="$1"
    local bin
    for bin in hostsided hostside-check hostside-runner hostside-proxy hostside-gateway-front hostside-gateway hostside; do
        printf '%s-%s\n' "$tag" "$bin" > "${FAKE_REPO}/target/release/${bin}"
        chmod 0755 "${FAKE_REPO}/target/release/${bin}"
    done
    local fc_dir="${FAKE_CACHE}/firecracker-${FC_VERSION}/release/release-${FC_VERSION}-${FC_ARCH}"
    printf '%s-jailer\n' "$tag" > "${fc_dir}/jailer-${FC_VERSION}-${FC_ARCH}"
    printf '%s-firecracker\n' "$tag" > "${fc_dir}/firecracker-${FC_VERSION}-${FC_ARCH}"
    chmod 0755 "${fc_dir}/jailer-${FC_VERSION}-${FC_ARCH}" "${fc_dir}/firecracker-${FC_VERSION}-${FC_ARCH}"

    # Make kernel and guest image genuinely sparse so hole preservation is verified.
    printf '%s-kernel\n' "$tag" > "${FAKE_CACHE}/kernel/${KERNEL_NAME}"
    truncate -s "$SPARSE_KERNEL_BYTES" "${FAKE_CACHE}/kernel/${KERNEL_NAME}"
    printf '%s-image\n' "$tag" > "${FAKE_REPO}/image/out/${IMAGE_NAME}"
    truncate -s "$SPARSE_IMAGE_BYTES" "${FAKE_REPO}/image/out/${IMAGE_NAME}"
}

assert_entry() {
    local kind="$1" path="$2" want_owner="$3" want_mode="$4"
    case "$kind" in
        f) [ -f "$path" ] && [ ! -L "$path" ] || fail "expected regular file: $path" ;;
        d) [ -d "$path" ] && [ ! -L "$path" ] || fail "expected directory: $path" ;;
        *) fail "unknown kind: $kind" ;;
    esac
    local got_owner got_mode
    got_owner=$(stat -c '%u:%g' "$path")
    got_mode=$(stat -c '%a' "$path")
    if [ "$got_owner" != "$want_owner" ]; then
        fail "${path}: owner is ${got_owner}, expected ${want_owner}"
    fi
    if [ "$got_mode" != "$want_mode" ]; then
        fail "${path}: mode is ${got_mode}, expected ${want_mode}"
    fi
}

assert_content() {
    local path="$1" want="$2"
    local got
    got=$(<"$path")
    if [ "$got" != "$want" ]; then
        fail "${path}: content is '${got}', expected '${want}'"
    fi
}

assert_sparse_copy() {
    local src="$1" dst="$2" want_size="$3"
    cmp -s "$src" "$dst" || fail "installed sparse file differs from source: $dst"
    local src_blocks dst_blocks dst_size
    dst_size=$(stat -c '%s' "$dst")
    [ "$dst_size" -eq "$want_size" ] || fail "${dst}: apparent size is ${dst_size}, expected ${want_size}"
    src_blocks=$(stat -c '%b' "$src")
    dst_blocks=$(stat -c '%b' "$dst")
    if [ $((src_blocks * 512)) -lt $((want_size / 4)) ]; then
        if [ $((dst_blocks * 512)) -ge $((want_size / 4)) ]; then
            fail "${dst}: lost sparse holes (allocated $((dst_blocks * 512)) of ${want_size} bytes; source used $((src_blocks * 512)))"
        fi
    fi
}

assert_absent() {
    local path="$1"
    if [ -e "$path" ] || [ -L "$path" ]; then
        fail "expected path to be absent: $path"
    fi
}

assert_user_present() {
    local stage="$1" user="$2"
    awk -F: -v u="$user" '$1 == u { found=1; exit } END { exit !found }' "${stage}/etc/passwd" \
        || fail "expected user '${user}' in ${stage}/etc/passwd"
}

assert_user_absent() {
    local stage="$1" user="$2"
    if [ -f "${stage}/etc/passwd" ] && awk -F: -v u="$user" '$1 == u { found=1; exit } END { exit !found }' "${stage}/etc/passwd"; then
        fail "expected user '${user}' to be absent from ${stage}/etc/passwd"
    fi
}

assert_group_present() {
    local stage="$1" grp="$2"
    awk -F: -v g="$grp" '$1 == g { found=1; exit } END { exit !found }' "${stage}/etc/group" \
        || fail "expected group '${grp}' in ${stage}/etc/group"
}

assert_group_absent() {
    local stage="$1" grp="$2"
    if [ -f "${stage}/etc/group" ] && awk -F: -v g="$grp" '$1 == g { found=1; exit } END { exit !found }' "${stage}/etc/group"; then
        fail "expected group '${grp}' to be absent from ${stage}/etc/group"
    fi
}

snapshot_stage() {
    local stage="$1" out="$2"
    {
        find "$stage" -mindepth 1 -printf '%u:%g %m %y %p\n' | LC_ALL=C sort
        printf -- '---\n'
        find "$stage" -type f | LC_ALL=C sort | while IFS= read -r f; do
            sha256sum "$f"
        done
    } > "$out"
}

# The items of a printed list: the lines under header $2 in file $1, until a line that
# is not indented, without their two leading spaces.
list_block() {
    awk -v header="$2" '
        $0 == header { in_block=1; next }
        in_block && /^  / { sub(/^  /, ""); print; next }
        in_block { exit }
    ' "$1"
}

# A summary: from its first line to the end of the output (a first install's, or one of the
# three headings of a run that found something).
summary_block() {
    sed -n '/^Installed hostside binaries\|^Upgraded an existing install\|^Installed over /,$p' "$1"
}

# Every path a --root run's lists and summaries print is under the root, and every
# command it prints for the operator (a line that begins with sudo) is the host's: once
# the root's /etc, /var, /opt and /run are struck out of its output, the [dry-run]
# action lines (they pass --root DIR themselves) and the command lines aside, none of
# the four is left; and no command line holds the root (a reported path is the staged one,
# a command to run on the host names the host's).
assert_paths_prefixed() {
    local out="$1" stage="$2" label="$3" text commands
    [ -n "$stage" ] || fail "${label}: assert_paths_prefixed needs a root"
    text=$(grep -v '^\[dry-run\]' "$out" | grep -v '^ *sudo ' || true)
    for d in etc var opt run; do
        text=${text//"${stage}/${d}/"/@}
    done
    if grep -Eq '/(etc|var|opt|run)/' <<< "$text"; then
        fail "${label}: a path was printed without the --root prefix: $(grep -E '/(etc|var|opt|run)/' <<< "$text" | head -1)"
    fi
    commands=$(grep '^ *sudo ' "$out" || true)
    if grep -Fq "$stage" <<< "$commands"; then
        fail "${label}: a command for the host carries the --root prefix: $(grep -F "$stage" <<< "$commands" | head -1)"
    fi
}

# A --dry-run of an install ends with the summary the real run right after it prints.
assert_dry_summary_matches() {
    local dry="$1" real="$2" label="$3"
    if ! diff -u <(summary_block "$dry") <(summary_block "$real") > "${TMP_DIR}/dry-summary.diff"; then
        cat "${TMP_DIR}/dry-summary.diff" >&2
        fail "${label}: the --dry-run's summary differs from the real run's"
    fi
}

# A --dry-run of an --uninstall or a --purge prints the lists of the real run right after
# it on the same state: its output without the [dry-run] action lines is the real one.
assert_dry_lists_match() {
    local dry="$1" real="$2" label="$3"
    if ! diff -u <(grep -v '^\[dry-run\]' "$dry") "$real" > "${TMP_DIR}/dry-lists.diff"; then
        cat "${TMP_DIR}/dry-lists.diff" >&2
        fail "${label}: the --dry-run's lists differ from the real run's"
    fi
}

# Runs a command and expects it refused with exit 2; its output is in REFUSED_OUT.
REFUSED_OUT=""
assert_refused() {
    local rc=0
    if REFUSED_OUT=$("$@" 2>&1); then
        fail "expected exit 2, got 0: $*"
    else
        rc=$?
    fi
    if [ "$rc" -ne 2 ]; then
        fail "expected exit 2, got ${rc}: $* (${REFUSED_OUT})"
    fi
}

write_fake_artifacts "v1"

printf '== 1. preflight fails cleanly when cache files are missing (and --check refuses --root)\n'
err_out=$(mktemp "${TMP_DIR}/err.XXXXXX")
if "${FAKE_REPO}/scripts/install.sh" --root "$DRY_STAGE" --cache "$EMPTY_CACHE" > /dev/null 2> "$err_out"; then
    fail "expected install.sh to fail with missing cache files"
fi
grep -q 'image/fetch-kernel.sh' "$err_out" || fail "missing build-step hint in error output"
if [ -n "$(find "$DRY_STAGE" -mindepth 1 -maxdepth 1)" ]; then
    fail "failed preflight modified ${DRY_STAGE}"
fi

check_root_err=$(mktemp "${TMP_DIR}/check-root-err.XXXXXX")
if "${FAKE_REPO}/scripts/install.sh" --check --root "$DRY_STAGE" > /dev/null 2> "$check_root_err"; then
    fail "expected --check --root to be refused"
fi
grep -Fq -- '--root' "$check_root_err" || fail "--check --root error did not explain why"
if "${FAKE_REPO}/scripts/install.sh" --check --root "$DRY_STAGE" --dry-run > /dev/null 2> "$check_root_err"; then
    fail "expected --check --root --dry-run to be refused"
fi

# Without cmp on PATH the preflight names it and stops before writing anything: a missing
# cmp, negated in the units' comparison, would else count every unit as changed.
NOCMP_ERR="${TMP_DIR}/nocmp.err"
if PATH="${NOCMP_BIN}" "${FAKE_REPO}/scripts/install.sh" --root "$DRY_STAGE" --cache "$FAKE_CACHE" > /dev/null 2> "$NOCMP_ERR"; then
    fail "expected install.sh to fail without cmp on PATH"
fi
grep -Fxq 'error: missing required command: cmp' "$NOCMP_ERR" || fail "preflight did not name the missing cmp"
if [ -n "$(find "$DRY_STAGE" -mindepth 1 -maxdepth 1)" ]; then
    fail "preflight without cmp modified ${DRY_STAGE}"
fi

# --verbose is --uninstall's alone: refused with exit 2 by an install
# and by --check, taken by --uninstall (section 7 runs it).
assert_refused "${FAKE_REPO}/scripts/install.sh" --verbose --root "$DRY_STAGE" --cache "$FAKE_CACHE"
grep -Fq -- '--verbose requires --uninstall or --starter' <<< "$REFUSED_OUT" || fail "--verbose with an install was refused without saying why"
assert_refused "${FAKE_REPO}/scripts/install.sh" --check --verbose
assert_refused "${FAKE_REPO}/scripts/install.sh" --check --dry-run --verbose

# Under --dry-run alone the preflight skips its checks of systemd, root's aside:
# a --dry-run needs neither systemd-sysusers, systemd-tmpfiles
# nor systemctl on PATH, nor /run/systemd/system, so a host without systemd can preview
# an install. Here, on the live / (clean until section 15), with none of the three tools
# on PATH: the actions and a first install's summary, nothing changed. The same command
# without --dry-run is refused, naming systemctl.
NOSYS_DRY_OUT="${TMP_DIR}/nosys-dry.out"
PATH="${NOSYS_BIN}" "${FAKE_REPO}/scripts/install.sh" --dry-run --cache "$FAKE_CACHE" > "$NOSYS_DRY_OUT"
[ "$(grep -c '^\[dry-run\]' "$NOSYS_DRY_OUT")" -ge 15 ] || fail "a --dry-run without systemd's tools on PATH printed too few actions"
grep -Fxq 'No config files were written and no services were enabled or started.' "$NOSYS_DRY_OUT" \
    || fail "a --dry-run without systemd's tools on PATH did not print a first install's summary"
grep -Fxq '       /etc/hostside/config.toml   (root:hostside, 0640)' "$NOSYS_DRY_OUT" \
    || fail "a --dry-run on the live / did not name the host's config path"
assert_absent /opt/hostside
assert_absent /etc/hostside
# A --dry-run on the live / without root says, on stderr, that what only root can read looks
# absent to it; under --root, or as root, it says nothing of the kind. The script is copied where
# `nobody` can read it (its preflight then stops on the missing build: the note comes first).
NONROOT_NOTE='[dry-run] not run as root: what only root can read'
NONROOT_REPO=$(mktemp -d /tmp/nonroot-repo.XXXXXX)
mkdir -p "${NONROOT_REPO}/scripts"
install -m 0755 "${FAKE_REPO}/scripts/install.sh" "${NONROOT_REPO}/scripts/install.sh"
chmod 0755 "$NONROOT_REPO"
NONROOT_STAGE=$(mktemp -d /tmp/nonroot-stage.XXXXXX)
chmod 0777 "$NONROOT_STAGE"
setpriv --reuid=65534 --regid=65534 --clear-groups -- \
    "${NONROOT_REPO}/scripts/install.sh" --dry-run > /dev/null 2> "$err_out" || true
grep -Fq "$NONROOT_NOTE" "$err_out" || fail "a --dry-run on the live / as nobody did not say it cannot read what only root can"
setpriv --reuid=65534 --regid=65534 --clear-groups -- \
    "${NONROOT_REPO}/scripts/install.sh" --uninstall --dry-run > /dev/null 2> "$err_out" || true
grep -Fq "$NONROOT_NOTE" "$err_out" || fail "an --uninstall --dry-run on the live / as nobody did not say it cannot read what only root can"
setpriv --reuid=65534 --regid=65534 --clear-groups -- \
    "${NONROOT_REPO}/scripts/install.sh" --dry-run --root "$NONROOT_STAGE" > /dev/null 2> "$err_out" || true
if grep -Fq "$NONROOT_NOTE" "$err_out"; then fail "a --dry-run under --root as nobody spoke of root's files"; fi
PATH="${NOSYS_BIN}" "${FAKE_REPO}/scripts/install.sh" --dry-run --cache "$FAKE_CACHE" > /dev/null 2> "$err_out"
if grep -Fq "$NONROOT_NOTE" "$err_out"; then fail "a --dry-run as root said it was not run as root"; fi
rm -rf "$NONROOT_REPO" "$NONROOT_STAGE"
assert_absent /opt/hostside
assert_absent /etc/hostside
if PATH="${NOSYS_BIN}" "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" > /dev/null 2> "$err_out"; then
    fail "a real install without systemd's tools on PATH should have been refused"
fi
grep -Fxq 'error: systemctl not found: this host does not appear to have systemd' "$err_out" \
    || fail "a real install without systemctl on PATH was refused without naming it"
assert_absent /opt/hostside
# The same for /run/systemd/system, where the container has none (not booted with systemd;
# section 15 makes it for the live runs): the tools on PATH, the directory absent.
if [ ! -d /run/systemd/system ]; then
    if ! "${FAKE_REPO}/scripts/install.sh" --dry-run --cache "$FAKE_CACHE" > "$NOSYS_DRY_OUT"; then
        fail "a --dry-run on a / without /run/systemd/system was refused"
    fi
    grep -Fxq 'No config files were written and no services were enabled or started.' "$NOSYS_DRY_OUT" \
        || fail "a --dry-run on a / without /run/systemd/system did not print a first install's summary"
    if "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" > /dev/null 2> "$err_out"; then
        fail "a real install on a / without /run/systemd/system should have been refused"
    fi
    grep -Fxq 'error: /run/systemd/system not found: this host is not booted with systemd (use --root DIR to stage)' "$err_out" \
        || fail "a real install on a / without /run/systemd/system was refused without naming it"
    assert_absent /opt/hostside
fi
# --uninstall --dry-run is the same on a live / without systemctl: its calls are printed,
# not made, and what it lists is what is there (nothing until section 15).
if ! PATH="${NOSYS_BIN}" "${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run > "$NOSYS_DRY_OUT" 2>&1; then
    fail "--uninstall --dry-run without systemd's tools on PATH was refused"
fi
grep -Fxq '22 paths and 3 units were already absent (--verbose lists them).' "$NOSYS_DRY_OUT" \
    || fail "--uninstall --dry-run without systemctl did not count the absent units and paths"
if grep -Fq 'command not found' "$NOSYS_DRY_OUT"; then
    fail "--uninstall --dry-run without systemctl printed a shell's 'command not found'"
fi

printf '== 2. --dry-run prints actions and changes nothing\n'
DRY_INSTALL_OUT="${TMP_DIR}/dry-install.out"
"${FAKE_REPO}/scripts/install.sh" --dry-run --root "$DRY_STAGE" --cache "$FAKE_CACHE" > "$DRY_INSTALL_OUT"
dry_count=$(grep -c '\[dry-run\]' "$DRY_INSTALL_OUT" || true)
[ "$dry_count" -ge 15 ] || fail "--dry-run printed too few actions (${dry_count})"
grep -Fxq '[dry-run] nothing was done; a real run would end with this summary:' "$DRY_INSTALL_OUT" \
    || fail "--dry-run did not say that its summary is a real run's"
grep -Fxq 'No config files were written and no services were enabled or started.' "$DRY_INSTALL_OUT" \
    || fail "--dry-run over an empty root did not print a first install's summary"
# Every path is under the root, the next steps' included, and the summary says so. The
# commands in the next steps are the host's: the two tmpfiles ones name /etc, never the
# staging root (they would be wrong on the host, and would touch the staging host's own
# /run when run there).
assert_paths_prefixed "$DRY_INSTALL_OUT" "$DRY_STAGE" "--dry-run first install"
grep -Fxq "Staged under ${DRY_STAGE}: the paths below are under it; the commands are for the host once it is its /." "$DRY_INSTALL_OUT" \
    || fail "--dry-run first install did not say its paths are the staged ones"
grep -Fxq "       ${DRY_STAGE}/etc/hostside/config.toml   (root:hostside, 0640)" "$DRY_INSTALL_OUT" \
    || fail "--dry-run first install named a config file without the --root prefix"
for cmd in \
    '       sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf' \
    '       sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-gateway-callers.conf'; do
    grep -Fxq "$cmd" "$DRY_INSTALL_OUT" || fail "--dry-run first install did not print the host's command: $cmd"
done
if [ -n "$(find "$DRY_STAGE" -mindepth 1 -maxdepth 1)" ]; then
    fail "--dry-run created entries in ${DRY_STAGE}"
fi

printf '== 3. first install into --root %s (under caller umask 077)\n' "$STAGE"
INSTALL_OUT="${TMP_DIR}/install.out"
(umask 077; "${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE") > "$INSTALL_OUT"
assert_paths_prefixed "$INSTALL_OUT" "$STAGE" "first install"
# The two templates it made, named as made (a real run says so; a --dry-run prints the action).
for made in \
    "Created ${STAGE}/etc/tmpfiles.d/hostside-clients.conf (add your client socket directories there; never overwritten)." \
    "Created ${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf (add host-caller socket directories there; never overwritten)."; do
    grep -Fxq "$made" "$INSTALL_OUT" || fail "first install did not say it made a template: $made"
done

grep -Fq '/etc/tmpfiles.d/hostside-clients.conf' "$INSTALL_OUT" \
    || fail "install output did not mention hostside-clients.conf"
grep -Fq '/etc/tmpfiles.d/hostside-gateway-callers.conf' "$INSTALL_OUT" \
    || fail "install output did not mention hostside-gateway-callers.conf"

# Missing parent directories in a staged root must be 0755 despite caller umask 077.
assert_entry d "${STAGE}/etc" "0:0" "755"
assert_entry d "${STAGE}/opt" "0:0" "755"
assert_entry d "${STAGE}/var" "0:0" "755"
assert_entry d "${STAGE}/var/lib" "0:0" "755"

BROKER_UID=$(awk -F: '$1 == "hostside" { print $3; exit }' "${STAGE}/etc/passwd")
BROKER_GID=$(awk -F: '$1 == "hostside" { print $3; exit }' "${STAGE}/etc/group")
CAP_UID=$(awk -F: '$1 == "hostside-gateway" { print $3; exit }' "${STAGE}/etc/passwd")
CAP_GID=$(awk -F: '$1 == "hostside-gateway" { print $3; exit }' "${STAGE}/etc/group")
[ -n "$BROKER_UID" ] && [ -n "$BROKER_GID" ] || fail "hostside user/group not created in ${STAGE}/etc"
[ -n "$CAP_UID" ] && [ -n "$CAP_GID" ] || fail "hostside-gateway user/group not created in ${STAGE}/etc"

# Users & sysusers snippet
assert_entry f "${STAGE}/etc/sysusers.d/hostside.conf" "0:0" "644"

# Binaries and directories
assert_entry d "${STAGE}/opt/hostside" "0:0" "755"
assert_entry d "${STAGE}/opt/hostside-runner" "0:0" "755"
assert_entry d "${STAGE}/opt/hostside-gateway" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside/hostsided" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside/hostside-check" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-runner/hostside-runner" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-runner/hostside-proxy" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-runner/hostside-gateway-front" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-runner/jailer" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-runner/firecracker" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-gateway/hostside-gateway" "0:0" "755"
assert_entry f "${STAGE}/usr/local/bin/hostside" "0:0" "755"
assert_entry f "${STAGE}/usr/local/lib/hostside/hostside.sha256" "0:0" "644"
# hostside-check is on PATH too, with its own record (the copy in /opt/hostside is the one the script runs).
assert_entry f "${STAGE}/usr/local/bin/hostside-check" "0:0" "755"
assert_entry f "${STAGE}/usr/local/lib/hostside/hostside-check.sha256" "0:0" "644"
assert_content "${STAGE}/usr/local/bin/hostside-check" "v1-hostside-check"
assert_content "${STAGE}/usr/local/lib/hostside/hostside-check.sha256" \
    "$(sha256sum "${FAKE_REPO}/target/release/hostside-check" | cut -d' ' -f1)"
assert_content "${STAGE}/opt/hostside/hostsided" "v1-hostsided"
assert_content "${STAGE}/opt/hostside-runner/firecracker" "v1-firecracker"
assert_content "${STAGE}/usr/local/bin/hostside" "v1-hostside"

# Kernel and guest image (mode 0444, root-owned, sparse holes preserved)
assert_entry d "${STAGE}/var/lib/hostside-runner" "0:0" "700"
assert_entry d "${STAGE}/var/lib/hostside-runner/images" "0:0" "755"
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME}" "0:0" "444"
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "0:0" "444"
assert_sparse_copy "${FAKE_CACHE}/kernel/${KERNEL_NAME}" "${STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME}" "$SPARSE_KERNEL_BYTES"
assert_sparse_copy "${FAKE_REPO}/image/out/${IMAGE_NAME}" "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "$SPARSE_IMAGE_BYTES"

# Units and tmpfiles
assert_entry f "${STAGE}/etc/systemd/system/hostsided.service" "0:0" "644"
assert_entry f "${STAGE}/etc/systemd/system/hostside-runner.service" "0:0" "644"
assert_entry f "${STAGE}/etc/systemd/system/hostside-gateway.service" "0:0" "644"
assert_entry f "${STAGE}/etc/tmpfiles.d/hostside.conf" "0:0" "644"
assert_entry f "${STAGE}/etc/tmpfiles.d/hostside-gateway.conf" "0:0" "644"
assert_entry f "${STAGE}/etc/tmpfiles.d/hostside-clients.conf" "0:0" "644"
grep -q '^#d /run/hostside/' "${STAGE}/etc/tmpfiles.d/hostside-clients.conf" \
    || fail "hostside-clients.conf missing commented client template line"
if grep -q '^d ' "${STAGE}/etc/tmpfiles.d/hostside-clients.conf"; then
    fail "hostside-clients.conf must start fully commented"
fi
assert_entry f "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" "0:0" "644"
grep -q '^#d /run/hostside-gateway/agents' "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" \
    || fail "hostside-gateway-callers.conf missing commented host-caller template line"
if grep -q '^d ' "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf"; then
    fail "hostside-gateway-callers.conf must start fully commented"
fi
assert_entry d "${STAGE}/run/hostside" "0:0" "755"
assert_entry d "${STAGE}/run/hostside-gateway" "${CAP_UID}:${CAP_GID}" "755"

# Config directories (and no config files written)
assert_entry d "${STAGE}/etc/hostside" "0:${BROKER_GID}" "750"
assert_entry d "${STAGE}/etc/hostside-gateway" "0:${CAP_GID}" "750"
assert_entry d "${STAGE}/etc/hostside-gateway/conf.d" "0:${CAP_GID}" "750"
assert_entry d "${STAGE}/etc/hostside-gateway/keys" "${CAP_UID}:${CAP_GID}" "700"
for cfg in \
    "${STAGE}/etc/hostside/config.toml" \
    "${STAGE}/etc/hostside/runner.toml" \
    "${STAGE}/etc/hostside-gateway/config.toml"; do
    [ ! -e "$cfg" ] || fail "install.sh must not write config file: $cfg"
done
# A first install ends with its own summary (the upgrade's is checked in 4).
grep -Fxq 'No config files were written and no services were enabled or started.' "$INSTALL_OUT" \
    || fail "first install did not print a first install's summary"
grep -Fq 'Write your configs' "$INSTALL_OUT" || fail "first install's summary lacks its next steps"
if grep -Fq 'Upgraded an existing install' "$INSTALL_OUT"; then
    fail "first install printed an upgrade's summary"
fi

# What an install wrote is on the disk before it says it is done (HS-281): a sync of the
# filesystem comes after its last write, a first install's as an upgrade's. The stub notes
# the root as it is at each sync, so a later write shows as a difference. A sync that fails
# is an install that fails.
SYNC_BIN="${TMP_DIR}/sync-bin"
SYNC_STAGE="${TMP_DIR}/sync-stage"
mkdir -p "$SYNC_BIN" "$SYNC_STAGE"
sync_snapshot() {
    find "$SYNC_STAGE" -printf '%p %y %s %i %C@\n' | LC_ALL=C sort
}
cat > "${SYNC_BIN}/sync" <<EOF
#!/bin/sh
[ ! -e ${TMP_DIR}/sync-fails ] || exit 1
[ "\$1" = -f ] && [ "\$#" -eq 2 ] || { echo "unexpected sync call: \$*" >&2; exit 1; }
case "\$2" in ${SYNC_STAGE}/*) ;; *) echo "a sync outside the root: \$2" >&2; exit 1 ;; esac
find ${SYNC_STAGE} -printf '%p %y %s %i %C@\n' | LC_ALL=C sort > ${TMP_DIR}/at-sync
exec $(command -v sync) "\$@"
EOF
chmod 0755 "${SYNC_BIN}/sync"
for what in 'a first install' 'an upgrade'; do
    rm -f "${TMP_DIR}/at-sync"
    PATH="${SYNC_BIN}:${PATH}" "${FAKE_REPO}/scripts/install.sh" --root "$SYNC_STAGE" --cache "$FAKE_CACHE" > "${TMP_DIR}/sync.out" 2>&1 \
        || { cat "${TMP_DIR}/sync.out" >&2; fail "${what} with the sync stub failed"; }
    [ -s "${TMP_DIR}/at-sync" ] || fail "${what} never synced what it wrote"
    sync_snapshot | diff -u "${TMP_DIR}/at-sync" - >&2 || fail "${what} wrote something after its last sync"
done
: > "${TMP_DIR}/sync-fails"
if PATH="${SYNC_BIN}:${PATH}" "${FAKE_REPO}/scripts/install.sh" --root "$SYNC_STAGE" --cache "$FAKE_CACHE" > "${TMP_DIR}/sync.out" 2>&1; then
    fail "an install whose sync failed said it was done"
fi
rm -f "${TMP_DIR}/sync-fails"
grep -Fq 'could not be put safely on the disk; run the install again.' "${TMP_DIR}/sync.out" || fail "a failed sync was not explained"
if grep -Eq '^(Installed|Upgraded)' "${TMP_DIR}/sync.out"; then fail "a failed sync was followed by a summary"; fi
rm -rf "$SYNC_STAGE"

printf '== 4. second run upgrades project-owned files, preserves operator files and runtime dirs, and says so\n'
printf 'broker-config-sentinel\n' > "${STAGE}/etc/hostside/config.toml"
printf 'runner-config-sentinel\n' > "${STAGE}/etc/hostside/runner.toml"
printf 'cap-config-sentinel\n' > "${STAGE}/etc/hostside-gateway/config.toml"
printf 'cap-dropin-sentinel\n' > "${STAGE}/etc/hostside-gateway/conf.d/extra.toml"
printf 'secret-key-sentinel\n' > "${STAGE}/etc/hostside-gateway/keys/app.pem"
chmod 0400 "${STAGE}/etc/hostside-gateway/keys/app.pem"
printf 'state-sentinel\n' > "${STAGE}/var/lib/hostside-runner/state.sentinel"
install -d -m 0755 "${STAGE}/var/lib/hostside" "${STAGE}/var/lib/hostside-gateway" "${STAGE}/run/hostside-runner"
printf 'broker-db-sentinel\n' > "${STAGE}/var/lib/hostside/broker.db"
printf 'cap-db-sentinel\n' > "${STAGE}/var/lib/hostside-gateway/audit.db"
printf 'broker-run-sentinel\n' > "${STAGE}/run/hostside/keep.sentinel"
printf 'cap-run-sentinel\n' > "${STAGE}/run/hostside-gateway/keep.sentinel"
printf 'runner-sock-sentinel\n' > "${STAGE}/run/hostside-runner/api.sock"
printf 'test-client:x:1001:1001:test client:/home/test-client:/bin/sh\n' >> "${STAGE}/etc/passwd"
printf 'test-client:x:1001:\n' >> "${STAGE}/etc/group"
printf 'd /run/hostside/test-client 2750 hostside test-client -\n' >> "${STAGE}/etc/tmpfiles.d/hostside-clients.conf"
printf 'd /run/hostside-gateway/agents/test-client 2750 hostside-gateway test-client -\n' >> "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf"

printf '# operator-custom-unit\n' >> "${STAGE}/etc/systemd/system/hostside-runner.service"
printf '# operator-custom-tmpfiles\n' >> "${STAGE}/etc/tmpfiles.d/hostside.conf"
printf '# operator-custom-cap-tmpfiles\n' >> "${STAGE}/etc/tmpfiles.d/hostside-gateway.conf"
printf '# operator-custom-sysusers\n' >> "${STAGE}/etc/sysusers.d/hostside.conf"

PRESERVED=(
    "${STAGE}/etc/passwd"
    "${STAGE}/etc/group"
    "${STAGE}/etc/tmpfiles.d/hostside-clients.conf"
    "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf"
    "${STAGE}/etc/hostside/config.toml"
    "${STAGE}/etc/hostside/runner.toml"
    "${STAGE}/etc/hostside-gateway/config.toml"
    "${STAGE}/etc/hostside-gateway/conf.d/extra.toml"
    "${STAGE}/etc/hostside-gateway/keys/app.pem"
    "${STAGE}/var/lib/hostside-runner/state.sentinel"
    "${STAGE}/var/lib/hostside/broker.db"
    "${STAGE}/var/lib/hostside-gateway/audit.db"
    "${STAGE}/run/hostside/keep.sentinel"
    "${STAGE}/run/hostside-gateway/keep.sentinel"
    "${STAGE}/run/hostside-runner/api.sock"
)
assert_runtime_dirs_preserved() {
    assert_entry d "${STAGE}/run/hostside" "0:0" "755"
    assert_entry d "${STAGE}/run/hostside-gateway" "${CAP_UID}:${CAP_GID}" "755"
    assert_entry d "${STAGE}/run/hostside-runner" "0:0" "755"
}

SUMS_BEFORE="${TMP_DIR}/sums.before"
SUMS_AFTER="${TMP_DIR}/sums.after"
sha256sum "${PRESERVED[@]}" > "$SUMS_BEFORE"

# An existing runner state directory is made private again, including its owner.
chmod 0770 "${STAGE}/var/lib/hostside-runner"
chown 12345:12345 "${STAGE}/var/lib/hostside-runner"
write_fake_artifacts "v2"
UPGRADE_OUT="${TMP_DIR}/upgrade.out"
"${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE" > "$UPGRADE_OUT"

sha256sum "${PRESERVED[@]}" > "$SUMS_AFTER"
diff -u "$SUMS_BEFORE" "$SUMS_AFTER" || fail "second run modified preserved files"
assert_runtime_dirs_preserved
assert_entry d "${STAGE}/var/lib/hostside-runner" "0:0" "700"
grep -Fq "Set runner state directory ${STAGE}/var/lib/hostside-runner to root:root 0700." "$UPGRADE_OUT" || fail "upgrade did not report the runner state directory change"

# Project-owned units, tmpfiles and sysusers snippets must be replaced on re-run.
cmp -s "${FAKE_REPO}/deploy/hostside-runner.service" "${STAGE}/etc/systemd/system/hostside-runner.service" \
    || fail "second run did not replace changed hostside-runner.service"
cmp -s "${FAKE_REPO}/deploy/hostsided.service" "${STAGE}/etc/systemd/system/hostsided.service" \
    || fail "second run did not match hostsided.service"
cmp -s "${FAKE_REPO}/deploy/hostside-gateway.service" "${STAGE}/etc/systemd/system/hostside-gateway.service" \
    || fail "second run did not match hostside-gateway.service"
cmp -s "${FAKE_REPO}/deploy/hostside.tmpfiles.conf" "${STAGE}/etc/tmpfiles.d/hostside.conf" \
    || fail "second run did not replace changed hostside.conf tmpfiles"
cmp -s "${FAKE_REPO}/deploy/hostside-gateway.tmpfiles.conf" "${STAGE}/etc/tmpfiles.d/hostside-gateway.conf" \
    || fail "second run did not replace changed hostside-gateway.conf tmpfiles"
cmp -s "${FAKE_REPO}/deploy/hostside.sysusers.conf" "${STAGE}/etc/sysusers.d/hostside.conf" \
    || fail "second run did not replace changed hostside.conf sysusers"

assert_content "${STAGE}/opt/hostside/hostsided" "v2-hostsided"
assert_content "${STAGE}/opt/hostside/hostside-check" "v2-hostside-check"
assert_content "${STAGE}/opt/hostside-runner/hostside-runner" "v2-hostside-runner"
assert_content "${STAGE}/opt/hostside-runner/hostside-proxy" "v2-hostside-proxy"
assert_content "${STAGE}/opt/hostside-runner/hostside-gateway-front" "v2-hostside-gateway-front"
assert_content "${STAGE}/opt/hostside-runner/jailer" "v2-jailer"
assert_content "${STAGE}/opt/hostside-runner/firecracker" "v2-firecracker"
assert_content "${STAGE}/opt/hostside-gateway/hostside-gateway" "v2-hostside-gateway"
assert_content "${STAGE}/usr/local/bin/hostside" "v2-hostside"
# An upgrade replaces the PATH copy of hostside-check and its record.
assert_content "${STAGE}/usr/local/bin/hostside-check" "v2-hostside-check"
assert_content "${STAGE}/usr/local/lib/hostside/hostside-check.sha256" \
    "$(sha256sum "${FAKE_REPO}/target/release/hostside-check" | cut -d' ' -f1)"
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME}" "0:0" "444"
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "0:0" "444"
assert_sparse_copy "${FAKE_CACHE}/kernel/${KERNEL_NAME}" "${STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME}" "$SPARSE_KERNEL_BYTES"
assert_sparse_copy "${FAKE_REPO}/image/out/${IMAGE_NAME}" "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "$SPARSE_IMAGE_BYTES"

# The summary of a run that found an install: what it replaced (the kernel file and the guest
# image are two groups), what it kept (each item there before the run), nothing made (all
# was there), the reload line, then --check and the advice that fits the units' state: none
# is enabled in this root (no wants link), so enable --now, no restart.
# hostside-runner.service was edited above, so one of the three units changed.
DAEMON_RELOAD_ROOT="systemctl is not run with --root DIR: once the staged files are the host's, run systemctl daemon-reload there"
KEPT_ALL="${TMP_DIR}/kept-all.list"
cat > "$KEPT_ALL" <<EOF
everything under ${STAGE}/etc/hostside and ${STAGE}/etc/hostside-gateway (configs, fragments, keys)
${STAGE}/etc/tmpfiles.d/hostside-clients.conf (yours, never replaced)
${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf (yours, never replaced)
everything under ${STAGE}/var/lib/hostside-runner but the kernel file and the guest image
everything under ${STAGE}/var/lib/hostside and ${STAGE}/var/lib/hostside-gateway
EOF
assert_kept_all() {
    local out="$1" label="$2"
    grep -Fxq 'Kept, untouched:' "$out" || fail "${label}: the summary lacked its Kept list"
    diff -u "$KEPT_ALL" <(list_block "$out" 'Kept, untouched:') \
        || fail "${label}: the Kept list is not exactly what was there before the run, each path under the root"
}
assert_no_restart_advice() {
    local out="$1" label="$2"
    if grep -Fq 'sudo systemctl restart' "$out"; then
        fail "${label}: advised a restart though no unit is enabled"
    fi
}
assert_enable_advice() {
    local out="$1" label="$2" step="$3"
    grep -Fxq "  ${step}. None of the three units is enabled. Enable and start the ones you use:" "$out" \
        || fail "${label}: the advice did not say that none of the three units is enabled"
    grep -Fxq '       sudo systemctl enable --now hostside-runner hostsided' "$out" \
        || fail "${label}: the advice lacked enable --now for the runner and the broker"
    grep -Fxq '     or, with the capability gateway:' "$out" \
        || fail "${label}: the advice lacked the gateway's form"
    grep -Fxq '       sudo systemctl enable --now hostside-gateway hostside-runner hostsided' "$out" \
        || fail "${label}: the advice lacked enable --now with the gateway"
}

grep -Fxq "Upgraded an existing install (found: ${STAGE}/etc/systemd/system/hostsided.service)." "$UPGRADE_OUT" \
    || fail "second run did not print the upgrade summary's heading, naming what it found"
grep -Fxq 'Replaced: the ten binaries, the kernel file, the guest image, the three units, the sysusers snippet and the two program tmpfiles files.' "$UPGRADE_OUT" \
    || fail "upgrade summary did not list what it replaced, the kernel file and the guest image each"
if grep -Fq 'Installed anew' "$UPGRADE_OUT"; then
    fail "upgrade summary listed something as installed anew though every file was there"
fi
assert_kept_all "$UPGRADE_OUT" "second run"
if grep -Fq 'Created now:' "$UPGRADE_OUT"; then
    fail "upgrade summary listed something as created though every operator file was there"
fi
assert_paths_prefixed "$UPGRADE_OUT" "$STAGE" "second run"
grep -Fxq "${DAEMON_RELOAD_ROOT} (1 of the 3 units changed)." "$UPGRADE_OUT" \
    || fail "upgrade summary's daemon-reload line did not say one unit changed"
grep -Fxq '  1. Validate the configs against the new binaries:' "$UPGRADE_OUT" \
    || fail "upgrade summary lacked the --check step"
grep -Fxq '       sudo scripts/install.sh --check' "$UPGRADE_OUT" || fail "upgrade summary lacks the --check command"
assert_enable_advice "$UPGRADE_OUT" "second run" 2
assert_no_restart_advice "$UPGRADE_OUT" "second run"
if grep -Fq 'Write your configs' "$UPGRADE_OUT" || grep -Fq 'No config files were written' "$UPGRADE_OUT"; then
    fail "second run printed the first install's summary"
fi

# A third run, nothing changed in deploy/: the three units are as they were.
"${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE" > "$UPGRADE_OUT"
grep -Fxq "${DAEMON_RELOAD_ROOT} (the 3 units are as they were)." "$UPGRADE_OUT" \
    || fail "third run's summary did not say the units are as they were"
assert_kept_all "$UPGRADE_OUT" "third run"
sha256sum "${PRESERVED[@]}" > "$SUMS_AFTER"
diff -u "$SUMS_BEFORE" "$SUMS_AFTER" || fail "third run modified preserved files"

# With the runner and the broker enabled (their wants links, what systemctl enable makes
# under --root DIR), the advice is a restart for those two and enable --now for the gateway
# alone. The links go afterwards, as systemctl disable would take them (section 6 does not
# run it under --root).
install -d -m 0755 "${STAGE}/etc/systemd/system/multi-user.target.wants"
ln -s /etc/systemd/system/hostside-runner.service "${STAGE}/etc/systemd/system/multi-user.target.wants/hostside-runner.service"
ln -s /etc/systemd/system/hostsided.service "${STAGE}/etc/systemd/system/multi-user.target.wants/hostsided.service"
"${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE" > "$UPGRADE_OUT"
grep -Fxq "${DAEMON_RELOAD_ROOT} (the 3 units are as they were)." "$UPGRADE_OUT" \
    || fail "run with enabled units did not say the units are as they were"
grep -Fxq '  2. Restart each enabled service when it may take its new binary (a stopped one starts; a restart of hostside-runner ends every guest):' "$UPGRADE_OUT" \
    || fail "run with the runner and the broker enabled did not advise their restart"
grep -Fxq '       sudo systemctl restart hostside-runner hostsided' "$UPGRADE_OUT" \
    || fail "run with the runner and the broker enabled named other units to restart"
grep -Fxq '  3. Not enabled: hostside-gateway. Enable and start the ones you use, when you use them:' "$UPGRADE_OUT" \
    || fail "run with the gateway not enabled did not say so"
grep -Fxq '       sudo systemctl enable --now hostside-gateway' "$UPGRADE_OUT" \
    || fail "run with the gateway not enabled did not advise enable --now for it alone"
[ "$(grep -Fc 'sudo systemctl enable --now' "$UPGRADE_OUT")" -eq 1 ] \
    || fail "run with two of three units enabled printed another number than one enable --now"
rm -f "${STAGE}/etc/systemd/system/multi-user.target.wants/hostside-runner.service" \
    "${STAGE}/etc/systemd/system/multi-user.target.wants/hostsided.service"
rmdir "${STAGE}/etc/systemd/system/multi-user.target.wants"

printf '== 5. --dry-run of an upgrade, --uninstall and --purge prints actions and the real runs\x27 lists and summaries, and changes nothing (owner/mode/type/hash)\n'
SNAP_BEFORE="${TMP_DIR}/snap.before"
SNAP_AFTER="${TMP_DIR}/snap.after"
DRY_UPGRADE_OUT="${TMP_DIR}/dry-upgrade.out"
DRY_UNINSTALL_OUT="${TMP_DIR}/dry-uninstall.out"
DRY_PURGE_OUT="${TMP_DIR}/dry-purge.out"
snapshot_stage "$STAGE" "$SNAP_BEFORE"
# A --dry-run over an existing install previews the upgrade's summary, with the same banner.
"${FAKE_REPO}/scripts/install.sh" --dry-run --root "$STAGE" --cache "$FAKE_CACHE" > "$DRY_UPGRADE_OUT"
grep -Fxq "Upgraded an existing install (found: ${STAGE}/etc/systemd/system/hostsided.service)." "$DRY_UPGRADE_OUT" \
    || fail "--dry-run over an existing install did not print the upgrade summary"
[ "$(grep -c '^\[dry-run\]' "$DRY_UPGRADE_OUT")" -ge 15 ] || fail "--dry-run upgrade printed too few actions"
grep -Fxq '[dry-run] nothing was done; a real run would end with this summary:' "$DRY_UPGRADE_OUT" \
    || fail "--dry-run upgrade lacked its banner"
assert_paths_prefixed "$DRY_UPGRADE_OUT" "$STAGE" "--dry-run upgrade"
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "--dry-run upgrade modified ${STAGE}"
# The real run right after it prints that summary, line for line.
"${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE" > "$UPGRADE_OUT"
assert_dry_summary_matches "$DRY_UPGRADE_OUT" "$UPGRADE_OUT" "--dry-run upgrade"

"${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run --root "$STAGE" > "$DRY_UNINSTALL_OUT"
dry_count=$(grep -c '\[dry-run\]' "$DRY_UNINSTALL_OUT" || true)
[ "$dry_count" -ge 10 ] || fail "--uninstall --dry-run printed too few actions (${dry_count})"
assert_paths_prefixed "$DRY_UNINSTALL_OUT" "$STAGE" "--uninstall --dry-run"
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "--uninstall --dry-run modified ${STAGE}"
# Its lists are the real --uninstall's of section 6, on this same state.

setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --dry-run --root "$STAGE" > "$DRY_PURGE_OUT"
dry_count=$(grep -c '\[dry-run\]' "$DRY_PURGE_OUT" || true)
[ "$dry_count" -ge 15 ] || fail "--uninstall --purge --dry-run printed too few actions (${dry_count})"
grep -Fq 'The following will be permanently deleted:' "$DRY_PURGE_OUT" \
    || fail "--uninstall --purge --dry-run did not print purge plan"
assert_paths_prefixed "$DRY_PURGE_OUT" "$STAGE" "--uninstall --purge --dry-run"
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "--uninstall --purge --dry-run modified ${STAGE}"

printf '== 6. --uninstall removes managed files/dirs and keeps configs, client/caller tmpfiles, runtime dirs, state and users\n'
UNINSTALL_OUT="${TMP_DIR}/uninstall.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$STAGE" > "$UNINSTALL_OUT"
RUNNER_RUN_NOTE="${STAGE}/run/hostside-runner is the RuntimeDirectory= of the runner unit: systemd removes it when the unit stops, so it is neither kept nor deleted here."

for removed in \
    "${STAGE}/opt/hostside/hostsided" \
    "${STAGE}/opt/hostside/hostside-check" \
    "${STAGE}/opt/hostside" \
    "${STAGE}/opt/hostside-runner/hostside-runner" \
    "${STAGE}/opt/hostside-runner/hostside-proxy" \
    "${STAGE}/opt/hostside-runner/hostside-gateway-front" \
    "${STAGE}/opt/hostside-runner/jailer" \
    "${STAGE}/opt/hostside-runner/firecracker" \
    "${STAGE}/opt/hostside-runner" \
    "${STAGE}/opt/hostside-gateway/hostside-gateway" \
    "${STAGE}/opt/hostside-gateway" \
    "${STAGE}/usr/local/bin/hostside" \
    "${STAGE}/usr/local/bin/hostside-check" \
    "${STAGE}/usr/local/lib/hostside/hostside.sha256" \
    "${STAGE}/usr/local/lib/hostside/hostside-check.sha256" \
    "${STAGE}/usr/local/lib/hostside" \
    "${STAGE}/etc/systemd/system/hostsided.service" \
    "${STAGE}/etc/systemd/system/hostside-runner.service" \
    "${STAGE}/etc/systemd/system/hostside-gateway.service" \
    "${STAGE}/etc/tmpfiles.d/hostside.conf" \
    "${STAGE}/etc/tmpfiles.d/hostside-gateway.conf" \
    "${STAGE}/etc/sysusers.d/hostside.conf"; do
    assert_absent "$removed"
done

sha256sum "${PRESERVED[@]}" > "$SUMS_AFTER"
diff -u "$SUMS_BEFORE" "$SUMS_AFTER" || fail "--uninstall modified kept files"
assert_runtime_dirs_preserved
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME}" "0:0" "444"
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "0:0" "444"
assert_user_present "$STAGE" hostside
assert_group_present "$STAGE" hostside
assert_user_present "$STAGE" hostside-gateway
assert_group_present "$STAGE" hostside-gateway
assert_user_present "$STAGE" test-client
assert_group_present "$STAGE" test-client

for kept_line in \
    "${STAGE}/etc/hostside" \
    "${STAGE}/etc/hostside-gateway" \
    "${STAGE}/etc/tmpfiles.d/hostside-clients.conf" \
    "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" \
    "${STAGE}/var/lib/hostside-runner" \
    "${STAGE}/var/lib/hostside" \
    "${STAGE}/var/lib/hostside-gateway" \
    "${STAGE}/run/hostside" \
    "${STAGE}/run/hostside-gateway" \
    "user: hostside" \
    "user: hostside-gateway"; do
    grep -Fq "$kept_line" "$UNINSTALL_OUT" || fail "--uninstall output did not list kept item: $kept_line"
done
# /run/hostside-runner: in no list, under Kept no more than under Not found;
# one line says why. --uninstall leaves /etc/sysusers.d.
grep -Fxq "$RUNNER_RUN_NOTE" "$UNINSTALL_OUT" \
    || fail "--uninstall did not say in one line that it neither keeps nor deletes /run/hostside-runner"
[ "$(grep -Fc '/run/hostside-runner' "$UNINSTALL_OUT")" -eq 1 ] \
    || fail "--uninstall mentioned /run/hostside-runner in a list as well as in its one line"
assert_entry d "${STAGE}/etc/sysusers.d" "0:0" "755"
[ -z "$(ls -A "${STAGE}/etc/sysusers.d")" ] || fail "--uninstall left something in ${STAGE}/etc/sysusers.d"
# The same lists as its --dry-run printed in section 5.
assert_paths_prefixed "$UNINSTALL_OUT" "$STAGE" "--uninstall"
assert_dry_lists_match "$DRY_UNINSTALL_OUT" "$UNINSTALL_OUT" "--uninstall"

printf '== 7. a second --uninstall (and one on an empty root) is not an error: one line counts what was already absent\n'
UNINSTALL2_OUT="${TMP_DIR}/uninstall2.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$STAGE" > "$UNINSTALL2_OUT"
grep -q ' were already absent (--verbose lists them).' "$UNINSTALL2_OUT" \
    || fail "second --uninstall did not count the missing items on one line"
if grep -Fq 'Not found (already absent):' "$UNINSTALL2_OUT"; then
    fail "second --uninstall listed the already absent items without --verbose"
fi
UNINSTALL_EMPTY_OUT="${TMP_DIR}/uninstall-empty.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$DRY_STAGE" > "$UNINSTALL_EMPTY_OUT"
# 14 managed files and 3 /opt directories: all paths, so the line names paths alone.
grep -Fxq '22 paths were already absent (--verbose lists them).' "$UNINSTALL_EMPTY_OUT" \
    || fail "--uninstall on empty root did not count the missing paths on one line"
if grep -Eq '^  ' "$UNINSTALL_EMPTY_OUT"; then
    fail "--uninstall on empty root printed a list without --verbose"
fi
# --verbose lists them under the old heading.
UNINSTALL_EMPTY_VERBOSE_OUT="${TMP_DIR}/uninstall-empty-verbose.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$DRY_STAGE" --verbose > "$UNINSTALL_EMPTY_VERBOSE_OUT"
grep -Fxq 'Not found (already absent):' "$UNINSTALL_EMPTY_VERBOSE_OUT" \
    || fail "--verbose did not list the already absent items"
[ "$(grep -c '^  ' "$UNINSTALL_EMPTY_VERBOSE_OUT")" -eq 22 ] || fail "--verbose listed another number than 22 already absent paths"
grep -Fxq "  ${DRY_STAGE}/opt/hostside-gateway/hostside-gateway" "$UNINSTALL_EMPTY_VERBOSE_OUT" || fail "--verbose list lacks a managed file"
grep -Fxq "  ${DRY_STAGE}/opt/hostside-gateway" "$UNINSTALL_EMPTY_VERBOSE_OUT" || fail "--verbose list lacks an /opt directory"
if grep -q 'were already absent' "$UNINSTALL_EMPTY_VERBOSE_OUT" || grep -q 'was already absent' "$UNINSTALL_EMPTY_VERBOSE_OUT"; then
    fail "--verbose printed the count line as well as the list"
fi
assert_paths_prefixed "$UNINSTALL2_OUT" "$STAGE" "second --uninstall"
assert_paths_prefixed "$UNINSTALL_EMPTY_VERBOSE_OUT" "$DRY_STAGE" "--verbose --uninstall"

printf '== 8. re-install after --uninstall works and preserves operator files and runtime dirs; its summary is an install over a kept configuration, or over files left from an earlier install when no config file was kept\n'
REINSTALL_OUT="${TMP_DIR}/reinstall.out"
"${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE" > "$REINSTALL_OUT"
# The units and binaries are gone; the kernel and the image under /var/lib/hostside-runner are the
# first found. No unit was there, so this is not an upgrade: the same Replaced and Kept lines,
# the advice to enable (nothing is enabled after an --uninstall), never a restart.
grep -Fxq "Installed over a kept configuration (found: ${STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME})." "$REINSTALL_OUT" \
    || fail "re-install after --uninstall did not say what it found, as an install over a kept configuration"
if grep -Fq 'Upgraded an existing install' "$REINSTALL_OUT"; then
    fail "re-install after --uninstall called itself an upgrade of an existing install"
fi
grep -Fxq 'Replaced: the kernel file and the guest image.' "$REINSTALL_OUT" \
    || fail "re-install after --uninstall did not list only the kernel and the image as replaced"
grep -Fxq 'Installed anew (absent before): the ten binaries, the three units, the sysusers snippet and the two program tmpfiles files.' "$REINSTALL_OUT" \
    || fail "re-install after --uninstall did not list what it installed anew"
assert_kept_all "$REINSTALL_OUT" "re-install after --uninstall"
if grep -Fq 'Created now:' "$REINSTALL_OUT"; then
    fail "re-install after --uninstall listed something as created though the configs, their directories and the templates were kept"
fi
grep -Fxq "${DAEMON_RELOAD_ROOT} (3 of the 3 units changed)." "$REINSTALL_OUT" \
    || fail "re-install after --uninstall did not say the three units changed"
assert_enable_advice "$REINSTALL_OUT" "re-install after --uninstall" 2
assert_no_restart_advice "$REINSTALL_OUT" "re-install after --uninstall"
if grep -Fq 'Write your configs' "$REINSTALL_OUT"; then
    fail "re-install over kept configs printed the first install's config step"
fi
assert_paths_prefixed "$REINSTALL_OUT" "$STAGE" "re-install after --uninstall"
assert_entry f "${STAGE}/opt/hostside/hostsided" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside/hostside-check" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-runner/hostside-runner" "0:0" "755"
assert_entry f "${STAGE}/opt/hostside-gateway/hostside-gateway" "0:0" "755"
assert_entry f "${STAGE}/etc/systemd/system/hostsided.service" "0:0" "644"
assert_entry f "${STAGE}/etc/systemd/system/hostside-runner.service" "0:0" "644"
assert_entry f "${STAGE}/etc/systemd/system/hostside-gateway.service" "0:0" "644"
assert_entry f "${STAGE}/etc/tmpfiles.d/hostside.conf" "0:0" "644"
assert_entry f "${STAGE}/etc/tmpfiles.d/hostside-gateway.conf" "0:0" "644"
assert_entry f "${STAGE}/etc/sysusers.d/hostside.conf" "0:0" "644"
sha256sum "${PRESERVED[@]}" > "$SUMS_AFTER"
diff -u "$SUMS_BEFORE" "$SUMS_AFTER" || fail "re-install after --uninstall modified preserved files"
assert_runtime_dirs_preserved

# The guest image alone absent: the kernel file is replaced, the image
# installed anew, each counted for itself, never "1 of the kernel file and the guest image".
rm -f "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}"
"${FAKE_REPO}/scripts/install.sh" --root "$STAGE" --cache "$FAKE_CACHE" > "$REINSTALL_OUT"
grep -Fxq "Upgraded an existing install (found: ${STAGE}/etc/systemd/system/hostsided.service)." "$REINSTALL_OUT" \
    || fail "upgrade with the image alone absent did not find the units first"
grep -Fxq 'Replaced: the ten binaries, the kernel file, the three units, the sysusers snippet and the two program tmpfiles files.' "$REINSTALL_OUT" \
    || fail "upgrade with the image alone absent did not list the kernel file alone as replaced"
grep -Fxq 'Installed anew (absent before): the guest image.' "$REINSTALL_OUT" \
    || fail "upgrade with the image alone absent did not list the image alone as installed anew"
if grep -Eq 'kernel file and the guest image|1 of the' <<< "$(grep -E '^(Replaced|Installed anew)' "$REINSTALL_OUT")"; then
    fail "upgrade with the image alone absent counted the kernel file and the guest image as one group"
fi
assert_entry f "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "0:0" "444"
assert_sparse_copy "${FAKE_REPO}/image/out/${IMAGE_NAME}" "${STAGE}/var/lib/hostside-runner/images/${IMAGE_NAME}" "$SPARSE_IMAGE_BYTES"
sha256sum "${PRESERVED[@]}" > "$SUMS_AFTER"
diff -u "$SUMS_BEFORE" "$SUMS_AFTER" || fail "upgrade with the image absent modified preserved files"

# 8b. An --uninstall before any config was written, then an install: what was found is the kernel and the image, and no config file. The heading
# says files were left from an earlier install, not that a configuration was kept (none
# is: the step that follows is the first install's "Write your configs", its commands the
# host's); the rest of the summary is as in section 8.
NO_CFG_STAGE="${TMP_DIR}/nocfg-stage"
mkdir -p "$NO_CFG_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$NO_CFG_STAGE" --cache "$FAKE_CACHE" > /dev/null
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$NO_CFG_STAGE" > /dev/null
NO_CFG_INSTALL_OUT="${TMP_DIR}/nocfg-install.out"
"${FAKE_REPO}/scripts/install.sh" --root "$NO_CFG_STAGE" --cache "$FAKE_CACHE" > "$NO_CFG_INSTALL_OUT"
grep -Fxq "Installed over files left from an earlier install (found: ${NO_CFG_STAGE}/var/lib/hostside-runner/images/${KERNEL_NAME})." "$NO_CFG_INSTALL_OUT" \
    || fail "install after an --uninstall that kept no config did not say what it found, as files left from an earlier install"
if grep -Fq 'kept configuration' "$NO_CFG_INSTALL_OUT" || grep -Fq 'Upgraded an existing install' "$NO_CFG_INSTALL_OUT"; then
    fail "install after an --uninstall that kept no config called itself an install over a kept configuration, or an upgrade"
fi
grep -Fxq 'Replaced: the kernel file and the guest image.' "$NO_CFG_INSTALL_OUT" \
    || fail "install after an --uninstall that kept no config did not list the kernel and the image as replaced"
# Kept: the empty config directories, the two operator files and the runner's state directory,
# each there before the run; nothing made now.
NO_CFG_KEPT="${TMP_DIR}/nocfg-kept.list"
cat > "$NO_CFG_KEPT" <<EOF
everything under ${NO_CFG_STAGE}/etc/hostside and ${NO_CFG_STAGE}/etc/hostside-gateway (configs, fragments, keys)
${NO_CFG_STAGE}/etc/tmpfiles.d/hostside-clients.conf (yours, never replaced)
${NO_CFG_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf (yours, never replaced)
everything under ${NO_CFG_STAGE}/var/lib/hostside-runner but the kernel file and the guest image
EOF
diff -u "$NO_CFG_KEPT" <(list_block "$NO_CFG_INSTALL_OUT" 'Kept, untouched:') \
    || fail "install after an --uninstall that kept no config did not list as kept what was there"
if grep -Fq 'Created now:' "$NO_CFG_INSTALL_OUT"; then
    fail "install after an --uninstall that kept no config listed something as created though all was kept"
fi
grep -Fxq '  1. Write your configs (see docs/quickstart.md and examples/):' "$NO_CFG_INSTALL_OUT" \
    || fail "install after an --uninstall that kept no config did not begin with the config step"
grep -Fxq "       ${NO_CFG_STAGE}/etc/hostside/config.toml   (root:hostside, 0640)" "$NO_CFG_INSTALL_OUT" \
    || fail "the config step of a --root run named a config file without the --root prefix"
for cmd in \
    '       sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf' \
    '       sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-gateway-callers.conf'; do
    grep -Fxq "$cmd" "$NO_CFG_INSTALL_OUT" || fail "the config step of a --root run did not print the host's command: $cmd"
done
assert_enable_advice "$NO_CFG_INSTALL_OUT" "install after an --uninstall that kept no config" 3
assert_no_restart_advice "$NO_CFG_INSTALL_OUT" "install after an --uninstall that kept no config"
assert_paths_prefixed "$NO_CFG_INSTALL_OUT" "$NO_CFG_STAGE" "install after an --uninstall that kept no config"
grep -Fxq "Staged under ${NO_CFG_STAGE}: the paths below are under it; the commands are for the host once it is its /." "$NO_CFG_INSTALL_OUT" \
    || fail "install after an --uninstall that kept no config did not say its paths are the staged ones"

# A leftover binary alone in a fresh root: found, so not a first
# install; no unit, no config file: files left from an earlier install. One binary replaced,
# the other six with the rest installed anew; nothing kept.
LEFT_STAGE="${TMP_DIR}/left-stage"
mkdir -p "${LEFT_STAGE}/opt/hostside-runner"
printf 'old-binary\n' > "${LEFT_STAGE}/opt/hostside-runner/hostside-runner"
LEFT_INSTALL_OUT="${TMP_DIR}/left-install.out"
"${FAKE_REPO}/scripts/install.sh" --root "$LEFT_STAGE" --cache "$FAKE_CACHE" > "$LEFT_INSTALL_OUT"
grep -Fxq "Installed over files left from an earlier install (found: ${LEFT_STAGE}/opt/hostside-runner/hostside-runner)." "$LEFT_INSTALL_OUT" \
    || fail "install over a leftover binary alone did not say what it found, as files left from an earlier install"
if grep -Fq 'kept configuration' "$LEFT_INSTALL_OUT" || grep -Fq 'Upgraded an existing install' "$LEFT_INSTALL_OUT"; then
    fail "install over a leftover binary alone called itself an install over a kept configuration, or an upgrade"
fi
grep -Fxq 'Replaced: 1 of the ten binaries.' "$LEFT_INSTALL_OUT" \
    || fail "install over a leftover binary alone did not list the one binary as replaced"
grep -Fxq 'Installed anew (absent before): 9 of the ten binaries, the kernel file, the guest image, the three units, the sysusers snippet and the two program tmpfiles files.' "$LEFT_INSTALL_OUT" \
    || fail "install over a leftover binary alone did not list the other nine binaries with the rest as installed anew"
if grep -Fq 'Kept, untouched:' "$LEFT_INSTALL_OUT"; then
    fail "install over a leftover binary alone listed something as kept"
fi
grep -Fxq '  1. Write your configs (see docs/quickstart.md and examples/):' "$LEFT_INSTALL_OUT" \
    || fail "install over a leftover binary alone did not begin with the config step"
assert_paths_prefixed "$LEFT_INSTALL_OUT" "$LEFT_STAGE" "install over a leftover binary alone"
assert_enable_advice "$LEFT_INSTALL_OUT" "install over a leftover binary alone" 3
assert_content "${LEFT_STAGE}/opt/hostside-runner/hostside-runner" "v2-hostside-runner"
assert_entry f "${LEFT_STAGE}/opt/hostside-gateway/hostside-gateway" "0:0" "755"

printf '== 8c. --uninstall and --purge leave a foreign /usr/local/bin/hostside alone; dry-run and real agree\n'
# Separate stages for uninstall and purge since uninstall removes the record.
FOR_UN_STAGE="${TMP_DIR}/for-un-stage"
mkdir -p "$FOR_UN_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$FOR_UN_STAGE" --cache "$FAKE_CACHE" > /dev/null
assert_entry f "${FOR_UN_STAGE}/usr/local/bin/hostside" "0:0" "755"
assert_content "${FOR_UN_STAGE}/usr/local/bin/hostside" "v2-hostside"
# Replace with foreign binary (a different hostside that was not installed by the script).
printf 'foreign-uninstall\n' > "${FOR_UN_STAGE}/usr/local/bin/hostside"
chmod 0755 "${FOR_UN_STAGE}/usr/local/bin/hostside"
FOR_HASH=$(sha256sum "${FOR_UN_STAGE}/usr/local/bin/hostside" | cut -d' ' -f1)
REC_HASH=$(<"${FOR_UN_STAGE}/usr/local/lib/hostside/hostside.sha256")
[ "$FOR_HASH" != "$REC_HASH" ] || fail "foreign binary has the same hash as the installed one"
# Dry-run and real --uninstall must both leave the foreign binary and list the same paths.
FOR_DRY_UNINSTALL_OUT="${TMP_DIR}/for-dry-uninstall.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run --root "$FOR_UN_STAGE" > "$FOR_DRY_UNINSTALL_OUT"
assert_entry f "${FOR_UN_STAGE}/usr/local/bin/hostside" "0:0" "755"
assert_content "${FOR_UN_STAGE}/usr/local/bin/hostside" "foreign-uninstall"
FOR_UNINSTALL_OUT="${TMP_DIR}/for-uninstall.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$FOR_UN_STAGE" > "$FOR_UNINSTALL_OUT"
assert_entry f "${FOR_UN_STAGE}/usr/local/bin/hostside" "0:0" "755"
assert_content "${FOR_UN_STAGE}/usr/local/bin/hostside" "foreign-uninstall"
assert_dry_lists_match "$FOR_DRY_UNINSTALL_OUT" "$FOR_UNINSTALL_OUT" "foreign hostside --uninstall"
# The foreign binary appears in the Kept list (foreign binary annotation).
grep -Fq 'foreign binary' "$FOR_UNINSTALL_OUT" || fail "--uninstall did not list the foreign hostside under Kept"
# The record file was removed by --uninstall.
assert_absent "${FOR_UN_STAGE}/usr/local/lib/hostside/hostside.sha256"
rm -rf "$FOR_UN_STAGE"

# Separate stage for purge: fresh install, then foreign binary, then purge.
FOR_PURGE_STAGE="${TMP_DIR}/for-purge-stage"
mkdir -p "$FOR_PURGE_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$FOR_PURGE_STAGE" --cache "$FAKE_CACHE" > /dev/null
assert_content "${FOR_PURGE_STAGE}/usr/local/bin/hostside" "v2-hostside"
printf 'foreign-purge\n' > "${FOR_PURGE_STAGE}/usr/local/bin/hostside"
chmod 0755 "${FOR_PURGE_STAGE}/usr/local/bin/hostside"
# Dry-run and real --purge must both leave the foreign binary and list the same paths.
FOR_DRY_PURGE_OUT="${TMP_DIR}/for-dry-purge.out"
setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --dry-run --root "$FOR_PURGE_STAGE" > "$FOR_DRY_PURGE_OUT"
FOR_PURGE_OUT="${TMP_DIR}/for-purge.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$FOR_PURGE_STAGE" > "$FOR_PURGE_OUT"
assert_dry_lists_match "$FOR_DRY_PURGE_OUT" "$FOR_PURGE_OUT" "foreign hostside --purge"
# Binary still there after purge.
assert_entry f "${FOR_PURGE_STAGE}/usr/local/bin/hostside" "0:0" "755"
assert_content "${FOR_PURGE_STAGE}/usr/local/bin/hostside" "foreign-purge"
# The tracking file and its directory are removed since they belong to the script.
assert_absent "${FOR_PURGE_STAGE}/usr/local/lib/hostside/hostside.sha256"
assert_absent "${FOR_PURGE_STAGE}/usr/local/lib/hostside"
# The foreign hostside appears in the purge's Kept (not empty) list.
grep -Fq 'foreign binary' "$FOR_PURGE_OUT" || fail "--purge did not list the foreign hostside under Kept"
rm -rf "$FOR_PURGE_STAGE"

printf '== 8d. install leaves a foreign /usr/local/bin/hostside untouched and says so\n'
FOR_INSTALL_STAGE="${TMP_DIR}/for-install-stage"
mkdir -p "${FOR_INSTALL_STAGE}/usr/local/bin"
# Write a foreign hostside that differs from target/release/hostside.
printf 'pre-existing-foreign-hostside\n' > "${FOR_INSTALL_STAGE}/usr/local/bin/hostside"
chmod 0755 "${FOR_INSTALL_STAGE}/usr/local/bin/hostside"
FOR_INSTALL_MTIME=$(stat -c '%Y' "${FOR_INSTALL_STAGE}/usr/local/bin/hostside")
sleep 1
FOR_INSTALL_OUT="${TMP_DIR}/for-install.out"
"${FAKE_REPO}/scripts/install.sh" --root "$FOR_INSTALL_STAGE" --cache "$FAKE_CACHE" > "$FOR_INSTALL_OUT"
# Content unchanged.
assert_content "${FOR_INSTALL_STAGE}/usr/local/bin/hostside" "pre-existing-foreign-hostside"
# Mtime unchanged.
[ "$(stat -c '%Y' "${FOR_INSTALL_STAGE}/usr/local/bin/hostside")" -eq "$FOR_INSTALL_MTIME" ] \
    || fail "install modified mtime of foreign hostside"
# Line printed about leaving it.
grep -Fq 'was left because this script did not install it' "$FOR_INSTALL_OUT" \
    || fail "install did not print the leaving message for foreign hostside"
# No record file written (binary was not installed by us).
assert_absent "${FOR_INSTALL_STAGE}/usr/local/lib/hostside/hostside.sha256"
# End summary names it under Kept, untouched.
grep -Fq "not this script's install" "$FOR_INSTALL_OUT" \
    || fail "install summary did not name the foreign hostside"
# The summary must not claim the foreign hostside was absent (issue 1).
if grep -Fq "1 of the ten binaries" "$FOR_INSTALL_OUT"; then
    fail "install summary claimed the foreign hostside was absent (counted as '1 of the ten binaries')"
fi
# The "Installed anew" line, if printed, must not count the foreign binary.
if grep -Fq 'Installed anew' "$FOR_INSTALL_OUT"; then
    # If it mentions binaries, it must say 9 (not 10, not 1).
    if grep -Fq 'the ten binaries' "$FOR_INSTALL_OUT"; then
        fail "install summary counted the foreign hostside among installed-anew binaries"
    fi
fi
# The Replaced line must not say "all of them are installed anew" for the foreign case.
if grep -Fq "all of them are installed anew" "$FOR_INSTALL_OUT" || ! grep -Eq "except /usr/local/bin/hostside, which was not this script's and was left|Kept, untouched: .*hostside" "$FOR_INSTALL_OUT"; then
    fail "install summary said all binaries were installed anew but the foreign hostside was kept"
fi
rm -rf "$FOR_INSTALL_STAGE"

printf '== 8i. hostside-check on PATH: a foreign /usr/local/bin/hostside-check is left alone by install, --uninstall and --purge, as hostside is\n'
# Install over a foreign file: it is left (content, mtime), no record is written for it, the
# rest (hostside and its record) is installed, and the summary says so.
CHK_INSTALL_STAGE="${TMP_DIR}/chk-install-stage"
mkdir -p "${CHK_INSTALL_STAGE}/usr/local/bin"
printf 'pre-existing-foreign-check\n' > "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check"
chmod 0755 "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check"
CHK_INSTALL_MTIME=$(stat -c '%Y' "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check")
sleep 1
CHK_INSTALL_OUT="${TMP_DIR}/chk-install.out"
"${FAKE_REPO}/scripts/install.sh" --root "$CHK_INSTALL_STAGE" --cache "$FAKE_CACHE" > "$CHK_INSTALL_OUT"
assert_content "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check" "pre-existing-foreign-check"
[ "$(stat -c '%Y' "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check")" -eq "$CHK_INSTALL_MTIME" ] \
    || fail "install modified mtime of a foreign hostside-check"
grep -Fq "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check was left because this script did not install it" "$CHK_INSTALL_OUT" \
    || fail "install did not print the leaving message for a foreign hostside-check"
assert_absent "${CHK_INSTALL_STAGE}/usr/local/lib/hostside/hostside-check.sha256"
assert_content "${CHK_INSTALL_STAGE}/usr/local/bin/hostside" "v2-hostside"
assert_entry f "${CHK_INSTALL_STAGE}/usr/local/lib/hostside/hostside.sha256" "0:0" "644"
assert_content "${CHK_INSTALL_STAGE}/opt/hostside/hostside-check" "v2-hostside-check"
grep -Fq "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check (not this script's install)" "$CHK_INSTALL_OUT" \
    || fail "install summary did not name the foreign hostside-check under Kept"
grep -Fq "except /usr/local/bin/hostside-check, which was not this script's and was left." "$CHK_INSTALL_OUT" \
    || fail "install summary said all binaries were installed anew but the foreign hostside-check was kept"
# A second run does not touch it either, and still installs hostside over its own.
"${FAKE_REPO}/scripts/install.sh" --root "$CHK_INSTALL_STAGE" --cache "$FAKE_CACHE" > /dev/null
assert_content "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check" "pre-existing-foreign-check"
assert_absent "${CHK_INSTALL_STAGE}/usr/local/lib/hostside/hostside-check.sha256"

# --uninstall: hostside (ours) goes, the foreign hostside-check stays, and dry-run and real agree.
CHK_UN_OUT="${TMP_DIR}/chk-uninstall.out"
CHK_DRY_UN_OUT="${TMP_DIR}/chk-dry-uninstall.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run --root "$CHK_INSTALL_STAGE" > "$CHK_DRY_UN_OUT"
assert_content "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check" "pre-existing-foreign-check"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$CHK_INSTALL_STAGE" > "$CHK_UN_OUT"
assert_content "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check" "pre-existing-foreign-check"
assert_absent "${CHK_INSTALL_STAGE}/usr/local/bin/hostside"
assert_absent "${CHK_INSTALL_STAGE}/usr/local/lib/hostside/hostside.sha256"
assert_absent "${CHK_INSTALL_STAGE}/opt/hostside/hostside-check"
assert_dry_lists_match "$CHK_DRY_UN_OUT" "$CHK_UN_OUT" "foreign hostside-check --uninstall"
grep -Fq "${CHK_INSTALL_STAGE}/usr/local/bin/hostside-check" "$CHK_UN_OUT" \
    || fail "--uninstall did not list the foreign hostside-check under Kept"
grep -Fq 'foreign binary' "$CHK_UN_OUT" || fail "--uninstall did not call the foreign hostside-check a foreign binary"
rm -rf "$CHK_INSTALL_STAGE"

# --uninstall of an install whose hostside-check is the script's own: it goes with its record.
CHK_OWN_STAGE="${TMP_DIR}/chk-own-stage"
mkdir -p "$CHK_OWN_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$CHK_OWN_STAGE" --cache "$FAKE_CACHE" > /dev/null
assert_content "${CHK_OWN_STAGE}/usr/local/bin/hostside-check" "v2-hostside-check"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$CHK_OWN_STAGE" > /dev/null
assert_absent "${CHK_OWN_STAGE}/usr/local/bin/hostside-check"
assert_absent "${CHK_OWN_STAGE}/usr/local/lib/hostside"
rm -rf "$CHK_OWN_STAGE"

# --purge: the same, with the foreign file kept and the record's directory gone.
CHK_PURGE_STAGE="${TMP_DIR}/chk-purge-stage"
mkdir -p "$CHK_PURGE_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$CHK_PURGE_STAGE" --cache "$FAKE_CACHE" > /dev/null
printf 'foreign-check-purge\n' > "${CHK_PURGE_STAGE}/usr/local/bin/hostside-check"
chmod 0755 "${CHK_PURGE_STAGE}/usr/local/bin/hostside-check"
CHK_DRY_PURGE_OUT="${TMP_DIR}/chk-dry-purge.out"
CHK_PURGE_OUT="${TMP_DIR}/chk-purge.out"
setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --dry-run --root "$CHK_PURGE_STAGE" > "$CHK_DRY_PURGE_OUT"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$CHK_PURGE_STAGE" > "$CHK_PURGE_OUT"
assert_dry_lists_match "$CHK_DRY_PURGE_OUT" "$CHK_PURGE_OUT" "foreign hostside-check --purge"
assert_content "${CHK_PURGE_STAGE}/usr/local/bin/hostside-check" "foreign-check-purge"
assert_absent "${CHK_PURGE_STAGE}/usr/local/bin/hostside"
assert_absent "${CHK_PURGE_STAGE}/usr/local/lib/hostside"
# Only the plan, the lines under "will be permanently deleted": the Kept list further down names it too.
if awk '/^The following will be permanently deleted:/ {inplan=1; next} inplan && /^  / {print; next} {inplan=0}' "$CHK_DRY_PURGE_OUT" \
    | grep -Fxq "  ${CHK_PURGE_STAGE}/usr/local/bin/hostside-check"; then
    fail "--purge planned to delete a foreign hostside-check"
fi
grep -Fxq "  ${CHK_PURGE_STAGE}/usr/local/bin/hostside-check" "$CHK_DRY_PURGE_OUT" \
    || fail "--purge --dry-run did not list the foreign hostside-check under Kept"
grep -Fq 'foreign binary' "$CHK_PURGE_OUT" || fail "--purge did not list the foreign hostside-check under Kept"
rm -rf "$CHK_PURGE_STAGE"

# A hostside-check that differs from its record is foreign too (edited after the install).
CHK_EDIT_STAGE="${TMP_DIR}/chk-edit-stage"
mkdir -p "$CHK_EDIT_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$CHK_EDIT_STAGE" --cache "$FAKE_CACHE" > /dev/null
printf 'edited-by-the-operator\n' > "${CHK_EDIT_STAGE}/usr/local/bin/hostside-check"
"${FAKE_REPO}/scripts/install.sh" --root "$CHK_EDIT_STAGE" --cache "$FAKE_CACHE" > /dev/null
assert_content "${CHK_EDIT_STAGE}/usr/local/bin/hostside-check" "edited-by-the-operator"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$CHK_EDIT_STAGE" > /dev/null
assert_content "${CHK_EDIT_STAGE}/usr/local/bin/hostside-check" "edited-by-the-operator"
rm -rf "$CHK_EDIT_STAGE"

printf '== 8e. --uninstall --dry-run on an empty record dir does not remove it\n'
EMPTY_DRY_STAGE="${TMP_DIR}/empty-dry-stage"
mkdir -p "$EMPTY_DRY_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$EMPTY_DRY_STAGE" --cache "$FAKE_CACHE" > /dev/null
# Remove the record file by hand (simulating a prior failure that left the dir empty).
rm -f "${EMPTY_DRY_STAGE}/usr/local/lib/hostside/hostside.sha256"
[ -d "${EMPTY_DRY_STAGE}/usr/local/lib/hostside" ] || fail "hostside lib dir is absent before the test"
# The directory is empty now.
assert_entry d "${EMPTY_DRY_STAGE}/usr/local/lib/hostside" "0:0" "755"
EMPTY_DRY_OUT="${TMP_DIR}/empty-dry.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run --root "$EMPTY_DRY_STAGE" > "$EMPTY_DRY_OUT"
# The directory must still be there after the dry-run (the old code's rmdir ran before
# the dry-run check and deleted it).
assert_entry d "${EMPTY_DRY_STAGE}/usr/local/lib/hostside" "0:0" "755"
# The dry-run printed a rmdir action line for the hostside dir.
grep -Fq '[dry-run] rmdir' "$EMPTY_DRY_OUT" \
    || fail "dry-run did not print rmdir line for the empty hostside dir"
rm -rf "$EMPTY_DRY_STAGE"

printf '== 8f. a symlinked record is not followed on re-install\n'
SYM_REC_STAGE="${TMP_DIR}/sym-rec-stage"
SYM_REC_TARGET="${TMP_DIR}/sym-rec-target"
mkdir -p "$SYM_REC_STAGE" "$SYM_REC_TARGET"
"${FAKE_REPO}/scripts/install.sh" --root "$SYM_REC_STAGE" --cache "$FAKE_CACHE" > /dev/null
# Replace record with a symlink to another file.
printf 'symlink-target-content\n' > "${SYM_REC_TARGET}/some-file"
rm -f "${SYM_REC_STAGE}/usr/local/lib/hostside/hostside.sha256"
ln -s "${SYM_REC_TARGET}/some-file" "${SYM_REC_STAGE}/usr/local/lib/hostside/hostside.sha256"
# Re-install (same v2). The binary is byte-identical (cmp -s matches), so install
# proceeds; the record write uses install_upgrade, which replaces the symlink with
# a regular file (the old code's > redirect would follow the link and overwrite
# the target instead).
"${FAKE_REPO}/scripts/install.sh" --root "$SYM_REC_STAGE" --cache "$FAKE_CACHE" > /dev/null
# The symlink must have been replaced by a regular file (install_upgrade's mv -fT).
assert_entry f "${SYM_REC_STAGE}/usr/local/lib/hostside/hostside.sha256" "0:0" "644"
# The symlink target must be untouched (old code would overwrite the target).
assert_content "${SYM_REC_TARGET}/some-file" "symlink-target-content"
# The record must hold the hash of the installed hostside (v2).
assert_content "${SYM_REC_STAGE}/usr/local/lib/hostside/hostside.sha256" \
    "$(sha256sum "${FAKE_REPO}/target/release/hostside" | cut -d' ' -f1)"
rm -rf "$SYM_REC_STAGE" "$SYM_REC_TARGET"

printf '== 8g. preflight refuses when sha256sum is missing\n'
# Without sha256sum on PATH, install and --uninstall must both refuse.
NOHASH_BIN="${TMP_DIR}/nohash-bin"
mkdir -p "$NOHASH_BIN"
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        if [ -f "$f" ] && [ -x "$f" ] && [ "${f##*/}" != "sha256sum" ]; then
            ln -sf "$f" "${NOHASH_BIN}/${f##*/}"
        fi
    done
done
[ ! -e "${NOHASH_BIN}/sha256sum" ] || fail "nohash-bin holds a sha256sum"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is missing for the test itself"

NOHASH_ERR="${TMP_DIR}/nohash.err"
if PATH="${NOHASH_BIN}" "${FAKE_REPO}/scripts/install.sh" --root "$DRY_STAGE" --cache "$FAKE_CACHE" > /dev/null 2> "$NOHASH_ERR"; then
    fail "install should have failed without sha256sum on PATH"
fi
grep -Fxq 'error: missing required command: sha256sum' "$NOHASH_ERR" \
    || fail "preflight without sha256sum did not name the missing command"
if [ -n "$(find "$DRY_STAGE" -mindepth 1 -maxdepth 1 2>/dev/null)" ]; then
    fail "preflight without sha256sum modified ${DRY_STAGE}"
fi

# Same for --uninstall (inside throwaway container, no root needed for --dry-run).
if PATH="${NOHASH_BIN}" "${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run > /dev/null 2> "$NOHASH_ERR"; then
    fail "--uninstall --dry-run should have failed without sha256sum on PATH"
fi
grep -Fxq 'error: missing required command: sha256sum' "$NOHASH_ERR" \
    || fail "--uninstall --dry-run without sha256sum did not name the missing command"

# Same for --uninstall --purge --dry-run.
if PATH="${NOHASH_BIN}" "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --dry-run > /dev/null 2> "$NOHASH_ERR"; then
    fail "--uninstall --purge --dry-run should have failed without sha256sum on PATH"
fi

printf '== 8h. non-regular file at /usr/local/bin/hostside is treated as foreign\n'
# A directory at that path: foreign, left alone.
DIR_HOSTSIDE_STAGE="${TMP_DIR}/dir-hostside-stage"
mkdir -p "${DIR_HOSTSIDE_STAGE}/usr/local/bin"
mkdir -p "${DIR_HOSTSIDE_STAGE}/usr/local/bin/hostside"
printf 'dir-content\n' > "${DIR_HOSTSIDE_STAGE}/usr/local/bin/hostside/some-file"
DIR_HOSTSIDE_OUT="${TMP_DIR}/dir-hostside.out"
"${FAKE_REPO}/scripts/install.sh" --root "$DIR_HOSTSIDE_STAGE" --cache "$FAKE_CACHE" > "$DIR_HOSTSIDE_OUT"
# The directory must still be there (foreign, left alone).
[ -d "${DIR_HOSTSIDE_STAGE}/usr/local/bin/hostside" ] || fail "install removed the directory at /usr/local/bin/hostside"
assert_content "${DIR_HOSTSIDE_STAGE}/usr/local/bin/hostside/some-file" "dir-content"
# The leaving message must be printed.
grep -Fq 'was left because this script did not install it' "$DIR_HOSTSIDE_OUT" \
    || fail "install did not print the leaving message for a directory at hostside"
# The summary must name it as not this script's install.
grep -Fq "not this script's install" "$DIR_HOSTSIDE_OUT" \
    || fail "install summary did not name the directory at hostside as foreign"
# No record file written.
assert_absent "${DIR_HOSTSIDE_STAGE}/usr/local/lib/hostside/hostside.sha256"
rm -rf "$DIR_HOSTSIDE_STAGE"

printf '== 9. --uninstall --purge without --yes prompts on stderr (no tty) and aborts on non-yes / EOF\n'
snapshot_stage "$STAGE" "$SNAP_BEFORE"
PURGE_ABORT_OUT="${TMP_DIR}/purge-abort.out"
PURGE_ABORT_ERR="${TMP_DIR}/purge-abort.err"
# Under setsid -w so /dev/tty is detached even if the container has a controlling tty
# (docker run -t): the answer comes from the pipe, as where there is no tty at all.
if printf 'no\n' | setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --root "$STAGE" > "$PURGE_ABORT_OUT" 2> "$PURGE_ABORT_ERR"; then
    fail "--purge with 'no' input should have aborted with non-zero exit"
fi
grep -Fq "${STAGE}/etc/hostside" "$PURGE_ABORT_OUT" || fail "--purge did not list items before prompt"
grep -Fq "Type 'yes' to permanently delete" "$PURGE_ABORT_ERR" || fail "--purge prompt did not go to stderr when no tty"
if grep -Fq "Type 'yes' to permanently delete" "$PURGE_ABORT_OUT"; then
    fail "--purge prompt must not go to stdout"
fi
# The prompt is a whole line on stderr once the answer (not echoed) is read. grep -x would match that line without its newline: the file's last byte is looked at.
grep -Fxq "Type 'yes' to permanently delete everything listed above: " "$PURGE_ABORT_ERR" \
    || fail "--purge prompt line on stderr was not a line of its own"
[ "$(tail -c 1 "$PURGE_ABORT_ERR" | wc -l)" -eq 1 ] \
    || fail "--purge prompt line on stderr did not end with a newline"
[ "$(grep -c "Type 'yes'" "$PURGE_ABORT_ERR")" -eq 1 ] || fail "--purge prompted more than once"
assert_paths_prefixed "$PURGE_ABORT_OUT" "$STAGE" "aborted --purge (stdout)"
assert_paths_prefixed "$PURGE_ABORT_ERR" "$STAGE" "aborted --purge (stderr)"
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "aborted --purge modified ${STAGE}"

if printf 'YES\n' | setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --root "$STAGE" > /dev/null 2> /dev/null; then
    fail "--purge with 'YES' input should have aborted (must be exact 'yes')"
fi
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "aborted --purge ('YES') modified ${STAGE}"

# EOF, with stderr and stdout one stream: the prompt's line is ended, so "Aborted" stands on its own.
PURGE_EOF_OUT="${TMP_DIR}/purge-eof.out"
if setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --root "$STAGE" < /dev/null > "$PURGE_EOF_OUT" 2>&1; then
    fail "--purge with EOF should have aborted"
fi
grep -Fxq "Type 'yes' to permanently delete everything listed above: " "$PURGE_EOF_OUT" \
    || fail "--purge's prompt line was not ended when the answer came from stdin"
grep -Fxq 'Aborted; nothing was deleted.' "$PURGE_EOF_OUT" \
    || fail "--purge's 'Aborted' line did not stand on its own line after the prompt"
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "aborted --purge (EOF) modified ${STAGE}"

# With a controlling terminal, a pseudo-terminal from script(1), the prompt goes to
# /dev/tty and the answer is read from there. Ctrl-D, an EOF on the
# terminal, echoes nothing: the prompt's line is ended by the script, so "Aborted" stands
# on its own line. "no" typed there is echoed by the terminal, which ends that line. The
# answer comes through a fifo once the prompt is in script(1)'s output (script(1) ends
# its lines with a carriage return as well, struck out here).
PTY_INSTALL_CMD="\"${FAKE_REPO}/scripts/install.sh\" --uninstall --purge --root \"${STAGE}\""
PTY_EOF_RAW="${TMP_DIR}/pty-eof.raw"
PTY_EOF_OUT="${TMP_DIR}/pty-eof.out"
PTY_RC=0
timeout 20 script -qfec "$PTY_INSTALL_CMD" /dev/null < /dev/null > "$PTY_EOF_RAW" 2>&1 || PTY_RC=$?
[ "$PTY_RC" -ne 0 ] || fail "--purge with EOF on /dev/tty should have aborted with a non-zero exit"
tr -d '\r' < "$PTY_EOF_RAW" > "$PTY_EOF_OUT"
grep -Fxq "Type 'yes' to permanently delete everything listed above: " "$PTY_EOF_OUT" \
    || fail "--purge prompt on /dev/tty did not end with a newline at EOF (Ctrl-D)"
grep -Fxq 'Aborted; nothing was deleted.' "$PTY_EOF_OUT" \
    || fail "--purge's 'Aborted' did not stand on its own line after an EOF on /dev/tty"

PTY_NO_IN="${TMP_DIR}/pty-answer.fifo"
PTY_NO_RAW="${TMP_DIR}/pty-no.raw"
PTY_NO_OUT="${TMP_DIR}/pty-no.out"
mkfifo "$PTY_NO_IN"
timeout 20 script -qfec "$PTY_INSTALL_CMD" /dev/null < "$PTY_NO_IN" > "$PTY_NO_RAW" 2>&1 &
PTY_PID=$!
exec 3> "$PTY_NO_IN"
PTY_RC=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if grep -q "Type 'yes'" "$PTY_NO_RAW" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if ! grep -q "Type 'yes'" "$PTY_NO_RAW" 2>/dev/null; then
    fail "--purge prompt did not reach the pseudo-terminal's output within 2 s"
fi
printf 'no\n' >&3
exec 3>&-
wait "$PTY_PID" || PTY_RC=$?
[ "$PTY_RC" -ne 0 ] || fail "--purge with 'no' on /dev/tty should have aborted with a non-zero exit"
tr -d '\r' < "$PTY_NO_RAW" > "$PTY_NO_OUT"
grep -Fxq "Type 'yes' to permanently delete everything listed above: no" "$PTY_NO_OUT" \
    || fail "the 'no' typed at /dev/tty was not echoed on the prompt's line"
grep -Fxq 'Aborted; nothing was deleted.' "$PTY_NO_OUT" \
    || fail "--purge's 'Aborted' did not stand on its own line after 'no' typed at /dev/tty"
rm -f "$PTY_NO_IN"
snapshot_stage "$STAGE" "$SNAP_AFTER"
diff -u "$SNAP_BEFORE" "$SNAP_AFTER" || fail "aborted --purge (a terminal) modified ${STAGE}"

printf '== 10. --uninstall --purge --yes deletes exactly the printed list and program users, keeping client user (and an empty /etc/sysusers.d)\n'
PATHS_BEFORE="${TMP_DIR}/purge-paths.before"
PATHS_AFTER="${TMP_DIR}/purge-paths.after"
PATHS_REMOVED="${TMP_DIR}/purge-paths.removed"
PURGE_OUT="${TMP_DIR}/purge.out"
PURGE_LISTED="${TMP_DIR}/purge.listed"

find "$STAGE" -mindepth 1 | LC_ALL=C sort > "$PATHS_BEFORE"
# A --dry-run of that purge prints the plan and the lists the real run prints; nothing changes.
DRY_PURGE_SAME_OUT="${TMP_DIR}/dry-purge-same.out"
DRY_SNAP_A="${TMP_DIR}/dry-purge-snap.a"
DRY_SNAP_B="${TMP_DIR}/dry-purge-snap.b"
snapshot_stage "$STAGE" "$DRY_SNAP_A"
setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --dry-run --root "$STAGE" > "$DRY_PURGE_SAME_OUT"
snapshot_stage "$STAGE" "$DRY_SNAP_B"
diff -u "$DRY_SNAP_A" "$DRY_SNAP_B" || fail "--uninstall --purge --dry-run modified ${STAGE}"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$STAGE" > "$PURGE_OUT"
assert_dry_lists_match "$DRY_PURGE_SAME_OUT" "$PURGE_OUT" "--uninstall --purge"
assert_paths_prefixed "$PURGE_OUT" "$STAGE" "--uninstall --purge"
find "$STAGE" -mindepth 1 | LC_ALL=C sort > "$PATHS_AFTER"
LC_ALL=C comm -23 "$PATHS_BEFORE" "$PATHS_AFTER" > "$PATHS_REMOVED"

awk '
    /^The following will be permanently deleted:$/ { in_block=1; next }
    in_block && /^  / { sub(/^  /, ""); print; next }
    in_block { exit }
' "$PURGE_OUT" > "$PURGE_LISTED"

listed_paths=()
listed_users=()
listed_groups=()
while IFS= read -r line; do
    case "$line" in
        "user: "*) listed_users+=("${line#user: }") ;;
        "group: "*) listed_groups+=("${line#group: }") ;;
        *" (if empty)") listed_paths+=("${line% (if empty)}") ;;
        *" -> "*" (link only, target kept)") listed_paths+=("${line%% -> *}") ;;
        *) listed_paths+=("$line") ;;
    esac
done < "$PURGE_LISTED"

[ "${#listed_paths[@]}" -gt 0 ] || fail "purge output printed no paths in plan"
[ "${#listed_users[@]}" -eq 2 ] || fail "purge plan listed ${#listed_users[@]} users, expected 2"
[ "${#listed_groups[@]}" -eq 2 ] || fail "purge plan listed ${#listed_groups[@]} groups, expected 2"
[ -s "$PATHS_REMOVED" ] || fail "purge removed no filesystem paths"
# The sysusers directory the install made is in the plan ("if empty"), so its removal is covered.
grep -Fxq "  ${STAGE}/etc/sysusers.d (if empty)" "$PURGE_OUT" \
    || fail "purge plan did not list /etc/sysusers.d (if empty)"
# /run/hostside-runner is in no list: the one line about it, and nothing more.
grep -Fxq "$RUNNER_RUN_NOTE" "$PURGE_OUT" || fail "purge did not say in one line that it neither keeps nor deletes /run/hostside-runner"
[ "$(grep -Fc '/run/hostside-runner' "$PURGE_OUT")" -eq 1 ] \
    || fail "purge mentioned /run/hostside-runner in a list as well as in its one line"

# Every listed path must have existed before and be absent after.
for lp in "${listed_paths[@]}"; do
    grep -Fxq "$lp" "$PATHS_BEFORE" || fail "purge plan listed path that did not exist before: $lp"
    assert_absent "$lp"
done
# Every actually removed path must be listed or inside a listed directory.
while IFS= read -r rem; do
    matched=0
    for lp in "${listed_paths[@]}"; do
        if [ "$rem" = "$lp" ] || [[ "$rem" == "${lp}/"* ]]; then
            matched=1
            break
        fi
    done
    [ "$matched" -eq 1 ] || fail "purge removed path not covered by printed plan: $rem"
done < "$PATHS_REMOVED"

for purged in \
    "${STAGE}/opt/hostside" \
    "${STAGE}/opt/hostside-runner" \
    "${STAGE}/opt/hostside-gateway" \
    "${STAGE}/usr/local/bin/hostside" \
    "${STAGE}/usr/local/bin/hostside-check" \
    "${STAGE}/usr/local/lib/hostside/hostside.sha256" \
    "${STAGE}/usr/local/lib/hostside/hostside-check.sha256" \
    "${STAGE}/usr/local/lib/hostside" \
    "${STAGE}/etc/systemd/system/hostsided.service" \
    "${STAGE}/etc/systemd/system/hostside-runner.service" \
    "${STAGE}/etc/systemd/system/hostside-gateway.service" \
    "${STAGE}/etc/tmpfiles.d/hostside.conf" \
    "${STAGE}/etc/tmpfiles.d/hostside-gateway.conf" \
    "${STAGE}/etc/tmpfiles.d/hostside-clients.conf" \
    "${STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" \
    "${STAGE}/etc/sysusers.d/hostside.conf" \
    "${STAGE}/etc/hostside" \
    "${STAGE}/etc/hostside-gateway" \
    "${STAGE}/var/lib/hostside-runner" \
    "${STAGE}/var/lib/hostside" \
    "${STAGE}/var/lib/hostside-gateway" \
    "${STAGE}/run/hostside" \
    "${STAGE}/run/hostside-gateway" \
    "${STAGE}/etc/sysusers.d"; do
    assert_absent "$purged"
done
# A staged /run/hostside-runner is the script's neither to keep nor to delete: as it was.
assert_entry d "${STAGE}/run/hostside-runner" "0:0" "755"

assert_user_absent "$STAGE" hostside
assert_group_absent "$STAGE" hostside
assert_user_absent "$STAGE" hostside-gateway
assert_group_absent "$STAGE" hostside-gateway
assert_user_present "$STAGE" test-client
assert_group_present "$STAGE" test-client

# Second purge when nothing is installed is not an error: one line counts what was already
# absent (28 paths: 16 files, 3 /opt directories, 7 kept paths, 2 /run directories; 2 users;
# 2 groups; a /etc/sysusers.d that is not there is no item); --verbose lists them.
PURGE2_OUT="${TMP_DIR}/purge2.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$STAGE" > "$PURGE2_OUT"
grep -Fxq '31 paths, 2 users and 2 groups were already absent (--verbose lists them).' "$PURGE2_OUT" \
    || fail "second purge did not count the already absent items on one line"
assert_paths_prefixed "$PURGE2_OUT" "$STAGE" "second purge"
if grep -Fq 'Not found (already absent):' "$PURGE2_OUT" || grep -Fq '/run/hostside-runner' "$PURGE2_OUT"; then
    fail "second purge listed the already absent items, or mentioned /run/hostside-runner"
fi
PURGE2_VERBOSE_OUT="${TMP_DIR}/purge2-verbose.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --verbose --root "$STAGE" > "$PURGE2_VERBOSE_OUT"
grep -Fxq 'Not found (already absent):' "$PURGE2_VERBOSE_OUT" \
    || fail "--verbose did not list the already absent items under their heading"
[ "$(grep -c '^  ' "$PURGE2_VERBOSE_OUT")" -eq 35 ] || fail "--verbose listed another number than 35 already absent items"
grep -Fxq "  ${STAGE}/opt/hostside-runner/hostside-runner" "$PURGE2_VERBOSE_OUT" || fail "--verbose list lacks a managed file"
grep -Fxq '  user: hostside-gateway' "$PURGE2_VERBOSE_OUT" || fail "--verbose list lacks a user"
grep -Fxq '  group: hostside' "$PURGE2_VERBOSE_OUT" || fail "--verbose list lacks a group"
assert_paths_prefixed "$PURGE2_VERBOSE_OUT" "$STAGE" "second purge, --verbose"
if grep -q 'were already absent' "$PURGE2_VERBOSE_OUT"; then
    fail "--verbose printed the count line as well as the list"
fi

printf '== 11. pre-existing symlinks and directories at managed and purge paths (defects 3 and 5)\n'
SYM_STAGE="${TMP_DIR}/sym-stage"
SYM_DIR_TARGET="${TMP_DIR}/sym-dir-target"
SYM_FILE_TARGET="${TMP_DIR}/sym-file-target"
KEPT_DIR_TARGET="${TMP_DIR}/kept-dir-target"
MANAGED_FILE_TARGET="${TMP_DIR}/managed-file-target"
mkdir -p "$SYM_STAGE" "$SYM_DIR_TARGET" "$KEPT_DIR_TARGET"
printf 'old-file-target\n' > "$SYM_FILE_TARGET"
printf 'precious-config\n' > "${KEPT_DIR_TARGET}/config.toml"
printf 'external-cap-binary\n' > "$MANAGED_FILE_TARGET"

"${FAKE_REPO}/scripts/install.sh" --root "$SYM_STAGE" --cache "$FAKE_CACHE" > /dev/null

# 11a. Symlink to directory at managed file path must fail loudly and not copy inside target dir.
rm -f "${SYM_STAGE}/opt/hostside-runner/firecracker"
ln -s "$SYM_DIR_TARGET" "${SYM_STAGE}/opt/hostside-runner/firecracker"
if "${FAKE_REPO}/scripts/install.sh" --root "$SYM_STAGE" --cache "$FAKE_CACHE" > /dev/null 2> /dev/null; then
    fail "install.sh should have failed when managed destination is a symlink to a directory"
fi
[ -L "${SYM_STAGE}/opt/hostside-runner/firecracker" ] || fail "symlink to directory was unexpectedly removed"
if [ -n "$(find "$SYM_DIR_TARGET" -mindepth 1 -maxdepth 1)" ]; then
    fail "install.sh moved a file inside the symlinked target directory"
fi

# 11b. Real directory at managed file path must fail loudly and remain empty.
rm -f "${SYM_STAGE}/opt/hostside-runner/firecracker"
mkdir "${SYM_STAGE}/opt/hostside-runner/firecracker"
if "${FAKE_REPO}/scripts/install.sh" --root "$SYM_STAGE" --cache "$FAKE_CACHE" > /dev/null 2> /dev/null; then
    fail "install.sh should have failed when managed destination is a directory"
fi
if [ -n "$(find "${SYM_STAGE}/opt/hostside-runner/firecracker" -mindepth 1 -maxdepth 1)" ]; then
    fail "install.sh moved a file inside a directory destination"
fi

# 11c. Symlink to regular file at managed file path is replaced atomically without modifying target.
rmdir "${SYM_STAGE}/opt/hostside-runner/firecracker"
ln -s "$SYM_FILE_TARGET" "${SYM_STAGE}/opt/hostside-runner/firecracker"
"${FAKE_REPO}/scripts/install.sh" --root "$SYM_STAGE" --cache "$FAKE_CACHE" > /dev/null
assert_entry f "${SYM_STAGE}/opt/hostside-runner/firecracker" "0:0" "755"
assert_content "${SYM_STAGE}/opt/hostside-runner/firecracker" "v2-firecracker"
assert_content "$SYM_FILE_TARGET" "old-file-target"

# 11d. Purge with symlinks prints "link only, target kept" in plan and final summary, never follows links.
rm -rf "${SYM_STAGE}/etc/hostside"
ln -s "$KEPT_DIR_TARGET" "${SYM_STAGE}/etc/hostside"
rm -f "${SYM_STAGE}/opt/hostside-gateway/hostside-gateway"
ln -s "$MANAGED_FILE_TARGET" "${SYM_STAGE}/opt/hostside-gateway/hostside-gateway"

SYM_PURGE_OUT="${TMP_DIR}/sym-purge.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$SYM_STAGE" > "$SYM_PURGE_OUT"

assert_absent "${SYM_STAGE}/etc/hostside"
assert_absent "${SYM_STAGE}/opt/hostside-gateway/hostside-gateway"
assert_content "${KEPT_DIR_TARGET}/config.toml" "precious-config"
assert_content "$MANAGED_FILE_TARGET" "external-cap-binary"

kept_link_line="${SYM_STAGE}/etc/hostside -> ${KEPT_DIR_TARGET} (link only, target kept)"
managed_link_line="${SYM_STAGE}/opt/hostside-gateway/hostside-gateway -> ${MANAGED_FILE_TARGET} (link only, target kept)"
# Each symlink line must appear twice: once in the plan, once in the final summary.
[ "$(grep -Fxc "  ${kept_link_line}" "$SYM_PURGE_OUT")" -eq 2 ] \
    || fail "purge did not report kept-path symlink in both plan and summary"
[ "$(grep -Fxc "  ${managed_link_line}" "$SYM_PURGE_OUT")" -eq 2 ] \
    || fail "purge did not report managed-file symlink in both plan and summary"
grep -Fq 'Symlinks removed (link only, target kept):' "$SYM_PURGE_OUT" \
    || fail "purge missing final symlink summary header"
assert_paths_prefixed "$SYM_PURGE_OUT" "$SYM_STAGE" "--purge with symlinks"
# An /opt directory holding the managed file alone is in the plan as "(if empty)"; it goes.

printf '== 12. --root path with spaces and trailing slashes\n'
SPACE_STAGE="${TMP_DIR}/stage with spaces"
mkdir -p "$SPACE_STAGE"
SPACE_OUT="${TMP_DIR}/space.out"
"${FAKE_REPO}/scripts/install.sh" --root "${SPACE_STAGE}///" --cache "$FAKE_CACHE" > "$SPACE_OUT"
assert_paths_prefixed "$SPACE_OUT" "$SPACE_STAGE" "--root with spaces and trailing slashes"
grep -Fxq "       ${SPACE_STAGE}/etc/hostside/config.toml   (root:hostside, 0640)" "$SPACE_OUT" \
    || fail "--root with spaces and trailing slashes did not prefix a summary's path with the root once, without the slashes"
assert_entry f "${SPACE_STAGE}/opt/hostside/hostsided" "0:0" "755"
assert_entry f "${SPACE_STAGE}/etc/tmpfiles.d/hostside-clients.conf" "0:0" "644"
assert_entry f "${SPACE_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" "0:0" "644"
assert_user_present "$SPACE_STAGE" hostside
assert_user_present "$SPACE_STAGE" hostside-gateway

"${FAKE_REPO}/scripts/install.sh" --uninstall --root "${SPACE_STAGE}/" > /dev/null
assert_absent "${SPACE_STAGE}/opt/hostside/hostsided"
assert_entry f "${SPACE_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" "0:0" "644"

"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "${SPACE_STAGE}/" > /dev/null
assert_absent "${SPACE_STAGE}/etc/hostside"
assert_absent "${SPACE_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf"
assert_user_absent "$SPACE_STAGE" hostside
assert_group_absent "$SPACE_STAGE" hostside
assert_user_absent "$SPACE_STAGE" hostside-gateway
assert_group_absent "$SPACE_STAGE" hostside-gateway

printf '== 13. failed deletions continue, report failures, exit non-zero, and finish on re-run (defect 1)\n'
FAIL_STAGE="${TMP_DIR}/fail-stage"
mkdir -p "$FAIL_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$FAIL_STAGE" --cache "$FAKE_CACHE" > /dev/null

FAIL_BROKER_GID=$(awk -F: '$1 == "hostside" { print $3; exit }' "${FAIL_STAGE}/etc/group")
# Blocker 1 (step 2): rm -f fails on a directory even as root.
rm -f "${FAIL_STAGE}/opt/hostside-runner/firecracker"
mkdir "${FAIL_STAGE}/opt/hostside-runner/firecracker"
# Blocker 2 (step 5): groupdel refuses to remove a group that is another user's primary group.
printf 'blocker-client:x:1002:%s:blocker:/home/blocker:/bin/sh\n' "$FAIL_BROKER_GID" >> "${FAIL_STAGE}/etc/passwd"

FAIL_OUT="${TMP_DIR}/fail-purge.out"
FAIL_ERR="${TMP_DIR}/fail-purge.err"
if "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$FAIL_STAGE" > "$FAIL_OUT" 2> "$FAIL_ERR"; then
    fail "purge with blocked deletions should have exited non-zero"
fi
grep -Fq 'Failed to remove:' "$FAIL_ERR" || fail "purge failure summary missing on stderr"
grep -Fq "${FAIL_STAGE}/opt/hostside-runner/firecracker" "$FAIL_ERR" || fail "blocked file missing from failure summary"
grep -Fq 'group: hostside' "$FAIL_ERR" || fail "blocked group missing from failure summary"
# The /opt directory that stayed, its blocked file in it, is under Kept (not empty).
grep -Fq 'Kept (not empty):' "$FAIL_OUT" || fail "purge with a blocked file did not list the directory that stayed"
grep -Fxq "  ${FAIL_STAGE}/opt/hostside-runner" "$FAIL_OUT" || fail "the /opt directory with the blocked file was not listed under Kept (not empty)"
assert_paths_prefixed "$FAIL_OUT" "$FAIL_STAGE" "purge with blocked deletions (stdout)"

# Everything unblocked after the failures must still have been deleted.
assert_absent "${FAIL_STAGE}/opt/hostside-gateway/hostside-gateway"
assert_absent "${FAIL_STAGE}/etc/hostside"
assert_absent "${FAIL_STAGE}/etc/hostside-gateway"
assert_absent "${FAIL_STAGE}/var/lib/hostside-runner"
assert_user_absent "$FAIL_STAGE" hostside
assert_group_present "$FAIL_STAGE" hostside
assert_user_absent "$FAIL_STAGE" hostside-gateway
assert_group_absent "$FAIL_STAGE" hostside-gateway

# Clear both blockers and verify a re-run finishes cleanly.
rmdir "${FAIL_STAGE}/opt/hostside-runner/firecracker"
# grep exits 1 when no line is left (the purge already removed both program users).
{ grep -v '^blocker-client:' "${FAIL_STAGE}/etc/passwd" || true; } > "${FAIL_STAGE}/etc/passwd.tmp"
mv -f "${FAIL_STAGE}/etc/passwd.tmp" "${FAIL_STAGE}/etc/passwd"
chmod 0644 "${FAIL_STAGE}/etc/passwd"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$FAIL_STAGE" > /dev/null
assert_absent "${FAIL_STAGE}/opt/hostside-runner"
assert_group_absent "$FAIL_STAGE" hostside

printf '== 14. an /etc/sysusers.d and an /opt directory kept when not empty, the same in a --dry-run as in the real run; nothing asked when nothing can be deleted; an install over configs alone; /run/hostside-runner the same in three outputs\n'
KEEP_STAGE="${TMP_DIR}/keep-stage"
mkdir -p "$KEEP_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$KEEP_STAGE" --cache "$FAKE_CACHE" > /dev/null
# Another package's snippet in /etc/sysusers.d, and an operator's file in /opt/hostside-runner:
# --uninstall and --purge keep both directories and say so, under Kept (not empty).
printf 'u someone-else - "another package" - -\n' > "${KEEP_STAGE}/etc/sysusers.d/someone-else.conf"
printf 'operator-file\n' > "${KEEP_STAGE}/opt/hostside-runner/extra"
KEEP_DRY_UNINSTALL_OUT="${TMP_DIR}/keep-dry-uninstall.out"
KEEP_UNINSTALL_OUT="${TMP_DIR}/keep-uninstall.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run --root "$KEEP_STAGE" > "$KEEP_DRY_UNINSTALL_OUT"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$KEEP_STAGE" > "$KEEP_UNINSTALL_OUT"
# A --dry-run removes nothing, yet its Kept list is the real run's, the directory that
# will not be empty included.
assert_dry_lists_match "$KEEP_DRY_UNINSTALL_OUT" "$KEEP_UNINSTALL_OUT" "--uninstall with an operator's file in /opt/hostside-runner"
grep -Fxq "  ${KEEP_STAGE}/opt/hostside-runner (not empty)" "$KEEP_UNINSTALL_OUT" \
    || fail "--uninstall did not list /opt/hostside-runner, with an operator's file in it, as kept, not empty"
assert_content "${KEEP_STAGE}/opt/hostside-runner/extra" "operator-file"
assert_absent "${KEEP_STAGE}/opt/hostside-runner/hostside-runner"

KEEP_DRY_PURGE_OUT="${TMP_DIR}/keep-dry-purge.out"
KEEP_PURGE_OUT="${TMP_DIR}/keep-purge.out"
snapshot_stage "$KEEP_STAGE" "$DRY_SNAP_A"
setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --dry-run --root "$KEEP_STAGE" > "$KEEP_DRY_PURGE_OUT"
snapshot_stage "$KEEP_STAGE" "$DRY_SNAP_B"
diff -u "$DRY_SNAP_A" "$DRY_SNAP_B" || fail "--purge --dry-run modified ${KEEP_STAGE}"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$KEEP_STAGE" > "$KEEP_PURGE_OUT"
assert_dry_lists_match "$KEEP_DRY_PURGE_OUT" "$KEEP_PURGE_OUT" "--purge with a non-empty /etc/sysusers.d and /opt/hostside-runner"
assert_paths_prefixed "$KEEP_PURGE_OUT" "$KEEP_STAGE" "--purge with kept directories"
assert_entry f "${KEEP_STAGE}/etc/sysusers.d/someone-else.conf" "0:0" "644"
assert_entry f "${KEEP_STAGE}/opt/hostside-runner/extra" "0:0" "644"
assert_absent "${KEEP_STAGE}/etc/sysusers.d/hostside.conf"
assert_absent "${KEEP_STAGE}/opt/hostside-runner/hostside-runner"
# The plan lists what will be deleted: neither the directory with another package's
# snippet in it nor the one with an operator's file is "(if empty)" there.
KEEP_PLAN="${TMP_DIR}/keep-purge.plan"
list_block "$KEEP_PURGE_OUT" 'The following will be permanently deleted:' > "$KEEP_PLAN"
[ -s "$KEEP_PLAN" ] || fail "purge plan was empty though the configs, the state and the users were there to delete"
grep -Fxq "${KEEP_STAGE}/var/lib/hostside-runner" "$KEEP_PLAN" || fail "purge plan lacked a path that is deletable"
if grep -Fxq "${KEEP_STAGE}/etc/sysusers.d (if empty)" "$KEEP_PLAN"; then
    fail "purge plan listed /etc/sysusers.d (if empty), though another package's snippet stays in it"
fi
if grep -Fxq "${KEEP_STAGE}/opt/hostside-runner (if empty)" "$KEEP_PLAN"; then
    fail "purge plan listed /opt/hostside-runner (if empty) though an operator's file stays in it"
fi
# Once the run is done both are under Kept (not empty), each once.
grep -Fq 'Kept (not empty):' "$KEEP_PURGE_OUT" || fail "purge kept a non-empty /etc/sysusers.d without saying so"
diff -u <(printf '  %s\n  %s\n' "${KEEP_STAGE}/opt/hostside-runner" "${KEEP_STAGE}/etc/sysusers.d") \
    <(list_block "$KEEP_PURGE_OUT" 'Kept (not empty):' | sed 's/^/  /') \
    || fail "purge's Kept (not empty) list is not exactly the two directories that stayed"

# With nothing left that can be deleted, --purge prints no plan and asks nothing: an
# empty stdin is no refusal, and the run ends 0. Under setsid -w, as
# every --purge call without --yes that is not on a pty on purpose (section 9): with a
# controlling terminal (docker run -t) a regression that printed a plan here would open
# /dev/tty and hang instead of failing.
KEEP_PURGE2_OUT="${TMP_DIR}/keep-purge2.out"
setsid -w "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --root "$KEEP_STAGE" < /dev/null > "$KEEP_PURGE2_OUT"
if grep -Fq 'The following will be permanently deleted:' "$KEEP_PURGE2_OUT" || grep -Fq "Type 'yes'" "$KEEP_PURGE2_OUT"; then
    fail "--purge with nothing to delete printed a plan or asked for 'yes'"
fi
grep -Fxq '30 paths, 2 users and 2 groups were already absent (--verbose lists them).' "$KEEP_PURGE2_OUT" \
    || fail "--purge with nothing to delete did not count the already absent items on one line"
diff -u <(printf '  %s\n  %s\n' "${KEEP_STAGE}/opt/hostside-runner" "${KEEP_STAGE}/etc/sysusers.d") \
    <(list_block "$KEEP_PURGE2_OUT" 'Kept (not empty):' | sed 's/^/  /') \
    || fail "second --purge's Kept (not empty) list is not exactly the two directories that stayed"
assert_entry f "${KEEP_STAGE}/etc/sysusers.d/someone-else.conf" "0:0" "644"
assert_entry f "${KEEP_STAGE}/opt/hostside-runner/extra" "0:0" "644"

# 14a. Configs written before any install (an operator staging them): the run is an install
#      over a kept configuration; it says what it kept (the one directory there), made
#      (the two templates, the other config directory), and replaced nothing.
CFG_STAGE="${TMP_DIR}/cfg-stage"
mkdir -p "${CFG_STAGE}/etc/hostside"
printf 'broker-config-sentinel\n' > "${CFG_STAGE}/etc/hostside/config.toml"
CFG_INSTALL_OUT="${TMP_DIR}/cfg-install.out"
"${FAKE_REPO}/scripts/install.sh" --root "$CFG_STAGE" --cache "$FAKE_CACHE" > "$CFG_INSTALL_OUT"
grep -Fxq "Installed over a kept configuration (found: ${CFG_STAGE}/etc/hostside/config.toml)." "$CFG_INSTALL_OUT" \
    || fail "install over a config alone did not say what it found, as an install over a kept configuration"
if grep -Fq 'Upgraded an existing install' "$CFG_INSTALL_OUT"; then
    fail "install over a config alone called itself an upgrade of an existing install"
fi
grep -Fxq "Replaced: nothing, as none of the project's files was there; all of them are installed anew." "$CFG_INSTALL_OUT" \
    || fail "install over a config alone did not say it replaced nothing"
if grep -Fq 'Installed anew' "$CFG_INSTALL_OUT"; then
    fail "install over a config alone printed an 'Installed anew' line"
fi
# Kept: the one config directory there (not /etc/hostside-gateway, which the run made); created now:
# the two templates and that directory, each named as what it is.
diff -u <(printf '  %s\n' "everything under ${CFG_STAGE}/etc/hostside (configs, fragments, keys)") \
    <(list_block "$CFG_INSTALL_OUT" 'Kept, untouched:' | sed 's/^/  /') \
    || fail "install over a config alone did not list as kept exactly the one config directory there"
CFG_CREATED="${TMP_DIR}/cfg-created.list"
cat > "$CFG_CREATED" <<EOF
  ${CFG_STAGE}/etc/tmpfiles.d/hostside-clients.conf (a commented template, never to be replaced)
  ${CFG_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf (a commented template, never to be replaced)
  ${CFG_STAGE}/etc/hostside-gateway (a directory; its conf.d/ and keys/ are empty: no config file is written)
EOF
diff -u "$CFG_CREATED" <(list_block "$CFG_INSTALL_OUT" 'Created now:' | sed 's/^/  /') \
    || fail "install over a config alone did not list as created the two templates and /etc/hostside-gateway, in that order"
if grep -Fq 'Created now:' "$CFG_INSTALL_OUT" && grep -Fq '/var/lib/' <(list_block "$CFG_INSTALL_OUT" 'Created now:'); then
    fail "install over a config alone listed a state directory as created (the kernel and the image are installed anew)"
fi
assert_enable_advice "$CFG_INSTALL_OUT" "install over a config alone" 2
assert_no_restart_advice "$CFG_INSTALL_OUT" "install over a config alone"
if grep -Fq 'Write your configs' "$CFG_INSTALL_OUT"; then
    fail "install over a config alone printed the config step though a config exists"
fi
assert_paths_prefixed "$CFG_INSTALL_OUT" "$CFG_STAGE" "install over a config alone"
assert_content "${CFG_STAGE}/etc/hostside/config.toml" "broker-config-sentinel"

# The operator removes the callers template: the next run, now an upgrade (the units are
# there), keeps the clients file and makes the callers file anew, and says which is which.
rm -f "${CFG_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf"
"${FAKE_REPO}/scripts/install.sh" --root "$CFG_STAGE" --cache "$FAKE_CACHE" > "$CFG_INSTALL_OUT"
grep -Fxq "Upgraded an existing install (found: ${CFG_STAGE}/etc/systemd/system/hostsided.service)." "$CFG_INSTALL_OUT" \
    || fail "second install over the staged config did not find the units first"
cat > "$CFG_CREATED" <<EOF
  everything under ${CFG_STAGE}/etc/hostside and ${CFG_STAGE}/etc/hostside-gateway (configs, fragments, keys)
  ${CFG_STAGE}/etc/tmpfiles.d/hostside-clients.conf (yours, never replaced)
  everything under ${CFG_STAGE}/var/lib/hostside-runner but the kernel file and the guest image
EOF
# (/var/lib/hostside and /var/lib/hostside-gateway were never made: not named.)
diff -u "$CFG_CREATED" <(list_block "$CFG_INSTALL_OUT" 'Kept, untouched:' | sed 's/^/  /') \
    || fail "second install did not list as kept exactly the config directories, the clients file and the runner's state directory"
diff -u <(printf '  %s\n' "${CFG_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf (a commented template, never to be replaced)") \
    <(list_block "$CFG_INSTALL_OUT" 'Created now:' | sed 's/^/  /') \
    || fail "second install did not list the callers file alone as created now"
grep -Fxq "Created ${CFG_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf (add host-caller socket directories there; never overwritten)." "$CFG_INSTALL_OUT" \
    || fail "second install did not say in its actions that it made the callers file"
assert_entry f "${CFG_STAGE}/etc/tmpfiles.d/hostside-gateway-callers.conf" "0:0" "644"
assert_paths_prefixed "$CFG_INSTALL_OUT" "$CFG_STAGE" "second install over the staged config"

# 14b. /run/hostside-runner: one line, the same, in a --dry-run and an --uninstall; in no list of
#      the three (dry-run, uninstall, then purge); and the directory itself untouched under --root.
RUN_STAGE="${TMP_DIR}/run-stage"
mkdir -p "$RUN_STAGE"
"${FAKE_REPO}/scripts/install.sh" --root "$RUN_STAGE" --cache "$FAKE_CACHE" > /dev/null
install -d -m 0755 "${RUN_STAGE}/run/hostside-runner"
printf 'runner-sock-sentinel\n' > "${RUN_STAGE}/run/hostside-runner/api.sock"
RUN_NOTE="${RUN_STAGE}/run/hostside-runner is the RuntimeDirectory= of the runner unit: systemd removes it when the unit stops, so it is neither kept nor deleted here."
RUN_DRY_OUT="${TMP_DIR}/run-dry.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --dry-run --root "$RUN_STAGE" > "$RUN_DRY_OUT"
grep -Fxq "$RUN_NOTE" "$RUN_DRY_OUT" || fail "--uninstall --dry-run lacked the one line about /run/hostside-runner"
[ "$(grep -Fc '/run/hostside-runner' "$RUN_DRY_OUT")" -eq 1 ] || fail "--uninstall --dry-run listed /run/hostside-runner under Kept as well as in its one line"
assert_content "${RUN_STAGE}/run/hostside-runner/api.sock" "runner-sock-sentinel"
RUN_UNINSTALL_OUT="${TMP_DIR}/run-uninstall.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --root "$RUN_STAGE" > "$RUN_UNINSTALL_OUT"
grep -Fxq "$RUN_NOTE" "$RUN_UNINSTALL_OUT" || fail "--uninstall lacked the one line about /run/hostside-runner"
[ "$(grep -Fc '/run/hostside-runner' "$RUN_UNINSTALL_OUT")" -eq 1 ] || fail "--uninstall mentioned /run/hostside-runner beyond its one line"
assert_content "${RUN_STAGE}/run/hostside-runner/api.sock" "runner-sock-sentinel"
RUN_PURGE_OUT="${TMP_DIR}/run-purge.out"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$RUN_STAGE" > "$RUN_PURGE_OUT"
if grep -Fq '/run/hostside-runner' "$RUN_PURGE_OUT"; then
    fail "--purge after --uninstall mentioned /run/hostside-runner (it is neither kept, nor deleted, nor already absent)"
fi
assert_entry d "${RUN_STAGE}/run/hostside-runner" "0:0" "755"
assert_content "${RUN_STAGE}/run/hostside-runner/api.sock" "runner-sock-sentinel"

# 14c. The host preflight (HS-49). On a live / without /dev/kvm a real install is refused before it
# changes anything, and a --dry-run warns and goes on; with /dev/kvm the dry-run warns only about
# the cgroup check, never about /dev/kvm; under --root the host is not looked at. This runs
# before the first live install, while the live / still has none of the install's files.
printf '== 14c. host preflight: a live install without /dev/kvm refuses before any change; a live --dry-run warns; --root is not checked (%s)\n' "$CONTAINER_REASON"
PREFLIGHT_ERR="${TMP_DIR}/preflight-live.err"
PREFLIGHT_OUT="${TMP_DIR}/preflight-live.out"
PREFLIGHT_DRY_ERR="${TMP_DIR}/preflight-live-dry.err"
PREFLIGHT_ROOT_ERR="${TMP_DIR}/preflight-root-dry.err"
if [ ! -c /dev/kvm ]; then
    # The install is refused here for another reason too (this container is not booted with
    # systemd), so the exit status alone proves nothing: the greps for /dev/kvm and the flag do.
    if "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" > "$PREFLIGHT_OUT" 2> "$PREFLIGHT_ERR"; then
        fail "a live install without /dev/kvm should have been refused"
    fi
    grep -Fq '/dev/kvm' "$PREFLIGHT_ERR" || fail "the live refusal without /dev/kvm does not name /dev/kvm: $(cat "$PREFLIGHT_ERR")"
    grep -Fq -- '--skip-host-preflight' "$PREFLIGHT_ERR" || fail "the live refusal without /dev/kvm does not name --skip-host-preflight"
    assert_absent /opt/hostside
    assert_absent /opt/hostside-runner
    assert_absent /etc/systemd/system/hostsided.service
    assert_absent /etc/hostside
    assert_absent /usr/local/bin/hostside
    assert_absent /usr/local/bin/hostside-check
    assert_user_absent / hostside
    "${FAKE_REPO}/scripts/install.sh" --dry-run --cache "$FAKE_CACHE" > /dev/null 2> "$PREFLIGHT_DRY_ERR" \
        || { cat "$PREFLIGHT_DRY_ERR" >&2; fail "a live --dry-run without /dev/kvm should exit 0"; }
    grep -Fq 'a real run would refuse' "$PREFLIGHT_DRY_ERR" \
        || fail "a live --dry-run without /dev/kvm did not warn that a real run would refuse"
    grep -Fq '/dev/kvm' "$PREFLIGHT_DRY_ERR" || fail "the live --dry-run warning does not name /dev/kvm"
else
    "${FAKE_REPO}/scripts/install.sh" --dry-run --cache "$FAKE_CACHE" > /dev/null 2> "$PREFLIGHT_DRY_ERR" \
        || { cat "$PREFLIGHT_DRY_ERR" >&2; fail "a live --dry-run with /dev/kvm should exit 0"; }
    preflight_refusals=$(grep -F 'a real run would refuse' "$PREFLIGHT_DRY_ERR" || true)
    if [ -n "$preflight_refusals" ]; then
        # Only the cgroup check may speak here, and it must not name /dev/kvm.
        case "$preflight_refusals" in
            *'/dev/kvm'*) fail "a live --dry-run warned about /dev/kvm although /dev/kvm is present" ;;
        esac
        case "$preflight_refusals" in
            *'cgroups v2'*) ;;
            *) fail "a live --dry-run warned, but not about cgroups v2: $preflight_refusals" ;;
        esac
    fi
fi
"${FAKE_REPO}/scripts/install.sh" --dry-run --root "$DRY_STAGE" --cache "$FAKE_CACHE" > /dev/null 2> "$PREFLIGHT_ROOT_ERR" \
    || { cat "$PREFLIGHT_ROOT_ERR" >&2; fail "a --root dry-run should exit 0"; }
if grep -Fq 'a real run would refuse' "$PREFLIGHT_ROOT_ERR"; then
    fail "a --root dry-run spoke of the host's KVM or cgroups: $(cat "$PREFLIGHT_ROOT_ERR")"
fi
# The flag's old name (HS-54) is an unknown argument: no alias, so it cannot be read as
# skipping the hostside-check program.
if "${FAKE_REPO}/scripts/install.sh" --dry-run --root "$DRY_STAGE" --cache "$FAKE_CACHE" --skip-host-check > /dev/null 2> "$PREFLIGHT_ROOT_ERR"; then
    fail "--skip-host-check should be an unknown argument"
fi
grep -Fq 'unknown argument: --skip-host-check' "$PREFLIGHT_ROOT_ERR" \
    || fail "--skip-host-check was refused, but not as an unknown argument: $(cat "$PREFLIGHT_ROOT_ERR")"


printf '== 15. live / install, --check, and live --uninstall/--purge with stub systemctl (%s)\n' "$CONTAINER_REASON"
if [ ! -d /run/systemd/system ]; then
    mkdir -p /run/systemd/system
    CREATED_SYSTEMD_DIR=1
fi

STUB_BIN="${TMP_DIR}/stub-bin"
SYSTEMCTL_LOG="${TMP_DIR}/systemctl.log"
mkdir -p "$STUB_BIN"
cat <<'EOF' > "${STUB_BIN}/systemctl"
#!/bin/sh
set -eu
cmd="${1:-}"
case "$cmd" in
    show)
        unit="${5:-}"
        if [ -n "$unit" ] && { [ -e "/etc/systemd/system/${unit}" ] || [ -L "/etc/systemd/system/${unit}" ]; }; then
            printf 'loaded\n'
        else
            printf 'not-found\n'
        fi
        ;;
    is-enabled)
        # As systemd reads it: enabled by the wants link that systemctl enable makes.
        unit="${2:-}"
        if [ -n "$unit" ] && { [ -e "/etc/systemd/system/multi-user.target.wants/${unit}" ] || [ -L "/etc/systemd/system/multi-user.target.wants/${unit}" ]; }; then
            printf 'enabled\n'
        else
            printf 'disabled\n'
            exit 1
        fi
        ;;
    stop|disable)
        unit="${2:-}"
        state="absent"
        if [ -n "$unit" ] && { [ -e "/etc/systemd/system/${unit}" ] || [ -L "/etc/systemd/system/${unit}" ]; }; then
            state="present"
        fi
        if [ "$cmd" = "disable" ] && [ -n "$unit" ]; then
            rm -f "/etc/systemd/system/multi-user.target.wants/${unit}"
        fi
        printf '%s %s (unit=%s)\n' "$cmd" "$unit" "$state" >> "$SYSTEMCTL_LOG"
        ;;
    daemon-reload)
        state="absent"
        for u in hostsided.service hostside-runner.service hostside-gateway.service; do
            if [ -e "/etc/systemd/system/${u}" ] || [ -L "/etc/systemd/system/${u}" ]; then
                state="present"
                break
            fi
        done
        printf 'daemon-reload (units=%s)\n' "$state" >> "$SYSTEMCTL_LOG"
        ;;
    *)
        printf 'unexpected systemctl call: %s\n' "$*" >&2
        exit 1
        ;;
esac
EOF
chmod 0755 "${STUB_BIN}/systemctl"

# /etc/sysusers.d before anything (both cases are checked, whichever
# the container is in): whether it is there, and whether anything is in it.
SYSUSERS_DIR_BEFORE=0
SYSUSERS_DIR_ENTRIES_BEFORE=0
if [ -d /etc/sysusers.d ]; then
    SYSUSERS_DIR_BEFORE=1
    [ -z "$(ls -A /etc/sysusers.d)" ] || SYSUSERS_DIR_ENTRIES_BEFORE=1
fi
LIVE_INSTALL_OUT="${TMP_DIR}/live-install.out"
: > "$SYSTEMCTL_LOG"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" --skip-host-preflight > "$LIVE_INSTALL_OUT"
assert_content "$SYSTEMCTL_LOG" "daemon-reload (units=present)"
# A first install on the live /: the first install's summary, with the host's paths.
grep -Fxq 'Installed hostside binaries, images, users, units, tmpfiles and config directories.' "$LIVE_INSTALL_OUT" \
    || fail "live first install did not print the first install's heading"
grep -Fxq 'No config files were written and no services were enabled or started.' "$LIVE_INSTALL_OUT" \
    || fail "live first install did not print a first install's summary"
grep -Fxq '       /etc/hostside/config.toml   (root:hostside, 0640)' "$LIVE_INSTALL_OUT" \
    || fail "live first install's config step did not name the host's config path"
grep -Fxq '  3. Enable and start the units you use:' "$LIVE_INSTALL_OUT" \
    || fail "live first install's summary lacked the enable step"
if grep -Fq 'Upgraded an existing install' "$LIVE_INSTALL_OUT" || grep -Fq 'Installed over ' "$LIVE_INSTALL_OUT"; then
    fail "live first install printed the summary of a run that found something"
fi
if [ "$SYSUSERS_DIR_BEFORE" -eq 0 ]; then
    # As on a fresh Ubuntu cloud image: the install makes /etc/sysusers.d.
    assert_entry d /etc/sysusers.d "0:0" "755"
else
    # One that was there stays, its own.
    [ -d /etc/sysusers.d ] && [ ! -L /etc/sysusers.d ] || fail "/etc/sysusers.d, there before, is not a directory after the live install"
fi

LIVE_BROKER_UID=$(getent passwd hostside | cut -d: -f3)
LIVE_BROKER_GID=$(getent group hostside | cut -d: -f3)
LIVE_CAP_UID=$(getent passwd hostside-gateway | cut -d: -f3)
LIVE_CAP_GID=$(getent group hostside-gateway | cut -d: -f3)
[ -n "$LIVE_BROKER_UID" ] && [ -n "$LIVE_CAP_UID" ] || fail "live install did not create system users"
assert_entry f /usr/local/bin/hostside "0:0" "755"
assert_entry f /usr/local/lib/hostside/hostside.sha256 "0:0" "644"
assert_entry f /usr/local/bin/hostside-check "0:0" "755"
assert_entry f /usr/local/lib/hostside/hostside-check.sha256 "0:0" "644"

# 15a. --check against fake binaries printing their uid/gid and --check-config argument (hostside-check takes none).
for bin_path in \
    /opt/hostside-runner/hostside-runner \
    /opt/hostside-gateway/hostside-gateway \
    /opt/hostside/hostsided \
    /opt/hostside/hostside-check; do
    cat <<'EOF' > "$bin_path"
#!/bin/sh
printf 'CHECK_BIN=%s UID=%s GID=%s ARGS=%s\n' "$0" "$(id -u)" "$(id -g)" "$*"
EOF
    chown 0:0 "$bin_path"
    chmod 0755 "$bin_path"
done

CHECK_OUT="${TMP_DIR}/check.out"
# hostside-check, last and as root, with no argument: it takes the three default paths itself, and
# says when one is not there (the gateway's here).
assert_hostside_check_ran() {
    local out="$1" label="$2"
    grep -Fxq "== checking the three configs against each other (hostside-check) as root" "$out" \
        || fail "${label}: --check did not say it runs hostside-check"
    grep -Fxq "CHECK_BIN=/opt/hostside/hostside-check UID=0 GID=0 ARGS=" "$out" \
        || fail "${label}: --check did not invoke hostside-check as root with no argument"
}
# Without /etc/hostside-gateway/config.toml, hostside-gateway must be skipped while runner and broker run.
"${FAKE_REPO}/scripts/install.sh" --check --skip-host-preflight > "$CHECK_OUT"
grep -Fxq "CHECK_BIN=/opt/hostside-runner/hostside-runner UID=0 GID=0 ARGS=--check-config /etc/hostside/runner.toml" "$CHECK_OUT" \
    || fail "--check did not invoke hostside-runner as root with runner.toml"

# Catches: --check on a host that never moved saying only that programs are missing.
mv /opt/hostside/hostsided "${TMP_DIR}/hostsided.away"
printf '[Service]\nExecStart=/opt/sandbox-broker/sandbox-broker\n' > /etc/systemd/system/sandbox-broker.service
if "${FAKE_REPO}/scripts/install.sh" --check --skip-host-preflight > "${TMP_DIR}/check-unmoved" 2>&1; then
    fail "--check passed on a host that never moved"
fi
rm /etc/systemd/system/sandbox-broker.service
mv "${TMP_DIR}/hostsided.away" /opt/hostside/hostsided
grep -Fq 'install.sh --migrate' "${TMP_DIR}/check-unmoved" && grep -Fq 'missing executable: /opt/hostside/hostsided' "${TMP_DIR}/check-unmoved" \
    || { cat "${TMP_DIR}/check-unmoved" >&2; fail "--check did not say both that the host never moved and what is missing"; }
assert_hostside_check_ran "$CHECK_OUT" "--check"
# It comes last: after the broker's own check.
[ "$(grep -n 'CHECK_BIN=/opt/hostside/hostside-check' "$CHECK_OUT" | cut -d: -f1)" -gt "$(grep -n 'CHECK_BIN=/opt/hostside/hostsided' "$CHECK_OUT" | cut -d: -f1)" ] \
    || fail "--check ran hostside-check before the broker's own check"
grep -Fq "skipping hostside-gateway: /etc/hostside-gateway/config.toml does not exist" "$CHECK_OUT" \
    || fail "--check did not skip hostside-gateway when /etc/hostside-gateway/config.toml is absent"
if grep -Fq "CHECK_BIN=/opt/hostside-gateway/hostside-gateway" "$CHECK_OUT"; then
    fail "--check invoked hostside-gateway even though /etc/hostside-gateway/config.toml was absent"
fi
grep -Fxq "CHECK_BIN=/opt/hostside/hostsided UID=${LIVE_BROKER_UID} GID=${LIVE_BROKER_GID} ARGS=--check-config /etc/hostside/config.toml" "$CHECK_OUT" \
    || fail "--check did not invoke hostsided as hostside with config.toml"

# With /etc/hostside-gateway/config.toml present, all three must run under their respective users.
printf '# test cap config\n' > /etc/hostside-gateway/config.toml
chown "0:${LIVE_CAP_GID}" /etc/hostside-gateway/config.toml
chmod 0640 /etc/hostside-gateway/config.toml
"${FAKE_REPO}/scripts/install.sh" --check --skip-host-preflight > "$CHECK_OUT"
grep -Fxq "CHECK_BIN=/opt/hostside-runner/hostside-runner UID=0 GID=0 ARGS=--check-config /etc/hostside/runner.toml" "$CHECK_OUT" \
    || fail "--check (with cap) did not invoke hostside-runner as root"
grep -Fxq "CHECK_BIN=/opt/hostside-gateway/hostside-gateway UID=${LIVE_CAP_UID} GID=${LIVE_CAP_GID} ARGS=--check-config /etc/hostside-gateway/config.toml" "$CHECK_OUT" \
    || fail "--check (with cap) did not invoke hostside-gateway as hostside-gateway with /etc/hostside-gateway/config.toml"
grep -Fxq "CHECK_BIN=/opt/hostside/hostsided UID=${LIVE_BROKER_UID} GID=${LIVE_BROKER_GID} ARGS=--check-config /etc/hostside/config.toml" "$CHECK_OUT" \
    || fail "--check (with cap) did not invoke hostsided as hostside"
assert_hostside_check_ran "$CHECK_OUT" "--check (with cap)"

# Without --skip-host-preflight and without /dev/kvm (HS-49): --check refuses, naming /dev/kvm, and
# runs no binary; --check --dry-run warns and goes on.
if [ ! -c /dev/kvm ]; then
    PREFLIGHT_CHECK_ERR="${TMP_DIR}/preflight-check.err"
    if "${FAKE_REPO}/scripts/install.sh" --check > "$CHECK_OUT" 2> "$PREFLIGHT_CHECK_ERR"; then
        fail "--check without /dev/kvm should have been refused"
    fi
    grep -Fq 'no /dev/kvm' "$PREFLIGHT_CHECK_ERR" || fail "--check's refusal does not name /dev/kvm: $(cat "$PREFLIGHT_CHECK_ERR")"
    if grep -Fq "CHECK_BIN=" "$CHECK_OUT"; then
        fail "--check without /dev/kvm ran a binary before refusing"
    fi
    "${FAKE_REPO}/scripts/install.sh" --check --dry-run > "$CHECK_OUT" 2> "$PREFLIGHT_CHECK_ERR" \
        || { cat "$PREFLIGHT_CHECK_ERR" >&2; fail "--check --dry-run without /dev/kvm should exit 0"; }
    grep -Fq 'a real run would refuse: no /dev/kvm' "$PREFLIGHT_CHECK_ERR" \
        || fail "--check --dry-run without /dev/kvm did not warn: $(cat "$PREFLIGHT_CHECK_ERR")"
fi

# --check --dry-run must print commands without running the fake binaries.
"${FAKE_REPO}/scripts/install.sh" --check --dry-run --skip-host-preflight > "$CHECK_OUT"
[ "$(grep -c '\[dry-run\]' "$CHECK_OUT")" -eq 4 ] || fail "--check --dry-run did not print 4 commands"
grep -Fxq '[dry-run] /opt/hostside/hostside-check' "$CHECK_OUT" || fail "--check --dry-run did not print hostside-check's command"
if grep -Fq "CHECK_BIN=" "$CHECK_OUT"; then
    fail "--check --dry-run executed fake binaries"
fi

# Failing check propagates non-zero exit while still checking remaining services.
cat <<'EOF' > /opt/hostside-gateway/hostside-gateway
#!/bin/sh
printf 'CHECK_BIN=%s FAILED\n' "$0"
exit 1
EOF
chmod 0755 /opt/hostside-gateway/hostside-gateway
if "${FAKE_REPO}/scripts/install.sh" --check --skip-host-preflight > "$CHECK_OUT"; then
    fail "--check should have failed when hostside-gateway --check-config exited non-zero"
fi
grep -Fxq "CHECK_BIN=/opt/hostside/hostsided UID=${LIVE_BROKER_UID} GID=${LIVE_BROKER_GID} ARGS=--check-config /etc/hostside/config.toml" "$CHECK_OUT" \
    || fail "--check stopped early instead of checking hostsided after hostside-gateway failed"
assert_hostside_check_ran "$CHECK_OUT" "--check with the gateway failing"
# hostside-check failing fails --check too, with the three own checks passing.
cat <<'EOF' > /opt/hostside-gateway/hostside-gateway
#!/bin/sh
printf 'CHECK_BIN=%s UID=%s GID=%s ARGS=%s\n' "$0" "$(id -u)" "$(id -g)" "$*"
EOF
chown 0:0 /opt/hostside-gateway/hostside-gateway
chmod 0755 /opt/hostside-gateway/hostside-gateway
cat <<'EOF' > /opt/hostside/hostside-check
#!/bin/sh
printf 'CHECK_BIN=%s FAILED\n' "$0"
exit 1
EOF
chmod 0755 /opt/hostside/hostside-check
if "${FAKE_REPO}/scripts/install.sh" --check --skip-host-preflight > "$CHECK_OUT"; then
    fail "--check should have failed when hostside-check exited non-zero"
fi
grep -Fxq "CHECK_BIN=/opt/hostside/hostside-check FAILED" "$CHECK_OUT" \
    || fail "--check did not run hostside-check to its refusal"
grep -Fxq "CHECK_BIN=/opt/hostside-gateway/hostside-gateway UID=${LIVE_CAP_UID} GID=${LIVE_CAP_GID} ARGS=--check-config /etc/hostside-gateway/config.toml" "$CHECK_OUT" \
    || fail "--check with hostside-check failing did not run the gateway's own check"

# 15a'. A live upgrade (it puts the built files back over the --check stand-ins) with the
# runner and the broker enabled: their wants links are what systemctl enable makes, and
# the stub's is-enabled reads them. The script asks systemctl, so the advice is a restart
# for those two and enable --now for the gateway alone. The configs
# exist now, so there is no config step.
printf '# runner config\n' > /etc/hostside/runner.toml
chown 0:0 /etc/hostside/runner.toml
chmod 0644 /etc/hostside/runner.toml
printf '# broker config\n' > /etc/hostside/config.toml
chown "0:${LIVE_BROKER_GID}" /etc/hostside/config.toml
chmod 0640 /etc/hostside/config.toml
install -d -m 0755 /etc/systemd/system/multi-user.target.wants
ln -sf /etc/systemd/system/hostside-runner.service /etc/systemd/system/multi-user.target.wants/hostside-runner.service
ln -sf /etc/systemd/system/hostsided.service /etc/systemd/system/multi-user.target.wants/hostsided.service
: > "$SYSTEMCTL_LOG"
LIVE_UPGRADE_OUT="${TMP_DIR}/live-upgrade.out"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" --skip-host-preflight > "$LIVE_UPGRADE_OUT"
assert_content "$SYSTEMCTL_LOG" "daemon-reload (units=present)"
grep -Fxq 'Upgraded an existing install (found: /etc/systemd/system/hostsided.service).' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade did not print the upgrade summary's heading"
grep -Fxq 'systemctl daemon-reload was run (the 3 units are as they were).' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade did not say daemon-reload was run by the script"
grep -Fxq '  1. Validate the configs against the new binaries:' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade with configs did not begin its next steps with --check"
if grep -Fq 'Write your configs' "$LIVE_UPGRADE_OUT"; then
    fail "live upgrade with configs printed the config step"
fi
grep -Fxq '  2. Restart each enabled service when it may take its new binary (a stopped one starts; a restart of hostside-runner ends every guest):' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade with the runner and the broker enabled did not advise their restart"
grep -Fxq '       sudo systemctl restart hostside-runner hostsided' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade with the runner and the broker enabled named other units to restart"
grep -Fxq '  3. Not enabled: hostside-gateway. Enable and start the ones you use, when you use them:' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade with the gateway not enabled did not say so"
grep -Fxq '       sudo systemctl enable --now hostside-gateway' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade with the gateway not enabled did not advise enable --now for it alone"
grep -Fxq '  /etc/tmpfiles.d/hostside-clients.conf (yours, never replaced)' "$LIVE_UPGRADE_OUT" \
    || fail "live upgrade did not name the clients file as kept, with the host's path"
if grep -Fq 'Staged under' "$LIVE_UPGRADE_OUT"; then
    fail "live upgrade printed the --root note"
fi
assert_content /opt/hostside-gateway/hostside-gateway "v2-hostside-gateway"
# The install ended with hostside-check, as root, over the three configs that are there now. The
# upgrade put the built file back over the --check stand-in: a text file with no shebang, which
# the shell runs as a script and fails (127). The install does not fail on its findings: it says
# to fix them first, and its exit is 0 (the run above would have stopped this test otherwise).
assert_hostside_check_at_the_end_of_an_install() {
    local out="$1" label="$2"
    grep -Fxq "== hostside-check: the three configs against each other, as root" "$out" \
        || fail "${label}: the install did not run hostside-check at its end"
    grep -F "hostside-check exited 127: fix what it reported before you start the units" "$out" > /dev/null \
        || fail "${label}: the install did not say hostside-check's findings are to be fixed first: $(grep -F hostside-check "$out")"
    # Before the summary, which begins at its heading.
    [ "$(grep -n '^== hostside-check' "$out" | cut -d: -f1)" -lt "$(grep -nE '^(Installed hostside binaries|Upgraded an existing install|Installed over )' "$out" | head -1 | cut -d: -f1)" ] \
        || fail "${label}: hostside-check ran after the summary"
}
assert_hostside_check_at_the_end_of_an_install "$LIVE_UPGRADE_OUT" "live upgrade"

# Without systemctl on PATH (a host without systemd, where a --dry-run alone runs on a
# live /: section 1), the summary cannot say which units are enabled, and the two the
# stub would call enabled are not told from the third: it says so and prints both forms
# of each command, restart and enable --now. Nothing changes, and the stub, not on this
# PATH, is not called (the fallback is reached).
: > "$SYSTEMCTL_LOG"
LIVE_NOSYS_DRY_OUT="${TMP_DIR}/live-nosys-dry.out"
PATH="${NOSYS_BIN}" "${FAKE_REPO}/scripts/install.sh" --dry-run --cache "$FAKE_CACHE" --skip-host-preflight > "$LIVE_NOSYS_DRY_OUT"
# Its --dry-run prints the one action and runs nothing.
grep -Fxq '[dry-run] /opt/hostside/hostside-check' "$LIVE_NOSYS_DRY_OUT" || fail "a --dry-run of an install with configs did not print hostside-check's action"
grep -Fxq 'Upgraded an existing install (found: /etc/systemd/system/hostsided.service).' "$LIVE_NOSYS_DRY_OUT" \
    || fail "a --dry-run without systemctl on PATH did not print the upgrade summary's heading"
grep -Fxq '  2. Could not ask systemctl which units are enabled. For each service you use that is enabled, restart it when it may take its new binary (a stopped one starts; a restart of hostside-runner ends every guest):' "$LIVE_NOSYS_DRY_OUT" \
    || fail "a --dry-run without systemctl on PATH did not say it could not ask which units are enabled"
for cmd in \
    '       sudo systemctl restart hostside-runner hostsided' \
    '       sudo systemctl restart hostside-gateway hostside-runner hostsided' \
    '       sudo systemctl enable --now hostside-runner hostsided' \
    '       sudo systemctl enable --now hostside-gateway hostside-runner hostsided'; do
    grep -Fxq "$cmd" "$LIVE_NOSYS_DRY_OUT" || fail "a --dry-run without systemctl on PATH lacked the command: $cmd"
done
if grep -Fq 'None of the three units is enabled' "$LIVE_NOSYS_DRY_OUT" || grep -Fq 'Not enabled: ' "$LIVE_NOSYS_DRY_OUT"; then
    fail "a --dry-run without systemctl on PATH claimed to know which units are enabled"
fi
if [ -s "$SYSTEMCTL_LOG" ]; then
    fail "a --dry-run without systemctl on PATH called the stub"
fi
assert_content /opt/hostside-gateway/hostside-gateway "v2-hostside-gateway"

# 15b. Live --uninstall without --root must stop, disable, remove units, then daemon-reload in order.
: > "$SYSTEMCTL_LOG"
LIVE_UNINSTALL_OUT="${TMP_DIR}/live-uninstall.out"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --uninstall > "$LIVE_UNINSTALL_OUT"
# The runner's unit was there: the one line about /run/hostside-runner. --uninstall leaves /etc/sysusers.d.
grep -Fxq "/run/hostside-runner is the RuntimeDirectory= of the runner unit: systemd removes it when the unit stops, so it is neither kept nor deleted here." "$LIVE_UNINSTALL_OUT" \
    || fail "live --uninstall did not say in one line that it neither keeps nor deletes /run/hostside-runner"
[ "$(grep -Fc '/run/hostside-runner' "$LIVE_UNINSTALL_OUT")" -eq 1 ] \
    || fail "live --uninstall mentioned /run/hostside-runner in a list as well as in its one line"
if grep -q 'already absent' "$LIVE_UNINSTALL_OUT"; then
    fail "live --uninstall found something absent right after an install"
fi

EXPECTED_SYSTEMCTL="${TMP_DIR}/systemctl.expected"
cat <<'EOF' > "$EXPECTED_SYSTEMCTL"
stop hostsided.service (unit=present)
disable hostsided.service (unit=present)
stop hostside-gateway.service (unit=present)
disable hostside-gateway.service (unit=present)
stop hostside-runner.service (unit=present)
disable hostside-runner.service (unit=present)
daemon-reload (units=absent)
EOF
diff -u "$EXPECTED_SYSTEMCTL" "$SYSTEMCTL_LOG" \
    || fail "live --uninstall systemctl call order mismatch"

assert_absent /opt/hostside
assert_absent /opt/hostside-runner
assert_absent /opt/hostside-gateway
assert_absent /etc/systemd/system/hostsided.service
assert_absent /etc/systemd/system/hostside-runner.service
assert_absent /etc/systemd/system/hostside-gateway.service
assert_entry f /etc/hostside-gateway/config.toml "0:${LIVE_CAP_GID}" "640"
assert_entry f /etc/tmpfiles.d/hostside-gateway-callers.conf "0:0" "644"
# --uninstall leaves /etc/sysusers.d: the one the install made, or the one that was there.
if [ "$SYSUSERS_DIR_BEFORE" -eq 0 ]; then
    assert_entry d /etc/sysusers.d "0:0" "755"
else
    [ -d /etc/sysusers.d ] && [ ! -L /etc/sysusers.d ] || fail "/etc/sysusers.d, there before, is not a directory after the live --uninstall"
fi
# disable took the wants links, as systemctl disable does: nothing is enabled afterwards.
assert_absent /etc/systemd/system/multi-user.target.wants/hostside-runner.service
assert_absent /etc/systemd/system/multi-user.target.wants/hostsided.service
getent passwd hostside >/dev/null || fail "live --uninstall removed user hostside"
getent passwd hostside-gateway >/dev/null || fail "live --uninstall removed user hostside-gateway"

# 15c. --root / normalizes to live /; live --uninstall --purge --yes removes everything cleanly.
: > "$SYSTEMCTL_LOG"
LIVE_REINSTALL_OUT="${TMP_DIR}/live-reinstall.out"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --root / --cache "$FAKE_CACHE" --skip-host-preflight > "$LIVE_REINSTALL_OUT"
assert_content "$SYSTEMCTL_LOG" "daemon-reload (units=present)"
# An install over what the --uninstall kept (the kernel, the image, the configs, the
# templates) on a live /: not an upgrade, for no unit was there. The script asked
# systemctl: none of the three is enabled, so the advice is enable --now, no restart.
grep -Fxq "Installed over a kept configuration (found: /var/lib/hostside-runner/images/${KERNEL_NAME})." "$LIVE_REINSTALL_OUT" \
    || fail "live re-install after --uninstall did not say what it found, as an install over a kept configuration"
if grep -Fq 'Upgraded an existing install' "$LIVE_REINSTALL_OUT"; then
    fail "live re-install after --uninstall called itself an upgrade of an existing install"
fi
grep -Fxq 'Replaced: the kernel file and the guest image.' "$LIVE_REINSTALL_OUT" \
    || fail "live re-install after --uninstall did not list the kernel and the image as replaced"
grep -Fxq 'Installed anew (absent before): the ten binaries, the three units, the sysusers snippet and the two program tmpfiles files.' "$LIVE_REINSTALL_OUT" \
    || fail "live re-install after --uninstall did not list what it installed anew"
grep -Fxq 'systemctl daemon-reload was run (3 of the 3 units changed).' "$LIVE_REINSTALL_OUT" \
    || fail "live re-install did not say daemon-reload was run and the units changed"
grep -Fxq '  1. Validate the configs against the new binaries:' "$LIVE_REINSTALL_OUT" \
    || fail "live re-install did not begin its next steps with --check"
if grep -Fq 'Write your configs' "$LIVE_REINSTALL_OUT"; then
    fail "live re-install over kept configs printed the config step"
fi
grep -Fxq '  2. None of the three units is enabled. Enable and start the ones you use:' "$LIVE_REINSTALL_OUT" \
    || fail "live re-install after --uninstall did not say that none of the three units is enabled"
grep -Fxq '       sudo systemctl enable --now hostside-runner hostsided' "$LIVE_REINSTALL_OUT" \
    || fail "live re-install after --uninstall did not advise enable --now"
if grep -Fq 'sudo systemctl restart' "$LIVE_REINSTALL_OUT"; then
    fail "live re-install after --uninstall advised a restart though the --uninstall disabled the units"
fi
assert_hostside_check_at_the_end_of_an_install "$LIVE_REINSTALL_OUT" "live re-install"
for kept in \
    "everything under /etc/hostside and /etc/hostside-gateway (configs, fragments, keys)" \
    "/etc/tmpfiles.d/hostside-clients.conf (yours, never replaced)" \
    "/etc/tmpfiles.d/hostside-gateway-callers.conf (yours, never replaced)" \
    "everything under /var/lib/hostside-runner but the kernel file and the guest image"; do
    grep -Fxq "  ${kept}" "$LIVE_REINSTALL_OUT" || fail "live re-install did not list as kept: ${kept}"
done
# /var/lib/hostside and /var/lib/hostside-gateway were never made (no unit ever started): not named.
if grep -Eq '/var/lib/hostside($|[^-])' "$LIVE_REINSTALL_OUT" || grep -Fq '/var/lib/hostside-gateway' "$LIVE_REINSTALL_OUT"; then
    fail "live re-install named a state directory that is not there as kept"
fi

: > "$SYSTEMCTL_LOG"
LIVE_PURGE_OUT="${TMP_DIR}/live-purge.out"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes > "$LIVE_PURGE_OUT"
diff -u "$EXPECTED_SYSTEMCTL" "$SYSTEMCTL_LOG" \
    || fail "live --uninstall --purge systemctl call order mismatch"

for live_purged in \
    /opt/hostside \
    /opt/hostside-runner \
    /opt/hostside-gateway \
    /usr/local/bin/hostside \
    /usr/local/bin/hostside-check \
    /usr/local/lib/hostside/hostside.sha256 \
    /usr/local/lib/hostside/hostside-check.sha256 \
    /usr/local/lib/hostside \
    /etc/hostside \
    /etc/hostside-gateway \
    /etc/tmpfiles.d/hostside-clients.conf \
    /etc/tmpfiles.d/hostside-gateway-callers.conf \
    /var/lib/hostside-runner \
    /run/hostside \
    /run/hostside-gateway; do
    assert_absent "$live_purged"
done
if getent passwd hostside >/dev/null 2>&1 || getent group hostside >/dev/null 2>&1; then
    fail "live --purge did not remove hostside user/group"
fi
if getent passwd hostside-gateway >/dev/null 2>&1 || getent group hostside-gateway >/dev/null 2>&1; then
    fail "live --purge did not remove hostside-gateway user/group"
fi
# --purge removed /etc/sysusers.d when nothing was in it (made by the install, as on a fresh
# cloud image, or there before and empty; both cases are checked); one with
# other entries before stays.
if [ "$SYSUSERS_DIR_ENTRIES_BEFORE" -eq 0 ]; then
    assert_absent /etc/sysusers.d
else
    [ -d /etc/sysusers.d ] && [ ! -L /etc/sysusers.d ] || fail "/etc/sysusers.d, with other entries before, did not stay"
    assert_absent /etc/sysusers.d/hostside.conf
fi
# /run/hostside-runner in the one line only, here too.
[ "$(grep -Fc '/run/hostside-runner' "$LIVE_PURGE_OUT")" -eq 1 ] \
    || fail "live --purge mentioned /run/hostside-runner in a list as well as in its one line"
grep -Fxq "/run/hostside-runner is the RuntimeDirectory= of the runner unit: systemd removes it when the unit stops, so it is neither kept nor deleted here." "$LIVE_PURGE_OUT" \
    || fail "live --purge lacked the one line about /run/hostside-runner"

# 15d. A live --purge after everything is gone: one line, with the units among the absent.
LIVE_PURGE2_OUT="${TMP_DIR}/live-purge2.out"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes > "$LIVE_PURGE2_OUT"
grep -Fxq '31 paths, 3 units, 2 users and 2 groups were already absent (--verbose lists them).' "$LIVE_PURGE2_OUT" \
    || fail "live --purge after a purge did not count the already absent items on one line"
if grep -Fq 'Not found (already absent):' "$LIVE_PURGE2_OUT" || grep -Fq '/run/hostside-runner' "$LIVE_PURGE2_OUT"; then
    fail "live second --purge listed the already absent items, or mentioned /run/hostside-runner"
fi

# ---- 16 onwards: the names of before 0.3 (sandbox-broker, sb-runner, sb-cap).

# A host that never moved: the old units, programs, users, configs and state.
make_legacy_stage() {
    local s="$1"
    rm -rf "$s"
    mkdir -p "${s}/etc/systemd/system/multi-user.target.wants" "${s}/etc/sysusers.d" "${s}/etc/tmpfiles.d" \
        "${s}/opt/sandbox-broker" "${s}/opt/sb-runner" "${s}/opt/sb-cap" \
        "${s}/etc/sandbox-broker" "${s}/etc/sb-cap/conf.d" "${s}/etc/sb-cap/keys" \
        "${s}/var/lib/sandbox-broker" "${s}/var/lib/sb-runner" "${s}/var/lib/sb-cap" \
        "${s}/run/sandbox-broker/agent1" "${s}/run/sb-cap" "${s}/run/sb-runner"
    printf 'root:x:0:0:root:/root:/bin/sh\nsandbox-broker:x:990:990:sandbox-broker service:/var/lib/sandbox-broker:/usr/sbin/nologin\nsb-cap:x:991:991:cap:/var/lib/sb-cap:/usr/sbin/nologin\n' > "${s}/etc/passwd"
    printf 'root:x:0:\nsandbox-broker:x:990:\nsb-cap:x:991:\n' > "${s}/etc/group"
    printf 'root:*:19000:0:99999:7:::\nsandbox-broker:!:19000:0:99999:7:::\nsb-cap:!:19000:0:99999:7:::\n' > "${s}/etc/shadow"
    printf 'root:*::\nsandbox-broker:!::\nsb-cap:!::\n' > "${s}/etc/gshadow"
    printf 'old-broker\n' > "${s}/opt/sandbox-broker/sandbox-broker"
    local b u
    for b in sb-runner sb-proxy sb-cap-front jailer firecracker; do printf 'old-%s\n' "$b" > "${s}/opt/sb-runner/${b}"; done
    printf 'old-cap\n' > "${s}/opt/sb-cap/sb-cap"
    for u in sandbox-broker sb-runner sb-cap; do printf '[Service]\nExecStart=/bin/true\n' > "${s}/etc/systemd/system/${u}.service"; done
    printf 'u sandbox-broker - "x"\n' > "${s}/etc/sysusers.d/sandbox-broker.conf"
    printf 'd /run/sandbox-broker 0755 sandbox-broker sandbox-broker -\n' > "${s}/etc/tmpfiles.d/sandbox-broker.conf"
    printf 'listen = "/run/sandbox-broker/agent1/api.sock"\n' > "${s}/etc/sandbox-broker/config.toml"
    printf 'db\n' > "${s}/var/lib/sandbox-broker/broker.db"
}

# What `install.sh --migrate` of 0.3 left on a host: a current install, plus the links, the compat
# snippet as shipped, and the old names as second names for the users and groups. Built by hand,
# from the list 0.3 made, so that the script's own tables are not what the test trusts.
MOVED_LINKS='etc/sandbox-broker:hostside etc/sb-cap:hostside-gateway
var/lib/sandbox-broker:hostside var/lib/sb-runner:hostside-runner var/lib/sb-cap:hostside-gateway
run/sandbox-broker:hostside run/sb-cap:hostside-gateway run/sb-runner:hostside-runner
opt/sandbox-broker:hostside opt/sb-runner:hostside-runner opt/sb-cap:hostside-gateway
opt/hostside/sandbox-broker:hostsided opt/hostside-runner/sb-runner:hostside-runner
opt/hostside-runner/sb-proxy:hostside-proxy opt/hostside-runner/sb-cap-front:hostside-gateway-front
opt/hostside-gateway/sb-cap:hostside-gateway
etc/systemd/system/sandbox-broker.service:hostsided.service
etc/systemd/system/sb-cap.service:hostside-gateway.service
etc/systemd/system/sb-runner.service:hostside-runner.service'
make_moved_stage() {
    local s="$1" pair user new uid gid
    rm -rf "$s"
    "${FAKE_REPO}/scripts/install.sh" --root "$s" --cache "$FAKE_CACHE" > /dev/null || fail "the base install of a moved root failed"
    mkdir -p "${s}/run/hostside" "${s}/run/hostside-gateway" "${s}/run/hostside-runner" "${s}/var/lib/hostside" "${s}/var/lib/hostside-gateway"
    printf 'db\n' > "${s}/var/lib/hostside/broker.db"
    for pair in $MOVED_LINKS; do
        ln -s "${pair#*:}" "${s}/${pair%%:*}"
    done
    printf '# installed by install.sh --migrate\n\n# a comment of the shipped copy\nL+ /run/sandbox-broker - - - - hostside\nL+ /run/sb-cap         - - - - hostside-gateway\nL+ /run/sb-runner      - - - - hostside-runner\n' \
        > "${s}/etc/tmpfiles.d/hostside-compat.conf"
    for pair in sandbox-broker:hostside sb-cap:hostside-gateway; do
        user=${pair%%:*}
        new=${pair#*:}
        uid=$(awk -F: -v n="$new" '$1 == n { print $3 }' "${s}/etc/passwd")
        gid=$(awk -F: -v n="$new" '$1 == n { print $3 }' "${s}/etc/group")
        groupadd --prefix "$s" -o -g "$gid" "$user"
        useradd --prefix "$s" -o -u "$uid" -g "$gid" -M -N -d /nonexistent -s /usr/sbin/nologin "$user" 2>/dev/null
    done
}
id_of() { awk -F: -v n="$2" '$1 == n { print $3 ":" $4; exit }' "$1"; }
run_moved() { "${FAKE_REPO}/scripts/install.sh" --root "$1" --cache "$FAKE_CACHE" "${@:2}"; }

printf '== 16. a host that never moved from the old names is refused before anything changes\n'
# Catches: an install over an unmoved host, which would give it a second, empty broker beside its state.
LEG="${TMP_DIR}/legacy"
make_legacy_stage "$LEG"
snapshot_stage "$LEG" "${TMP_DIR}/leg-before"
for args in '' '--dry-run'; do
    # shellcheck disable=SC2086
    assert_refused "${FAKE_REPO}/scripts/install.sh" --root "$LEG" --cache "$FAKE_CACHE" $args
    grep -Fq 'last 0.3.x release' <<< "$REFUSED_OUT" && grep -Fq 'install.sh --migrate' <<< "$REFUSED_OUT" \
        || fail "the refusal did not say how to move (${args:-real}): $REFUSED_OUT"
done
# Catches: --migrate still accepted and silently doing nothing.
assert_refused "${FAKE_REPO}/scripts/install.sh" --root "$LEG" --cache "$FAKE_CACHE" --migrate
grep -Fq 'unknown argument: --migrate' <<< "$REFUSED_OUT" || fail "--migrate was not refused as unknown: $REFUSED_OUT"
snapshot_stage "$LEG" "${TMP_DIR}/leg-after"
diff "${TMP_DIR}/leg-before" "${TMP_DIR}/leg-after" || fail "a refused run changed an unmoved host"
# Catches: a sign of an unmoved host that only counts when another is there too.
for sign in user unit state dir; do
    L="${TMP_DIR}/sign-${sign}"
    rm -rf "$L"
    mkdir -p "${L}/etc/systemd/system" "${L}/var/lib"
    case "$sign" in
        user) printf 'sb-cap:x:991:991::/:/bin/sh\n' > "${L}/etc/passwd" ;;
        unit) printf '[Service]\n' > "${L}/etc/systemd/system/sb-runner.service" ;;
        state) printf 'user sandbox-broker\n' > "${L}/var/lib/hostside-migrate.state" ;;
        dir) mkdir "${L}/var/lib/sandbox-broker" ;;
    esac
    assert_refused "${FAKE_REPO}/scripts/install.sh" --root "$L" --cache "$FAKE_CACHE"
    grep -Fq 'install.sh --migrate' <<< "$REFUSED_OUT" || fail "an unmoved host (${sign} alone) was not refused as one: $REFUSED_OUT"
    rm -rf "$L"
done
# Catches: an old or unmoved host that can no longer be cleaned up (deliberate: --uninstall keeps the old names).
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$LEG" > "${TMP_DIR}/leg-purge.out" || { cat "${TMP_DIR}/leg-purge.out" >&2; fail "purge of an unmoved root failed"; }
for u in sandbox-broker sb-cap; do assert_user_absent "$LEG" "$u"; done
for p in etc/sandbox-broker var/lib/sandbox-broker opt/sandbox-broker opt/sb-runner etc/systemd/system/sandbox-broker.service; do
    assert_absent "${LEG}/${p}"
done
rm -rf "$LEG"

printf '== 16a. --uninstall --purge of a moved host removes both sets of names\n'
L="${TMP_DIR}/moved-purge"
make_moved_stage "$L"
"${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes --root "$L" > "${TMP_DIR}/moved-purge.out" || { cat "${TMP_DIR}/moved-purge.out" >&2; fail "purge of a moved root failed"; }
for u in hostside hostside-gateway sandbox-broker sb-cap; do assert_user_absent "$L" "$u"; assert_group_absent "$L" "$u"; done
for p in etc/hostside etc/sb-cap etc/sandbox-broker var/lib/hostside var/lib/sandbox-broker var/lib/sb-runner run/sb-runner opt/hostside opt/sandbox-broker opt/sb-runner \
    etc/systemd/system/sandbox-broker.service etc/systemd/system/hostsided.service etc/tmpfiles.d/hostside-compat.conf; do
    assert_absent "${L}/${p}"
done
rm -rf "$L"

printf '== 16ab. an upgrade of an ordinary 0.3.x install, never moved, says nothing of old names\n'
# Catches: the refusal or the cleanup firing on the commonest host, one that only ever had the
# hostside names: its shipped configs filled in, its units enabled, its users and state there.
L="${TMP_DIR}/ordinary"
"${FAKE_REPO}/scripts/install.sh" --root "$L" --cache "$FAKE_CACHE" > /dev/null || fail "the base install failed"
cp "${SRC_REPO}/deploy/config.toml" "${SRC_REPO}/deploy/runner.toml" "${L}/etc/hostside/"
cp "${SRC_REPO}/deploy/hostside-gateway.toml" "${L}/etc/hostside-gateway/config.toml"
mkdir -p "${L}/etc/systemd/system/multi-user.target.wants" "${L}/run/hostside" "${L}/var/lib/hostside"
for u in hostsided hostside-runner hostside-gateway; do ln -s "../${u}.service" "${L}/etc/systemd/system/multi-user.target.wants/${u}.service"; done
printf 'db\n' > "${L}/var/lib/hostside/broker.db"
cp "${L}/etc/passwd" "${TMP_DIR}/ordinary-passwd"
cp "${L}/etc/group" "${TMP_DIR}/ordinary-group"
for args in '--dry-run' ''; do
    # shellcheck disable=SC2086
    "${FAKE_REPO}/scripts/install.sh" --root "$L" --cache "$FAKE_CACHE" $args > "${TMP_DIR}/ordinary.out" 2>&1 \
        || { cat "${TMP_DIR}/ordinary.out" >&2; fail "an upgrade of an ordinary install failed (${args:-real})"; }
    if grep -Eiq 'old name|^Removed|^Would remove|^Left alone|sandbox-broker|sb-cap|sb-runner|--migrate|compat' "${TMP_DIR}/ordinary.out"; then
        fail "an upgrade of an ordinary install spoke of old names (${args:-real}): $(grep -Ei 'old name|remove|left alone|sandbox-broker|sb-|compat' "${TMP_DIR}/ordinary.out")"
    fi
done
diff "${TMP_DIR}/ordinary-passwd" "${L}/etc/passwd" && diff "${TMP_DIR}/ordinary-group" "${L}/etc/group" || fail "the upgrade changed users or groups"
rm -rf "$L"

printf '== 16b. an upgrade of a moved host removes what the move left, says each thing, and is idempotent\n'
L="${TMP_DIR}/moved"
make_moved_stage "$L"
want_new="$(id_of "${L}/etc/passwd" hostside) $(id_of "${L}/etc/passwd" hostside-gateway) $(id_of "${L}/etc/group" hostside) $(id_of "${L}/etc/group" hostside-gateway)"
db_ino=$(stat -c %i "${L}/var/lib/hostside/broker.db")
snapshot_stage "$L" "${TMP_DIR}/moved-before"
run_moved "$L" --dry-run > "${TMP_DIR}/moved-dry.out" || fail "the dry run of an upgrade of a moved host failed"
snapshot_stage "$L" "${TMP_DIR}/moved-after"
# Catches: a --dry-run that removes.
diff "${TMP_DIR}/moved-before" "${TMP_DIR}/moved-after" || fail "a --dry-run changed a moved host"
run_moved "$L" > "${TMP_DIR}/moved-real.out" 2> "${TMP_DIR}/moved-real.err" || { cat "${TMP_DIR}/moved-real.err" >&2; fail "the upgrade of a moved host failed"; }
assert_paths_prefixed "${TMP_DIR}/moved-real.out" "$L" "upgrade of a moved host"
# Catches: something removed without saying so, or said by the dry run and not done.
diff <(sed -n 's/^Would remove /Removed /p' "${TMP_DIR}/moved-dry.out") <(grep '^Removed ' "${TMP_DIR}/moved-real.out") \
    || fail "the dry run's list of removals differs from the real run's"
for pair in $MOVED_LINKS; do
    assert_absent "${L}/${pair%%:*}"
    grep -Fq "Removed the link ${L}/${pair%%:*} -> ${pair#*:} " "${TMP_DIR}/moved-real.out" || fail "the removal of /${pair%%:*} was not said"
done
assert_absent "${L}/etc/tmpfiles.d/hostside-compat.conf"
for u in sandbox-broker sb-cap; do
    assert_user_absent "$L" "$u"
    assert_group_absent "$L" "$u"
    grep -Fq "Removed the user name ${u}, " "${TMP_DIR}/moved-real.out" || fail "the removal of the user ${u} was not said"
    grep -Fq "Removed the group name ${u}, " "${TMP_DIR}/moved-real.out" || fail "the removal of the group ${u} was not said"
done
# Catches: userdel or groupdel of a second name taking the new user, its group, or a file.
[ "$(id_of "${L}/etc/passwd" hostside) $(id_of "${L}/etc/passwd" hostside-gateway) $(id_of "${L}/etc/group" hostside) $(id_of "${L}/etc/group" hostside-gateway)" = "$want_new" ] \
    || fail "the new users or groups changed"
[ "$(stat -c %i "${L}/var/lib/hostside/broker.db")" = "$db_ino" ] || fail "the state was touched"
assert_content "${L}/opt/hostside/hostsided" "v2-hostsided"
if grep -q '^Left alone' "${TMP_DIR}/moved-real.out"; then fail "something the move made was left: $(grep '^Left alone' "${TMP_DIR}/moved-real.out")"; fi
# Catches: a second run that fails, or removes or reports something again.
run_moved "$L" > "${TMP_DIR}/moved-again.out" || fail "a second upgrade failed"
if grep -Eq '^(Removed|Left alone)' "${TMP_DIR}/moved-again.out"; then fail "a second upgrade reported old names again"; fi
# Catches: the cleanup doing something on a host that never had the old names.
F="${TMP_DIR}/fresh-old"
run_moved "$F" > "${TMP_DIR}/fresh-old.out" || fail "a fresh install failed"
if grep -Eq '^(Removed|Left alone|note: old names)' "${TMP_DIR}/fresh-old.out"; then fail "a fresh install reported old names"; fi
assert_absent "${F}/etc/tmpfiles.d/hostside-compat.conf"
rm -rf "$L" "$F"

printf '== 16c. what is at an old name and is not what the move made is left alone, and named\n'
L="${TMP_DIR}/not-ours"
make_moved_stage "$L"
# Catches: a link removed by its place alone, or a directory removed (a recursive remove).
rm "${L}/etc/sandbox-broker" "${L}/opt/sb-runner" "${L}/run/sb-cap" "${L}/etc/systemd/system/sb-cap.service"
ln -s /srv/mine "${L}/etc/sandbox-broker"
mkdir "${L}/opt/sb-runner" "${L}/run/sb-cap"
printf 'mine\n' > "${L}/opt/sb-runner/mine"
ln -s /dev/null "${L}/etc/systemd/system/sb-cap.service"
# Catches: a snippet the operator edited, removed as hostside's.
printf 'd /srv/mine 0755 root root -\n' >> "${L}/etc/tmpfiles.d/hostside-compat.conf"
# Catches: a user or group of the operator's that happens to have an old name.
sed -i 's/^sandbox-broker:x:[0-9]*:[0-9]*:/sandbox-broker:x:1500:1500:/' "${L}/etc/passwd"
sed -i 's/^sandbox-broker:x:[0-9]*:/sandbox-broker:x:1500:/' "${L}/etc/group"
# Catches: a group removed while someone reaches the new group's files through it.
sed -i 's/^\(sb-cap:x:[0-9]*:\).*/\1root/' "${L}/etc/group"
run_moved "$L" > "${TMP_DIR}/not-ours.out" || { cat "${TMP_DIR}/not-ours.out" >&2; fail "an upgrade with the operator's own things at old names failed"; }
[ "$(readlink "${L}/etc/sandbox-broker")" = /srv/mine ] || fail "the operator's link was touched"
assert_content "${L}/opt/sb-runner/mine" "mine"
[ -d "${L}/run/sb-cap" ] && [ ! -L "${L}/run/sb-cap" ] || fail "the operator's directory at /run/sb-cap was removed"
[ "$(readlink "${L}/etc/systemd/system/sb-cap.service")" = /dev/null ] || fail "the mask of sb-cap.service was removed"
[ -f "${L}/etc/tmpfiles.d/hostside-compat.conf" ] || fail "an edited snippet was removed"
assert_user_present "$L" sandbox-broker
assert_group_present "$L" sandbox-broker
assert_group_present "$L" sb-cap
assert_user_absent "$L" sb-cap
for named in "${L}/etc/sandbox-broker " "${L}/opt/sb-runner " "${L}/run/sb-cap " "${L}/etc/systemd/system/sb-cap.service " \
    "${L}/etc/tmpfiles.d/hostside-compat.conf " 'the user sandbox-broker ' 'the group sandbox-broker ' 'the group sb-cap has members (root)'; do
    grep -F "Left alone, yours: " "${TMP_DIR}/not-ours.out" | grep -Fq "$named" || fail "left but not named: ${named}: $(grep '^Left' "${TMP_DIR}/not-ours.out")"
done
# Catches: a user whose own group is not the second name, taken with the group by userdel.
make_moved_stage "$L"
sed -i 's/^sb-cap:x:[0-9]*:/sb-cap:x:1600:/' "${L}/etc/group"
sed -i 's/^\(sb-cap:x:[0-9]*\):[0-9]*:/\1:1600:/' "${L}/etc/passwd"
run_moved "$L" > "${TMP_DIR}/own-group.out" || fail "an upgrade with an old user in its own group failed"
assert_user_present "$L" sb-cap
assert_group_present "$L" sb-cap
# Catches: the first snippet (L lines, before L+) not recognised as shipped.
make_moved_stage "$L"
printf 'L /run/sandbox-broker - - - - hostside\nL /run/sb-cap - - - - hostside-gateway\nL /run/sb-runner - - - - hostside-runner\n' > "${L}/etc/tmpfiles.d/hostside-compat.conf"
run_moved "$L" > /dev/null || fail "an upgrade with the first snippet failed"
assert_absent "${L}/etc/tmpfiles.d/hostside-compat.conf"
rm -rf "$L"

printf '== 16d. an upgrade stopped part way through the cleanup is finished by the next run\n'
# Catches: a step that assumes an earlier one has not happened yet (or has).
L="${TMP_DIR}/partial"
make_moved_stage "$L"
rm "${L}/etc/sandbox-broker" "${L}/run/sb-runner" "${L}/etc/tmpfiles.d/hostside-compat.conf"
userdel --prefix "$L" -f sandbox-broker 2>/dev/null || true
groupadd --prefix "$L" -o -g "$(id_of "${L}/etc/group" hostside | cut -d: -f1)" sandbox-broker 2>/dev/null || true
assert_group_present "$L" sandbox-broker
# A groupdel that fails: said, and the install goes on.
FAIL_BIN="${TMP_DIR}/fail-groupdel"
mkdir -p "$FAIL_BIN"
printf '#!/bin/sh\nexit 1\n' > "${FAIL_BIN}/groupdel"
chmod 0755 "${FAIL_BIN}/groupdel"
PATH="${FAIL_BIN}:${PATH}" run_moved "$L" > "${TMP_DIR}/partial.out" 2>&1 || { cat "${TMP_DIR}/partial.out" >&2; fail "an upgrade with a failing groupdel failed"; }
grep -Fq 'Left alone, yours: the group sandbox-broker: groupdel failed.' "${TMP_DIR}/partial.out" || fail "a failed groupdel was not said"
assert_group_present "$L" sandbox-broker
run_moved "$L" > "${TMP_DIR}/partial2.out" || fail "the run after a partial cleanup failed"
assert_group_absent "$L" sandbox-broker
for pair in $MOVED_LINKS; do assert_absent "${L}/${pair%%:*}"; done
rm -rf "$L" "$FAIL_BIN"

printf '== 16e. a file of the operator\x27s that uses an old name stops the upgrade, by file and line, before any change\n'
L="${TMP_DIR}/refs"
BASE="${TMP_DIR}/refs-base"
make_moved_stage "$BASE"
# The broker is enabled, as on a host that runs it: what its drop-ins name is then in use.
mkdir -p "${BASE}/etc/systemd/system/multi-user.target.wants"
ln -s ../hostsided.service "${BASE}/etc/systemd/system/multi-user.target.wants/hostsided.service"
fresh_refs() { rm -rf "$L"; cp -a "$BASE" "$L"; }
# $1 the file (under the root), $2 its content, $3 the line that must be named: refused, and nothing changed.
assert_ref() {
    local file="$1" body="$2" line="$3"
    fresh_refs
    mkdir -p "$(dirname "${L}/${file}")"
    printf '%b' "$body" > "${L}/${file}"
    snapshot_stage "$L" "${TMP_DIR}/ref-before"
    assert_refused "${FAKE_REPO}/scripts/install.sh" --root "$L" --cache "$FAKE_CACHE"
    grep -Fq "  ${L}/${file}:${line}: " <<< "$REFUSED_OUT" || fail "${file} (${body}): line ${line} was not named: $REFUSED_OUT"
    snapshot_stage "$L" "${TMP_DIR}/ref-after"
    diff "${TMP_DIR}/ref-before" "${TMP_DIR}/ref-after" || fail "a refused run changed the host (${file})"
    assert_refused "${FAKE_REPO}/scripts/install.sh" --root "$L" --cache "$FAKE_CACHE" --dry-run
}
# Each catches one kind of reference that would stop working with the old names gone.
assert_ref etc/hostside/config.toml '# /run/sandbox-broker was here\nlisten = { path = "/run/sandbox-broker/a/api.sock" }\n' 2
assert_ref etc/hostside/config.toml 'listen = { path = "/run/hostside/a/api.sock", uid = "sandbox-broker" }\n' 1
assert_ref etc/hostside/runner.toml 'cap_service_uid = "sb-cap"\n' 1
assert_ref etc/hostside/config.toml 'x = 1\n[agents.assistant]\n' 2
assert_ref etc/hostside/config.toml '[control]\nshare_agent_uid = true\n' 2
assert_ref etc/hostside/config.toml 'agents.a.budget = "x"\n' 1
assert_ref etc/hostside-gateway/conf.d/a.toml 'socket = "/run/sb-cap/x.sock"\n' 1
assert_ref etc/hostside/runner.toml 'proxy = "/opt/hostside-runner/sb-proxy"\n' 1
assert_ref etc/tmpfiles.d/hostside-clients.conf 'd /run/sandbox-broker/a 2750 hostside a -\n' 1
assert_ref etc/tmpfiles.d/sandbox-broker-clients.conf '# ok\nd /run/hostside/a 2750 sandbox-broker a -\n' 2
assert_ref etc/tmpfiles.d/mine.conf 'd /srv/x 0750 root sb-cap -\n' 1
assert_ref etc/systemd/system/mine.service '[Service]\nEnvironment=S=/var/lib/sb-runner/x\n' 2
assert_ref etc/systemd/system/mine.service '[Service]\nUser=sandbox-broker\n' 2
assert_ref etc/systemd/system/mine.service '[Service]\nSupplementaryGroups=adm sb-cap\n' 2
assert_ref etc/systemd/system/mine.service '[Unit]\nRequires=sandbox-broker.service\n' 2
assert_ref etc/systemd/system/mine.service '[Service]\nReadWritePaths=-/run/sb-cap /run/sandbox-broker\n' 2
assert_ref etc/systemd/system/hostsided.service.d/o.conf '[Service]\nReadOnlyPaths=/etc/sandbox-broker\n' 2
assert_ref etc/systemd/system/sandbox-broker.service.d/o.conf '[Service]\nEnvironment=X=1\n' 1
# A disabled unit is noted only; the same one enabled is refused.
assert_ref_enabled() {
    fresh_refs
    printf '[Service]\nUser=sandbox-broker\n[Install]\nWantedBy=multi-user.target\n' > "${L}/etc/systemd/system/mine.service"
    mkdir -p "${L}/etc/systemd/system/multi-user.target.wants"
    ln -s ../mine.service "${L}/etc/systemd/system/multi-user.target.wants/mine.service"
    assert_refused "${FAKE_REPO}/scripts/install.sh" --root "$L" --cache "$FAKE_CACHE"
    grep -Fq "${L}/etc/systemd/system/mine.service:2: " <<< "$REFUSED_OUT" || fail "an enabled unit's old user was not named: $REFUSED_OUT"
}
assert_ref_enabled
# Catches: refusing what does no harm (optional paths, a unit that is off, comments, longer names).
fresh_refs
printf '[Service]\nInaccessiblePaths=-/run/sandbox-broker -/run/sb-cap\n' > "${L}/etc/systemd/system/hard.service"
printf '[Service]\nUser=sandbox-broker\n[Install]\nWantedBy=multi-user.target\n' > "${L}/etc/systemd/system/off.service"
printf '; /run/sb-cap\n# /etc/sb-cap\n[Service]\nUser=sb-capture\n' > "${L}/etc/systemd/system/comment.service"
printf '# d /run/sb-cap 0755 sb-cap\nd /srv/etc/sb-cap 0755 root root -\nd /run/sandbox-brokerage 0755 root root -\n' > "${L}/etc/tmpfiles.d/mine.conf"
printf 'x = "a#b" # was /run/sandbox-broker, uid = "sb-cap"\n# [agents.a]\n[t]\nagents = 2\n' > "${L}/etc/hostside/config.toml"
run_moved "$L" > "${TMP_DIR}/harmless.out" 2> "${TMP_DIR}/harmless.err" || { cat "${TMP_DIR}/harmless.err" >&2; fail "harmless old names stopped the upgrade"; }
grep -Fq "${L}/etc/systemd/system/hard.service:2: /run/sandbox-broker (optional" "${TMP_DIR}/harmless.err" || fail "an optional path was not noted: $(cat "${TMP_DIR}/harmless.err")"
grep -Fq "${L}/etc/systemd/system/off.service:2: User=sandbox-broker (off.service is disabled" "${TMP_DIR}/harmless.err" || fail "a disabled unit was not noted"
if grep -Eq 'comment\.service|mine\.conf|config\.toml' "${TMP_DIR}/harmless.err"; then fail "a comment or a longer name was reported: $(cat "${TMP_DIR}/harmless.err")"; fi
rm -rf "$L" "$BASE"

printf '== 16f. on the live /: second names go while a service runs as the uid, and --check reports the old names (%s)\n' "$CONTAINER_REASON"
# Catches: userdel refusing a busy uid ("currently used by process"), which leaves the old user on
# every running host. userdel only sees other users' processes with CAP_SYS_PTRACE (docker run
# --cap-add SYS_PTRACE); without it this cannot tell, and says so.
rm -f "${STUB_BIN}/journalctl"
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" --skip-host-preflight > /dev/null || fail "the live base install failed"
for pair in sandbox-broker:hostside sb-cap:hostside-gateway; do
    groupadd -o -g "$(getent group "${pair#*:}" | cut -d: -f3)" "${pair%%:*}"
    useradd -o -u "$(id -u "${pair#*:}")" -g "$(id -g "${pair#*:}")" -M -N -d /nonexistent -s /usr/sbin/nologin "${pair%%:*}" 2>/dev/null
done
LIVE_UID=$(id -u hostside)
setpriv --reuid "$LIVE_UID" --regid "$(id -g hostside)" --clear-groups sleep 60 &
BUSY=$!
sleep 1
if userdel sandbox-broker > /dev/null 2>&1; then
    printf '   note: userdel does not see the process here (no CAP_SYS_PTRACE): the busy case is not tested\n'
    useradd -o -u "$LIVE_UID" -g "$(id -g hostside)" -M -N -d /nonexistent -s /usr/sbin/nologin sandbox-broker 2>/dev/null
fi
printf 'd /run/sandbox-broker/a 2750 sandbox-broker sandbox-broker -\n' > /etc/tmpfiles.d/test-old-names.conf
# Catches: --check passing a host that the upgrade would refuse, or changing it.
CHECK_RC=0
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" "${FAKE_REPO}/scripts/install.sh" --check --skip-host-preflight > "${TMP_DIR}/check-old.out" 2>&1 || CHECK_RC=$?
[ "$CHECK_RC" -ne 0 ] || fail "--check passed with an old name in a tmpfiles line"
grep -Fq '/etc/tmpfiles.d/test-old-names.conf:1: ' "${TMP_DIR}/check-old.out" || fail "--check did not name the line: $(cat "${TMP_DIR}/check-old.out")"
getent passwd sandbox-broker > /dev/null || fail "--check removed a user"
rm -f /etc/tmpfiles.d/test-old-names.conf
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" "${FAKE_REPO}/scripts/install.sh" --cache "$FAKE_CACHE" --skip-host-preflight > "${TMP_DIR}/live-old.out" \
    || fail "the live upgrade of a moved host failed"
for u in sandbox-broker sb-cap; do
    if getent passwd "$u" > /dev/null || getent group "$u" > /dev/null; then
        fail "the second name ${u} stayed: $(grep '^Left' "${TMP_DIR}/live-old.out")"
    fi
done
[ "$(id -u hostside)" = "$LIVE_UID" ] && getent group hostside > /dev/null || fail "the new user or group did not survive"
kill -0 "$BUSY" || fail "the running process was ended"
kill "$BUSY"
wait "$BUSY" 2>/dev/null || true
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes > /dev/null 2>&1 || fail "the live purge failed"

# 17. --starter (docs/proposals/0017, section 5): the sizing at three sizes, every refusal
# (each leaving the host as it was), --dry-run beside the real run, the exact files and
# modes, the failures after the first write, and --uninstall --purge leaving nothing. On the
# live / with fake programs, or with a real hostside-check and hostsided when
# HOSTSIDE_REAL_BIN names a directory that holds them (mounted into the container;
# `cargo build -p hostside-check -p hostsided`, then -v that directory and -e the variable).
printf '== 17. --starter\n'
# shellcheck source=scripts/starter.sh
. "${SRC_REPO}/scripts/starter.sh"
GIB=1073741824

expect_sizing() {
    local label="$1" want="$2" got
    shift 2
    got=$(starter_sizing "$@" | tr '\n' ' ') || fail "${label}: sizing refused"
    [ "$got" = "$want " ] || fail "${label}: sizing is '${got}', expected '${want} '"
}
expect_sizing "a small machine" \
    "slots=2 vcpus_max=1 mem_budget_mib=1920 mem_mib_max=1696 disks_gib=11 reserve_gib=2 disk_mib_max=11264" 3900 1 $((15 * GIB))
expect_sizing "a middle machine" \
    "slots=5 vcpus_max=2 mem_budget_mib=3968 mem_mib_max=2048 disks_gib=25 reserve_gib=3" 7987 4 $((30 * GIB))
expect_sizing "a large machine" \
    "slots=8 vcpus_max=2 mem_budget_mib=5632 mem_mib_max=2048 disks_gib=100 reserve_gib=10" 65536 32 $((900 * GIB))
expect_sizing "the least memory and disk" \
    "slots=1 vcpus_max=2 mem_budget_mib=1024 mem_mib_max=800 disks_gib=4 reserve_gib=2 disk_mib_max=4096" 2048 2 $((8 * GIB))
rc=0; starter_sizing 7987 4 $((8 * GIB - 1)) > /dev/null || rc=$?
[ "$rc" -eq 1 ] || fail "under 4 GiB for guests: sizing returned ${rc}, expected 1"
rc=0; starter_sizing 2047 4 $((30 * GIB)) > /dev/null || rc=$?
[ "$rc" -eq 2 ] || fail "under 2 GiB of memory: sizing returned ${rc}, expected 2"

printf 'a:800000:65536\nb:886432:65536\nc:965536:65536\n# d:900000:1\ne:919999:1\n' > "${TMP_DIR}/subids"
got=$(starter_range_overlaps "${TMP_DIR}/subids" 5 | tr '\n' ' ')
[ "$got" = "b:886432:65536 " ] || fail "subordinate ranges met: '${got}'"

# A clean live /, whatever the sections before left.
PATH="${STUB_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes > "${TMP_DIR}/starter-clean.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-clean.out" >&2; fail "could not clear the live / for the starter section"; }
for p in /etc/hostside /etc/hostside-gateway /etc/tmpfiles.d/hostside-clients.conf; do
    assert_absent "$p"
done

write_fake_artifacts starter
# Stubs for the two programs a starter runs. Each logs its call; a marker file makes it fail.
STARTER_LOG="${TMP_DIR}/starter-calls.log"
STARTER_FAIL="${TMP_DIR}/starter-fail"
mkdir -p "$STARTER_FAIL"
chmod 0755 "$TMP_DIR" "$STARTER_FAIL"
: > "$STARTER_LOG"
chmod 0666 "$STARTER_LOG"
if [ -n "${HOSTSIDE_REAL_BIN:-}" ]; then
    printf '   with the real hostside-check, hostsided and hostside-gateway of %s\n' "$HOSTSIDE_REAL_BIN"
    install -m 0755 "${HOSTSIDE_REAL_BIN}/hostside-check" "${HOSTSIDE_REAL_BIN}/hostsided" \
        "${HOSTSIDE_REAL_BIN}/hostside-gateway" "${FAKE_REPO}/target/release/"
else
    printf '   with stand-ins for hostside-check, hostsided and hostside-gateway (HOSTSIDE_REAL_BIN is not set)\n'
    for bin in hostside-check hostsided hostside-gateway; do
        cat > "${FAKE_REPO}/target/release/${bin}" <<EOF
#!/bin/sh
printf '%s %s uid=%s\n' ${bin} "\$*" "\$(id -u)" >> ${STARTER_LOG}
case "\$*" in
    --broker*) [ ! -e ${STARTER_FAIL}/${bin}-aside ] ;;
    *) [ ! -e ${STARTER_FAIL}/${bin} ] ;;
esac
EOF
        chmod 0755 "${FAKE_REPO}/target/release/${bin}"
    done
fi

# systemctl with `enable --now`, which makes the sockets as the units would; and the
# machine of the proposal's example: 4 CPUs, 7987 MiB, 30 GiB free.
STARTER_BIN="${TMP_DIR}/starter-bin"
mkdir -p "$STARTER_BIN"
# curl: the question --starter puts to the runner. Fails while the marker holds a count above 0.
cat > "${STARTER_BIN}/curl" <<EOF
#!/bin/sh
printf 'curl uid=%s %s\\n' "\$(id -u)" "\$*" >> ${STARTER_LOG}
[ -e ${STARTER_FAIL}/not-ready ] || exit 0
n=\$(cat ${STARTER_FAIL}/not-ready)
[ "\$n" -gt 0 ] || exit 0
echo \$((n - 1)) > ${STARTER_FAIL}/not-ready
exit 7
EOF
chmod 0755 "${STARTER_BIN}/curl"
# sync: its place among the calls is what counts, not how many filesystems it is asked for.
cat > "${STARTER_BIN}/sync" <<EOF
#!/bin/sh
[ "\$(tail -n 1 ${STARTER_LOG})" = sync ] || echo sync >> ${STARTER_LOG}
exec $(command -v sync) "\$@"
EOF
cat > "${STARTER_BIN}/systemctl" <<EOF
#!/bin/sh
if [ "\$1" = enable ]; then
    printf '%s\n' "\$*" >> ${STARTER_LOG}
    [ ! -e ${STARTER_FAIL}/enable ] || exit 1
    if [ -e ${STARTER_FAIL}/term ]; then
        kill -TERM \$PPID
        exit 0
    fi
    [ -e ${STARTER_FAIL}/no-socket ] && exit 0
    for s in /run/hostside-gateway/front.sock /run/hostside-gateway/register.sock \\
        /run/hostside-runner/api.sock /run/hostside/starterdev/api.sock; do
        if [ -e ${STARTER_FAIL}/no-gateway ] && [ "\${s%/*}" = /run/hostside-gateway ]; then continue; fi
        mkdir -p "\${s%/*}"
        rm -f "\$s"
        perl -MSocket -e 'socket(S, PF_UNIX, SOCK_STREAM, 0) && bind(S, sockaddr_un(\$ARGV[0])) or die' "\$s"
    done
    exit 0
fi
exec ${STUB_BIN}/systemctl "\$@"
EOF
cat > "${STARTER_BIN}/sed" <<EOF
#!/bin/sh
for a in "\$@"; do
    if [ "\$a" = /proc/meminfo ]; then
        cat ${TMP_DIR}/memkib
        exit 0
    fi
done
exec $(command -v sed) "\$@"
EOF
cat > "${STARTER_BIN}/df" <<EOF
#!/bin/sh
case "\$*" in
    -B1*) printf 'Avail\n'; cat ${TMP_DIR}/freebytes ;;
    *) exec $(command -v df) "\$@" ;;
esac
EOF
printf '#!/bin/sh\necho 4\n' > "${STARTER_BIN}/nproc"
# install, ln and systemd-tmpfiles, each failing on the one path its marker names.
for tool in install ln systemd-tmpfiles; do
    cat > "${STARTER_BIN}/${tool}" <<EOF
#!/bin/sh
if [ -e ${STARTER_FAIL}/${tool} ]; then
    want=\$(cat ${STARTER_FAIL}/${tool})
    for a in "\$@"; do
        case "\$a" in *"\$want"*) echo "${tool}: made to fail on \$a" >&2; exit 1 ;; esac
    done
fi
if [ ${tool} = ln ] && [ -e ${STARTER_FAIL}/theirs ]; then
    echo '# theirs' > /etc/hostside/runner.toml
fi
exec $(command -v "$tool") "\$@"
EOF
done
chmod 0755 "${STARTER_BIN}"/*
printf '%s\n' $((7987 * 1024)) > "${TMP_DIR}/memkib"
printf '%s\n' $((30 * GIB)) > "${TMP_DIR}/freebytes"

useradd --create-home starterdev
# run_starter_case USER [args...]: install.sh --starter as sudo from USER would run it.
starter_env() {
    local user="$1"
    shift
    env SUDO_USER="$user" PATH="${STARTER_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" "$@"
}
starter() {
    local user="$1"
    shift
    starter_env "$user" "${FAKE_REPO}/scripts/install.sh" --starter ${STARTER_VERBOSE---verbose} --cache "$FAKE_CACHE" "$@"
}
host_snapshot() {
    {
        find /etc /opt /usr/local /var/lib /run -xdev \
            \( -path '*hostside*' -o -name passwd -o -name group -o -name subuid -o -name subgid \) \
            -printf '%u:%g %m %y %p %l\n' | LC_ALL=C sort
        find /etc /opt /usr/local /var/lib -xdev -type f \
            \( -path '*hostside*' -o -name passwd -o -name group -o -name subuid -o -name subgid \) \
            -exec sha256sum {} + | LC_ALL=C sort
    } > "$1"
}
# refused LABEL USER PATTERN [args...]: exit non-zero, PATTERN in the output, nothing changed;
# the same under --dry-run.
refused() {
    local label="$1" user="$2" pattern="$3" out dry
    shift 3
    host_snapshot "${TMP_DIR}/before"
    : > "$STARTER_LOG"
    for dry in "" --dry-run; do
        if out=$(starter "$user" --skip-host-preflight $dry "$@" 2>&1); then
            fail "${label}${dry:+ (${dry})}: --starter was not refused"
        fi
        grep -Eq -- "$pattern" <<< "$out" || fail "${label}${dry:+ (${dry})}: refused without saying '${pattern}': ${out}"
    done
    host_snapshot "${TMP_DIR}/after"
    diff -u "${TMP_DIR}/before" "${TMP_DIR}/after" >&2 || fail "${label}: a refused --starter changed the host"
    [ ! -s "$STARTER_LOG" ] || fail "${label}: a refused --starter ran something: $(cat "$STARTER_LOG")"
}

refused "SUDO_USER empty" "" 'SUDO_USER is unset or root'
refused "SUDO_USER root" root 'SUDO_USER is unset or root'
refused "SUDO_USER of no user" nobody-here 'names no user'
useradd --badname st.dot 2>/dev/null || useradd --force-badname st.dot 2>/dev/null \
    || printf 'st.dot:x:1777:100::/home/st.dot:/bin/sh\n' >> /etc/passwd
refused "a dot in the name" st.dot 'cannot be a client name'
mkdir -p /etc/hostside /etc/hostside-gateway
for f in /etc/hostside/config.toml /etc/hostside/runner.toml /etc/hostside-gateway/config.toml; do
    printf '# mine\n' > "$f"
    refused "$f is there" starterdev "${f} is there"
    rm -f "$f"
    ln -s /nonexistent "$f"
    refused "$f is a dangling link" starterdev "${f} is there"
    rm -f "$f"
done
rmdir /etc/hostside /etc/hostside-gateway
CLIENTS=/etc/tmpfiles.d/hostside-clients.conf
mkdir -p /etc/tmpfiles.d
printf '# a comment\n\nd /run/hostside/mine  2750 hostside mine -\n' > "$CLIENTS"
refused "a client line of the operator's" starterdev 'already has a line of yours'
rm -f "$CLIENTS"
ln -s /nonexistent "$CLIENTS"
refused "the client file is a link" starterdev 'not a regular file'
rm -f "$CLIENTS"
printf '%s\n' $((2047 * 1024)) > "${TMP_DIR}/memkib"
refused "too little memory" starterdev 'too little memory'
printf '%s\n' $((7987 * 1024)) > "${TMP_DIR}/memkib"
printf '%s\n' $((7 * GIB)) > "${TMP_DIR}/freebytes"
refused "too little disk" starterdev 'too little free disk'
printf '%s\n' $((30 * GIB)) > "${TMP_DIR}/freebytes"
# An id of the first place taken: all three bases move to the second. Both taken: refused.
# moved LABEL REASON: a dry run that says the one line with REASON and would write the second
# place; it changes and runs nothing.
moved() {
    local label="$1" reason="$2" out want
    host_snapshot "${TMP_DIR}/before"
    : > "$STARTER_LOG"
    out=$(starter starterdev --skip-host-preflight --dry-run 2>&1) || fail "${label}: the dry run failed: ${out}"
    for want in 'vm_uid_base = 1900000000' 'proxy_uid_base = 1910000000' 'cap_uid_base = 1920000000'; do
        grep -Fxq "    ${want}" <<< "$out" || fail "${label}: the dry run does not show '${want}': ${out}"
    done
    [ "$(grep -c '^Sandbox ids ' <<< "$out")" -eq 1 ] || fail "${label}: not one line about the ids: ${out}"
    grep -Fxq "Sandbox ids start at 1900000000, not 900000, because ${reason}." <<< "$out" \
        || fail "${label}: the line does not give '${reason}': ${out}"
    host_snapshot "${TMP_DIR}/after"
    diff -u "${TMP_DIR}/before" "${TMP_DIR}/after" >&2 || fail "${label}: a dry run changed the host"
    [ ! -s "$STARTER_LOG" ] || fail "${label}: a dry run ran something: $(cat "$STARTER_LOG")"
}
BOTH='taken both from 900000 and from 1900000000: free one of the two, or write the config by hand'
# -l: no lastlog entry, which for a uid this large is a huge sparse file.
useradd -l --uid 900004 --no-create-home occupant
moved "a user on a guest's uid" 'uid 900004, which a sandbox would run as, is the user occupant'
useradd -l --uid 1900000004 --no-create-home occupant2
refused "a user on a guest's uid in both places" starterdev 'uid 1900000004, which a sandbox would run as, is the user occupant2'
refused "users in both places, what to do" starterdev "$BOTH"
userdel occupant
# The second place alone taken: the first is used, and no line is said.
out=$(starter starterdev --skip-host-preflight --dry-run 2>&1) || fail "the second place taken: ${out}"
grep -Fxq '    vm_uid_base = 900000' <<< "$out" || fail "the second place taken: not the first place: ${out}"
if grep -Eq '^Sandbox ids |cap_uid_base' <<< "$out"; then fail "the second place taken: ${out}"; fi
userdel occupant2
groupadd --gid 910000 occupants
moved "a group on a proxy's gid" 'gid 910000, which a sandbox would run as, is the group occupants'
groupadd --gid 1920000000 occupants2
refused "a group on a gid of each place" starterdev "$BOTH"
groupdel occupants
groupdel occupants2
for f in /etc/subuid /etc/subgid; do
    cp -a "$f" "${TMP_DIR}/subid.saved" 2>/dev/null || : > "${TMP_DIR}/subid.saved"
    printf 'other:886432:65536\n' >> "$f"
    moved "a range in $f" "${f} gives ids that sandboxes would run as (other:886432:65536)"
    printf 'far:1899999000:100000000\n' >> "$f"
    refused "ranges in both places in $f" starterdev "${f} gives ids that sandboxes would run as \\(far:"
    refused "ranges in both places in $f, what to do" starterdev "$BOTH"
    cat "${TMP_DIR}/subid.saved" > "$f"
done
mkdir -p /etc/hostside /etc/hostside-gateway
for f in /etc/hostside /etc/hostside-gateway /etc/tmpfiles.d; do
    chmod g+w "$f"
    refused "$f writable by its group" starterdev "${f} must be owned by root"
    chmod g-w,o+w "$f"
    refused "$f writable by all" starterdev "${f} must be owned by root"
    chmod o-w "$f"
    chown starterdev "$f"
    refused "$f owned by a user" starterdev "${f} must be owned by root"
    chown 0 "$f"
done
rmdir /etc/hostside /etc/hostside-gateway
printf '# a template\n' > "$CLIENTS"
chmod 0666 "$CLIENTS"
refused "a client file writable by all" starterdev "${CLIENTS} must be owned by root"
chmod 0644 "$CLIENTS"
chown starterdev "$CLIENTS"
refused "a client file of a user's" starterdev "${CLIENTS} must be owned by root"
rm -f "${CLIENTS:?}"
# Without --starter the script needs no file beside it.
mkdir -p "${TMP_DIR}/alone/scripts"
cp "${FAKE_REPO}/scripts/install.sh" "${TMP_DIR}/alone/scripts/"
"${TMP_DIR}/alone/scripts/install.sh" --help > /dev/null || fail "install.sh alone: --help failed"
if out=$("${TMP_DIR}/alone/scripts/install.sh" --starter 2>&1); then fail "install.sh alone accepted --starter"; fi
grep -Fq 'scripts/starter.sh, which is not there' <<< "$out" || fail "install.sh alone, --starter: ${out}"
for args in --check --uninstall "--root ${TMP_DIR}/starter-root"; do
    # shellcheck disable=SC2086
    refused "--starter with ${args}" starterdev 'cannot be combined' $args
done
if [ ! -c /dev/kvm ]; then
    if out=$(starter starterdev 2>&1); then
        fail "--starter without /dev/kvm was not refused"
    fi
    grep -Fq 'no /dev/kvm' <<< "$out" || fail "--starter without /dev/kvm: ${out}"
    assert_absent /etc/hostside
fi

# A dry run of a clean host changes nothing and runs nothing.
host_snapshot "${TMP_DIR}/before"
: > "$STARTER_LOG"
starter starterdev --skip-host-preflight --dry-run > "${TMP_DIR}/starter-dry.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-dry.out" >&2; fail "--starter --dry-run failed"; }
host_snapshot "${TMP_DIR}/after"
diff -u "${TMP_DIR}/before" "${TMP_DIR}/after" >&2 || fail "--starter --dry-run changed the host"
[ ! -s "$STARTER_LOG" ] || fail "--starter --dry-run ran something: $(cat "$STARTER_LOG")"

# The run itself.
starter starterdev --skip-host-preflight > "${TMP_DIR}/starter.out" 2>&1 \
    || { cat "${TMP_DIR}/starter.out" >&2; fail "--starter failed"; }
cat > "${TMP_DIR}/want-config.toml" <<'EOF'
# Written by install.sh --starter. Yours now: no later run changes it.
db_path = "/var/lib/hostside/broker.db"

[runners.main]
socket = "/run/hostside-runner/api.sock"

[clients.starterdev]
listen = { uid = "starterdev" }
trusted = true
EOF
cat > "${TMP_DIR}/want-runner.toml" <<EOF
# Written by install.sh --starter, sized to this machine. Yours now.
listen = { path = "/run/hostside-runner/api.sock", uid = "hostside" }
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/${KERNEL_NAME}"
image = "/var/lib/hostside-runner/images/${IMAGE_NAME}"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 5
cap_service_uid = "hostside-gateway"

[limits]
vcpus_max = 2
mem_budget_mib = 3968
mem_mib_max = 2048
disks_max_bytes = 26843545600      # 25 GiB
state_reserve_bytes = 3221225472   # 3 GiB
EOF
cat > "${TMP_DIR}/want-gateway.toml" <<'EOF'
# Written by install.sh --starter. Yours now: no later run changes it.
# It offers nothing of its own: what you list in ~/.config/hostside/capabilities.toml is
# reached through it, over https and at public addresses alone (docs/cap.md, [own]).
db_path = "/var/lib/hostside-gateway/audit.db"
conf_dir = "/etc/hostside-gateway/conf.d"

[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
runner_uid = "root"
EOF
if [ -n "${HOSTSIDE_REAL_BIN:-}" ]; then
    # The files aside, then the installed ones: no error and no warning, both times.
    [ "$(grep -c '^hostside-check: no errors, no warnings' "${TMP_DIR}/starter.out")" -eq 2 ] \
        || { cat "${TMP_DIR}/starter.out" >&2; fail "the real hostside-check found something in the starter's files"; }
fi
diff -u "${TMP_DIR}/want-config.toml" /etc/hostside/config.toml >&2 || fail "config.toml is not the expected text"
diff -u "${TMP_DIR}/want-runner.toml" /etc/hostside/runner.toml >&2 || fail "runner.toml is not the expected text"
diff -u "${TMP_DIR}/want-gateway.toml" /etc/hostside-gateway/config.toml >&2 || fail "the gateway's config.toml is not the expected text"
# Without its last argument, as a machine with no gateway calls it, the file names none.
diff -u <(grep -v '^cap_service_uid' "${TMP_DIR}/want-runner.toml") \
    <(starter_runner_config "$KERNEL_NAME" "$IMAGE_NAME" 7987 4 $((30 * GIB))) >&2 || fail "a runner.toml for no gateway is not the expected text"
[ "$(tail -n 1 "$CLIENTS")" = "d /run/hostside/starterdev  2750 hostside $(id -g starterdev) -" ] || fail "the client line is not the expected one"
[ "$(grep -cvE '^[[:space:]]*(#|$)' "$CLIENTS")" -eq 1 ] || fail "${CLIENTS} holds more than the one line"
BROKER_GID=$(getent group hostside | cut -d: -f3)
assert_entry f /etc/hostside/config.toml "0:${BROKER_GID}" "640"
assert_entry f /etc/hostside/runner.toml "0:0" "644"
assert_entry f "$CLIENTS" "0:0" "644"
assert_entry d /run/hostside/starterdev "$(getent passwd hostside | cut -d: -f3):$(id -g starterdev)" "2750"
assert_entry f /etc/hostside-gateway/config.toml "0:$(getent group hostside-gateway | cut -d: -f3)" "640"
grep -Fxq 'enable --now hostside-gateway hostside-runner hostsided' "$STARTER_LOG" || fail "the three units were not enabled and started"
if [ -z "${HOSTSIDE_REAL_BIN:-}" ]; then
    BROKER_UID=$(getent passwd hostside | cut -d: -f3)
    sed 's/--broker .*uid=/--broker ASIDE uid=/' "$STARTER_LOG" > "${TMP_DIR}/starter-calls"
    diff -u - "${TMP_DIR}/starter-calls" >&2 <<EOF || fail "--starter's calls are not the expected ones, in order"
sync
hostside-check --broker ASIDE uid=0
hostside-check  uid=0
hostsided --check-config /etc/hostside/config.toml uid=${BROKER_UID}
hostside-gateway --check-config /etc/hostside-gateway/config.toml uid=$(id -u hostside-gateway)
sync
enable --now hostside-gateway hostside-runner hostsided
curl uid=${BROKER_UID} -s -o /dev/null --max-time 5 --unix-socket /run/hostside-runner/api.sock http://runner/v1/health
sync
EOF
fi
grep -Eq '^Installed hostside.* and started it for user starterdev\.$' "${TMP_DIR}/starter.out" || fail "no starter summary"
grep -Fxq '  sandboxes at once: 5 of 512 MiB     guest disks: 25 GiB in all' "${TMP_DIR}/starter.out" || fail "the summary's sizes"
if grep -Fq 'No config files were written' "${TMP_DIR}/starter.out"; then fail "--starter printed a plain install's summary"; fi
sed -n '/^Installed hostside.*started it/,$p' "${TMP_DIR}/starter.out" > "${TMP_DIR}/summary.real"
sed -n '/^Installed hostside.*started it/,$p' "${TMP_DIR}/starter-dry.out" > "${TMP_DIR}/summary.dry"
diff -u "${TMP_DIR}/summary.dry" "${TMP_DIR}/summary.real" >&2 || fail "the dry run's summary differs from the run's"

refused "a second run" starterdev '/etc/hostside/config.toml is there'

purge_all() {
    PATH="${STARTER_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
        "${FAKE_REPO}/scripts/install.sh" --uninstall --purge --yes > "${TMP_DIR}/starter-purge.out" 2>&1 \
        || { cat "${TMP_DIR}/starter-purge.out" >&2; fail "--uninstall --purge after --starter failed"; }
    # systemd removes a unit's RuntimeDirectory= when it stops; the stub does not.
    rm -rf /run/hostside-runner
    local left
    left=$(find /etc /opt /usr/local /var/lib /run -xdev -path '*hostside*' ! -path "${TMP_DIR}/*" -print)
    [ -z "$left" ] || fail "--uninstall --purge left: ${left}"
    assert_user_absent "" hostside
    assert_group_absent "" hostside
    assert_user_absent "" hostside-gateway
    assert_group_absent "" hostside-gateway
}
purge_all

# The range a Lima VM gives its user covers the whole first place: the run itself.
for f in /etc/subuid /etc/subgid; do
    cp -a "$f" "${TMP_DIR}/$(basename "$f").saved"
    printf 'starterdev:524288:1073741824\n' > "$f"
done
starter starterdev --skip-host-preflight > "${TMP_DIR}/starter-moved.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-moved.out" >&2; fail "--starter beside a Lima range failed"; }
sed -e 's/^vm_uid_base = .*/vm_uid_base = 1900000000/' -e 's/^proxy_uid_base = .*/proxy_uid_base = 1910000000/' \
    -e 's/^cap_service_uid = .*/&\ncap_uid_base = 1920000000/' "${TMP_DIR}/want-runner.toml" > "${TMP_DIR}/want-moved.toml"
diff -u "${TMP_DIR}/want-moved.toml" /etc/hostside/runner.toml >&2 || fail "the moved runner.toml is not the expected text"
grep -Fxq 'Sandbox ids start at 1900000000, not 900000, because /etc/subuid gives ids that sandboxes would run as (starterdev:524288:1073741824).' \
    "${TMP_DIR}/starter-moved.out" || { cat "${TMP_DIR}/starter-moved.out" >&2; fail "no line about the moved ids"; }
if [ -n "${HOSTSIDE_REAL_BIN:-}" ] && [ -x "${HOSTSIDE_REAL_BIN}/hostside-runner" ]; then
    printf '   the real hostside-runner --check-config on the moved file\n'
    "${HOSTSIDE_REAL_BIN}/hostside-runner" --check-config /etc/hostside/runner.toml > "${TMP_DIR}/check-config.out" 2>&1 \
        || { cat "${TMP_DIR}/check-config.out" >&2; fail "hostside-runner --check-config refused the moved file"; }
    grep -F 'cap_uid_base: 1920000000' "${TMP_DIR}/check-config.out" || fail "--check-config does not show the moved base"
fi
purge_all
for f in /etc/subuid /etc/subgid; do
    cat "${TMP_DIR}/$(basename "$f").saved" > "$f"
done

# Without --verbose: a line a step and the summary, the rest in a log that is root's alone.
rm -f /var/log/hostside-install.*
STARTER_VERBOSE='' starter starterdev --skip-host-preflight > "${TMP_DIR}/starter-quiet.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-quiet.out" >&2; fail "a quiet --starter failed"; }
logs=(/var/log/hostside-install.*)
[ "${#logs[@]}" -eq 1 ] && [ -f "${logs[0]}" ] || fail "a quiet --starter made no single log: ${logs[*]}"
assert_entry f "${logs[0]}" "0:0" "600"
grep -Fq "Full output: ${logs[0]}" "${TMP_DIR}/starter-quiet.out" || fail "a quiet --starter did not name its log"
for line in 'Installing the programs' 'Writing the config' 'Starting hostside-gateway' 'Waiting for hostside-runner' 'Installed hostside'; do
    grep -q "^${line}" "${TMP_DIR}/starter-quiet.out" \
        || { cat "${TMP_DIR}/starter-quiet.out" >&2; fail "a quiet --starter has no line '${line}'"; }
done
if grep -Eq '^(ok:|note:|Wrote |== |\[)|Created ' "${TMP_DIR}/starter-quiet.out"; then
    cat "${TMP_DIR}/starter-quiet.out" >&2
    fail "a quiet --starter printed what belongs in the log"
fi
[ "$(wc -l < "${TMP_DIR}/starter-quiet.out")" -le 25 ] || fail "a quiet --starter printed $(wc -l < "${TMP_DIR}/starter-quiet.out") lines"
grep -Fxq 'Wrote /etc/hostside/config.toml.' "${logs[0]}" || fail "the log does not hold the run's output"
purge_all
# A failure shows the end of the log, and where the rest is.
rm -f /var/log/hostside-install.*
: > "${STARTER_FAIL:?}/enable"
if out=$(STARTER_VERBOSE='' starter starterdev --skip-host-preflight 2>&1); then fail "a quiet --starter succeeded though enable fails"; fi
rm -f "${STARTER_FAIL:?}/enable"
logs=(/var/log/hostside-install.*)
for want in 'the units did not start' 'The configs are written and stay' "The whole of it: ${logs[0]}"; do
    grep -Fq -- "$want" <<< "$out" || fail "a failed quiet --starter did not say '${want}': ${out}"
done
purge_all
# A warning too far back for the last lines is shown all the same.
rm -f /var/log/hostside-install.*
cat > "${STARTER_BIN}/systemctl.noisy" <<'EOF'
#!/bin/sh
[ "$1" = enable ] || exit 0
echo 'warning: said early'
seq 1 60
echo 'the cause of it'
printf 'ERROR: diagnostic%0500d end of it\n' 0
exit 1
EOF
mv "${STARTER_BIN}/systemctl" "${STARTER_BIN}/systemctl.kept"
mv "${STARTER_BIN}/systemctl.noisy" "${STARTER_BIN}/systemctl"
chmod 0755 "${STARTER_BIN}/systemctl"
if out=$(STARTER_VERBOSE='' starter starterdev --skip-host-preflight 2>&1); then fail "a noisy failing enable succeeded"; fi
mv "${STARTER_BIN}/systemctl.kept" "${STARTER_BIN}/systemctl"
grep -Fxq 'warning: said early' <<< "$out" || fail "an early warning was left in the log: ${out}"
grep -Fxq 'the cause of it' <<< "$out" || fail "the cause was left in the log: ${out}"
grep -Eq '^ERROR: diagnostic0{500} end of it$' <<< "$out" || fail "a long line was cut: ${out}"
purge_all

# Failures after the install: what each leaves, and what it says.
starter_fails() {
    local marker="$1" pattern="$2" out
    : > "${STARTER_FAIL}/${marker}"
    : > "$STARTER_LOG"
    if out=$(starter starterdev --skip-host-preflight 2>&1); then
        fail "--starter succeeded though ${marker} fails"
    fi
    grep -Fq -- "$pattern" <<< "$out" || fail "${marker}: did not say '${pattern}': ${out}"
    grep -Fq 'The configs are written and stay' <<< "$out" || fail "${marker}: no way on: ${out}"
    rm -f "${STARTER_FAIL}/${marker}"
}
if [ -z "${HOSTSIDE_REAL_BIN:-}" ]; then
    : > "${STARTER_FAIL:?}/hostside-check-aside"
    : > "$STARTER_LOG"
    if out=$(starter starterdev --skip-host-preflight 2>&1); then fail "a failed check aside: succeeded"; fi
    grep -Fq 'no config was written' <<< "$out" || fail "a failed check aside: ${out}"
    rm -f "${STARTER_FAIL:?}/hostside-check-aside"
    assert_absent /etc/hostside/config.toml
    assert_absent /etc/hostside/runner.toml
    assert_absent /etc/hostside-gateway/config.toml
    if grep -qvE '^[[:space:]]*(#|$)' "$CLIENTS"; then fail "a failed check aside added a client line"; fi
    if grep -q '^enable' "$STARTER_LOG"; then fail "started after a failed check"; fi
    starter_fails hostsided 'a check of the installed configs failed'
    [ -f /etc/hostside/config.toml ] || fail "a failed check of the installed files removed them"
    if grep -q '^enable' "$STARTER_LOG"; then fail "started after a failed check of the installed files"; fi
    purge_all
    starter_fails hostside-gateway 'a check of the installed configs failed'
    if grep -q '^enable' "$STARTER_LOG"; then fail "started after the gateway's failed check"; fi
    purge_all
fi
# A write, a publish or the tmpfiles run that fails: what this run made is removed, and a
# second --starter works.
fails_and_leaves_nothing() {
    local label="$1" tool="$2" want="$3" out
    printf '%s' "$want" > "${STARTER_FAIL:?}/${tool:?}"
    : > "$STARTER_LOG"
    if out=$(starter starterdev --skip-host-preflight 2>&1); then
        fail "${label}: --starter succeeded"
    fi
    rm -f "${STARTER_FAIL:?}/${tool:?}"
    grep -Fq 'could not put its configs in place, and nothing was started' <<< "$out" || fail "${label}: ${out}"
    grep -Fq 'run --starter again' <<< "$out" || fail "${label}: no way on: ${out}"
    assert_absent /etc/hostside/config.toml
    assert_absent /etc/hostside/runner.toml
    assert_absent /etc/hostside-gateway/config.toml
    assert_absent /run/hostside/starterdev
    if grep -qvE '^[[:space:]]*(#|$)' "$CLIENTS"; then fail "${label}: the client line stayed"; fi
    assert_entry f "$CLIENTS" "0:0" "644"
    [ -z "$(find /etc/hostside /etc/hostside-gateway /etc/tmpfiles.d -name '*.tmp.*')" ] || fail "${label}: temporary files stayed"
    if grep -q '^enable' "$STARTER_LOG"; then fail "${label}: started"; fi
    starter starterdev --skip-host-preflight > "${TMP_DIR}/starter-again.out" 2>&1 \
        || { cat "${TMP_DIR}/starter-again.out" >&2; fail "${label}: the second --starter failed"; }
    purge_all
}
fails_and_leaves_nothing "writing runner.toml fails" install runner.toml.starter.tmp
fails_and_leaves_nothing "writing the gateway's config fails" install hostside-gateway/config.toml.starter.tmp
fails_and_leaves_nothing "writing the client file fails" install hostside-clients.conf.starter.tmp
fails_and_leaves_nothing "publishing runner.toml fails" ln /etc/hostside/runner.toml
fails_and_leaves_nothing "publishing the gateway's config fails" ln /etc/hostside-gateway/config.toml
fails_and_leaves_nothing "systemd-tmpfiles fails" systemd-tmpfiles hostside-clients.conf
# A file that arrives at a config's place is left as it is, and the run's own are removed.
: > "${STARTER_FAIL:?}/theirs"
if out=$(starter starterdev --skip-host-preflight 2>&1); then fail "--starter replaced a config that arrived"; fi
rm -f "${STARTER_FAIL:?}/theirs"
[ "$(cat /etc/hostside/runner.toml)" = "# theirs" ] || fail "the config that arrived was changed: ${out}"
assert_absent /etc/hostside/config.toml
purge_all
starter_fails enable 'the units did not start'
purge_all
starter_fails no-socket 'did not appear in 30 s'
purge_all
# The gateway's sockets alone missing; the wait cut short.
sed -i 's/^STARTER_WAIT_SECS=30$/STARTER_WAIT_SECS=2/' "${FAKE_REPO}/scripts/install.sh"
starter_fails no-gateway '/run/hostside-gateway/front.sock did not appear in 2 s'
sed -i 's/^STARTER_WAIT_SECS=2$/STARTER_WAIT_SECS=30/' "${FAKE_REPO}/scripts/install.sh"
purge_all
# Ended by a signal once the configs are written (the stub sends it to the script): it
# still says what is left.
: > "${STARTER_FAIL:?}/term"
if out=$(starter starterdev --skip-host-preflight 2>&1); then
    fail "--starter ended by SIGTERM exited 0"
fi
rm -f "${STARTER_FAIL:?}/term"
grep -Fq 'The configs are written and stay' <<< "$out" || fail "SIGTERM after publishing: no way on: ${out}"
purge_all
# The runner not answering yet is waited for, and asked as the hostside user; one that never
# answers is said, and the install still ends well.
echo 2 > "${STARTER_FAIL:?}/not-ready"
chmod 0666 "${STARTER_FAIL:?}/not-ready"
: > "$STARTER_LOG"
starter starterdev --skip-host-preflight > "${TMP_DIR}/starter-ready.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-ready.out" >&2; fail "--starter with a runner slow to answer failed"; }
[ "$(grep -c "^curl uid=$(id -u hostside) .*/v1/health" "$STARTER_LOG")" -eq 3 ] \
    || { cat "$STARTER_LOG" >&2; fail "the runner was not asked until it answered"; }
grep -Fq 'Waiting for hostside-runner to answer' "${TMP_DIR}/starter-ready.out" || fail "did not say what it waits for"
if grep -Fq 'has not answered' "${TMP_DIR}/starter-ready.out"; then fail "said it gave up"; fi
purge_all
echo 1000 > "${STARTER_FAIL:?}/not-ready"
sed -i 's/^STARTER_READY_SECS=120$/STARTER_READY_SECS=2/' "${FAKE_REPO}/scripts/install.sh"
starter starterdev --skip-host-preflight > "${TMP_DIR}/starter-ready.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-ready.out" >&2; fail "--starter with a silent runner failed"; }
grep -Fq 'has not answered in 2 s' "${TMP_DIR}/starter-ready.out" || fail "a silent runner was not said"
sed -i 's/^STARTER_READY_SECS=2$/STARTER_READY_SECS=120/' "${FAKE_REPO}/scripts/install.sh"
rm -f "${STARTER_FAIL:?}/not-ready"
purge_all
# A client file of comments whose last line has no newline: the line added is its own.
mkdir -p /etc/tmpfiles.d
printf '# no newline here' > "$CLIENTS"
starter starterdev --skip-host-preflight > "${TMP_DIR}/starter-nonl.out" 2>&1 \
    || { cat "${TMP_DIR}/starter-nonl.out" >&2; fail "--starter over a client file with no last newline failed"; }
grep -Fxq '# no newline here' "$CLIENTS" || fail "the comment was joined to the client line"
grep -Fxq "d /run/hostside/starterdev  2750 hostside $(id -g starterdev) -" "$CLIENTS" || fail "no client line of its own"
purge_all
# The image's RUN lines run under pipefail: `| head` there ends a long writer with SIGPIPE, and
# the build with it, now and then (seen on a fresh machine).
if grep -Eq '\|[[:space:]]*head([[:space:]]|$)' "${SRC_REPO}/image/Dockerfile"; then
    fail "image/Dockerfile pipes into head under pipefail"
fi

# Every file the image's Dockerfile copies in must be one a download carries: a release
# builds the image from the helpers it ships.
for f in $(sed -n 's/^COPY --chmod=0755 \([^ ]*\) .*/\1/p' "${SRC_REPO}/image/Dockerfile"); do
    for script in scripts/install.sh image/build.sh scripts/package_release.sh; do
        grep -Fq -- "$f" "${SRC_REPO}/${script}" || fail "${script} does not know the image's ${f}"
    done
done

# 18. From a release download (a VERSION file): the kernel, Firecracker and the image are
# fetched and built after every check and before anything of the host is changed. The image is built by the
# real image/build-in-vm.sh, with a stand-in for image-build (its own tests: crates/image-build/tests)
# and for curl, and small files in place of the ones that are fetched, by their own SHA-256s. No Docker.
echo "== 18. an install from a release download"
if command -v docker >/dev/null 2>&1; then fail "docker is on PATH here, and this section is to pass without it"; fi
REL="${TMP_DIR}/release"
cp -a "$FAKE_REPO" "$REL"
rm -rf "${REL:?}/image"
mkdir -p "${REL}/image"
printf '9.9.9 abc1234\n' > "${REL}/VERSION"
for f in guest_net hostside-agent git-remote-cap hostside-bundle hostside-gateway-relay hostside-cap-mcp hostside-pty; do
    printf 'x\n' > "${REL}/image/${f}"
done
cp -r "${SRC_REPO}/image/guest" "${SRC_REPO}/image/Dockerfile" "${SRC_REPO}/image/build-in-vm.sh" "${REL}/image/"
RELCACHE="${TMP_DIR}/relcache"
REL_LOG="${TMP_DIR}/release-calls.log"
REL_BIN="${TMP_DIR}/release-bin"
BUILD_DIR=/var/lib/hostside-image-build
mkdir -p "$REL_BIN"
: > "$REL_LOG"
chmod 0666 "$REL_LOG"
sum_of() { printf '%s\n' "$1" | sha256sum | cut -d' ' -f1; }
sed -i -E "s/^( *SQUASH_SHA=).*/\1$(sum_of squashfs)/; s/^( *BASE_SHA=).*/\1$(sum_of ubuntu-base)/" "${REL}/image/guest/pins.sh"
cat > "${REL_BIN}/curl" <<EOF
#!/bin/sh
# The two files, and the hosts of the build: one that the marker 'no-way' names is not there.
for url in "\$@"; do :; done
host=\${url#https://}
host=\${host%%/*}
if [ "\$(cat ${STARTER_FAIL}/no-way 2>/dev/null)" = "\$host" ]; then exit 6; fi
while [ "\$#" -gt 1 ]; do [ "\$1" != -o ] || out=\$2; shift; done
case "\$url" in
    *.squashfs) what=squashfs ;;
    *ubuntu-base*.tar.gz) what=ubuntu-base ;;
    https://*/)
        # The hosts are asked after the memory was judged: it falls in between.
        [ ! -e ${STARTER_FAIL}/less-memory ] || echo 102400 > ${TMP_DIR}/memkib
        exit 0 ;;
    *) echo "an address nobody expected: \$url" >> ${REL_LOG}; exit 22 ;;
esac
echo "fetch \$what uid=\$(id -u)" >> ${REL_LOG}
[ ! -e ${STARTER_FAIL}/wrong-file ] || what=another
echo \$what > "\$out"
EOF
cat > "${REL}/image/fetch-kernel.sh" <<EOF
#!/bin/sh
r=firecracker-${FC_VERSION}/release/release-${FC_VERSION}-${FC_ARCH}
if [ "\$1" = --sums ]; then
    echo "$(sum_of kernel) kernel/${KERNEL_NAME}"
    echo "$(sum_of jailer) \$r/jailer-${FC_VERSION}-${FC_ARCH}"
    echo "$(sum_of firecracker) \$r/firecracker-${FC_VERSION}-${FC_ARCH}"
    exit 0
fi
printf 'fetch uid=%s cache=%s\n' "\$(id -u)" "\$HOSTSIDE_CACHE_DIR" >> ${REL_LOG}
[ ! -e ${STARTER_FAIL}/fetch ] || exit 1
d=\$HOSTSIDE_CACHE_DIR/\$r
mkdir -p "\$d" "\$HOSTSIDE_CACHE_DIR/kernel"
echo kernel > "\$HOSTSIDE_CACHE_DIR/kernel/${KERNEL_NAME}"
for p in jailer firecracker; do
    echo \$p > "\$d/\$p-${FC_VERSION}-${FC_ARCH}"
    chmod 0755 "\$d/\$p-${FC_VERSION}-${FC_ARCH}"
done
[ ! -e ${STARTER_FAIL}/tamper ] || echo another > "\$d/jailer-${FC_VERSION}-${FC_ARCH}"
EOF
cat > "${REL}/target/release/image-build" <<EOF
#!/bin/bash
printf '%s\n' "\$*" > ${TMP_DIR}/image-build.args
allow=""
while [ "\$#" -gt 0 ]; do
    case "\$1" in --allow) allow+=" \$2" ;; --*) declare "a_\${1//-/_}=\$2" ;; esac
    shift 2
done
. <(tar -xOf "\$a___kit" ./vars)
printf 'build uid=%s ids=%s:%s cpus=%s mem=%s%s\n' "\$(id -u)" "\$a___uid" "\$a___proxy_uid" "\$a___cpus" "\$a___mem" "\${WITHOUT:+ without \$WITHOUT}" >> ${REL_LOG}
printf '%s\n' "\$allow" > ${TMP_DIR}/image-build.allow
tar -tf "\$a___kit" | sort > ${TMP_DIR}/image-build.kit
stat -c '%n %a %u' ${BUILD_DIR} ${BUILD_DIR}/* > ${TMP_DIR}/image-build.files
echo 'noise from the build'
if [ -e ${STARTER_FAIL}/hang ]; then
    trap 'echo "build ended" >> ${REL_LOG}; exit 1' TERM
    echo at work >> ${REL_LOG}
    while :; do sleep 0.1; done
fi
[ ! -e ${STARTER_FAIL}/full ] || echo 1000 > ${TMP_DIR}/freebytes
[ ! -e ${STARTER_FAIL}/build ] || exit 1
[ ! -e ${STARTER_FAIL}/shrink ] || echo $((7 * GIB)) > ${TMP_DIR}/freebytes
echo image > "\$a___out"
truncate -s 4096 "\$a___out"
[ -z "\$WITHOUT" ] || printf "without-\$WITHOUT" | dd of="\$a___out" bs=1 seek=1144 conv=notrunc 2>/dev/null
chmod 0444 "\$a___out"
EOF
chmod 0755 "${REL_BIN}/curl" "${REL}/image/fetch-kernel.sh" "${REL}/target/release/image-build"
chmod -R a+rX "$REL" "$REL_BIN"
rel_reset() {
    rm -rf "${RELCACHE:?}" "${REL:?}/image/out" "${TMP_DIR:?}/relroot"
    mkdir -p "$RELCACHE"
    chown starterdev "$RELCACHE"
    : > "$REL_LOG"
}
rel_stage() {
    env SUDO_USER=starterdev PATH="${REL_BIN}:${STARTER_BIN}:${REL_PATH:-$PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
        "${REL}/scripts/install.sh" --root "${TMP_DIR}/relroot" --cache "$RELCACHE" "$@" 2>&1
}
# rel_refused LABEL PATTERN: refused or failed, saying PATTERN, with nothing installed and nothing left.
rel_refused() {
    local label="$1" pattern="$2" out
    if out=$(rel_stage); then fail "${label}: the install succeeded"; fi
    grep -Fq -- "$pattern" <<< "$out" || fail "${label}: did not say '${pattern}': ${out}"
    assert_absent "${TMP_DIR}/relroot/opt"
    assert_absent "${TMP_DIR}/relroot/etc"
    assert_absent "$BUILD_DIR"
    assert_absent "${REL}/image/out/${IMAGE_NAME}"
    assert_absent "${REL}/image/out/${IMAGE_NAME}.part"
}
# rel_refused_early LABEL PATTERN: and before anything was fetched.
rel_refused_early() {
    rel_refused "$@"
    [ ! -s "$REL_LOG" ] || fail "$1: fetched or built before refusing: $(cat "$REL_LOG")"
}
rel_reset
if [ ! -c /dev/kvm ]; then
    rel_refused_early "no /dev/kvm" 'no /dev/kvm: the guest image is built in a VM'
    # A node is all that is looked for here: no guest is started.
    mknod /dev/kvm c 10 232
fi
rel_reset
out=$(rel_stage --dry-run) || fail "a release's --dry-run failed: ${out}"
grep -Fq 'fetch-kernel.sh' <<< "$out" || fail "the dry run does not say it would fetch: ${out}"
grep -Fq 'build-in-vm.sh build' <<< "$out" || fail "the dry run does not say it would build"
[ ! -s "$REL_LOG" ] || fail "a dry run fetched or built"
assert_absent "${TMP_DIR}/relroot"
# What a build needs is asked before anything is fetched.
printf '%s\n' $((1279 * 1024)) > "${TMP_DIR}/memkib"
rel_refused_early "too little memory" 'needs 1280 MiB of free memory, and 1216 MiB are free'
printf '%s\n' $((7987 * 1024)) > "${TMP_DIR}/memkib"
printf '%s\n' $((4607 * 1024 * 1024)) > "${TMP_DIR}/freebytes"
rel_refused_early "too little disk" 'too little free disk to build the guest image: 4608 MiB are needed on the filesystem of /var/lib and 4607 MiB are free'
printf '%s\n' $((30 * GIB)) > "${TMP_DIR}/freebytes"
NO_FLOCK="${TMP_DIR}/no-flock"
mkdir "$NO_FLOCK"
ln -s /usr/sbin/* /usr/bin/* "$NO_FLOCK/" 2>/dev/null || true
rm "${NO_FLOCK}/flock"
REL_PATH="$NO_FLOCK" rel_refused_early "no flock" 'missing required command: flock'
rm -r "${NO_FLOCK:?}"
# The two uids: the first place's, or the second's where one is somebody's. Neither: refused, by name.
groupadd -g 919999 builderstaken
printf 'someone:1900000000:65536\n' >> /etc/subuid
rel_refused_early "no free ids" 'gid 919999, which a sandbox would run as, is the group builderstaken'
rel_refused_early "no free ids" '/etc/subuid gives ids that sandboxes would run as (someone:1900000000:65536)'
rel_refused_early "no free ids" 'has no uid to run as'
sed -i '/^someone:1900000000:/d' /etc/subuid
mv "${REL}/image/hostside-pty" "${TMP_DIR}/pty.aside"
rel_refused "an incomplete download" 'the download is incomplete'
[ ! -s "$REL_LOG" ] || fail "an incomplete download: fetched or built"
mv "${TMP_DIR}/pty.aside" "${REL}/image/hostside-pty"
mv "${REL}/target/release/image-build" "${TMP_DIR}/image-build.aside"
rel_refused_early "a download without image-build" 'the download is incomplete'
mv "${TMP_DIR}/image-build.aside" "${REL}/target/release/image-build"
for marker in fetch build; do
    rel_reset
    : > "${STARTER_FAIL:?}/${marker}"
    rel_refused "a failed ${marker}" 'nothing of hostside was installed or changed'
    assert_absent "${TMP_DIR}/relroot"
    rm -f "${STARTER_FAIL:?}/${marker}"
done
# rel_fails MARKER VALUE LABEL PATTERN: with the marker holding VALUE.
rel_fails() {
    rel_reset
    printf '%s\n' "$2" > "${STARTER_FAIL:?}/$1"
    rel_refused "$3" "$4"
    rm -f "${STARTER_FAIL:?}/$1"
}
rel_fails no-way cdimage.ubuntu.com "no way to a publisher" "could not be fetched from cdimage.ubuntu.com (curl's exit 6)"
rel_fails no-way nodejs.org "no way to a host of the build" 'no way to https://nodejs.org from this host (curl exit 6)'
if grep -q '^build' "$REL_LOG"; then fail "no way to a host of the build: a VM was started"; fi
rel_fails wrong-file 1 "another file than the pinned one" 'is not the file expected (SHA-256)'
rel_fails tamper 1 "a jailer that changed in the cache" "jailer-${FC_VERSION}-${FC_ARCH} is not the file expected (SHA-256)"
rel_reset
: > "${STARTER_FAIL:?}/full"
: > "${STARTER_FAIL:?}/build"
rel_refused "a disk that fills" "the filesystem of ${BUILD_DIR} is full"
rm -f "${STARTER_FAIL:?}/full" "${STARTER_FAIL:?}/build"
printf '%s\n' $((30 * GIB)) > "${TMP_DIR}/freebytes"
# Another build at work is not disturbed.
rel_reset
mkdir "$BUILD_DIR"
exec 8< "$BUILD_DIR"
flock 8
: > "${BUILD_DIR}/theirs"
if out=$(rel_stage 8<&-); then fail "two builds at once"; fi
grep -Fq "another build is at work in ${BUILD_DIR}" <<< "$out" || fail "another build at work: ${out}"
[ -e "${BUILD_DIR}/theirs" ] || fail "another build's files were removed"
exec 8<&-
# A signal to the script alone, while the VM runs: the build is ended and nothing stays. (What a killed run left, the
# directory above, is no hindrance.)
for signal in TERM HUP; do
    rel_reset
    : > "${STARTER_FAIL:?}/hang"
    env SUDO_USER=starterdev PATH="${REL_BIN}:${STARTER_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
        "${REL}/scripts/install.sh" --root "${TMP_DIR}/relroot" --cache "$RELCACHE" > "${TMP_DIR}/cut.out" 2>&1 &
    cut=$!
    for _ in $(seq 300); do
        if grep -q '^at work' "$REL_LOG"; then break; fi
        sleep 0.1
    done
    kill "-${signal}" "$cut"
    rc=0
    wait "$cut" || rc=$?
    [ "$rc" -gt 128 ] || fail "SIG${signal} during the build: exit ${rc}: $(cat "${TMP_DIR}/cut.out")"
    grep -Fxq 'build ended' "$REL_LOG" || fail "SIG${signal} did not end the build: $(cat "$REL_LOG")"
    assert_absent "$BUILD_DIR"
    assert_absent "${TMP_DIR}/relroot"
    assert_absent "${REL}/image/out"
    rm -f "${STARTER_FAIL:?}/hang"
done
# builderstaken holds an id of the first place, so the second is used; then the first, but not while a process has an id
# of it, or the installed runner may give it to a sandbox.
rel_ids() {  # LABEL WANT
    rel_reset
    out=$(rel_stage) || fail "$1: ${out}"
    grep -Fq " ids=$2 " "$REL_LOG" || fail "$1: expected the ids $2: $(cat "$REL_LOG")"
}
rel_ids "a group with one of the ids" 1900009999:1910009999
groupdel builderstaken
setpriv --reuid 909999 --regid 65534 --clear-groups sleep 300 &
holder=$!
for _ in $(seq 50); do
    if grep -Eq '^Uid:[[:space:]]909999[[:space:]]' "/proc/${holder}/status"; then break; fi
    sleep 0.1
done
rel_ids "a process with one of the ids" 1900009999:1910009999
kill "$holder"
wait "$holder" 2>/dev/null || true
install -d -m 0755 /etc/hostside
printf 'vm_uid_base = 700_000\nproxy_uid_base = 919_990 # near\nslots = 10\n' > /etc/hostside/runner.toml
rel_ids "an installed runner's range" 1900009999:1910009999
sed -i 's/^slots = 10/slots = 9/' /etc/hostside/runner.toml
rel_ids "an installed runner's range beside it" 909999:919999
rm /etc/hostside/runner.toml
rmdir /etc/hostside
rel_reset
out=$(rel_stage) || fail "an install from a release failed: ${out}"
grep -Fq 'Installing hostside 9.9.9 (abc1234).' <<< "$out" || fail "no version line: ${out}"
grep -q '^Building the guest image in a temporary VM' <<< "$out" || fail "no line for the build: ${out}"
if grep -Fq 'noise from the build' <<< "$out"; then fail "the build's output was not kept to the log: ${out}"; fi
logged=$(sed -n 's/^Full output: \([^ ]*\) .*/\1/p' <<< "$out")
grep -Fxq 'noise from the build' "$logged" || fail "the build's output is not in the log ${logged}"
diff -u - "$REL_LOG" >&2 <<EOF || fail "the fetch is the user's, into --cache, and the build root's"
fetch uid=$(id -u starterdev) cache=${RELCACHE}
fetch squashfs uid=$(id -u starterdev)
fetch ubuntu-base uid=$(id -u starterdev)
build uid=0 ids=909999:919999 cpus=4 mem=4096
EOF
assert_absent "$BUILD_DIR"
# What the VM was given: every file the Dockerfile copies in, root's own copies, and the hosts it names.
for f in Dockerfile init.sh recipe.py guest_net vars $(sed -n 's/^COPY --chmod=0755 \([^ ]*\) .*/\1/p' "${SRC_REPO}/image/Dockerfile"); do
    grep -Fxq "./$f" "${TMP_DIR}/image-build.kit" || fail "the guest was not given ${f}: $(cat "${TMP_DIR}/image-build.kit")"
done
if grep -v ' 0$' "${TMP_DIR}/image-build.files"; then fail "a file the VM starts from is not root's"; fi
if grep -Fq "$RELCACHE" "${TMP_DIR}/image-build.args"; then fail "the VM was started from the user's cache"; fi
grep -Fq ' nodejs.org registry.npmjs.org static.rust-lang.org' "${TMP_DIR}/image-build.allow" || fail "the hosts: $(cat "${TMP_DIR}/image-build.allow")"
assert_entry f "${TMP_DIR}/relroot/var/lib/hostside-runner/images/${IMAGE_NAME}" "0:0" "444"
[ "$(stat -c %u "${REL}/image/out/${IMAGE_NAME}")" = "$(id -u starterdev)" ] || fail "the built image is not the user's"
: > "$REL_LOG"
out=$(rel_stage) || fail "a second run from a release failed: ${out}"
diff -u - "$REL_LOG" >&2 <<EOF || fail "a second run checks the cache and builds nothing"
fetch uid=$(id -u starterdev) cache=${RELCACHE}
EOF
# The VM is given the memory that was judged, whatever has become of it since.
rm -rf "${REL:?}/image/out"
: > "$REL_LOG"
: > "${STARTER_FAIL:?}/less-memory"
out=$(rel_stage) || fail "a build while memory falls failed: ${out}"
[ "$(cat "${TMP_DIR}/memkib")" = 102400 ] || fail "the memory did not fall"
grep -Fq ' mem=4096' "$REL_LOG" || fail "the VM was not given the memory that was judged: $(cat "$REL_LOG")"
rm -f "${STARTER_FAIL:?}/less-memory"
# A small machine: what it has free, less 256 MiB. With the image there, no memory is asked for.
rm -rf "${REL:?}/image/out"
printf '%s\n' $((1300 * 1024)) > "${TMP_DIR}/memkib"
: > "$REL_LOG"
out=$(rel_stage) || fail "a build on a small machine failed: ${out}"
grep -Fq ' mem=1024' "$REL_LOG" || fail "a small machine's memory: $(cat "$REL_LOG")"
printf '%s\n' $((500 * 1024)) > "${TMP_DIR}/memkib"
out=$(rel_stage) || fail "memory was asked for with nothing to build: ${out}"
printf '%s\n' $((7987 * 1024)) > "${TMP_DIR}/memkib"
# The guest image without Rust: asked for, kept by an upgrade that does not say, and undone.
rel_built() {  # LABEL EXPECTED-LOG
    local built
    built=$(sed '/^fetch /d; s/ ids=.* mem=[0-9]*//' "$REL_LOG")  # the cache is checked at every run
    [ "$built" = "$2" ] || fail "$1: the builds were '${built}', expected '$2'"
    : > "$REL_LOG"
}
rel_img="${TMP_DIR}/relroot/var/lib/hostside-runner/images/${IMAGE_NAME}"
: > "$REL_LOG"
out=$(rel_stage --dry-run --without rust) || fail "--dry-run --without rust failed: ${out}"
grep -Fq 'WITHOUT=rust bash' <<< "$out" || fail "the dry run does not name the build: ${out}"
rel_built "a dry run" ""
out=$(rel_stage --without rust) || fail "--without rust over an image with Rust failed: ${out}"
rel_built "--without rust" "build uid=0 without rust"
grep -Fq 'kept sandboxes lose it at their next start' <<< "$out" || fail "the change is not said: ${out}"
cmp -s "$rel_img" "${REL}/image/out/${IMAGE_NAME}" || fail "the image without Rust was not installed"
if grep -Fq rust-lang "${TMP_DIR}/image-build.allow"; then fail "a build without Rust may reach Rust's host"; fi
grep -aq without-rust "$rel_img" || fail "the installed image does not say it is without Rust"
out=$(rel_stage --without rust) || fail "--without rust again failed: ${out}"
rel_built "--without rust again" ""
if grep -Fq 'note: the new guest image' <<< "$out"; then fail "a change was said where there was none: ${out}"; fi
rm -rf "${REL:?}/image/out"
out=$(rel_stage) || fail "an upgrade from a new download failed: ${out}"
rel_built "an upgrade that does not say" "build uid=0 without rust"
grep -Fq 'without Rust, as the installed one is (--with rust puts it back)' <<< "$out" || fail "the kept choice is not said: ${out}"
out=$(rel_stage --with rust) || fail "--with rust failed: ${out}"
rel_built "--with rust" "build uid=0"
grep -Fq 'the new guest image has Rust' <<< "$out" || fail "Rust's return is not said: ${out}"
rm -rf "${REL:?}/image/out"
out=$(rel_stage) || fail "an upgrade of an image with Rust failed: ${out}"
rel_built "an upgrade of an image with Rust" "build uid=0"
# A checkout builds nothing: an image that is not the one asked for is refused.
if out=$("${FAKE_REPO}/scripts/install.sh" --root "${TMP_DIR}/norust" --cache "$FAKE_CACHE" --without rust 2>&1); then
    fail "a checkout installed an image with Rust under --without rust"
fi
grep -Fq 'build with: image/build.sh --without rust' <<< "$out" || fail "a checkout's refusal: ${out}"
assert_absent "${TMP_DIR}/norust"
for args in "--without" "--without node" "--with rust --without rust" "--check --without rust" "--uninstall --with rust"; do
    rc=0
    # shellcheck disable=SC2086
    "${REL}/scripts/install.sh" $args >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail "install.sh ${args}: exit ${rc}, expected 2"
done
rel_reset
out=$(rel_stage --verbose) || fail "an install from a release with --verbose failed: ${out}"
grep -Fxq 'noise from the build' <<< "$out" || fail "--verbose does not show the build: ${out}"
if grep -q '^Full output: ' <<< "$out"; then fail "--verbose made a log"; fi
# Catches: a host that never moved from the old names getting a second install beside its own, or a
# file with an old name found only after the fetch and the build.
rel_reset
make_legacy_stage "${TMP_DIR}/relroot"
if out=$(rel_stage); then fail "a release installed over a host that never moved"; fi
grep -Fq 'install.sh --migrate' <<< "$out" || fail "a release on an unmoved host: ${out}"
assert_absent "${TMP_DIR}/relroot/opt/hostside"
printf '[Service]\nExecStart=/opt/sandbox-broker/sandbox-broker\n' > /etc/systemd/system/sandbox-broker.service
if out=$(env SUDO_USER=starterdev PATH="${REL_BIN}:${STARTER_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${REL}/scripts/install.sh" --starter --cache "$RELCACHE" --skip-host-preflight 2>&1); then
    fail "--starter installed over a host that never moved"
fi
rm /etc/systemd/system/sandbox-broker.service
grep -Fq 'install.sh --migrate' <<< "$out" || fail "--starter on an unmoved host: ${out}"
assert_absent /opt/hostside
rel_reset
rel_stage > /dev/null || fail "an install from a release, to add an old name to, failed"
printf 'd /run/sandbox-broker/x 0755 root root -\n' >> "${TMP_DIR}/relroot/etc/tmpfiles.d/hostside-clients.conf"
rm -rf "${REL:?}/image/out"
: > "$REL_LOG"
if out=$(rel_stage); then fail "a release's upgrade went on over a file with an old name"; fi
grep -Eq 'hostside-clients.conf:[0-9]+: /run/sandbox-broker' <<< "$out" || fail "a release's upgrade did not name the file: ${out}"
[ ! -s "$REL_LOG" ] || fail "a release's upgrade fetched or built before it refused"
# --starter: what the build took is measured before anything is installed.
rel_reset
: > "${STARTER_FAIL:?}/shrink"
if out=$(env SUDO_USER=starterdev PATH="${REL_BIN}:${STARTER_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${REL}/scripts/install.sh" --starter --cache "$RELCACHE" --skip-host-preflight 2>&1); then
    fail "--starter went on with too little disk left after the build"
fi
grep -Fq 'with the image built, --starter no longer fits' <<< "$out" || fail "after the build: ${out}"
assert_absent /etc/hostside
assert_absent /opt/hostside
rm -f "${STARTER_FAIL:?}/shrink"
printf '%s\n' $((30 * GIB)) > "${TMP_DIR}/freebytes"
# An image kept from an earlier install, without Rust: that the new one differs is said, quiet or not.
install -d -m 0700 /var/lib/hostside-runner
install -d -m 0755 /var/lib/hostside-runner/images
truncate -s 4096 "/var/lib/hostside-runner/images/${IMAGE_NAME}"
printf without-rust | dd of="/var/lib/hostside-runner/images/${IMAGE_NAME}" bs=1 seek=1144 conv=notrunc 2>/dev/null
out=$(env SUDO_USER=starterdev PATH="${REL_BIN}:${STARTER_BIN}:${PATH}" SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    "${REL}/scripts/install.sh" --starter --cache "$RELCACHE" --skip-host-preflight 2>&1) \
    || fail "--starter from a release failed: ${out}"
grep -Fq 'Installed hostside 9.9.9 and started it for user starterdev.' <<< "$out" || fail "the summary's version: ${out}"
grep -Fq 'note: the new guest image has Rust' <<< "$out" || fail "--starter hid the image's change: ${out}"
purge_all
# A checkout's image/build.sh, with stand-ins for its tools: it leaves no half image, and passes on what it was asked.
CO="${TMP_DIR}/checkout"
musl_bin="${CO}/target/${FC_ARCH}-unknown-linux-musl/release"
mkdir -p "${CO}/image" "$musl_bin"
cp "${SRC_REPO}/image/build.sh" "${CO}/image/build.sh"
for f in hostside-agent git-remote-cap hostside-bundle hostside-gateway-relay hostside-cap-mcp hostside-pty; do echo x > "${musl_bin}/${f}"; done
for tool in strip taskset; do
    printf '#!/bin/sh\nexit 0\n' > "${REL_BIN}/${tool}"
    chmod 0755 "${REL_BIN}/${tool}"
done
cat > "${REL_BIN}/docker" <<EOF
#!/bin/sh
case "\$1" in
    build) printf 'docker %s\n' "\$*" > ${TMP_DIR}/docker-build.args ;;
    create) echo cid ;;
    run)
        case "\$*" in
            *OUT=/out/sandbox-base.ext4.part*)
                printf '%s\n' "\$*" | grep -o 'LABEL=[^ ]*' > ${TMP_DIR}/docker-label.args
                cat >/dev/null
                echo half > ${CO}/image/out/sandbox-base.ext4.part
                [ ! -e ${STARTER_FAIL}/export ] || exit 1 ;;
            *--user\ sandbox*) printf 'run stamp=%s\n' "\$HOSTSIDE_AGENT_BUILD" >> ${REL_LOG} ;;
        esac ;;
esac
exit 0
EOF
chmod 0755 "${REL_BIN}/docker"
export HOSTSIDE_AGENT_BUILD=abc1234
: > "${STARTER_FAIL:?}/export"
if out=$(PATH="${REL_BIN}:${PATH}" "${CO}/image/build.sh" 2>&1); then fail "build.sh succeeded with a failed export"; fi
assert_absent "${CO}/image/out/${IMAGE_NAME}"
rm -f "${STARTER_FAIL:?}/export"
: > "$REL_LOG"
out=$(PATH="${REL_BIN}:${PATH}" "${CO}/image/build.sh" 2>&1) || fail "build.sh failed: ${out}"
assert_entry f "${CO}/image/out/${IMAGE_NAME}" "0:0" "644"
assert_absent "${CO}/image/out/${IMAGE_NAME}.part"
diff -u - "$REL_LOG" >&2 <<'EOF' || fail "build.sh stamped another commit than it was told"
run stamp=abc1234
EOF
grep -Fq -- '--build-arg WITHOUT= ' "${TMP_DIR}/docker-build.args" || fail "a full build passed a WITHOUT"
grep -Fxq 'LABEL=' "${TMP_DIR}/docker-label.args" || fail "a full image got a label"
out=$(PATH="${REL_BIN}:${PATH}" "${CO}/image/build.sh" --without rust 2>&1) || fail "build.sh --without rust failed: ${out}"
grep -Fq -- '--build-arg WITHOUT=rust ' "${TMP_DIR}/docker-build.args" || fail "WITHOUT=rust did not reach docker build"
grep -Fxq 'LABEL=without-rust' "${TMP_DIR}/docker-label.args" || fail "the image without Rust got no label"
rc=0; PATH="${REL_BIN}:${PATH}" "${CO}/image/build.sh" --without node >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "build.sh --without node: exit ${rc}, expected 2"
userdel --remove starterdev 2>/dev/null || true

printf 'PASS: all install.sh checks passed\n'

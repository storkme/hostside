#!/usr/bin/env bash
# Runs a `cargo test` whose tests keep their temporary files in memory.
#
#   scripts/tests_in_memory.sh cargo test ...   run it; the exit code is cargo's
#   scripts/tests_in_memory.sh --clean          remove what a killed run in this CI job left
#
# Why: some tests have a wall-clock limit and wait on database writes, and on a machine whose
# disk is busy those fail with nothing wrong in them. The tests get a directory of this run's
# own under /dev/shm as TMPDIR, removed at the end. Where /dev/shm is missing or too full, or
# memory is short, they use /tmp as before. The first line printed says which.
#
# Only the tests' processes see that TMPDIR (it is set by cargo's `runner` for the target, which
# is this script again, as `--one DIR BINARY ARGS`): cargo's, rustc's and the linker's own
# temporary files stay in /tmp.
#
# The tests of the packages `hostside` (the CLI) and `hostside-image-build` keep TMPDIR=/tmp: they
# write small programs (a git, an ssh, a hook, a key helper; a jailer, a proxy) and run them, and /dev/shm may be mounted noexec, as it is
# for CI's runner. There some of them fail, and one that asserts a program is never run could
# pass for the wrong reason. A test elsewhere that comes to run what it wrote belongs here too.
#
# The directory's name is short because the tests' Unix sockets are under it, and a socket's
# path has a limit: the tests passed with a TMPDIR of 16 characters, and this one has 13.
set -uo pipefail

shm=/dev/shm
# What the directory needs: 1 GiB free in /dev/shm and 4 GiB of memory available. The whole
# workspace's tests took under 200 MB of it at their peak (2026-12-24, on a 39 GB machine).
need_shm_kib=$((1024 * 1024))
need_mem_kib=$((4 * 1024 * 1024))
# In a CI job, where the run notes its directory for `--clean`, with the directory's device and
# inode: the name is short, so another run may have it by then. RUNNER_TEMP is the job's own.
note="${RUNNER_TEMP:+$RUNNER_TEMP/tests_in_memory.dir}"

# Removes a directory this script made, and nothing else: the name is checked again here. A
# test that was killed may have left directories without their write bit.
remove() {
  [[ "$1" =~ ^/dev/shm/h[A-Za-z0-9]{3}$ && -d "$1" && ! -L "$1" && -O "$1" ]] || return 0
  chmod -R u+rwX -- "$1" 2>/dev/null
  rm -rf -- "$1"
}

case "${1:-}" in
  --one)
    dir=$2
    shift 2
    case "${CARGO_PKG_NAME:-}" in hostside | hostside-image-build) dir=/tmp ;; esac
    TMPDIR=$dir exec "$@"
    ;;
  --clean)
    if [ -n "$note" ] && [ -f "$note" ]; then
      read -r dir id < "$note"
      if [ -n "$id" ] && [ "$(stat -c %d:%i -- "$dir" 2>/dev/null)" = "$id" ]; then remove "$dir"; fi
      rm -f -- "$note"
    fi
    exit 0
    ;;
  "")
    echo "usage: $0 cargo test ... | --clean" >&2
    exit 2
    ;;
esac

export TMPDIR=/tmp
self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")

# Why the tests cannot have a directory in memory, or nothing when they can.
why_not() {
  local free mem
  [ -d "$shm" ] && [ -w "$shm" ] || { echo "$shm is not there, or not writable"; return; }
  [ "$(stat -f -c %T "$shm")" = tmpfs ] || { echo "$shm is not in memory"; return; }
  free=$(df --output=avail -k "$shm" | tail -n 1)
  [ "$free" -ge "$need_shm_kib" ] || { echo "$shm has $((free / 1024)) MiB free, under $((need_shm_kib / 1024))"; return; }
  mem=$(awk '$1 == "MemAvailable:" {print $2}' /proc/meminfo)
  [ "${mem:-0}" -ge "$need_mem_kib" ] || { echo "$((${mem:-0} / 1024)) MiB of memory is available, under $((need_mem_kib / 1024))"; return; }
  # cargo splits a runner given in the environment at spaces.
  [[ "$self" != *[[:space:]]* ]] || echo "this checkout's path has a space in it"
}

why=$(why_not)
dir=
if [ -z "$why" ]; then
  dir=$(mktemp -d "$shm/hXXX") || { dir=; why="no directory could be made in $shm"; }
fi
if [ -z "$dir" ]; then
  echo "tests_in_memory: the tests' files are on disk, in /tmp: $why"
  exec "$@"
fi
trap 'remove "$dir"; [ -z "$note" ] || rm -f -- "$note"' EXIT
# On a signal: bash waits for cargo, which got a terminal's signal too, and then cleans up. A
# run killed outright leaves its directory: CI's is taken by the job's `--clean` step.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
[ -z "$note" ] || printf '%s %s\n' "$dir" "$(stat -c %d:%i -- "$dir")" > "$note"

echo "tests_in_memory: the tests' files are in memory, in $dir; those of hostside and hostside-image-build are on disk, in /tmp"
host=$(rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${host}_RUNNER=$self --one $dir"
"$@"

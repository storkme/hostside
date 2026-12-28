#!/usr/bin/env bash
# What CI runs, run here: the scrub check, the workspace's tests, the
# guest agent's static build and the macOS compile check, exactly the `run:` steps of
# .github/workflows/test.yml.
#
#   scripts/ci_local.sh
#
# For when hosted CI cannot run (the service is down, or a run cannot be had)
# and as the record a pull request is merged on: the last line names the
# commit, says whether the tree had uncommitted changes, and gives each
# step's result. Paste that line into the pull request. A run on a tree with
# uncommitted changes says so and is not a record of any commit.
#
# Before anything runs, the workflow's own `run:` steps are compared with
# the list below, word for word, so this script cannot drift from CI
# unnoticed: a step that CI runs and this script does not (or the reverse)
# stops it. Five steps are not repeated, each matched exactly: the toolchain
# set-up (SETUP below; this script does not change your toolchain, it checks
# that the musl and macOS targets are installed and says how to add it if not), the
# clean-up after a cancelled CI run, and the three steps that only make a CI run do
# less or mark it (CI_ONLY below:
# reusing a merged pull request's passed run, skipping the Rust steps for a
# docs-only change, and the `reusable` mark). This script runs every step, every time. Only `run:` lines are
# compared: keep `env:`, `container:` and the like off the steps this script
# runs, or carry them here too.
#
# It needs an x86_64 Linux host (the guest agent is built for
# x86_64-unknown-linux-musl, as CI's runner builds it). The last line also
# gives the host's machine and the rustc version: rust-toolchain.toml pins
# it, here and in CI.
#
# Run it as an unprivileged user, like the tests (see CONTRIBUTING.md). The
# tests make Unix sockets and jail paths under the temporary directory, and
# those paths have a short limit (a few tests fail with a temporary directory
# only eight bytes longer than /tmp's), so the script sets TMPDIR=/tmp, which
# is what CI's runner has; scripts/tests_in_memory.sh then gives most of the tests a
# directory in memory, here as in CI. It honours CARGO_TARGET_DIR and CARGO_BUILD_JOBS.
# It boots no guest and needs no network once dependencies are fetched; the
# live proof (scripts/kvm_proof.sh) is separate and not part of CI.
#
# Exit 0 when every step passed; 1 when one failed; 2 when it could not start.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2

SETUP="rustup toolchain install && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin"
CI_ONLY=(
  "python3 scripts/ci_reuse.py"
  "scripts/ci_changes.sh"
  "scripts/tests_in_memory.sh --clean"
  "git rev-parse HEAD^{tree}"
)
STEPS=(
  "python3 -m unittest scripts/test_ci_gates.py"
  "scripts/scrub.sh"
  "scripts/changelog_check.sh"
  "scripts/toolchain_check.sh"
  "python3 scripts/site/build.py --check"
  "python3 -m unittest scripts/site/test_build.py"
  "scripts/test_oneline.sh"
  "cargo clippy --workspace --locked --all-targets -- -D warnings"
  "python3 scripts/unsafe_ratchet.py"
  "scripts/tests_in_memory.sh scripts/tests_side_by_side.py cargo test --workspace --locked --profile ci"
  "cargo build --release --locked -p hostside-agent --target x86_64-unknown-linux-musl"
  "cargo check -p hostside -p hostside-runner -p hostside-proxy -p hostside-gateway-front -p hostside-vm -p hostside-image-build --target aarch64-apple-darwin --locked"
  "cargo check --locked --target aarch64-unknown-linux-musl -p hostside-agent -p hostside-cap-mcp"
  "cargo check --locked --target aarch64-unknown-linux-musl -p hostside --bin hostside-pty"
)

# The workflow's steps, one command a line. A multi-line step (`run: |`) is
# not something this comparison can read, so it stops the script.
workflow_steps() {
  local f
  for f in .github/workflows/test.yml; do
    [ -r "$f" ] || { echo "ci_local: cannot read $f" >&2; return 2; }
    if grep -Eq '^[[:space:]]*-?[[:space:]]*run:[[:space:]]*[|>]' "$f"; then
      echo "ci_local: $f has a multi-line run step; this script compares single-line steps only" >&2
      return 2
    fi
    sed -nE 's/^[[:space:]]*-?[[:space:]]*run:[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\1/p' "$f"
  done
}

ci=$(workflow_steps) || exit 2
skip=(-e "$SETUP")
for s in "${CI_ONLY[@]}"; do skip+=(-e "$s"); done
ci=$(printf '%s\n' "$ci" | grep -vxF "${skip[@]}")
mine=$(printf '%s\n' "${STEPS[@]}")
if [ "$ci" != "$mine" ]; then
  echo "ci_local: the workflow's steps and this script's differ (compared word for word); update SETUP, CI_ONLY or STEPS in $0" >&2
  diff <(printf '%s\n' "$mine") <(printf '%s\n' "$ci") | sed 's/^/ci_local:   /' >&2
  exit 2
fi

if [ "$(id -u)" = 0 ]; then
  echo "ci_local: run as an unprivileged user (the gateway, the proxy and the capability front refuse root)" >&2
  exit 2
fi
for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin; do
  if ! rustup target list --installed 2>/dev/null | grep -x "$t" >/dev/null; then
    echo "ci_local: the $t target is not installed: rustup target add $t" >&2
    exit 2
  fi
done

commit=$(git rev-parse HEAD 2>/dev/null) || { echo "ci_local: not a git checkout" >&2; exit 2; }
state() {
  local st
  st=$(git rev-parse HEAD && git status --porcelain --untracked-files=normal) || return 1
  printf '%s\n' "$st"
}
before=$(state) || { echo "ci_local: git could not read the commit or the tree's state" >&2; exit 2; }
changed=$(printf '%s\n' "$before" | sed 1d | grep -c .)
if [ "$changed" = 0 ]; then tree="clean"; else tree="NOT CLEAN ($changed paths changed or untracked)"; fi
host="$(uname -m), $(rustc -V 2>/dev/null || echo 'rustc unknown')"

export TMPDIR=/tmp
log=$(mktemp /tmp/ci_local.XXXXXX.log) || exit 2
trap 'rm -f "$log"' EXIT

results=()
failed=0
for step in "${STEPS[@]}"; do
  echo "ci_local: running: $step"
  case "$step" in
    *" cargo test "*)
      # Kept and read for its counts; still printed as it runs.
      $step 2>&1 | tee "$log"
      rc=${PIPESTATUS[0]}
      passed=$(grep -a '^test result:' "$log" | awk '{p += $4} END {print p + 0}')
      nfailed=$(grep -a '^test result:' "$log" | awk '{f += $6} END {print f + 0}')
      counts=" ($passed passed, $nfailed failed)"
      ;;
    *)
      $step
      rc=$?
      counts=""
      ;;
  esac
  name=${step#scripts/tests_in_memory.sh }
  name=${name#scripts/tests_side_by_side.py }
  name=${name%% --*}
  if [ "$rc" = 0 ]; then
    results+=("$name: ok$counts")
  else
    results+=("$name: FAILED (exit $rc)$counts")
    failed=1
  fi
done

# A record is of one commit: if the commit or the tree changed while the
# steps ran, the results belong to neither.
after=$(state) || after=""
if [ "$after" != "$before" ]; then
  results+=("the commit or the tree changed during the run: NOT A RECORD")
  failed=1
fi

echo
summary="ci_local: $commit, tree $tree, on $host"
for r in "${results[@]}"; do summary="$summary; $r"; done
if [ "$failed" = 0 ]; then summary="$summary. PASS"; else summary="$summary. FAIL"; fi
echo "$summary"
exit "$failed"

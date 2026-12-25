#!/usr/bin/env bash
# Checks the dependencies in Cargo.lock against deny.toml with cargo-deny: security
# advisories, yanked crates, licences and sources. It needs the network, for the advisory
# database. It is run before a release, and weekly by .github/workflows/deps.yml; it is
# not part of a pull request's checks, as a new advisory must not block unrelated work.
#
# Exit 0 when clean; 1 when a check failed; 2 when it could not run.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

# The version the workflow installs; deny.toml is written for it.
want=0.22.3
if ! command -v cargo-deny >/dev/null 2>&1; then
  echo "deps_check: cargo-deny is not installed: cargo install --locked cargo-deny --version $want" >&2
  exit 2
fi
have=$(cargo deny --version)
have=${have#cargo-deny }
[ "$have" = "$want" ] || echo "deps_check: cargo-deny $have, not the $want the workflow runs" >&2

cargo deny --locked check --hide-inclusion-graph
status=$?
if [ "$status" -ne 0 ]; then
  echo "deps_check: FAILED" >&2
  exit 1
fi
echo "deps_check: ok"

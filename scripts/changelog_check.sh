#!/usr/bin/env bash
# The changelog check: a branch that changes an interface says so in
# CHANGELOG.md, in the same pull request.
#
#   scripts/changelog_check.sh
#
# It compares HEAD with the branch it will merge into: origin/$GITHUB_BASE_REF
# in a pull request's CI run, origin/main otherwise. For a branch stacked on
# another, run it (or ci_local.sh) with GITHUB_BASE_REF set to that branch. If the branch touches a
# file below that defines an interface (the API, the config files, the CLI's
# arguments, the install script, the deploy files or the guest agent), it must
# also change CHANGELOG.md, or one of its commits must carry the trailer
#
#   Changelog: none (why)
#
# for a change that touches those files without changing what anyone builds
# on: a refactor, a comment, a test helper. The branch is merged as one
# commit, so the trailer in any of its commits covers the whole branch. On main itself, and on a branch
# with nothing new, there is nothing to compare and it passes.
#
# CI checks out the whole history for it (fetch-depth: 0 in test.yml), so the
# base branch and the merge base are there. Run locally, it uses your
# origin/main as last fetched.
#
# It also reads the changelog's "## Releases" table, whatever the branch
# changes: its header must be `| version | date | commit |`, and each row an X.Y.Z
# version, a YYYY-MM-DD date and a commit of 7 to 40 lowercase hex digits. The
# file is CHANGELOG.md, or the one CHANGELOG_FILE names (the check's own test).
#
# Exit 0 when the branch passes or there is nothing to check; 1 when it
# changes an interface with neither a changelog row nor the trailer, or the
# releases table is malformed; 2 when it cannot find the base.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2

# The releases table: a `## Releases` section with a header, a separator, then rows of
# `| X.Y.Z | YYYY-MM-DD | <hex> |`. Every line of the section that has a `|` in it is a table line;
# prose without one is allowed.
changelog_file="${CHANGELOG_FILE:-CHANGELOG.md}"
[ -r "$changelog_file" ] || { echo "changelog_check: cannot read $changelog_file" >&2; exit 1; }
releases_problems=$(awk '
  /^## / { in_section = ($0 == "## Releases"); if (in_section) found = 1; next }
  in_section && /\|/ {
    n++
    if (n == 1 && $0 != "| version | date | commit |") print "line " NR ": the header is not `| version | date | commit |`: " $0
    else if (n == 2 && $0 !~ /^\|-+\|-+\|-+\|$/) print "line " NR ": the separator is not `|---|---|---|`: " $0
    else if (n > 2 && $0 !~ /^\| [0-9]+\.[0-9]+\.[0-9]+ \| [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] \| [0-9a-f]{7,40} \|$/) print "line " NR ": not `| X.Y.Z | YYYY-MM-DD | <7 to 40 hex> |`: " $0
  }
  END {
    if (!found) print "there is no `## Releases` section"
    else if (n < 1) print "the Releases section has no table header"
    else if (n < 2) print "the Releases table has no separator line"
  }
' "$changelog_file") || { echo "changelog_check: could not read $changelog_file" >&2; exit 1; }
if [ -n "$releases_problems" ]; then
  echo "changelog_check: the Releases table is malformed:" >&2
  printf '  %s\n' "$releases_problems" >&2
  exit 1
fi

# The files that define an interface. A path ending in / covers everything
# under it.
INTERFACE=(
  SPEC.md
  contract/
  crates/broker/src/api.rs
  crates/broker/src/api/
  crates/broker/src/config.rs
  crates/runner/src/config.rs
  crates/cap-gateway/src/config.rs
  crates/cli/src/args.rs
  crates/check/src/main.rs
  crates/runner/src/api.rs
  crates/agent/src/
  scripts/install.sh
  deploy/
)

base_ref="origin/${GITHUB_BASE_REF:-main}"
if ! git rev-parse --verify --quiet "$base_ref^{commit}" >/dev/null; then
  echo "changelog_check: cannot find $base_ref; fetch it first (git fetch origin)" >&2
  exit 2
fi
base=$(git merge-base "$base_ref" HEAD) || { echo "changelog_check: no merge base with $base_ref" >&2; exit 2; }

changed=$(git diff --name-only --no-renames "$base" HEAD)   # a renamed file under both names
if [ -z "$changed" ]; then
  echo "changelog_check: nothing new against $base_ref"
  exit 0
fi

hits=()
while IFS= read -r f; do
  for p in "${INTERFACE[@]}"; do
    case "$p" in
      */) [[ "$f" == "$p"* ]] && { hits+=("$f"); break; } ;;
      *) [[ "$f" == "$p" ]] && { hits+=("$f"); break; } ;;
    esac
  done
done <<< "$changed"

if [ ${#hits[@]} -eq 0 ]; then
  echo "changelog_check: no interface file changed"
  exit 0
fi
if grep -qx 'CHANGELOG.md' <<< "$changed"; then
  echo "changelog_check: interface files changed and CHANGELOG.md has its row"
  exit 0
fi
if git log --format=%B "$base..HEAD" | grep -E '^Changelog:[[:space:]]*none\b' >/dev/null; then
  echo "changelog_check: interface files changed; a commit says 'Changelog: none'"
  exit 0
fi

echo "changelog_check: these files define an interface, and CHANGELOG.md is unchanged:" >&2
printf '  %s\n' "${hits[@]}" >&2
echo "Add a row to CHANGELOG.md, or, if no one who builds on hostside would notice," >&2
echo "end a commit message with the trailer:  Changelog: none (why)" >&2
exit 1

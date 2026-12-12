#!/usr/bin/env bash
# Whether a CI run needs the Rust steps: CI only (.github/workflows/test.yml),
# not part of scripts/ci_local.sh, which runs every step.
#
#   scripts/ci_changes.sh
#
# The scrub check runs on every change. The workspace's tests and the guest
# agent's build run unless every changed file is documentation that no test
# reads: under docs/, site/, scrub/ or scripts/site/, or any Markdown file,
# except docs/quickstart.md (crates/broker/tests/examples.rs reads it) and
# anything under examples/. Add any doc a test comes to read.
#
# The change is the pull request's (the merge commit's first parent to it)
# or the push's (the event's `before` to HEAD). When that range cannot be
# read (a new branch, a force push, a `before` that is not HEAD's ancestor, a
# missing commit) the Rust steps run.
#
# On a pull request it also says whether the merge commit's tree is exactly
# the head's (`head_tested`): then this run tests the head's own tree, and
# the workflow's `reusable` step may mark it for scripts/ci_reuse.py.
#
# Writes `rust=true|false` and `head_tested=true|false` to $GITHUB_OUTPUT and
# prints one line saying which, and why. Exit 0 either way; 2 when it cannot
# start or cannot write its answer.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
out=${GITHUB_OUTPUT:-/dev/stdout}

# 0 when a test may read the path (the Rust steps run), 1 when it is docs.
needs_rust() {
  case "$1" in
    docs/quickstart.md | examples/*) return 0 ;;
    docs/* | site/* | scrub/* | scripts/site/* | *.md) return 1 ;;
    *) return 0 ;;
  esac
}

head_tested=false
answer() { # rust=true|false, why
  printf 'rust=%s\nhead_tested=%s\n' "$1" "$head_tested" >> "$out" || exit 2
  echo "ci_changes: Rust steps $([ "$1" = true ] && echo run || echo skipped): $2 (head_tested=$head_tested)"
  exit 0
}

event=${GITHUB_EVENT_NAME:-}
case "$event" in
  pull_request)
    # The checkout is the pull request's merge commit: the base, then the head.
    git rev-parse --verify --quiet 'HEAD^2' > /dev/null || answer true "HEAD is not the pull request's merge commit"
    if [ "$(git rev-parse 'HEAD^{tree}')" = "$(git rev-parse 'HEAD^2^{tree}')" ]; then head_tested=true; fi
    base="HEAD^1"
    ;;
  push)
    read -r base forced < <(python3 -c 'import json, os; e = json.load(open(os.environ["GITHUB_EVENT_PATH"])); print(e.get("before") or "-", {True: "yes", False: "no"}.get(e.get("forced"), "unknown"))' 2>/dev/null) || base=""
    [ "${forced:-}" = no ] || answer true "a force push, or an event that does not say"
    case "$base" in - | '' | *[!0]*) ;; *) base="" ;; esac # all zeros: a new branch
    [ "$base" != - ] || base=""
    ;;
  *)
    answer true "event '${event:-none}' is not a pull request or a push"
    ;;
esac
[ -n "$base" ] || answer true "no earlier commit to compare with"
git rev-parse --verify --quiet "$base^{commit}" > /dev/null || answer true "$base is not in this checkout"
git merge-base --is-ancestor "$base" HEAD || answer true "$base is not an ancestor of HEAD"

files=$(git diff --name-only --no-renames "$base" HEAD) || answer true "git could not compare $base with HEAD"
n=$(printf '%s\n' "$files" | grep -c .)
[ "$n" -gt 0 ] || answer true "no file changed against $base"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  needs_rust "$f" && answer true "$f changed (one of $n files against $base)"
done <<< "$files"
answer false "all $n changed files against $base are docs no test reads"

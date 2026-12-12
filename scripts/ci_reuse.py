#!/usr/bin/env python3
"""Whether a push to main can reuse its pull request's passed run.

CI only (.github/workflows/test.yml, push runs), not part of
scripts/ci_local.sh. A pull request is merged as one squashed commit. When
that commit's tree is exactly the tree of the pull request's last head, and
a run on that head passed every step on exactly that tree, the push run need
not repeat them.

A pull request's run tests a merge of its base and its head, which is the
head's own tree only when the head already holds its base; and a docs-only
change skips the Rust steps against whatever base it had. So a passed `test`
on the head is not enough. The run itself marks the case that is: its last
step, `reusable`, runs only when the Rust steps ran and the merge's tree was
exactly the head's (scripts/ci_changes.sh, `head_tested`), and a step runs
only when every step before it passed.

It reuses the run only when all of these hold:
  - exactly one pull request, merged into main, has this commit as its merge
    commit (GitHub's own record, not the commit message);
  - this checkout is that commit, and its tree equals the head commit's tree;
  - on that head, the latest `test` check run from GitHub Actions completed
    with `success`, and its job, of the `test` workflow, has the step
    `reusable` concluded `success`;
  - no list it read was cut short by paging.

Then it prints one line and writes `reuse=true` to $GITHUB_OUTPUT:

  ci_reuse: reused pr=152 head=<40 hex> tree=<40 hex> run=<run id> check_run=<id>

`run` is the Actions run that passed on the head; `check_run` is its `test`
job (a job's id is its check run's). Otherwise it prints `ci_reuse: not reused: <why>`, writes `reuse=false`,
and the full run follows. Any error (the API, the network, a missing token)
counts as "not reused": this script can only make a run do less when every
check above is met. Exit 0 either way.

Reads GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_API_URL and GH_TOKEN (the job's
token, which needs contents, pull-requests, checks and actions read access).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request

APP = "github-actions"
WORKFLOW = "test"
MARK = "reusable"  # the last step of test.yml's job
PAGE = 100


def get(path: str) -> object:
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(
        api + path,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def latest(runs: list[dict], name: str) -> dict | None:
    named = [r for r in runs if r.get("name") == name and (r.get("app") or {}).get("slug") == APP]
    return max(named, key=lambda r: r["id"]) if named else None


def decide() -> tuple[str, str]:
    """('reused', line) or ('not reused', why)."""
    repo, sha = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    if git("rev-parse", "HEAD") != sha:
        return "not reused", f"the checkout is not {sha}"
    tree = git("rev-parse", "HEAD^{tree}")

    pulls = get(f"/repos/{repo}/commits/{sha}/pulls?per_page={PAGE}")
    if len(pulls) >= PAGE:
        return "not reused", f"{len(pulls)} pull requests name {sha}: more than one page"
    merged = [
        p for p in pulls
        if p.get("merged_at") and p.get("merge_commit_sha") == sha and (p.get("base") or {}).get("ref") == "main"
    ]
    if len(merged) != 1:
        return "not reused", f"{len(merged)} merged pull requests have {sha} as their merge commit"
    pr = merged[0]
    head = pr["head"]["sha"]

    head_tree = get(f"/repos/{repo}/commits/{head}")["commit"]["tree"]["sha"]
    if head_tree != tree:
        return "not reused", f"tree {tree} differs from PR #{pr['number']} head {head}'s tree {head_tree}"

    listed = get(f"/repos/{repo}/commits/{head}/check-runs?per_page={PAGE}")
    runs = listed["check_runs"]
    if listed["total_count"] > len(runs):
        return "not reused", f"PR #{pr['number']} head {head} has {listed['total_count']} check runs: more than one page"
    test = latest(runs, WORKFLOW)
    if test is None:
        return "not reused", f"PR #{pr['number']} head {head} has no test check run"
    if test.get("status") != "completed" or test.get("conclusion") != "success":
        return "not reused", f"PR #{pr['number']} head {head}'s test check run {test['id']} is {test.get('status')}/{test.get('conclusion')}"

    job = get(f"/repos/{repo}/actions/jobs/{test['id']}")
    if job.get("workflow_name") != WORKFLOW or job.get("head_sha") != head or job.get("conclusion") != "success":
        return "not reused", f"job {test['id']} is not a passed {WORKFLOW} job on {head}"
    if not any(st.get("name") == MARK and st.get("conclusion") == "success" for st in job.get("steps") or []):
        return "not reused", f"PR #{pr['number']} head {head}'s run did not mark its tree {MARK} (Rust steps skipped, or it tested a merge whose tree was not the head's)"
    return "reused", f"pr={pr['number']} head={head} tree={tree} run={job['run_id']} check_run={test['id']}"


def main() -> int:
    try:
        verdict, detail = decide()
    except Exception as e:  # any doubt runs everything
        verdict, detail = "not reused", f"the lookup failed ({type(e).__name__}: {e})"
    reuse = verdict == "reused"
    line = f"ci_reuse: {verdict}{' ' if reuse else ': '}{detail}"
    print(line)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"reuse={'true' if reuse else 'false'}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Walkthrough 1: a sandbox clones, commits, pushes a `bot/` branch and opens a pull request of its own.

The sandbox is a Firecracker guest with no network and no credential. Everything it does to the code host goes
through the gateway, which holds the GitHub App key and decides what a call may do: here, one repository and
branches under `bot/`.
    python3 scripts/walkthroughs/01_publish_a_branch.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import secrets
import json
from wlib import expect, failed, open_stack, refusal, say

REPO, BRANCH = "test-org/test-repo", "bot/walkthrough-" + secrets.token_hex(3)
stack = open_stack()
with stack.sandbox(task="walkthrough-publish", grant_set="work") as sb:        # git.fetch, git.push, github.pr (and reads)
    stack.only_stand_in(sb)
    say(f"grants: {sb.doc['grants']}")

    code, out, _ = sb.run(f"cd /work/sandbox && git clone -q cap::github/{REPO} && cd test-repo && git symbolic-ref --short HEAD")
    expect(code == 0, "clone cap::github/" + REPO)
    default = out.strip()

    code, out, _ = sb.run(f"""cd /work/sandbox/test-repo && git checkout -q -b {BRANCH} && echo hello > walkthrough.txt && git add walkthrough.txt &&
        git -c user.name=walkthrough -c user.email=walkthrough@example.org commit -q -m 'a commit from walkthrough 1' &&
        git push --porcelain --no-verify -- cap::github/{REPO} {BRANCH}:refs/heads/{BRANCH}""")
    expect(code == 0 and "[new branch]" in out, f"push {BRANCH}", out[-200:])

    status, _, body = sb.call("POST", f"github.pr/repos/{REPO}/pulls",
                              {"title": "A pull request from walkthrough 1", "head": BRANCH, "base": default, "draft": True})
    expect(status == 201, "open a pull request through github.pr", f"{status} {body[:200]}")
    say("  -> " + json.loads(body)["html_url"] + " (the stand-in has no such page)")

    say("\nwhat is refused, and by whom (the gateway, from the grant's scope):")
    code, _, err = sb.run(f"cd /work/sandbox/test-repo && git push --no-verify -- cap::github/{REPO} HEAD:refs/heads/{default}")
    expect(failed(code) and "refused by the capability gateway: scope" in err, f"push to {default} is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
    code, _, err = sb.run("cd /work/sandbox && git clone -q cap::github/test-org/big-repo")
    expect(failed(code) and "refused by the capability gateway: scope" in err, "a clone of a second repository, test-org/big-repo, is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))

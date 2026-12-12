#!/usr/bin/env python3
"""Walkthrough 5: narrow while working, wider to publish.

A sandbox holds a small grant set while the client works in it: it can read the code host (and, on `think`, use the
client's tools and the model), but cannot push or open a pull request. To publish, the client (the process that holds the broker's socket) widens the sandbox's
grants with PUT /v1/sandboxes/<name>/grants, the sandbox pushes, and the client narrows it again. The sandbox never
holds a credential, and what it may do is whatever the broker's grant sets say at that moment.
    python3 scripts/walkthroughs/05_narrow_then_wide.py --dir "$HOSTSIDE_HOLD_DIR"
With HOSTSIDE_CLAUDE_BIN the narrow set is `think` (reads, the client's tools and the model) and the wide one `agent`; without it
they are `read` and `work`. The walkthrough says which.
"""
import secrets
from wlib import expect, failed, open_stack, refusal, say

stack = open_stack()
sets = stack.status()["grant_sets"]
narrow, wide = ("think", "agent") if "think" in sets else ("read", "work")
say(f"narrow = {narrow}, wide = {wide}")
REPO, BRANCH = "test-org/test-repo", "bot/walkthrough5-" + secrets.token_hex(3)
PUSH = f"cd /work/sandbox/test-repo && git push --porcelain --no-verify -- cap::github/{REPO} HEAD:refs/heads/{BRANCH}"

with stack.sandbox(task="walkthrough-narrow", grant_set=narrow) as sb:
    stack.only_stand_in(sb)
    expect("git.push" not in sb.doc["grants"], f"on {narrow} the sandbox holds no git.push", str(sb.doc["grants"]))
    code, _, err = sb.run(f"cd /work/sandbox && git clone -q cap::github/{REPO} && cd test-repo && echo work > notes.txt && git add notes.txt && "
                          "git -c user.name=walkthrough -c user.email=walkthrough@example.org commit -q -m 'work done on the narrow set'")
    expect(code == 0, "it can still clone and commit locally", err[-200:])

    code, _, err = sb.run(PUSH)
    expect(failed(code) and "refused by the capability gateway: not_granted" in err, "a push on the narrow set is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
    status, h, _ = sb.call("POST", f"github.pr/repos/{REPO}/pulls", {"title": "x", "head": BRANCH, "base": "trunk"})
    expect(status == 403, "so is opening a pull request", f"{status}")
    say(f"  gateway: {status} Capability-Refusal: {h.get('capability-refusal')}")

    status, doc = sb.grants(wide)                                          # the client widens: PUT grants
    expect(status == 200 and "git.push" in doc["grants"], f"the client widens the sandbox to {wide}", f"{status}")
    code, out, err = sb.run(PUSH)
    expect(code == 0 and "[new branch]" in out, f"the push goes through on {wide}", err[-200:])

    status, doc = sb.grants(narrow)                                        # and narrows it again
    expect(status == 200 and "git.push" not in doc["grants"], f"the client narrows it back to {narrow}", f"{status}")
    code, _, err = sb.run(PUSH.replace(BRANCH, BRANCH + "-again"))
    expect(failed(code) and "refused by the capability gateway: not_granted" in err, "a push is refused again", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))

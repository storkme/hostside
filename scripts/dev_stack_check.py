#!/usr/bin/env python3
"""A check of the held-open local stack (HOSTSIDE_HOLD=1 scripts/kvm_proof.sh), made from the host.

It drives the broker's API on the `dev` client's socket with `curl --unix-socket`, as a consumer
would, through one persistent sandbox's life against the stand-in code host:

  create (grant_set read, persistent) -> clone -> stop -> resume (grant_set read) -> upload a file
  -> branch and commit -> PUT grants work -> push -> open a draft pull request from the guest
  -> read, comment and close the pull request (github.pr.read, .comment, .close) -> PUT grants
  read -> a read still works and a comment and a push are refused -> stop -> delete.

One line per step, `ok` or `FAIL`, with the HTTP status or the command's exit code. Exits 0 if
every step was as expected, 1 if not (and the sandbox is deleted either way), 2 if the stack
is not there or is not on the stand-in code host: a stack started with HOSTSIDE_HOLD_GH_* (GitHub itself)
is refused before anything is sent, as is one whose gateway does not say which code host it has.
Python stdlib and curl only.

Usage:
  python3 -I scripts/dev_stack_check.py --sock "$HOSTSIDE_HOLD_DIR/dev/api.sock"
"""
import argparse
import io
import json
import os
import subprocess
import sys
import tarfile

REPO = "test-org/test-repo"
# One branch per run: the stand-in keeps its repositories for as long as the stack is up, so a
# second run would find the first one's branch there and its push a non-fast-forward.
BRANCH = "bot/dev-check-" + os.urandom(3).hex()


class Check:
    def __init__(self, sock):
        self.sock = sock
        self.failed = 0
        self.refused = False
        self.name = None

    def curl(self, method, path, body=None, raw=None, timeout=300):
        """(HTTP status, body bytes). `body` is JSON; `raw` is bytes sent as a tar.gz."""
        cmd = ["curl", "-sS", "--max-time", str(timeout), "--unix-socket", self.sock,
               "-X", method, "-w", "\n%{http_code}", "http://localhost" + path]
        data = None
        if body is not None:
            cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
            data = json.dumps(body).encode()
        elif raw is not None:
            cmd += ["-H", "Content-Type: application/gzip", "--data-binary", "@-"]
            data = raw
        # Its own session: a Ctrl-C at the terminal reaches this script and not the curl, which has --max-time.
        r = subprocess.run(cmd, input=data, capture_output=True, start_new_session=True)
        if r.returncode != 0:
            return None, r.stderr
        out, _, code = r.stdout.rpartition(b"\n")
        return int(code), out

    def say(self, ok, step, detail):
        print(f"{'ok  ' if ok else 'FAIL'} {step}: {detail}", flush=True)
        if not ok:
            self.failed += 1
        return ok

    def api(self, step, method, path, want, body=None, raw=None):
        st, out = self.curl(method, path, body=body, raw=raw)
        ok = st == want
        shown = "" if ok else f" (wanted {want}) body={out[:300]!r}"
        self.say(ok, step, f"HTTP {st}{shown}")
        try:
            return ok, json.loads(out) if out else None
        except ValueError:
            return ok, out

    def run(self, script, timeout_ms=120000):
        """A command in the guest: (exit code or None, stdout, stderr, HTTP status)."""
        st, out = self.curl("POST", f"/v1/sandboxes/{self.name}/commands",
                            {"command": "bash", "args": ["-c", script], "timeout_ms": timeout_ms},
                            timeout=timeout_ms / 1000 + 30)
        if st != 200:
            return None, "", out.decode("utf-8", "replace")[:300], st
        lines = [json.loads(l) for l in out.decode().splitlines() if l.strip()]
        so = "".join(l.get("data", "") for l in lines if l.get("stream") == "stdout")
        se = "".join(l.get("data", "") for l in lines if l.get("stream") == "stderr")
        last = lines[-1] if lines else {}
        return last.get("exit_code"), so, se, st

    def cmd(self, step, script, want_exit=0, timeout_ms=120000):
        code, so, se, st = self.run(script, timeout_ms)
        ok = st == 200 and code == want_exit
        tail = "" if ok else f" stdout={so[-300:]!r} stderr={se[-300:]!r}"
        self.say(ok, step, f"HTTP {st}, exit {code}{tail}")
        return ok, so, se

    STAND_IN = "Code host: the stack's stand-in."
    REAL_CODE_HOST = "Code host: GitHub (HOSTSIDE_HOLD_GH_*)."

    def which(self, cap, stand_in, real):
        """Which service the gateway says a capability is on, asked of the gateway itself (the menu's description
        of the capability ends with one of two sentences, the stack writes them; GET /_grants from the guest):
        "stand-in", "real", or None when the gateway did not say (the call failed, the capability is not
        granted, the description is not text or ends with neither sentence). None is not a yes and is not a
        skip: the caller records a failed step and does not make the call it guards."""
        try:
            code, so, se, st = self.run('curl -sS --max-time 20 --unix-socket "$HOSTSIDE_CAP_SOCK" http://localhost/_grants')
            if st != 200 or code != 0:
                return None
            d = json.loads(so)["capabilities"][cap]["description"]
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            return None
        if not isinstance(d, str):
            return None
        if d.endswith(stand_in):
            return "stand-in"
        if d.endswith(real):
            return "real"
        return None

    def main(self):
        ok, doc = self.api("status: the client's grant sets", "GET", "/v1/status", 200)
        if not ok or not isinstance(doc, dict):
            return
        sets = doc.get("grant_sets", {})
        # read and work are exactly what the docs say, plus tools.mcp in both when the stack was started
        # with HOSTSIDE_HOLD_TOOLS_IN_SETS=1 (the mode is read from the sets themselves: both or neither).
        base_read = ["git.fetch", "github.pr.comments", "github.pr.read", "github.pr.review-comments", "github.pr.reviews"]
        base_work = sorted(base_read + ["git.push", "github.pr", "github.pr.close", "github.pr.comment", "github.pr.update"])
        mode = "tools.mcp" in sets.get("read", [])
        self.read_grants = sorted(base_read + (["tools.mcp"] if mode else []))
        # `agent` and `think` (HOSTSIDE_CLAUDE_BIN) and `tools` (tools.mcp, for scripts/dev_stack_mcp_check.py) are sets of their own.
        self.say(sorted(sets) in (["read", "tools", "work"], ["agent", "read", "think", "tools", "work"])
                 and sets.get("read") == self.read_grants
                 and sets.get("work") == sorted(base_work + (["tools.mcp"] if mode else []))
                 and sets.get("tools") == ["tools.mcp"]
                 and ("agent" not in sets or sets["agent"] == sorted(base_work + ["tools.mcp", "model.count_tokens", "model.messages"]))
                 and ("think" not in sets or sets["think"] == sorted(base_read + ["tools.mcp", "model.count_tokens", "model.messages"]))
                 and doc.get("default_grant_set") is None
                 and doc.get("caps", {}).get("persistent_allowed") is True,
                 "status: sets read and work (as documented" + (", plus tools.mcp: HOSTSIDE_HOLD_TOOLS_IN_SETS=1" if mode else "")
                 + "), tools, no default set, persistent allowed", json.dumps(sets))

        ok, sb = self.api("create: persistent, grant_set read", "POST", "/v1/sandboxes", 201,
                          {"task": "dev-check", "persistent": True, "grant_set": "read",
                           "profile": "deny-all", "vcpus": 1})
        if not ok:
            return
        self.name = sb["name"]
        try:
            self.life()
        finally:
            st, out = self.curl("DELETE", f"/v1/sandboxes/{self.name}")
            self.say(st == 204, "delete", f"HTTP {st}" + ("" if st == 204 else f" body={out[:300]!r}"))

    def route(self, step, method, path, body, want, check):
        """A call of the gateway's from the guest, with the route's own status and body."""
        script = ""
        if body is not None:
            script += "cat > /tmp/call.json <<'JSON'\n" + json.dumps(body) + "\nJSON\n"
        script += ("curl -sS -w '\n%{http_code}' --unix-socket \"$HOSTSIDE_CAP_SOCK\" -X " + method
                   + (" -H 'Content-Type: application/json' --data @/tmp/call.json" if body is not None else "")
                   + " http://localhost/call/" + path)
        code, so, se, st = self.run(script)
        got = so.rstrip("\n").rpartition("\n")
        ok = st == 200 and code == 0 and got[2] == want
        if ok and check is not None:
            try:
                ok = bool(check(json.loads(got[0])))
            except ValueError:
                ok = False
        self.say(ok, step, f"the route's status {got[2]!r} (wanted {want})" + ("" if ok else f" body={got[0][:300]!r} stderr={se[-200:]!r}"))

    def life(self):
        n = self.name
        self.say(True, "sandbox", n)
        kind = self.which("git.fetch", self.STAND_IN, self.REAL_CODE_HOST)
        if kind != "stand-in":
            self.refused = True
            self.say(False, "refused: the code host is not the stack's stand-in" if kind == "real" else "refused: the gateway did not say which code host this is",
                     ("git.fetch's description says GitHub itself (HOSTSIDE_HOLD_GH_*)" if kind == "real"
                      else "GET /_grants failed, or git.fetch is not granted, or its description ends with neither \"" + self.STAND_IN + "\" nor \"" + self.REAL_CODE_HOST + "\"")
                     + ": this check pushes, opens, comments on and closes pull requests, which would be real; nothing was sent")
            return
        ok, _, _ = self.cmd("clone cap::github/" + REPO, "cd /work/sandbox && git clone -q cap::github/" + REPO)
        if not ok:
            return
        ok, so, _ = self.cmd("the default branch", "cd /work/sandbox/test-repo && git symbolic-ref --short HEAD")
        base = so.strip() or "trunk"
        self.api("stop", "POST", f"/v1/sandboxes/{n}/stop", 200)
        ok, sb = self.api("resume: {grant_set: read}", "POST", f"/v1/sandboxes/{n}/resume", 200,
                          {"grant_set": "read"})
        if not ok:
            return
        self.say(sb.get("grants") == self.read_grants,
                 "resume: the sandbox's grants are the read set", json.dumps(sb.get("grants")))

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            data = b"added by scripts/dev_stack_check.py\n"
            ti = tarfile.TarInfo("dev-check.txt")
            ti.size = len(data)
            ti.mode = 0o644
            t.addfile(ti, io.BytesIO(data))
        ok, _ = self.api("upload dev-check.txt beside the checkout", "PUT",
                         f"/v1/sandboxes/{n}/files?cwd=/work/sandbox/test-repo", 204, raw=buf.getvalue())
        if not ok:
            return
        ok, _, _ = self.cmd(
            "checkout -b, add, commit",
            f"cd /work/sandbox/test-repo && git checkout -q -b {BRANCH} && git add -A && "
            "git -c user.name=dev -c user.email=dev@example.org commit -q -m 'a commit from the dev check' "
            "&& git log --oneline -1")
        if not ok:
            return
        ok, sb = self.api("PUT grants: {grant_set: work}", "PUT", f"/v1/sandboxes/{n}/grants", 200,
                          {"grant_set": "work"})
        if not ok:
            return
        ok, so, _ = self.cmd(
            "push bot/dev-check (grant_set work)",
            f"cd /work/sandbox/test-repo && git push --porcelain --no-verify -- cap::github/{REPO} "
            f"{BRANCH}:refs/heads/{BRANCH}")
        self.say(ok and any(l.startswith("*\t") and "[new branch]" in l for l in so.splitlines()),
                 "push: the porcelain says a new branch", repr(so.strip()[-200:]))

        body = {"title": "A draft from the dev check", "body": "Opened by scripts/dev_stack_check.py.",
                "head": BRANCH, "base": base, "draft": True}
        code, so, se, st = self.run(
            "cat > /tmp/pr.json <<'JSON'\n" + json.dumps(body) + "\nJSON\n"
            "curl -sS -w '\\n%{http_code}' --unix-socket \"$HOSTSIDE_CAP_SOCK\" -X POST "
            "-H 'Content-Type: application/json' --data @/tmp/pr.json "
            f"http://localhost/call/github.pr/repos/{REPO}/pulls")
        got = so.rstrip("\n").rpartition("\n")
        self.say(st == 200 and code == 0 and got[2] == "201", "guest: POST /call/github.pr/.../pulls",
                 f"HTTP {st}, exit {code}, the route's status {got[2]!r}"
                 + ("" if got[2] == "201" else f" body={got[0][:300]!r} stderr={se[-200:]!r}"))
        number = None
        try:
            pr = json.loads(got[0])
            number = pr.get("number")
            self.say(isinstance(number, int) and pr.get("state") == "open" and pr.get("draft") is True
                     and pr.get("html_url") == f"https://github.com/{REPO}/pull/{number}"
                     and pr.get("head", {}).get("ref") == BRANCH and pr.get("base", {}).get("ref") == base
                     and pr.get("base", {}).get("repo", {}).get("full_name") == REPO
                     and isinstance(pr.get("user", {}).get("login"), str),
                     "the create's answer is a pull request: number, html_url, draft true, head and base, user",
                     f"number {number}, html_url {pr.get('html_url')!r}, draft {pr.get('draft')!r}")
        except ValueError:
            self.say(False, "the pull request's body is JSON", repr(got[0][:200]))
        if isinstance(number, int):
            self.route("github.pr.read: GET the pull", "GET", f"github.pr.read/repos/{REPO}/pulls/{number}", None, "200",
                       lambda d: d.get("number") == number and d.get("draft") is True)
            self.route("github.pr.comment: POST a comment", "POST", f"github.pr.comment/repos/{REPO}/issues/{number}/comments",
                       {"body": "a comment from the dev check"}, "201", lambda d: d.get("body") == "a comment from the dev check")
            self.route("github.pr.close: PATCH state closed", "PATCH", f"github.pr.close/repos/{REPO}/pulls/{number}",
                       {"state": "closed"}, "200", lambda d: d.get("state") == "closed")

        ok, sb = self.api("PUT grants: {grant_set: read}", "PUT", f"/v1/sandboxes/{n}/grants", 200,
                          {"grant_set": "read"})
        if not ok:
            return
        if isinstance(number, int):
            self.route("under read, github.pr.read: GET the pull", "GET", f"github.pr.read/repos/{REPO}/pulls/{number}",
                       None, "200", lambda d: d.get("number") == number)
            self.route("under read, github.pr.comment is refused", "POST",
                       f"github.pr.comment/repos/{REPO}/issues/{number}/comments", {"body": "no"}, "403", None)
        code, so, se, st = self.run(
            "cd /work/sandbox/test-repo && echo more >> dev-check.txt && git add -A && "
            "git -c user.name=dev -c user.email=dev@example.org commit -q -m 'a second commit' && "
            f"git push --porcelain --no-verify -- cap::github/{REPO} {BRANCH}:refs/heads/{BRANCH}")
        pushed = any("[new branch]" in l or l.startswith(" \t") for l in so.splitlines())
        self.say(st == 200 and code not in (None, 0) and not pushed,
                 "push after grant_set read is refused",
                 f"HTTP {st}, exit {code}, stderr={(se.strip().splitlines() or [''])[-1][:200]!r}")
        self.api("stop", "POST", f"/v1/sandboxes/{n}/stop", 200)


def main():
    ap = argparse.ArgumentParser()
    # compat(HS-36): SB_HOLD_DIR is the old name of HOSTSIDE_HOLD_DIR; read second
    ap.add_argument("--sock", default=os.path.join((os.environ.get("HOSTSIDE_HOLD_DIR") or os.environ.get("SB_HOLD_DIR", "")), "dev/api.sock"))
    a = ap.parse_args()
    if not os.path.exists(a.sock):
        print(f"the socket {a.sock} is not there: is the stack up (HOSTSIDE_HOLD=1 scripts/kvm_proof.sh)?", file=sys.stderr)
        return 2
    c = Check(a.sock)
    c.main()
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} step(s) went wrong")
    return 2 if c.refused else (1 if c.failed else 0)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""A check, by hand, of the held stack's network profiles (HOSTSIDE_HOLD_PROFILES), made from the host.

NOT part of the plain proof or CI: it makes REAL network requests, from a guest through the stack's proxy, with no credential of any kind:
  - always: to github.com, two shallow clones of the one public repository it is given (default: a well-known public
    example), the one on `github` and the create's own, each a few HTTP requests; the tries on deny-all are refused by
    the proxy and send nothing;
  - with --deps, and only for the deps-* names in --profiles: per name one HEAD to its registry host and one small
    end to end run of the image's own tool (npm view of one package; cargo fetch of one tiny crate; pip3 download of
    one tiny package), a few requests each, to registry.npmjs.org, index.crates.io and static.crates.io, pypi.org and
    files.pythonhosted.org: about a dozen in all.
No other host is contacted: the refusal steps (github.com on a deps profile, example.org on github) are refused by the
stack's proxy before any request is made.

Start a stack with the profile `github` (and an own HOSTSIDE_HOLD_DIR):
  HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_PROFILES=github HOSTSIDE_HOLD_DIR=... scripts/kvm_proof.sh
then:
  python3 -I scripts/dev_stack_profiles_check.py --sock "$HOSTSIDE_HOLD_DIR/dev/api.sock" [--url https://github.com/<owner>/<repo>] [--profiles github,deps-npm]

Steps: status lists the profiles; a guest on deny-all cannot clone; switched to `github` it clones (depth 1) and HEAD
resolves; a file upload is accepted on an allowlist; on `github` another host fails (the proxy's refusal, and the
guest has no DNS of its own); back on deny-all the clone fails again; a create naming `github` with a git source from
the URL is answered; the sandbox is deleted. Without --deps, the other names in --profiles get only the status step. Exit 0 all as expected, 1 not, 2 no stack.
"""
import argparse
import io
import json
import os
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dev_stack_check as dsc  # noqa: E402

DEFAULT_URL = "https://github.com/octocat/Hello-World"


# What each deps profile is proven with: its hosts by a HEAD, then the image's own tool, end to end, on something tiny.
DEPS = {
    "deps-npm": ("https://registry.npmjs.org/left-pad", "cd /tmp && npm view left-pad dist-tags.latest"),
    "deps-rust": ("https://index.crates.io/config.json",
                  "set -e; rm -rf /tmp/rs && cargo new -q --lib /tmp/rs && cd /tmp/rs && echo 'itoa = \"=1.0.1\"' >> Cargo.toml && cargo fetch -q"),
    "deps-py": ("https://pypi.org/simple/six/", "rm -rf /tmp/py && pip3 download -q --no-deps six -d /tmp/py && ls /tmp/py"),
}
STATUS = "curl -sS -m 20 -o /dev/null -w '%{http_code}' -I "


def deps(c, asked):
    ok, sb = c.api("create for the deps profiles", "POST", "/v1/sandboxes", 201, {"task": "profiles-deps", "profile": "deny-all"})
    if not ok or not isinstance(sb, dict) or not sb.get("name"):
        c.say(False, "the create answered with a name", repr(sb)[:120])
        return
    c.name = n = sb["name"]
    try:
        for name, (url, tool) in DEPS.items():
            if name not in asked:
                continue
            c.api(f"PUT profile {name}", "PUT", f"/v1/sandboxes/{n}/profile", 200, {"profile": name})
            code, so, se, st = c.run(STATUS + url)
            c.say(st == 200 and so.strip() in ("200", "301", "302"), f"on {name} {url.split('/')[2]} answers", f"HTTP {so.strip()!r} {(se.strip().splitlines() or [''])[-1][:100]!r}")
            c.cmd(f"on {name} the image's own tool works end to end", tool, timeout_ms=150000)
            code, so, se, st = c.run(STATUS + "https://github.com")
            c.say(st == 200 and so.strip() not in ("200", "301", "302"), f"on {name} github.com fails", f"{so.strip()!r} {(se.strip().splitlines() or [''])[-1][:100]!r}")
            c.api("PUT profile deny-all", "PUT", f"/v1/sandboxes/{n}/profile", 200, {"profile": "deny-all"})
    finally:
        c.api("delete", "DELETE", f"/v1/sandboxes/{n}", 204)


def main():
    ap = argparse.ArgumentParser()
    # compat(HS-36): SB_HOLD_DIR is the old name of HOSTSIDE_HOLD_DIR; read second
    ap.add_argument("--sock", default=os.path.join((os.environ.get("HOSTSIDE_HOLD_DIR") or os.environ.get("SB_HOLD_DIR", "")), "dev/api.sock"))
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--profiles", default="github")
    ap.add_argument("--deps", action="store_true", help="also prove each deps-* profile named in --profiles with the image's own tools (a few small real requests to the registries' hosts)")
    a = ap.parse_args()
    if not os.path.exists(a.sock):
        print(f"the socket {a.sock} is not there: is the stack up (HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_PROFILES=github scripts/kvm_proof.sh)?", file=sys.stderr)
        return 2
    asked = [p for p in a.profiles.split(",") if p]
    c = dsc.Check(a.sock)
    ok, doc = c.api("status", "GET", "/v1/status", 200)
    if not ok:
        return 1
    c.say(sorted(doc.get("profiles") or []) == sorted(["deny-all"] + asked) and doc.get("profile_rule") == "own-profiles",
          "status lists deny-all and the asked profiles; the rule is own-profiles",
          f"profiles {doc.get('profiles')}, rule {doc.get('profile_rule')}")
    if a.deps:
        deps(c, asked)
    if "github" not in asked:
        return 1 if c.failed else 0
    ok, sb = c.api("create on deny-all", "POST", "/v1/sandboxes", 201, {"task": "profiles-check", "profile": "deny-all"})
    if not ok or not isinstance(sb, dict) or not sb.get("name"):
        c.say(False, "the create answered with a name", repr(sb)[:120])
        return 1
    c.name = n = sb["name"]
    clone = f"cd /work/sandbox && rm -rf r && timeout 90 git clone -q --depth 1 {a.url} r"
    try:
        code, so, se, st = c.run(clone)
        c.say(st == 200 and code not in (None, 0), "on deny-all the clone fails", f"exit {code}, {(se.strip().splitlines() or [''])[-1][:160]!r}")
        ok, sb2 = c.api("PUT profile github", "PUT", f"/v1/sandboxes/{n}/profile", 200, {"profile": "github"})
        c.say(ok and sb2.get("profile") == "github", "the sandbox object says github", str(sb2.get("profile") if isinstance(sb2, dict) else sb2))
        c.cmd("on github the clone works", clone)
        ok, so, _ = c.cmd("HEAD resolves", "cd /work/sandbox/r && git rev-parse HEAD")
        c.say(ok and len(so.strip()) == 40, "HEAD is a commit id", so.strip()[:12] + "...")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            d = b"hello\n"
            ti = tarfile.TarInfo("up.txt")
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
        c.api("an upload is accepted under an allowlist", "PUT", f"/v1/sandboxes/{n}/files?cwd=/work/sandbox", 204, raw=buf.getvalue())
        code, so, se, st = c.run("curl -sS -m 20 -o /dev/null -w '%{http_code}' https://example.org; echo; getent hosts example.org; echo getent=$?")
        c.say(st == 200 and so.strip().splitlines()[0] != "200",
              "on github another host fails", f"curl said {so.strip().splitlines()[0]!r} {(se.strip().splitlines() or [''])[-1][:140]!r}")
        c.say("getent=0" not in so, "and the guest has no DNS of its own for it", repr(so.strip().splitlines()[-1:]))
        c.api("PUT profile deny-all", "PUT", f"/v1/sandboxes/{n}/profile", 200, {"profile": "deny-all"})
        code, so, se, st = c.run(clone)
        c.say(st == 200 and code not in (None, 0), "back on deny-all the clone fails again", f"exit {code}")
    finally:
        c.api("delete", "DELETE", f"/v1/sandboxes/{n}", 204)
    st, out = c.curl("POST", "/v1/sandboxes", {"task": "profiles-source", "profile": "github", "source": {"git": {"url": a.url, "depth": 1}}})
    name = None
    try:
        name = json.loads(out).get("name") if st == 201 else None
    except (ValueError, AttributeError):
        pass
    try:
        c.say(st == 201 and bool(name), "a create with a git source from the URL on github is answered 201 with a name", f"HTTP {st}, {out[:160]!r}")
    finally:
        if name:
            c.api("delete", "DELETE", f"/v1/sandboxes/{name}", 204)
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} step(s) went wrong")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())

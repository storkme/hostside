#!/usr/bin/env python3
"""A check of the held-open local stack's two MCP paths (HOSTSIDE_HOLD=1 scripts/kvm_proof.sh;
docs/cap.md, *A local stack to develop a consumer against*), made from the host, with
scripts/mock_mcp.py as the MCP server on both. The existing check, scripts/dev_stack_check.py,
is another matter and is not run or changed by this one.

The stand-in behaves as a hosted MCP service was seen to on the host leg (event-stream answers
to every request, Accept needing both types, a session id needed but not judged, 401 with a
WWW-Authenticate, GET a held-open stream, a 40 KB tools/list) and as a small server of one's own
on the guest leg (JSON with a Content-Length, GET a 405).

HOST LEG, over $HOSTSIDE_HOLD_DIR/dev/cap.sock, the gateway's socket for the caller on the host, which
holds no token of the upstream's: `GET /_grants` lists `jira.mcp`; `initialize` (the session's id
comes back in `Mcp-Session-Id`), `notifications/initialized`, `tools/list`, `tools/call` of echo
and of slow_echo, which arrives as an event stream in more than one chunk; the id goes out on
every call and is the upstream's to refuse when it is wrong; `DELETE` ends the session. A caller's
own `Authorization` is not sent on (the route's `allow_headers` does not list it) and the stand-in
sees the gateway's bearer, once, alone; the token's shape appears in no response; a method, a
path and a header the route does not take are refused with the gateway's word. The stand-in's
own log is read through the stand-in's `mock_log` tool, the one thing a process with no way in
but the gateway has.

THE HOST CALLER'S PULL REQUEST (a stack started with HOSTSIDE_HOLD_HOST_PR=1; run with the host leg, and only where
`GET /_grants` over cap.sock lists `github.pr`: on any other stack nothing is run and nothing is said): the host
caller holds `jira.mcp` and `github.pr` and no other capability; over cap.sock,
`POST /call/github.pr/repos/test-org/test-repo/pulls` with a head under the grant's prefix opens a pull request
(201), and one with a head outside it is refused (403, `scope`). Only on the stack's stand-in code host: where
the gateway says GitHub itself (HOSTSIDE_HOLD_GH_*), or with --no-code-host, it is skipped with a line, and where the
gateway does not say which, that is a failed step and no call is made. The pull request it opens on the stand-in
stays open: the host caller holds nothing that closes one.

GUEST LEG: this script starts scripts/mock_mcp.py on $HOSTSIDE_HOLD_DIR/dev/tool.sock as the invoking
user, makes a sandbox with the grant set `tools`, and from inside the guest calls
`$HOSTSIDE_CAP_SOCK` path /call/tools.mcp/mcp (initialize, tools/list, whoami, whose answer must say
the caller is `vm`, of client `dev` and this sandbox) and then the same through `hostside-gateway-relay`
on a port of the guest's own. First, with nothing listening on tool.sock, a call is
`upstream_error`. A sandbox made without the grant is refused (`not_granted`); a path outside
/mcp, and a method the capability does not list, are refused. At the end the sandbox is deleted,
the stand-in stopped and tool.sock gone.

One line per step, `ok` or `FAIL`. Exits 0 if every step was as expected, 1 if not, 2 if the
stack is not there. Python standard library and curl (in the guest) only.

With --real-upstream (the stack's host leg points at a service by HOSTSIDE_HOLD_MCP_BASE) the host leg
is only what any streamable-HTTP MCP server must satisfy and what the gateway decides: grants,
initialize with a session header, notifications/initialized, a tool list that is not empty (its
count is all that is printed), DELETE, GET refused and not counted, a path, a Capability-* header
and another capability refused. No tools/call, and no response body is printed. Without it, on
such a stack the check refuses to run the stand-in's host leg. The guest leg is the same. Where a guest
also clones from the code host, that is done only on the stack's stand-in code host (asked of the gateway),
and never with --no-code-host.

Usage:
  python3 -I scripts/dev_stack_mcp_check.py --dir "$HOSTSIDE_HOLD_DIR" [--gateway-uid 930000]
                                            [--real-upstream] [--no-code-host] [--no-host-leg] [--no-guest-leg]
"""
import argparse
import importlib.util
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("dev_stack_check", os.path.join(HERE, "dev_stack_check.py"))
dsc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dsc)

# What the stand-in's token looks like (scripts/kvm_proof.sh makes it at run time): no response
# may carry anything of this shape, nor a bearer credential of any shape.
TOKEN_SHAPE = re.compile(rb"mcp-mock-[0-9a-f]{8,}")
BEARER_CREDENTIAL = re.compile(rb"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}")
RELAY_PORT = 8787  # not 18787: the guest agent listens there itself (HS-165), and a relay could not bind it
READ_MAX = 16 << 20  # what raw_http reads of one answer; more is a failed step


def raw_http(sock_path, method, path, headers=(), body=b"", timeout=60):
    """One request over a Unix socket, read as it arrives:
    (status, {lowercase name: [values]}, body bytes, [(milliseconds, chunk bytes)] of a chunked body)."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(sock_path)
    try:
        head = [f"{method} {path} HTTP/1.1", "Host: localhost"]
        head += [f"{k}: {v}" for k, v in headers]
        if body or method in ("POST", "PUT", "PATCH"):
            head.append(f"Content-Length: {len(body)}")
        s.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + body)
        began = time.monotonic()
        f = s.makefile("rb")
        status = int(f.readline().split()[1])
        hdrs = {}
        while True:
            line = f.readline().rstrip(b"\r\n")
            if not line:
                break
            k, _, v = line.decode("latin-1").partition(":")
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
        chunks = []
        if "content-length" in hdrs and "chunked" not in " ".join(hdrs.get("transfer-encoding", [])).lower() and int(hdrs["content-length"][0]) > READ_MAX:
            raise ValueError(f"an answer over {READ_MAX} bytes")
        if "chunked" in " ".join(hdrs.get("transfer-encoding", [])).lower():
            while True:
                size = int(f.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    f.readline()
                    break
                if sum(len(c) for _, c in chunks) + size > READ_MAX:
                    raise ValueError(f"an answer over {READ_MAX} bytes")
                data = f.read(size)
                f.readline()
                chunks.append((int((time.monotonic() - began) * 1000), data))
            out = b"".join(c for _, c in chunks)
        elif "content-length" in hdrs:
            out = f.read(int(hdrs["content-length"][0]))
        else:
            out = f.read(READ_MAX + 1)
            if len(out) > READ_MAX:
                raise ValueError(f"an answer over {READ_MAX} bytes")
        return status, hdrs, out, chunks
    finally:
        s.close()


def first(hdrs, name):
    v = hdrs.get(name)
    return v[0] if v else None


def rpc(method, rid=None, params=None):
    msg = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        msg["id"] = rid
    if params is not None:
        msg["params"] = params
    return json.dumps(msg).encode()


def sse_messages(data):
    """The JSON of each `data:` line of an event stream."""
    return [json.loads(l[5:].strip()) for l in data.decode().splitlines() if l.startswith("data:")]


def msg(out, hdrs=None):
    """The JSON-RPC message of an answer: JSON, or the one event of an event stream."""
    if hdrs is not None and (first(hdrs, "content-type") or "").startswith("text/event-stream"):
        return sse_messages(out)[0]
    return json.loads(out)


class McpCheck(dsc.Check):
    no_code_host = False
    def __init__(self, sock, hold_dir, gateway_uid):
        super().__init__(sock)
        self.dir = hold_dir
        self.cap_sock = os.path.join(hold_dir, "dev", "cap.sock")
        self.tool_sock = os.path.join(hold_dir, "dev", "tool.sock")
        self.gw = gateway_uid
        self.mock = None
        # Every sandbox this run makes has this run's nonce at the end of its task name (the broker's rule for a task:
        # a to z, 0 to 9 and -, 32 at most), so that a sweep after a signal can know them from anyone else's.
        self.nonce = secrets.token_hex(4)
        self.created_any = False

    def task(self, base):
        return f"{base}-{self.nonce}"

    def api(self, step, method, path, want, body=None, raw=None):
        if method == "POST" and path == "/v1/sandboxes":
            self.created_any = True  # set before the request: a create in flight is one that may have been made
        return super().api(step, method, path, want, body, raw)

    def say(self, ok, step, detail=""):
        return super().say(ok, step, detail)

    def want(self, step, cond, detail=""):
        return self.say(bool(cond), step, detail)

    # ---- the host leg ---------------------------------------------------------------------

    def host_leg(self):
        cap = self.cap_sock
        if not os.path.exists(cap):
            return self.say(False, "the gateway's socket is there", cap)
        base = [("Content-Type", "application/json"), ("Accept", "application/json, text/event-stream")]
        seen = []  # every byte the caller was sent, for the token's shape

        def call(step, method, path, hdrs=(), body=b"", status=200):
            try:
                st, h, out, chunks = raw_http(cap, method, path, list(hdrs), body)
            except (OSError, ValueError, IndexError) as e:
                self.say(False, step, f"{type(e).__name__}: {e}")
                return None, {}, b"", []
            seen.append(json.dumps(h).encode() + out)
            ok = st == status
            self.say(ok, step, f"HTTP {st}" + ("" if ok else f" (wanted {status}) body={out[:200]!r}"))
            return st, h, out, chunks

        st, h, out, _ = call("host: GET /_grants", "GET", "/_grants")
        try:
            grants = json.loads(out)
            held = grants["capabilities"]["jira.mcp"]
            self.want("host: /_grants lists jira.mcp, a route for POST and DELETE, caller host",
                      grants.get("caller") == "host" and grants.get("client") == "dev"
                      and held.get("kind") == "http_route" and sorted(held.get("methods")) == ["DELETE", "POST"],
                      json.dumps({k: held.get(k) for k in ("kind", "methods", "path", "headers")}))
            self.want("host: jira.mcp's headers are the four, never authorization",
                      sorted(held.get("headers", [])) == ["accept", "content-type", "mcp-protocol-version", "mcp-session-id"],
                      json.dumps(held.get("headers")))
            path = "/call/jira.mcp" + held.get("path", "/mcp")
        except (ValueError, KeyError, TypeError):
            self.say(False, "host: /_grants is JSON and lists jira.mcp", repr(out[:200]))
            return

        st, h, out, chunks = call("host: initialize", "POST", path, base, rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}}))
        ctype = first(h, "content-type") or ""
        events = out.decode(errors="replace").count("event: message\n")
        self.want("host: a request is answered 200 text/event-stream with exactly one `event: message`",
                  ctype.startswith("text/event-stream") and events == 1 and out.startswith(b"event: message\ndata: ") and out.endswith(b"\n\n"), f"{ctype}, {events} event(s)")
        try:
            self.want("host: initialize negotiates 2025-06-18", msg(out, h)["result"]["protocolVersion"] == "2025-06-18")
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host: initialize's event is JSON-RPC", repr(out[:200]))
        sid = first(h, "mcp-session-id")
        self.want("host: the Mcp-Session-Id comes back through the gateway", bool(sid), repr(sid))
        if not sid:
            return
        sess = base + [("Mcp-Session-Id", sid), ("Mcp-Protocol-Version", "2025-06-18")]
        st, h, out, _ = call("host: notifications/initialized is 202", "POST", path, sess, rpc("notifications/initialized"), 202)
        self.want("host: the 202 has no body and no content-type", not out and first(h, "content-type") is None, f"{len(out)} bytes, {first(h, 'content-type')!r}")
        st, h, out, _ = call("host: tools/list", "POST", path, sess, rpc("tools/list", 2))
        self.want("host: tools/list is a tens-of-KB event, through the ceiling (response_max_bytes 8 MiB)", len(out) >= 40000, f"{len(out)} bytes")
        try:
            names = sorted(t["name"] for t in msg(out, h)["result"]["tools"])
            self.want("host: tools/list names echo, slow_echo, whoami (and the padding)", {"echo", "slow_echo", "whoami"} <= set(names), f"{len(names)} tools")
        except (ValueError, KeyError, TypeError):
            self.say(False, "host: tools/list is JSON-RPC", repr(out[:200]))
        word = "hello-" + secrets.token_hex(4)
        st, h, out, _ = call("host: tools/call echo", "POST", path, sess, rpc("tools/call", 3, {"name": "echo", "arguments": {"text": word}}))
        try:
            self.want("host: echo says the text back", msg(out, h)["result"]["content"][0]["text"] == word)
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host: echo's answer is JSON-RPC", repr(out[:200]))
        st, h, out, chunks = call("host: tools/call slow_echo", "POST", path, sess, rpc("tools/call", 4, {"name": "slow_echo", "arguments": {"text": word}, "_meta": {"progressToken": "p1"}}))
        self.want("host: slow_echo is a text/event-stream, chunked", (first(h, "content-type") or "").startswith("text/event-stream")
                  and "chunked" in (first(h, "transfer-encoding") or ""), f"{first(h, 'content-type')}, {first(h, 'transfer-encoding')}")
        spread = chunks[-1][0] - chunks[0][0] if chunks else 0
        self.want("host: it arrives in more than one chunk, as it is sent (not at its end)",
                  len(chunks) >= 2 and spread >= 200, f"{len(chunks)} chunks, first to last {spread} ms: {[ms for ms, _ in chunks]}")
        try:
            msgs = sse_messages(out)
            self.want("host: two progress notifications, then the result with the text",
                      [m.get("method") for m in msgs[:2]] == ["notifications/progress"] * 2
                      and msgs[-1].get("result", {}).get("content", [{}])[0].get("text") == word, f"{len(msgs)} events")
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host: slow_echo's events are JSON-RPC", repr(out[:200]))

        # The vendor's way with sessions: a header must be there, and is not judged.
        call("host: a session id the server never issued is accepted (present = accepted)", "POST", path,
             base + [("Mcp-Session-Id", "made-up")], rpc("ping", 5))
        st, h, out, _ = call("host: no Mcp-Session-Id is 400", "POST", path, base, rpc("tools/list", 6), 400)
        self.want("host: with the vendor's message", b"Request must be an initialize request if no session ID is provided." in out, repr(out[:160]))
        st, h, out, _ = call("host: Accept naming only application/json is 406", "POST", path,
                             [("Content-Type", "application/json"), ("Accept", "application/json"), ("Mcp-Session-Id", sid)], rpc("ping", 7), 406)
        self.want("host: with a JSON-RPC error body, -32000, id null", b'"code": -32000' in out and b'"id": null' in out and (first(h, "content-type") or "").startswith("application/json"), repr(out[:200]))
        st, h, out, _ = call("host: an unknown method is 200 and an event holding an error", "POST", path, sess, rpc("nope/nothing", 11))
        try:
            self.want("host: -32601 in the event", msg(out, h)["error"]["code"] == -32601)
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host: the unknown method's event", repr(out[:200]))
        st, h, out, _ = call("host: an unknown tool is 200 and an event with isError true", "POST", path, sess,
                             rpc("tools/call", 12, {"name": "no_such_tool", "arguments": {}}))
        try:
            self.want("host: isError true", msg(out, h)["result"]["isError"] is True)
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host: the unknown tool's event", repr(out[:200]))
        # What the gateway does with an upstream's 401 and its WWW-Authenticate: nothing but pass them on.
        # (The gateway puts the right bearer on; the stand-in's test hook answers this request as if it were wrong.)
        st, h, out, _ = call("host: an upstream's 401 comes back as it is", "POST", path,
                             base + [("Mcp-Session-Id", sid), ("Mcp-Protocol-Version", "mock-force-401")], rpc("ping", 13), 401)
        self.want("host: its body {\"error\": \"invalid_token\"}, and no Capability-Refusal (it is the upstream's, not the gateway's)",
                  json.loads(out or b"null") == {"error": "invalid_token"} and first(h, "capability-refusal") is None, repr(out[:100]))
        self.want("host: its WWW-Authenticate header is passed on", (first(h, "www-authenticate") or "").startswith("Bearer "),
                  repr(first(h, "www-authenticate")))

        # A caller's own credential. It is not on the route's list, so it does not go on: the call
        # is not refused, and the stand-in sees the gateway's bearer and no other.
        canary = "caller-own-" + secrets.token_hex(6)
        call("host: a call with the caller's own Authorization, answered", "POST", path,
             sess + [("Authorization", f"Bearer {canary}")], rpc("tools/call", 7, {"name": "echo", "arguments": {"text": "x"}}))

        # What the route does not take.
        for step, method, p, hdrs, word_ in (
            ("GET is refused, even one that asks for an event stream (the route lists POST and DELETE)", "GET", path,
             [("Accept", "text/event-stream"), ("Mcp-Session-Id", sid)], "bad_request"),
            ("a path outside the template is refused", "POST", "/call/jira.mcp/other", base, "scope"),
            ("a Capability-* header from the caller is refused", "POST", path, base + [("Capability-Client", "x")], "bad_request"),
            ("a capability the caller does not hold is refused", "POST", "/call/tools.mcp/mcp", base, "not_granted"),
        ):
            try:
                st, h, out, _ = raw_http(cap, method, p, hdrs, rpc("ping", 8) if method == "POST" else b"")
                got = first(h, "capability-refusal")
                self.want(f"host: {step}", got == word_ and st >= 400, f"HTTP {st}, Capability-Refusal {got!r}")
            except (OSError, ValueError, IndexError) as e:
                self.say(False, f"host: {step}", f"{type(e).__name__}: {e}")

        # The stand-in's own account of what it was sent.
        st, h, out, _ = call("host: tools/call mock_log (the stand-in's request log)", "POST", path, sess, rpc("tools/call", 9, {"name": "mock_log", "arguments": {}}))
        log = []
        try:
            log = json.loads(msg(out, h)["result"]["content"][0]["text"])["requests"]
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host: the log is JSON", repr(out[:200]))
        mine = [r for r in log if r.get("path") == path[len("/call/jira.mcp"):]]
        self.want("host: the stand-in saw the calls, and every one carried one Authorization, the gateway's bearer",
                  len(mine) >= 13 and all(r.get("authorization_count") == 1 and r.get("bearer") == "gateway" for r in mine),
                  f"{len(mine)} requests; " + json.dumps(sorted({(r.get('authorization_count'), r.get('bearer')) for r in mine})))
        self.want("host: nothing of the caller's own credential reached it (the canary, in no header's value)",
                  mine and not any(r.get("dummy_seen") for r in mine))
        self.want("host: the session id and the protocol version it was sent are the caller's",
                  any(r.get("values", {}).get("mcp-session-id") == sid and r.get("values", {}).get("mcp-protocol-version") == "2025-06-18" for r in mine))
        self.want("host: the only headers it saw of the caller's are the listed ones (and the gateway's own)",
                  all(set(r.get("headers", [])) <= {"accept", "authorization", "content-length", "content-type", "host",
                                                    "mcp-protocol-version", "mcp-session-id", "user-agent"} for r in mine),
                  json.dumps(sorted({n for r in mine for n in r.get("headers", [])})))
        st, h, out, _ = call("host: DELETE is 200 with an empty body", "DELETE", path, base + [("Mcp-Session-Id", sid)], b"", 200)
        self.want("host: empty", not out, f"{len(out)} bytes")
        call("host: a call after the DELETE is still accepted (the vendor does not judge the id)", "POST", path, sess, rpc("ping", 10))
        blob = b"\n".join(seen)
        self.want("host: the token's shape, and any `Bearer <credential>`, appear in no response (the 401's challenge is not one)",
                  not TOKEN_SHAPE.search(blob) and not BEARER_CREDENTIAL.search(blob) and canary.encode() not in blob,
                  f"{len(blob)} bytes read")

    def real_host_leg(self):
        """The host leg against a service that is not the stand-in: what any streamable-HTTP MCP server
        must satisfy and what the gateway decides. No tools/call, and no response body is printed."""
        cap = self.cap_sock
        if not os.path.exists(cap):
            return self.say(False, "the gateway's socket is there", cap)
        base = [("Content-Type", "application/json"), ("Accept", "application/json, text/event-stream")]

        def call(step, method, path, hdrs=(), body=b"", ok=lambda st: st == 200, want="200"):
            try:
                st, h, out, _ = raw_http(cap, method, path, list(hdrs), body)
            except (OSError, ValueError, IndexError) as e:
                self.say(False, step, f"{type(e).__name__}: {e}")
                return None, {}, b""
            self.say(bool(ok(st)), step, f"HTTP {st}" + ("" if ok(st) else f" (wanted {want})"))
            return st, h, out

        def used():
            st, h, out, _ = raw_http(cap, "GET", "/_grants")
            return json.loads(out)["capabilities"]["jira.mcp"]["used_today"]

        try:
            st, h, out, _ = raw_http(cap, "GET", "/_grants")
            grants = json.loads(out)
            held = grants["capabilities"]["jira.mcp"]
            path = "/call/jira.mcp" + held["path"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            return self.say(False, "host (real upstream): /_grants lists jira.mcp", type(e).__name__)
        self.want("host (real upstream): /_grants lists jira.mcp, a route for POST and DELETE", st == 200 and sorted(held.get("methods")) == ["DELETE", "POST"], f"path {held['path']}")
        st, h, out = call("host (real upstream): initialize", "POST", path, base,
                          rpc("initialize", 1, {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}}),
                          ok=lambda st: st == 200)
        sid = first(h, "mcp-session-id")
        try:
            doc = msg(out, h)
            self.want("host (real upstream): initialize's answer is JSON-RPC with a result (JSON or one event)", "result" in doc)
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host (real upstream): initialize's answer is JSON-RPC (JSON or one event)")
        self.want("host (real upstream): a session header comes back", bool(sid))
        if not sid:
            return
        sess = base + [("Mcp-Session-Id", sid), ("Mcp-Protocol-Version", "2025-06-18")]
        call("host (real upstream): notifications/initialized is 2xx", "POST", path, sess, rpc("notifications/initialized"),
             ok=lambda st: 200 <= st < 300, want="2xx")
        st, h, out = call("host (real upstream): tools/list", "POST", path, sess, rpc("tools/list", 2))
        try:
            n = len(msg(out, h)["result"]["tools"])
            self.want("host (real upstream): the tool list is not empty (count only)", n > 0, f"{n} tools")
        except (ValueError, KeyError, TypeError, IndexError):
            self.say(False, "host (real upstream): tools/list's answer is JSON-RPC with a list")
        call("host (real upstream): DELETE is 2xx", "DELETE", path, base + [("Mcp-Session-Id", sid)], b"", ok=lambda st: 200 <= st < 300, want="2xx")
        # What the gateway decides alone.
        before = used()
        st, h, out, _ = raw_http(cap, "GET", path, [("Accept", "text/event-stream"), ("Mcp-Session-Id", sid)])
        self.want("host (real upstream): GET is refused by the gateway (405, bad_request)", st == 405 and first(h, "capability-refusal") == "bad_request", f"HTTP {st}")
        self.want("host (real upstream): and is not counted in used_today", used() == before, f"{before} before, {used()} after")
        for step, p, hdrs, word in (
            ("a path outside the template is refused (scope)", "/call/jira.mcp/outside", base, "scope"),
            ("a Capability-* header from the caller is refused (400)", path, base + [("Capability-Client", "x")], "bad_request"),
            ("a capability the caller does not hold is refused (not_granted)", "/call/tools.mcp/mcp", base, "not_granted"),
        ):
            try:
                st, h, out, _ = raw_http(cap, "POST", p, hdrs, rpc("ping", 8))
                self.want(f"host (real upstream): {step}", first(h, "capability-refusal") == word and st >= 400, f"HTTP {st}")
            except (OSError, ValueError, IndexError) as e:
                self.say(False, f"host (real upstream): {step}", type(e).__name__)

    # ---- the host caller's pull request (HOSTSIDE_HOLD_HOST_PR=1) ---------------------------------

    def host_pr(self):
        """Only where the gateway says the host caller holds github.pr (GET /_grants over cap.sock), and only on the
        stack's stand-in code host: a pull request opened from the host socket with a head under the grant's prefix
        (201), and one with a head outside it refused (403 scope). Nothing is sent to GitHub itself."""
        cap = self.cap_sock
        try:
            st, h, out, _ = raw_http(cap, "GET", "/_grants")
            caps = json.loads(out)["capabilities"] if st == 200 else None
            if not isinstance(caps, dict):
                raise ValueError(f"HTTP {st}")
        except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
            return self.say(False, "host pr: GET /_grants over cap.sock", f"{type(e).__name__}: {e}")
        held = caps.get("github.pr")
        if held is None:
            return None  # the stack was started without HOSTSIDE_HOLD_HOST_PR: nothing to run
        if not isinstance(held, dict):
            return self.say(False, "host pr: /_grants lists github.pr as an object", type(held).__name__)
        prefix = held.get("github_pull_head_prefix")
        scope = held.get("scope")
        self.want("host pr: the host caller holds jira.mcp and github.pr and no other capability (HOSTSIDE_HOLD_HOST_PR=1)",
                  sorted(caps) == ["github.pr", "jira.mcp"], json.dumps(sorted(caps)))
        ok = self.want("host pr: github.pr is a route for POST alone, its scope repos and a branch_prefix, which is the head prefix shown",
                       held.get("kind") == "http_route" and held.get("methods") == ["POST"] and isinstance(scope, dict)
                       and sorted(scope) == ["branch_prefix", "repos"] and isinstance(prefix, str) and prefix and scope.get("branch_prefix") == prefix,
                       json.dumps({"methods": held.get("methods"), "scope": scope, "github_pull_head_prefix": prefix}))
        d = held.get("description")
        d = d if isinstance(d, str) else ""
        if self.no_code_host:
            return self.say(True, "host pr: the pull request is not tried", "--no-code-host: no call is made to the code host")
        if d.endswith(self.REAL_CODE_HOST):
            print("SKIP  host pr: the gateway says the code host is GitHub itself (HOSTSIDE_HOLD_GH_*): a pull request there "
                  "would be a real one; no call was made", flush=True)
            return None
        if not d.endswith(self.STAND_IN):
            return self.say(False, "host pr: which code host this is", "github.pr's description ends with neither of the two sentences: no call was made")
        if not ok:
            return None  # the grant is not what the step knows: no call is made on it
        self.want("host pr: the grant reaches the stand-in's repository", scope.get("repos") == [dsc.REPO], json.dumps(scope.get("repos")))
        path = f"/call/github.pr/repos/{dsc.REPO}/pulls"
        hdrs = [("Content-Type", "application/json"), ("Accept", "application/json")]
        head = prefix + "host-pr-check-" + self.nonce
        outside = next(b for b in ("host-pr-outside-" + self.nonce, "zz-outside-" + self.nonce) if not b.startswith(prefix))
        try:
            st, h, out, _ = raw_http(cap, "POST", path, hdrs, json.dumps(
                {"title": "From the host caller", "body": "Opened by scripts/dev_stack_mcp_check.py over cap.sock.", "head": head, "base": "trunk", "draft": True}).encode())
            try:
                pr = json.loads(out)
            except ValueError:
                pr = {}
            pr = pr if isinstance(pr, dict) else {}
            self.want("host pr: POST /call/github.pr/repos/test-org/test-repo/pulls from the host socket, head under the prefix, opens a pull request (201)",
                      st == 201 and isinstance(pr.get("number"), int) and pr.get("state") == "open" and pr.get("draft") is True
                      and isinstance(pr.get("head"), dict) and pr["head"].get("ref") == head and first(h, "capability-refusal") is None,
                      f"HTTP {st}, number {pr.get('number')!r}, head {head!r}" + ("" if st == 201 else f" Capability-Refusal {first(h, 'capability-refusal')!r} body={out[:200]!r}"))
            st, h, out, _ = raw_http(cap, "POST", path, hdrs, json.dumps({"title": "From the host caller, outside", "head": outside, "base": "trunk"}).encode())
            got = first(h, "capability-refusal")
            self.want("host pr: the same call with a head outside the prefix is refused (403 scope)", st == 403 and got == "scope",
                      f"HTTP {st}, Capability-Refusal {got!r}, head {outside!r}")
        except (OSError, ValueError, IndexError) as e:
            self.say(False, "host pr: the calls over cap.sock", f"{type(e).__name__}: {e}")
        return None

    # ---- the guest leg --------------------------------------------------------------------

    def guest_call(self, step, extra, body, via="sock"):
        """A call from the guest. Returns (HTTP status, headers {lowercase: value}, body text)."""
        url = "http://localhost/call/" + extra if via == "sock" else f"http://127.0.0.1:{RELAY_PORT}/call/" + extra
        unix = '--unix-socket "$HOSTSIDE_CAP_SOCK" ' if via == "sock" else ""
        script = ""
        if body is not None:
            script += "cat > /tmp/in.json <<'JSON'\n" + body.decode() + "\nJSON\n"
        script += ("curl -sS -i --max-time 60 " + unix + "-H 'Content-Type: application/json' "
                   "-H 'Accept: application/json, text/event-stream' "
                   + self._hdrs + " -X " + self._method + (" --data-binary @/tmp/in.json" if body is not None else "") + " " + url)
        code, so, se, st = self.run(script)
        if st != 200 or code != 0:
            self.say(False, step, f"HTTP {st}, exit {code}, stderr={se[-200:]!r}")
            return None, {}, ""
        head, _, rest = so.partition("\r\n\r\n")
        lines = head.split("\r\n")
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            self.say(False, step, f"no HTTP status in {so[:200]!r}")
            return None, {}, ""
        hdrs = {}
        for l in lines[1:]:
            k, _, v = l.partition(":")
            hdrs[k.strip().lower()] = v.strip()
        return status, hdrs, rest

    def g(self, step, method, extra, body=None, hdrs="", via="sock", status=200, refusal=None):
        self._method, self._hdrs = method, hdrs
        st, h, out = self.guest_call(step, extra, body, via)
        if st is None:
            return None, {}, ""
        ok = st == status and (refusal is None or h.get("capability-refusal") == refusal)
        shown = "" if ok else f" (wanted {status}{', ' + refusal if refusal else ''}) Capability-Refusal={h.get('capability-refusal')!r} body={out[:200]!r}"
        self.say(ok, step, f"HTTP {st}" + (f", refusal {h.get('capability-refusal')}" if refusal else "") + shown)
        return st, h, out

    def start_tool(self):
        if os.path.lexists(self.tool_sock):
            return self.say(False, "guest: tool.sock is free to use", f"{self.tool_sock} exists: a server of yours may be on it; this check will not replace it (--no-guest-leg skips this leg)")
        self.mock = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "mock_mcp.py"), "--unix", self.tool_sock,
                                      "--allow-uid", str(self.gw), "--allow-uid", str(os.getuid())],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists(self.tool_sock) or self.mock.poll() is not None:
                break
            time.sleep(0.05)
        return self.say(os.path.exists(self.tool_sock), "guest: the stand-in listens on tool.sock as the invoking user",
                        f"mode {oct(os.stat(self.tool_sock).st_mode & 0o777)}, uid {os.stat(self.tool_sock).st_uid}" if os.path.exists(self.tool_sock) else "it did not")

    def stop_tool(self):
        # Only what this check started: a server of the caller's own on tool.sock is not its to stop.
        if self.mock is not None:
            self.mock.send_signal(signal.SIGTERM)
            try:
                self.mock.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.mock.kill()
                self.mock.wait(timeout=10)
            self.say(self.mock.returncode is not None, "cleanup: the stand-in is stopped", f"exit {self.mock.returncode}")
            if os.path.lexists(self.tool_sock):
                try:
                    os.unlink(self.tool_sock)
                except OSError:
                    pass
            self.mock = None  # only now: a signal before this leaves the socket for the next call to remove
            self.say(not os.path.lexists(self.tool_sock), "cleanup: tool.sock is gone")

    def tool_log(self):
        st, h, out, _ = raw_http(self.tool_sock, "GET", "/_mock/log")
        return json.loads(out)["requests"]

    def drop(self):
        """The sandbox in self.name goes: the guest's relay (this check's own process) is stopped first, found by
        its executable's path, best effort (a guest that is gone has none), then the sandbox is deleted. Not by
        name: the kernel keeps 15 bytes of it (hostside-gatewa), so `pkill -x hostside-gateway-relay` matches
        nothing, and its sb-cap-relay link is the same file. It has 2 s to go: on SIGTERM it waits up to 1 s for its
        connections (STOP_WAIT, crates/agent/src/bin/hostside_gateway_relay.rs)."""
        if not self.name:
            return
        name = self.name
        try:
            code, so, se, st = self.run('r=/usr/local/bin/hostside-gateway-relay; relays() { for d in /proc/[0-9]*; do [ "$(readlink "$d/exe" 2>/dev/null)" = "$r" ] && echo "${d#/proc/}"; done; }; p=$(relays); [ -z "$p" ] || kill $p 2>/dev/null; for _ in $(seq 20); do [ -z "$(relays)" ] && exit 0; sleep 0.1; done; exit 1', 20000)
            self.say(st == 200 and code == 0, "cleanup: the guest's hostside-gateway-relay is stopped", f"HTTP {st}, exit {code}")
        except Exception as e:  # noqa: BLE001 - the delete below runs whatever this did
            self.say(False, "cleanup: the guest's hostside-gateway-relay is stopped", type(e).__name__)
        # The name is cleared only when the DELETE has returned (or failed as a call, which is said and not retried):
        # a signal that lands inside it leaves the name, and the outer finally's drop() tries once more.
        try:
            st, out = self.curl("DELETE", f"/v1/sandboxes/{name}")
            self.say(st == 204, "cleanup: the sandbox is deleted", f"HTTP {st}")
        except Exception as e:  # noqa: BLE001
            self.say(False, "cleanup: the sandbox is deleted", type(e).__name__)
        self.name = None

    def sweep(self):
        """After a signal: a create that was in flight when it landed made a sandbox this check never learned the name
        of. Those whose task name ends with THIS run's nonce are deleted, and only those (never another run's, another
        process's of the same client, or one made just before this run began)."""
        try:
            st, out = self.curl("GET", "/v1/sandboxes", timeout=30)
            if st != 200:
                return self.say(False, "cleanup after the signal: the sandboxes are listed", f"HTTP {st}")
            for sb in json.loads(out).get("sandboxes", []):
                if str(sb.get("task", "")).startswith("mcp-") and str(sb.get("task", "")).endswith("-" + self.nonce):
                    st, _ = self.curl("DELETE", "/v1/sandboxes/" + sb["name"], timeout=60)
                    self.say(st == 204, f"cleanup after the signal: {sb['name']} ({sb['task']}) is deleted", f"HTTP {st}")
        except Exception as e:  # noqa: BLE001
            self.say(False, "cleanup after the signal: the sandboxes are listed", type(e).__name__)

    def guest_leg(self):
        ok, doc = self.api("status: the broker's client has the grant set tools", "GET", "/v1/status", 200)
        sets = doc.get("grant_sets", {}) if isinstance(doc, dict) else {}
        self.mode = "tools.mcp" in sets.get("read", [])
        self.say(sets.get("tools") == ["tools.mcp"] and ("tools.mcp" in sets.get("work", [])) == self.mode,
                 "status: tools = tools.mcp; read and work hold it both or neither (HOSTSIDE_HOLD_TOOLS_IN_SETS=1: both)"
                 + f", here: {'both' if self.mode else 'neither'}", json.dumps(sets.get("tools")))
        if not ok or sets.get("tools") != ["tools.mcp"]:
            return
        self.read_names = [n for n in sets.get("read", []) if n != "tools.mcp"]
        self.has_agent = "agent" in sets
        # Without the grant: an explicit list that leaves it out, which is so whatever the sets hold.
        ok, sb = self.api("create: a sandbox without the grant (grants: [git.fetch])", "POST", "/v1/sandboxes", 201,
                          {"task": self.task("mcp-check-nogrant"), "grants": ["git.fetch"], "profile": "deny-all", "vcpus": 1})
        if ok:
            self.name = sb["name"]
            try:
                self.g("guest without the grant: tools.mcp is refused (not_granted)", "POST", "tools.mcp/mcp",
                       rpc("ping", 1), status=403, refusal="not_granted")
            finally:
                self.drop()
        if os.path.lexists(self.tool_sock):
            return self.say(False, "guest: tool.sock is free to use", f"{self.tool_sock} exists: a server of yours may be on it; this check will not replace it (--no-guest-leg skips this leg)")
        ok, sb = self.api("create: a sandbox with the grant (grant_set tools)", "POST", "/v1/sandboxes", 201,
                          {"task": self.task("mcp-check"), "grant_set": "tools", "profile": "deny-all", "vcpus": 1})
        if not ok:
            return
        self.name = sb["name"]
        self.want("create: its grants are tools.mcp alone", sb.get("grants") == ["tools.mcp"], json.dumps(sb.get("grants")))
        try:
            alive = self.guest_life()
            self.drop()
            if alive:
                self.mixed("an explicit list: the read set's names and tools.mcp", {"grants": self.read_names + ["tools.mcp"]},
                           sorted(self.read_names + ["tools.mcp"]))
                if self.mode:
                    self.mixed("grant_set work (HOSTSIDE_HOLD_TOOLS_IN_SETS=1: it holds tools.mcp)", {"grant_set": "work"}, None)
                if self.has_agent:
                    self.think_leg()
                    self.cli_leg()
        finally:
            self.drop()
            self.stop_tool()

    def mixed(self, label, sel, want_grants):
        """A sandbox with git and tools.mcp at once: it calls the host's MCP server and clones."""
        body = {"task": self.task("mcp-check-mixed"), "profile": "deny-all", "vcpus": 1}
        body.update(sel)
        ok, sb = self.api(f"create: {label}", "POST", "/v1/sandboxes", 201, body)
        if not ok:
            return
        self.name = sb["name"]
        try:
            self.want(f"{label}: it holds git.fetch and tools.mcp" + ("" if want_grants is None else ", exactly the list"),
                      "tools.mcp" in sb.get("grants", []) and "git.fetch" in sb.get("grants", [])
                      and (want_grants is None or sorted(sb["grants"]) == want_grants), json.dumps(sb.get("grants")))
            init = rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}})
            self.g(f"{label}: tools.mcp answers", "POST", "tools.mcp/mcp", init)
            kind = None if self.no_code_host else self.which("git.fetch", self.STAND_IN, self.REAL_CODE_HOST)
            if self.no_code_host:
                self.say(True, f"{label}: the git clone is skipped", "--no-code-host: no call is made to the code host")
            elif kind == "real":
                self.say(True, f"{label}: the git clone is skipped", "the gateway says the code host is GitHub itself (HOSTSIDE_HOLD_GH_*): no call is made to it")
            elif kind is None:
                self.say(False, f"{label}: which code host this is", "the gateway did not say (GET /_grants failed, git.fetch is not granted, or its description is neither of the two): the clone was not run")
            else:
                self.cmd(f"{label}: and git clones cap::github/test-org/test-repo",
                         "cd /work/sandbox && git clone -q cap::github/test-org/test-repo && git -C test-repo log --oneline -1")
        finally:
            self.drop()

    def think_leg(self):
        """grant_set think (HOSTSIDE_CLAUDE_BIN): git.fetch and the reads, tools.mcp and the model grants, and no
        write: a github.pr call is refused (not_granted), a git push fails, and tools.mcp answers. The push is
        tried only where the gateway says the code host is the stand-in (it is refused anyway)."""
        want = sorted(self.read_names + ["tools.mcp", "model.count_tokens", "model.messages"])
        ok, doc = self.api("status: the set think", "GET", "/v1/status", 200)
        sets = doc.get("grant_sets", {}) if isinstance(doc, dict) else {}
        self.want("status: think is the read set's names, tools.mcp and the two model grants", sets.get("think") == want, json.dumps(sets.get("think")))
        if not ok or sets.get("think") != want:
            return
        ok, sb = self.api("think: create a sandbox with grant_set think", "POST", "/v1/sandboxes", 201,
                          {"task": self.task("mcp-think"), "grant_set": "think", "profile": "deny-all", "vcpus": 1})
        if not ok:
            return
        self.name = sb["name"]
        try:
            gr = sb.get("grants", [])
            ok = sorted(gr) == want and not (set(gr) & {"git.push", "github.pr", "github.pr.comment", "github.pr.close", "github.pr.update"})
            self.want("think: its grants are the read set's, tools.mcp and the two model grants, and none of git.push, github.pr, github.pr.comment, github.pr.close, github.pr.update",
                      ok, json.dumps(gr))
            if not ok:
                return  # an unexpected write grant: nothing is called
            self.g("think: tools.mcp answers", "POST", "tools.mcp/mcp",
                   rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}}))
            self.g("think: a github.pr call (open a pull request) is refused (not_granted)", "POST", "github.pr/repos/test-org/test-repo/pulls",
                   b'{"title":"think","head":"bot/think","base":"trunk"}', status=403, refusal="not_granted")
            kind = None if self.no_code_host else self.which("git.fetch", self.STAND_IN, self.REAL_CODE_HOST)
            if kind == "stand-in":
                made, _, _ = self.cmd("think: a local repository with a commit (git init, add, commit)",
                                      "mkdir -p /work/sandbox/think-check && cd /work/sandbox/think-check && git init -q && echo x > f && git add f && "
                                      "git -c user.name=t -c user.email=t@example.org commit -q -m think")
                if made:
                    code, so, se, st = self.run("cd /work/sandbox/think-check && git push --porcelain --no-verify -- cap::github/test-org/test-repo HEAD:refs/heads/bot/think-check")
                    pushed = any("[new branch]" in l for l in so.splitlines())
                    self.say(st == 200 and code not in (None, 0) and not pushed and "not_granted" in se, "think: git push is refused by the gateway (not_granted), no branch made",
                             f"HTTP {st}, exit {code}, stderr={(se.strip().splitlines() or [''])[-1][:200]!r}")
            elif self.no_code_host or kind == "real":
                self.say(True, "think: git push is not tried", "--no-code-host" if self.no_code_host else "the code host is GitHub itself")
            else:
                self.say(False, "think: which code host this is", "the gateway did not say: the push was not tried")
        finally:
            self.drop()

    MODEL_STAND_IN = "Model: the stack's stand-in."
    MODEL_REAL = "Model: a service (HOSTSIDE_HOLD_MODEL_BASE)."

    def cli_leg(self):
        """Anthropic's own CLI in a guest, as an MCP client of the host's server (tools.mcp, through the relay) and
        of the model stand-in (model.messages), which scripts a tool_use for whoami and then echoes the tool_result.
        Skipped (a line saying so) when the gateway says the model is a real service (HOSTSIDE_HOLD_MODEL_*): it would
        assert an echo that is not there and spend money. When the gateway does not say, a failed step, and no CLI."""
        base = f"http://127.0.0.1:{RELAY_PORT}"
        ok, sb = self.api("cli: create a sandbox with grant_set agent (the CLI's bundle)", "POST", "/v1/sandboxes", 201,
                          {"task": self.task("mcp-cli"), "grant_set": "agent", "profile": "deny-all", "vcpus": 2, "mem_mb": 1024, "disk_mb": 2048, "timeout_ms": 900000})
        if not ok:
            return
        self.name = sb["name"]
        n = self.name
        try:
            # The leg asserts the scripted stand-in's echo, and would spend money on a real model API
            # (HOSTSIDE_HOLD_MODEL_*): which the model is, is asked of the gateway itself (the menu's description of
            # model.messages, GET /_grants from the guest). Skipped only when the gateway says the real service;
            # when it does not say, that is a failed step, and the CLI is not run either.
            kind = self.which("model.messages", self.MODEL_STAND_IN, self.MODEL_REAL)
            if kind == "real":
                print("SKIP  cli: the gateway says the model is a real service (HOSTSIDE_HOLD_MODEL_*): "
                      "this leg asserts the scripted stand-in's echo and would spend money; it was not run", flush=True)
                return
            if kind is None:
                self.say(False, "cli: which model this is", "the gateway did not say (GET /_grants failed, model.messages is not granted, or its description is neither of the two): the CLI was not run")
                return
            cwd = "/work/sandbox"
            ok, so, se = self.cmd("cli: the CLI is in the guest (a file of the read-only bundle, copied to the workspace)",
                                  f"mkdir -p {cwd} && cp /opt/bundle/claude {cwd}/claude && chmod 0755 {cwd}/claude && "
                                  f"cd {cwd} && HOME=/home/sandbox ./claude --version", timeout_ms=180000)
            if not ok:
                return
            ok, so, se = self.cmd("cli: the relay is up",
                                  f"cd {cwd}; setsid hostside-gateway-relay --port {RELAY_PORT} > relay.log 2>&1 < /dev/null &\n"
                                  f"for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/{RELAY_PORT}) 2>/dev/null && exit 0; sleep 0.1; done; cat {cwd}/relay.log; exit 1")
            if not ok:
                return
            cfg = {"mcpServers": {"bot": {"type": "http", "url": f"{base}/call/tools.mcp/mcp"}}}
            prompt = "Call the whoami tool of the MCP server named bot, then say what it answered."
            script = (
                f"cd {cwd} && cat > mcp.json <<'JSON'\n{json.dumps(cfg)}\nJSON\n"
                "export HOME=/home/sandbox CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 ANTHROPIC_API_KEY=guest-dummy-key NO_COLOR=1 ENABLE_TOOL_SEARCH=false "
                f"ANTHROPIC_BASE_URL={base}/call/model.messages\n"
                "s=$(date +%s); timeout -k 5 170 ./claude -p " + repr(prompt) + " --mcp-config mcp.json --strict-mcp-config "
                "--allowedTools mcp__bot__whoami --output-format json > cli.out 2> cli.err < /dev/null; rc=$?; "
                "echo rc=$rc; echo seconds=$(( $(date +%s) - s )); echo '--- stdout'; head -c 1048576 cli.out; echo; echo '--- stderr'; head -c 1500 cli.err")
            code, so, se, st = self.run(script, 200000)
            head, _, tail = so.partition("--- stdout")
            rc = (re.search(r"rc=(\d+)", head) or [None, None])[1]
            secs = (re.search(r"seconds=(\d+)", head) or [None, None])[1]
            out_text, _, err_text = tail.partition("--- stderr")
            print(f"     the CLI: rc {rc}, {secs} s, stdout {len(out_text.strip())} bytes, stderr: {err_text.strip()[:300]!r}", flush=True)
            result = ""
            try:
                result = json.loads(out_text.strip().splitlines()[0]).get("result", "")
            except (ValueError, IndexError, AttributeError):
                pass
            if not isinstance(result, str):
                self.say(False, "cli: the JSON result is text", type(result).__name__)
                result = ""
            print(f"     its result: {result[:300]!r}", flush=True)
            self.want("cli: exit 0, and a JSON result", st == 200 and rc == "0" and bool(result), f"HTTP {st}, rc {rc}")
            self.want("cli: the result carries what whoami said (the scripted model echoed the tool_result): this sandbox, caller vm",
                      n in result and "vm" in result and "tool result" in result, repr(result[:200]))
            try:
                log = [r for r in self.tool_log() if r.get("path") == "/mcp" and r.get("capability", {}).get("capability-sandbox") == n]
            except (ValueError, KeyError, TypeError, OSError, IndexError) as e:
                self.say(False, "cli: the MCP stand-in's log can be read", type(e).__name__)
                return
            seen = [(r.get("method"), r.get("rpc"), r.get("tool"), r.get("status")) for r in log]
            print(f"     the MCP stand-in saw, for this sandbox: {seen}", flush=True)
            self.want("cli: the MCP stand-in saw initialize, tools/list and tools/call of whoami, all from Capability-Caller vm, client dev, this sandbox",
                      {"initialize", "tools/list"} <= {r.get("rpc") for r in log} and any(r.get("rpc") == "tools/call" and r.get("tool") == "whoami" for r in log)
                      and all(r["capability"].get("capability-caller") == "vm" and r["capability"].get("capability-client") == "dev" for r in log), f"{len(log)} requests")
        finally:
            self.drop()

    def guest_life(self):
        n = self.name
        self.say(True, "sandbox", n)
        self.g("guest, nothing on tool.sock: a call is an upstream error (502)", "POST", "tools.mcp/mcp",
               rpc("initialize", 1, {}), status=502, refusal="upstream_error")
        if not self.start_tool():
            return False
        init = rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}})
        for via, label in (("sock", "$HOSTSIDE_CAP_SOCK"), ("relay", "hostside-gateway-relay")):
            if via == "relay":
                ok, so, se = self.cmd("guest: start hostside-gateway-relay --port %d" % RELAY_PORT,
                                      f"setsid hostside-gateway-relay --port {RELAY_PORT} > /tmp/relay.log 2>&1 < /dev/null & "
                                      f"for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/{RELAY_PORT}) 2>/dev/null && exit 0; sleep 0.1; done; cat /tmp/relay.log; exit 1")
                if not ok:
                    return False
            st, h, out = self.g(f"guest via {label}: initialize", "POST", "tools.mcp/mcp", init, via=via)
            sid = h.get("mcp-session-id")
            self.want(f"guest via {label}: the Mcp-Session-Id comes back", bool(sid), repr(sid))
            if not sid:
                return False
            hs = f"-H 'Mcp-Session-Id: {sid}'"
            self.g(f"guest via {label}: notifications/initialized is 202", "POST", "tools.mcp/mcp", rpc("notifications/initialized"), hs, via, 202)
            st, h, out = self.g(f"guest via {label}: tools/list", "POST", "tools.mcp/mcp", rpc("tools/list", 2), hs, via)
            try:
                self.want(f"guest via {label}: three tools", len(json.loads(out)["result"]["tools"]) == 3)
            except (ValueError, KeyError, TypeError):
                self.say(False, f"guest via {label}: tools/list is JSON-RPC", repr(out[:200]))
            st, h, out = self.g(f"guest via {label}: tools/call whoami", "POST", "tools.mcp/mcp",
                                rpc("tools/call", 3, {"name": "whoami", "arguments": {}}), hs, via)
            try:
                who = json.loads(json.loads(out)["result"]["content"][0]["text"])
                self.want(f"guest via {label}: whoami says Capability-Caller vm, client dev, this sandbox, a session; peer uid the gateway's",
                          who.get("caller") == "vm" and who.get("client") == "dev" and who.get("sandbox") == n
                          and bool(who.get("session")) and who.get("name") == "tools.mcp" and who.get("peer_uid") == self.gw, json.dumps(who, sort_keys=True))
            except (ValueError, KeyError, TypeError, IndexError):
                self.say(False, f"guest via {label}: whoami's answer", repr(out[:200]))
            self.g(f"guest via {label}: DELETE ends the session (204)", "DELETE", "tools.mcp/mcp", None, hs, via, 204)
            st, h, out = self.g(f"guest via {label}: GET reaches the server, which says 405", "GET", "tools.mcp/mcp", None, hs, via, 405)
            self.want(f"guest via {label}: the 405 is the server's, unchanged (its Allow and body; no Capability-Refusal)",
                      h.get("capability-refusal") is None and h.get("allow") == "POST, DELETE" and out.strip() == '{"error": "POST or DELETE"}',
                      f"Allow {h.get('allow')!r}, refusal {h.get('capability-refusal')!r}, body {out.strip()[:80]!r}")
        # Refusals.
        for path, method, word in (("tools.mcp/other", "POST", "scope"), ("tools.mcp/mcpx", "POST", "scope"),
                                   ("tools.mcp", "POST", "scope"), ("tools.mcp/mcp", "PUT", "bad_request")):
            self.g(f"guest: {method} /call/{path} is refused ({word})", method, path, rpc("ping", 1) if method == "POST" else None,
                   status=403 if word == "scope" else 405, refusal=word)
        # What the stand-in saw.
        try:
            log = [r for r in self.tool_log() if r.get("path") == "/mcp"]
            vm = [r for r in log if r.get("capability", {}).get("capability-caller") == "vm"]
            self.want("guest: the stand-in saw every call with Capability-Caller vm, client dev, this sandbox, and the gateway's uid as its peer",
                      len(vm) >= 6 and len(vm) == len(log) and all(r["capability"].get("capability-client") == "dev"
                      and r["capability"].get("capability-sandbox") == n and r["capability"].get("capability-name") == "tools.mcp"
                      and r.get("peer_uid") == self.gw for r in vm), f"{len(vm)} of {len(log)} requests")
            self.want("guest: no Authorization reached it", all(r.get("authorization_count") == 0 for r in log))
            self.want("guest: its GETs reached it (one per way in)", sum(1 for r in log if r.get("method") == "GET") == 2,
                      str(sum(1 for r in log if r.get("method") == "GET")))
        except (OSError, ValueError, KeyError, IndexError) as e:
            self.say(False, "guest: the stand-in's log", f"{type(e).__name__}: {e}")
        return True


def main():
    ap = argparse.ArgumentParser()
    # compat(HS-36): SB_HOLD_DIR is the old name of HOSTSIDE_HOLD_DIR; read second
    ap.add_argument("--dir", default=(os.environ.get("HOSTSIDE_HOLD_DIR") or os.environ.get("SB_HOLD_DIR", "")), help="the stack's HOSTSIDE_HOLD_DIR")
    ap.add_argument("--gateway-uid", type=int, default=930000, help="the gateway's uid, as the stack's block says (930000)")
    ap.add_argument("--real-upstream", action="store_true", help="the host leg's upstream is a service, not the stand-in: run only what any MCP server must satisfy and what the gateway decides, no tools/call, no body printed")
    ap.add_argument("--no-code-host", action="store_true", help="make no call to the code host (the guests' git clone is skipped); automatic when the stack's code host is not the stand-in")
    ap.add_argument("--no-host-leg", action="store_true")
    ap.add_argument("--no-guest-leg", action="store_true")
    a = ap.parse_args()
    api = os.path.join(a.dir, "dev", "api.sock")
    if not a.dir or not os.path.exists(api):
        print(f"{api} is not there: is the stack up (HOSTSIDE_HOLD=1 scripts/kvm_proof.sh)?", file=sys.stderr)
        return 2
    # A SIGTERM ends the run as an exit does, so that the finally blocks run: the stand-in server stops, tool.sock
    # goes, and the sandboxes are deleted (SIGINT already does as much).
    interrupted = []

    def on_signal(signum, frame):
        interrupted.append(signum)
        # The first SIGTERM or SIGINT ends the run as an exit does, so that the cleanup runs. After it both signals
        # get a handler that does nothing (not SIG_IGN, which a child process such as curl would inherit and
        # which would make a hung cleanup call unkillable): a second signal cannot cut the cleanup short.
        signal.signal(signal.SIGTERM, lambda *_: None)
        signal.signal(signal.SIGINT, lambda *_: None)
        sys.exit(128 + signum)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    c = McpCheck(api, a.dir, a.gateway_uid)
    c.no_code_host = a.no_code_host
    if not a.real_upstream and not a.no_host_leg:
        # The stand-in's steps run only where the gateway itself says the upstream is the stand-in
        # (the menu's description of jira.mcp, which the stack writes and GET /_grants returns):
        # anything else, an unreadable answer included, and they are not run.
        try:
            st, _, out, _ = raw_http(os.path.join(a.dir, "dev", "cap.sock"), "GET", "/_grants")
            desc = json.loads(out)["capabilities"]["jira.mcp"].get("description", "") if st == 200 else ""
            if not isinstance(desc, str):
                desc = ""
        except Exception as e:  # noqa: BLE001 - any failure means: do not run them
            desc = ""
            print(f"GET /_grants over cap.sock did not answer as expected ({type(e).__name__})", file=sys.stderr)
        if not desc.endswith("Upstream: the stack's stand-in."):
            if desc.endswith("Upstream: a service (HOSTSIDE_HOLD_MCP_BASE)."):
                print("the gateway says jira.mcp's upstream is a real service (HOSTSIDE_HOLD_MCP_BASE): "
                      "run with --real-upstream (the neutral checks) or --no-host-leg; the stand-in's checks would make calls a service may not like", file=sys.stderr)
                return 2
            print("FAIL: the gateway does not say which upstream jira.mcp has (GET /_grants failed, jira.mcp is not granted, "
                  "or its description is neither of the two): the host leg was not run", file=sys.stderr)
            return 1
    try:
        if a.real_upstream and not a.no_host_leg:
            c.real_host_leg()
        elif not a.no_host_leg:
            c.host_leg()
        if not a.no_host_leg:
            c.host_pr()  # only where the host caller holds github.pr (HOSTSIDE_HOLD_HOST_PR=1), and only on the stand-in code host
        if not a.no_guest_leg:
            c.guest_leg()
    finally:
        try:
            c.drop()
        finally:
            try:
                c.stop_tool()
            finally:
                if interrupted and c.created_any:
                    time.sleep(10)  # a create in flight when the signal landed may still be finishing at the broker
                    c.sweep()
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} step(s) went wrong")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())

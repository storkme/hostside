"""A tiny client for the held stack, for the walkthroughs in docs/walkthroughs.md. Standard library only.

Not reading material: a walkthrough reads top to bottom without this. What is here is what any client
would write once: HTTP over a unix socket, a sandbox that is deleted when the block ends, a command in
a guest, a call to a capability from a guest, a few lines that say `ok` or stop, and a small MCP server
for a walkthrough to offer tools with.
"""
import contextlib
import http.client
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer

GATEWAY_UID = 930000  # the gateway's uid in the held stack's container: what a tool server on tool.sock sees as the peer
STAND_IN_CODE_HOST = "Code host: the stack's stand-in."
STAND_IN_MODEL = "Model: the stack's stand-in."
STAND_IN_MCP = "Upstream: the stack's stand-in."
SKIPPED = 3  # a walkthrough's exit code for "this stack cannot run me" (the runner counts it as not a failure)


class Unix(http.client.HTTPConnection):
    def __init__(self, path, timeout=300):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def request(sock, method, path, body=None, headers=None, timeout=300):
    """(status, {lowercase header: value}, body bytes). A dict body is sent as JSON."""
    h = dict(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    c = Unix(sock, timeout)
    try:
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        c.close()


def say(text):
    print(text, flush=True)


def expect(cond, what, detail=""):
    """`ok  <what>`, or `FAIL <what>` and the walkthrough stops with exit 1."""
    print(("ok   " if cond else "FAIL ") + what + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        sys.exit(1)


def failed(code):
    """A command that ran in the guest and exited non-zero. `None` is a command that never ran or never ended (the
    broker did not answer 200, or sent no exit code): that is not a refusal, and no walkthrough counts it as one."""
    return isinstance(code, int) and code != 0


def skip(why):
    print("SKIP " + why, flush=True)
    sys.exit(SKIPPED)


class Sandbox:
    def __init__(self, stack, doc):
        self.stack, self.doc, self.name = stack, doc, doc["name"]

    def run(self, script, timeout_ms=120000):
        """Run a bash script in the guest: (exit code, stdout, stderr)."""
        st, _, out = request(self.stack.api_sock, "POST", f"/v1/sandboxes/{self.name}/commands",
                             {"command": "bash", "args": ["-c", script], "timeout_ms": timeout_ms}, timeout=timeout_ms / 1000 + 30)
        if st != 200:
            return None, "", out.decode("utf-8", "replace")
        lines = [json.loads(l) for l in out.decode().splitlines() if l.strip()]
        text = lambda s: "".join(l.get("data", "") for l in lines if l.get("stream") == s)
        return (lines[-1].get("exit_code") if lines else None), text("stdout"), text("stderr")

    def call(self, method, capability_path, body=None, headers=()):
        """A call to a capability from the guest, over the guest's one socket, $HOSTSIDE_CAP_SOCK:
        (HTTP status, {lowercase header: value}, body text)."""
        hdr = "".join(f" -H {json.dumps(h)}" for h in headers)
        data = ""
        if body is not None:
            data = "cat > /tmp/body <<'EOF'\n" + (body if isinstance(body, str) else json.dumps(body)) + "\nEOF\n"
        code, so, se = self.run(data + f'curl -sS -i --max-time 60 --unix-socket "$HOSTSIDE_CAP_SOCK" -X {method}{hdr} '
                                + ("-H 'Content-Type: application/json' --data-binary @/tmp/body " if body is not None else "")
                                + f"http://localhost/call/{capability_path}")
        head, _, rest = so.partition("\r\n\r\n")
        lines = head.split("\r\n")
        headers_in = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        return (int(lines[0].split()[1]) if lines[0].startswith("HTTP") else None), headers_in, rest

    def grants(self, grant_set):
        st, _, out = request(self.stack.api_sock, "PUT", f"/v1/sandboxes/{self.name}/grants", {"grant_set": grant_set})
        return st, json.loads(out or b"{}")


class Stack:
    """The held stack at $HOSTSIDE_HOLD_DIR (HOSTSIDE_HOLD=1 scripts/kvm_proof.sh): the broker's API as client `dev`, and the
    gateway's socket for the same caller."""

    def __init__(self, hold_dir):
        self.dir = hold_dir
        self.api_sock = os.path.join(hold_dir, "dev", "api.sock")
        self.cap_sock = os.path.join(hold_dir, "dev", "cap.sock")
        self.tool_sock = os.path.join(hold_dir, "dev", "tool.sock")
        if not os.path.exists(self.api_sock):
            say(f"{self.api_sock} is not there: is the stack up (HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_DIR=... scripts/kvm_proof.sh)?")
            sys.exit(2)

    def status(self):
        return json.loads(request(self.api_sock, "GET", "/v1/status")[2])

    @contextlib.contextmanager
    def sandbox(self, **body):
        """A sandbox, deleted when the block ends, whatever happens in it."""
        body = {"profile": "deny-all", "vcpus": 1, **body}
        st, _, out = request(self.api_sock, "POST", "/v1/sandboxes", body)
        held = body.get("grant_set") or (f"grants {body['grants']}" if "grants" in body else "no grants")
        expect(st == 201, f"create a sandbox ({held})", f"HTTP {st} {out[:200]!r}")
        sb = Sandbox(self, json.loads(out))
        try:
            yield sb
        finally:
            request(self.api_sock, "DELETE", f"/v1/sandboxes/{sb.name}")

    def only_stand_in(self, sb, capability="git.fetch", word=STAND_IN_CODE_HOST):
        """Stops the walkthrough unless the gateway itself says (GET /_grants, from the guest, or from the host's own socket
        when `sb` is None) that this capability is on the stack's stand-in: the walkthroughs push, open pull requests, call a
        hosted service and call a model, which only the stand-in may be sent."""
        if sb is None:
            so = request(self.cap_sock, "GET", "/_grants")[2]
        else:
            so = sb.run('curl -sS --max-time 20 --unix-socket "$HOSTSIDE_CAP_SOCK" http://localhost/_grants')[1]
        try:
            d = json.loads(so)["capabilities"][capability]["description"]
        except (ValueError, KeyError, TypeError):
            d = ""
        if not (isinstance(d, str) and d.endswith(word)):
            say(f"{capability} is not on the stack's stand-in (or the gateway did not say): this walkthrough would spend, publish or call a real service, so it stops here")
            sys.exit(2)


# ---- a small MCP server to offer tools with (walkthroughs 3 and 4) -------------------------------------------

class ToolServer:
    """An MCP server (streamable HTTP, JSON replies) on a unix socket, for the gateway to forward to. `tools` is
    {name: function(arguments, who)}, where `who` is what the gateway stamped on the request (Capability-*). Only
    the gateway's uid is let in: the peer's uid is read from the socket (SO_PEERCRED), as a real server should."""

    def __init__(self, path, tools, allow_uids):
        self.path, self.tools, self.allow, self.seen = path, tools, set(allow_uids), []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a):
                pass

            def do_POST(self):
                _, _, uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                who = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith("capability-")}
                outer.seen.append((uid, body.get("method"), who))
                if uid not in outer.allow:
                    return self.reply(403, {"error": "peer uid not admitted"})
                m, p, rid = body.get("method"), body.get("params") or {}, body.get("id")
                if m == "initialize":
                    res = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "walkthrough-tools", "version": "0"}}
                elif m == "tools/list":
                    res = {"tools": [{"name": n, "description": f.__doc__ or n, "inputSchema": {"type": "object", "properties": {}}} for n, f in outer.tools.items()]}
                elif m == "tools/call":
                    res = {"content": [{"type": "text", "text": outer.tools[p["name"]](p.get("arguments") or {}, who)}]}
                else:  # a notification
                    return self.reply(202, None)
                self.reply(200, {"jsonrpc": "2.0", "id": rid, "result": res})

            def reply(self, status, doc):
                data = json.dumps(doc).encode() if doc is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Mcp-Session-Id", "walkthrough-session")
                self.end_headers()
                self.wfile.write(data)

        class Server(ThreadingMixIn, UnixStreamServer):
            daemon_threads = True

        if os.path.lexists(path):
            say(f"{path} exists: a server of yours may be on it; the walkthrough will not replace it")
            sys.exit(2)
        self.server = Server(path, Handler)
        os.chmod(path, 0o666)  # the gateway connects as another uid; the directory is the wall, SO_PEERCRED the check
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        with contextlib.suppress(OSError):
            os.unlink(self.path)


def rpc(method, rid=None, params=None):
    d = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        d["id"] = rid
    if params is not None:
        d["params"] = params
    return d


def sse_json(body):
    """The JSON of an MCP answer, whether it came as plain JSON or as one event stream."""
    text = body.decode() if isinstance(body, bytes) else body
    datas = [l[5:].strip() for l in text.splitlines() if l.startswith("data:")]
    return json.loads(datas[-1] if datas else text)


def open_stack():
    """The stack named by --dir (default $HOSTSIDE_HOLD_DIR), the first thing every walkthrough does."""
    import argparse
    ap = argparse.ArgumentParser()
    # compat(HS-36): SB_HOLD_DIR is the old name of HOSTSIDE_HOLD_DIR; read second
    ap.add_argument("--dir", default=(os.environ.get("HOSTSIDE_HOLD_DIR") or os.environ.get("SB_HOLD_DIR", "")), help="the stack's HOSTSIDE_HOLD_DIR")
    ap.add_argument("--real-network", action="store_true", help="walkthrough 6 only: yes, make real requests to the public crate registry")
    a = ap.parse_args()
    stack = Stack(a.dir)
    stack.real_network = a.real_network
    return stack


def refusal(text):
    """The line of a failed command's stderr that says who refused and why."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return next((l for l in lines if "refused" in l), lines[-1] if lines else "")

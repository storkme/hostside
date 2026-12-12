#!/usr/bin/env -S python3 -I
"""A stand-in MCP server (Model Context Protocol, the streamable-HTTP transport) for the
capability gateway's local stack (docs/cap.md, *A local stack to develop a consumer against*).

A TEST STAND-IN, NOT A SERVER TO DEPLOY. It is bounded only as far as a local test needs (32
connections at a time, 16 KiB of headers, 30 s to send a request, 1000 sessions kept, 8 MiB a
body), speaks no TLS, and a bearer on loopback is all the protection it has.

One process, the standard library alone, in the style of scripts/mock_model_api.py. It is
the upstream of the held stack's `jira.mcp` capability (TCP on loopback, a bearer required)
and the tool behind its `tools.mcp` capability (a Unix socket, the gateway's uid admitted).
It is nothing of a real server's tools; it is enough MCP to prove the plumbing.

Where it listens:

  --tcp 127.0.0.1:PORT --token-file FILE
      Plain HTTP on loopback. Every request must carry `Authorization: Bearer <the one line of
      FILE>`, or it is 401. The log (below) says, for each request, whether the bearer was the
      right one, how many Authorization headers came, and whether any header's value held one
      of the --dummy strings (a caller's own credential, which must never get here). The
      token itself is never written anywhere.
  --unix PATH [--allow-uid N ...]
      A Unix socket, mode 0666 as scripts/cap_tool.py makes its own: the peer's uid, read by
      SO_PEERCRED on every connection, is the control. A peer whose uid is not one of the
      --allow-uid (the gateway's, and your own to read the log) is closed unread. --allow-uid
      is required, or --allow-any-uid to say that every uid may. Each request's peer uid is logged.

What it speaks (JSON-RPC 2.0 in a POST body, one message a request). Two styles, `--style`,
by default `vendor` on --tcp and `plain` on --unix:

  initialize                  a new `Mcp-Session-Id` header
  notifications/initialized   202, no body, no content-type
  tools/list                  `echo`, `whoami`, `slow_echo`; in the vendor style also pad_NN
                              tools, so that the list is --pad-kb (40) KB
  tools/call                  echo {text}: the text back. whoami: the Capability-Client,
                              Capability-Caller, Capability-Sandbox, Capability-Session,
                              Capability-Scope and Capability-Name this request carried, and the
                              peer's uid (on the Unix socket). slow_echo {text}: chunked, one
                              event a chunk, --event-gap-ms apart: two notifications/progress,
                              then the result (an extra: a real server need not do this)
  ping                        {}

`plain` (what a small server of one's own does; the guest leg): the answer is application/json
with a Content-Length. A request after `initialize` must carry a session id that the server
knows (400 without one, 404 for another). DELETE ends the session: 204. GET is 405 with
`Allow: POST, DELETE`. The only path is --mcp-path (default /mcp); any other is 404 and logged.

`vendor` (as a hosted MCP service was seen to behave; the host leg; default path /v2/mcp):
  - a POST must say `Accept` with both application/json and text/event-stream, or it is 406 and
    a JSON-RPC error body;
  - a request is answered 200 `text/event-stream` with exactly one `event: message` (a
    Content-Length): the JSON-RPC errors, an unknown method and a tool that does not exist
    (result.isError true) too;
  - no `Mcp-Session-Id` on a request that is not `initialize` is 400; one that is there is
    accepted, whatever it says, and after DELETE as well (as the service does);
  - protocolVersion is 2025-06-18; Mcp-Protocol-Version is not required;
  - no or a wrong bearer: 401, `{"error":"invalid_token"}` and a WWW-Authenticate header;
  - DELETE: 200, empty. GET with a session and `Accept: text/event-stream`: 200, an event
    stream held open with no events for --get-hold-secs (3), then ended; without them, 405.

`GET /_mock/log` (any transport) is what it has seen, as JSON: each request's method, path,
the NAMES of its headers, the values of the few that are not secrets, the JSON-RPC method and
tool, the status, and for a stream each event's name and the milliseconds after the request
that it was written. With --test-hooks, for a caller that can reach this server only through a
gateway: `tools/call` of `mock_log` (not in tools/list) returns the same document as text, and
a request whose `Mcp-Protocol-Version` is `mock-force-401` is answered as if its bearer were
wrong (a header the gateway carries, where it cannot carry a bad bearer).

Usage:
  scripts/mock_mcp.py --tcp 127.0.0.1:19477 --token-file mcp.token [--test-hooks]
  scripts/mock_mcp.py --unix $HOSTSIDE_HOLD_DIR/dev/tool.sock --allow-uid 930000 --allow-uid $(id -u)
"""

import argparse
import http.client
import hmac
import json
import os
import secrets
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

# A test's bounds, not a server's: the header reader of the standard library takes 100 lines of 64 KiB.
http.client._MAXLINE = 8192
http.client._MAXHEADERS = 64
BODY_MAX = 8 << 20
HEADERS_MAX = 16384
CONNS_MAX = 32
SESSIONS_MAX = 1000
READ_DEADLINE_SECS = 30
LOG_MAX = 2000
SEEN_VALUES = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version", "user-agent")
CAP_HEADERS = ("capability-client", "capability-caller", "capability-sandbox", "capability-session", "capability-scope", "capability-name")
TOOLS = [
    {"name": "echo", "description": "Says the text back.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "whoami", "description": "Says which Capability-* headers this request carried, and the peer's uid.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "slow_echo", "description": "Says the text back as an event stream: two progress events, then the result.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
]


class State:
    def __init__(self, args):
        self.token = None
        if args.token_file:
            with open(args.token_file, "rb") as f:
                self.token = f.read().strip()
            if not self.token:
                sys.exit("mock_mcp: --token-file is empty")
        self.dummies = [d.encode() for d in args.dummy]
        self.allow = set(args.allow_uid)
        self.gap = args.event_gap_ms / 1000.0
        self.path = args.mcp_path
        self.vendor = args.style == "vendor"
        self.pad = args.pad_kb if self.vendor else 0
        self.get_hold = args.get_hold_secs
        self.hooks = args.test_hooks
        self.lock = threading.Lock()
        self.requests = []
        self.sessions = {}
        self.conns = threading.BoundedSemaphore(CONNS_MAX)

    def add_session(self, sid):
        with self.lock:
            self.sessions[sid] = True
            while len(self.sessions) > SESSIONS_MAX:
                del self.sessions[next(iter(self.sessions))]

    def begin(self, h, path, query, peer_uid):
        auths = h.headers.get_all("authorization") or []
        if not auths:
            verdict = "missing"
        elif self.token is not None and len(auths) == 1 and hmac.compare_digest(auths[0].encode(), b"Bearer " + self.token):
            verdict = "gateway"
        else:
            verdict = "other"
        entry = {
            "method": h.command,
            "path": path,
            "query": query,
            "headers": sorted({k.lower() for k in h.headers.keys()}),
            "values": {n: h.headers.get(n) for n in SEEN_VALUES if h.headers.get(n) is not None},
            "capability": {n: h.headers.get(n) for n in CAP_HEADERS if h.headers.get(n) is not None},
            "peer_uid": peer_uid,
            "authorization_count": len(auths),
            "bearer": verdict,
            "dummy_seen": any(d in v.encode() for d in self.dummies for v in h.headers.values()),
            "started": time.monotonic(),
        }
        with self.lock:
            self.requests.append(entry)
            del self.requests[:-LOG_MAX]
        return entry

    def note(self, entry, **fields):
        with self.lock:
            entry.update(fields)

    def snapshot(self):
        with self.lock:
            out = []
            for e in self.requests:
                e = dict(e)
                e.pop("started", None)
                out.append(e)
            return {"requests": out}


STATE = None


def sse(name, data):
    return f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mock-mcp"
    sys_version = ""

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        # One deadline for the whole request, headers and body: a peer that sends a byte at a time is cut.
        self.deadline = threading.Timer(READ_DEADLINE_SECS, self.cut)
        self.deadline.daemon = True
        self.deadline.start()

    def cut(self):
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self.deadline.cancel()
        super().finish()

    def peer_uid(self):
        try:
            creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        except (OSError, AttributeError):
            return None
        return struct.unpack("3i", creds)[1]

    def reply(self, entry, status, body=b"", headers=(), ctype="application/json"):
        self.deadline.cancel()
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        if body:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if entry is not None:
            STATE.note(entry, status=status)
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def rpc_error(self, entry, status, rid, code, message, headers=()):
        self.reply(entry, status, {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}, headers)

    def serve(self):
        self.close_connection = True
        peer = self.peer_uid() if isinstance(self.server, UnixServer) else None
        if STATE.allow and isinstance(self.server, UnixServer) and peer not in STATE.allow:
            return
        if sum(len(k) + len(v) + 4 for k, v in self.headers.items()) > HEADERS_MAX:
            return self.reply(None, 431, {"error": "headers too large"})
        path, _, query = self.path.partition("?")
        if path == "/_mock/log" and self.command == "GET":
            return self.reply(None, 200, STATE.snapshot())
        entry = STATE.begin(self, path, query, peer)
        try:
            self.route(entry, path, peer)
        except (BrokenPipeError, ConnectionResetError):
            STATE.note(entry, aborted=True)
        finally:
            STATE.note(entry, done=True)

    def tools(self):
        tools = list(TOOLS)
        for i in range(STATE.pad * 1024 // 2048):
            tools.append({"name": f"pad_{i:02d}", "description": (f"Padding, tool {i}. " * 120)[:2000],
                          "inputSchema": {"type": "object", "properties": {}}})
        return tools

    def send_rpc(self, entry, rid, result=None, error=None, headers=()):
        """A JSON-RPC answer: an event stream of one event (vendor) or JSON (plain)."""
        doc = {"jsonrpc": "2.0", "id": rid}
        doc.update({"error": error} if error else {"result": result})
        if STATE.vendor:
            return self.reply(entry, 200, sse("message", doc), headers, "text/event-stream")
        return self.reply(entry, 200, doc, headers)

    def route(self, entry, path, peer):
        if STATE.token is not None and (entry["bearer"] != "gateway" or self.headers.get("Mcp-Protocol-Version") == "mock-force-401" and STATE.hooks):
            STATE.note(entry, refused="credential")
            return self.reply(entry, 401, {"error": "invalid_token"}, [(
                "WWW-Authenticate", 'Bearer error="invalid_token", resource_metadata="https://mcp.example.org/.well-known/oauth-protected-resource"')])
        if path != STATE.path:
            return self.reply(entry, 404, {"error": "not here"}, [("x-mock-unexpected", "1")])
        sid = self.headers.get("Mcp-Session-Id")
        if self.command == "DELETE":
            if sid is None:
                return self.reply(entry, 400, {"error": "Mcp-Session-Id"})
            if STATE.vendor:
                return self.reply(entry, 200)
            with STATE.lock:
                known = sid in STATE.sessions
                STATE.sessions.pop(sid, None)
            return self.reply(entry, 204 if known else 404)
        if self.command == "GET" and STATE.vendor and sid and "text/event-stream" in (self.headers.get("Accept") or ""):
            self.deadline.cancel()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            STATE.note(entry, status=200, streaming=True, events=[])
            time.sleep(STATE.get_hold)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return STATE.note(entry, complete=True)
        if self.command != "POST":
            return self.reply(entry, 405, {"error": "POST or DELETE"}, [("Allow", "POST, DELETE")])
        if STATE.vendor:
            accept = (self.headers.get("Accept") or "").lower()
            if "application/json" not in accept or "text/event-stream" not in accept:
                return self.reply(entry, 406, {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Not Acceptable: Client must accept both application/json and text/event-stream"}, "id": None})
        raw = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding") or raw is None or not raw.isdigit() or int(raw) > BODY_MAX:
            return self.reply(entry, 400, {"error": "a body with a Content-Length"})
        data = self.rfile.read(int(raw))
        STATE.note(entry, body_bytes=len(data))
        try:
            msg = json.loads(data)
        except ValueError:
            msg = None
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return self.rpc_error(entry, 400, None, -32700, "one JSON-RPC 2.0 request or notification")
        method, rid, params = msg["method"], msg.get("id"), msg.get("params") or {}
        STATE.note(entry, rpc=method)
        if method == "initialize":
            new = "mock-" + secrets.token_hex(8)
            STATE.add_session(new)
            version = params.get("protocolVersion") if isinstance(params, dict) else None
            if STATE.vendor:
                version = "2025-06-18"
            result = {"protocolVersion": version if isinstance(version, str) else "2025-03-26",
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "mock-mcp", "version": "0"}}
            return self.send_rpc(entry, rid, result, headers=[("Mcp-Session-Id", new)])
        if sid is None:
            return self.reply(entry, 400, {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Request must be an initialize request if no session ID is provided."}, "id": rid}) if STATE.vendor \
                else self.rpc_error(entry, 400, rid, -32600, "Mcp-Session-Id is required")
        if not STATE.vendor:
            with STATE.lock:
                known = sid in STATE.sessions
            if not known:
                return self.rpc_error(entry, 404, rid, -32001, "no such session")
        if rid is None:
            return self.reply(entry, 202)
        if method == "ping":
            return self.send_rpc(entry, rid, {})
        if method == "tools/list":
            return self.send_rpc(entry, rid, {"tools": self.tools()})
        if method != "tools/call" or not isinstance(params, dict):
            return self.send_rpc(entry, rid, error={"code": -32601, "message": "no such method"})
        tool = params.get("name")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        STATE.note(entry, tool=tool if isinstance(tool, str) else None)
        text = args.get("text") if isinstance(args.get("text"), str) else ""
        if tool == "echo":
            return self.result(entry, rid, text)
        if tool == "whoami":
            who = {n.split("-", 1)[1]: self.headers.get(n) for n in CAP_HEADERS}
            who["peer_uid"] = peer
            return self.result(entry, rid, json.dumps(who, sort_keys=True))
        if tool == "mock_log" and STATE.hooks:
            return self.result(entry, rid, json.dumps(STATE.snapshot()))
        if tool == "slow_echo":
            return self.stream(entry, rid, text, params)
        return self.send_rpc(entry, rid, {"content": [{"type": "text", "text": "no such tool"}], "isError": True})

    def result(self, entry, rid, text):
        self.send_rpc(entry, rid, {"content": [{"type": "text", "text": text}], "isError": False})

    def stream(self, entry, rid, text, params):
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        token = meta.get("progressToken", "mock")
        self.deadline.cancel()
        events = [
            ("message", {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": token, "progress": 1, "total": 3}}),
            ("message", {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": token, "progress": 2, "total": 3}}),
            ("message", {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}], "isError": False}}),
        ]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        STATE.note(entry, status=200, streaming=True, events=[])
        begun = entry["started"]
        for i, (name, data) in enumerate(events):
            if i:
                time.sleep(STATE.gap)
            raw = sse(name, data)
            self.wfile.write(b"%x\r\n" % len(raw) + raw + b"\r\n")
            self.wfile.flush()
            with STATE.lock:
                entry["events"].append({"name": name, "sent_ms": int((time.monotonic() - begun) * 1000)})
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
        STATE.note(entry, complete=True)

    do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = serve


class Bounded(socketserver.ThreadingMixIn):
    """At most CONNS_MAX connections at once: one more is closed unanswered."""
    daemon_threads = True
    request_queue_size = 64

    def process_request(self, request, client_address):
        if not STATE.conns.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            STATE.conns.release()


class TcpServer(Bounded, HTTPServer):
    pass


class UnixServer(Bounded, socketserver.UnixStreamServer):

    def get_request(self):
        request, _ = super().get_request()
        return request, ("unix", 0)


def main():
    global STATE
    ap = argparse.ArgumentParser(description="A stand-in MCP server (streamable HTTP): on loopback behind a bearer, or on a Unix socket.")
    where = ap.add_mutually_exclusive_group(required=True)
    where.add_argument("--tcp", metavar="127.0.0.1:PORT", help="loopback address and port; needs --token-file")
    where.add_argument("--unix", metavar="PATH", help="a Unix socket path (made mode 0666; --allow-uid is the control)")
    ap.add_argument("--token-file", help="with --tcp: the one bearer token this accepts: the gateway's")
    ap.add_argument("--allow-uid", type=int, action="append", default=[], help="with --unix: a peer uid that may connect (repeatable)")
    ap.add_argument("--allow-any-uid", action="store_true", help="with --unix: say that every uid may connect (the alternative to --allow-uid)")
    ap.add_argument("--dummy", action="append", default=["caller-own"], help="a string whose appearance in any header's value is recorded (a caller's own credential); repeatable")
    ap.add_argument("--mcp-path", help="the one path it serves (default /v2/mcp on --tcp, /mcp on --unix)")
    ap.add_argument("--style", choices=("vendor", "plain"), help="vendor: event-stream answers, Accept needed (default on --tcp); plain: JSON answers (default on --unix)")
    ap.add_argument("--pad-kb", type=int, default=40, help="vendor style: tools/list is at least this many KB")
    ap.add_argument("--get-hold-secs", type=float, default=3, help="vendor style: how long a GET's event stream is held open")
    ap.add_argument("--event-gap-ms", type=int, default=300, help="between two events of slow_echo")
    ap.add_argument("--test-hooks", action="store_true", help="the `mock_log` tool, and Mcp-Protocol-Version: mock-force-401 (a 401, for a caller that cannot send a bad bearer)")
    args = ap.parse_args()
    if args.tcp and not args.token_file:
        ap.error("--tcp needs --token-file: the host leg's upstream is behind a bearer")
    if args.unix and not args.allow_uid and not args.allow_any_uid:
        ap.error("--unix needs --allow-uid (the gateway's, and your own), or --allow-any-uid to say that every uid may")
    if args.unix and args.allow_uid and args.allow_any_uid:
        ap.error("--allow-uid and --allow-any-uid exclude each other")
    if args.unix and args.token_file:
        ap.error("--token-file goes with --tcp")
    args.style = args.style or ("vendor" if args.tcp else "plain")
    args.mcp_path = args.mcp_path or ("/v2/mcp" if args.tcp else "/mcp")
    STATE = State(args)
    if args.tcp:
        host, _, port = args.tcp.rpartition(":")
        if host not in ("127.0.0.1", "localhost"):
            ap.error("--tcp: loopback alone")
        server = TcpServer((host, int(port)), Handler)
        print(f"mock_mcp listening on http://{host}:{server.server_address[1]}{args.mcp_path} (uid {os.geteuid()})", flush=True)
    else:
        if os.path.lexists(args.unix):
            os.unlink(args.unix)
        server = UnixServer(args.unix, Handler)
        # The file's mode admits anyone to connect; the uid check is the control.
        os.chmod(args.unix, 0o666)
        print(f"mock_mcp listening on {args.unix}{args.mcp_path} (uid {os.geteuid()}, admits uids {sorted(args.allow_uid) or 'any'})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if args.unix and os.path.lexists(args.unix):
            os.unlink(args.unix)


if __name__ == "__main__":
    import signal

    def _term(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _term)
    main()

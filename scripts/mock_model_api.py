#!/usr/bin/env -S python3 -I
"""A stand-in model API for the capability gateway's proof (docs/cap.md,
*A model API behind the gateway*).

It is the upstream of the proof's phase 6 (scripts/kvm_proof.sh,
scripts/cap_smoke.py), and something to point a gateway at by hand. One
process, plain HTTP on a loopback port, the standard library alone. A gateway
reaches it with an `http` upstream that says `allow_private = true` and
`auth = { kind = "header_file", header = "x-api-key", file = … }`.

It speaks as much of Anthropic's Messages API as a coding-agent CLI's
"LLM gateway" setting needs, and is nothing of the real thing's models:

  * `POST /v1/messages`: the request must carry `x-api-key` equal to the
    secret in --key-file, or it is `401` (`authentication_error`), as the real
    API answers a wrong key. The body is a JSON object; `"max_tokens": N` (1 to 200,
    else 3) is how many text deltas come back, `"stream": true` asks for
    server-sent events.
      - not streamed: one JSON message, `Content-Length`;
      - streamed: `Transfer-Encoding: chunked`, `text/event-stream`, each
        event its own chunk, flushed, --event-gap-ms apart (300): message_start,
        ping, content_block_start, ping, N content_block_delta (the first
        delta's text says which `anthropic-version` and `anthropic-beta` the
        request carried), ping, content_block_stop, message_delta,
        message_stop. The request's last event is `message_stop` and nothing
        follows it.
      Either way the answer's headers `x-mock-anthropic-version` and
      `x-mock-anthropic-beta` say what was received.
      The proof may set `mock_stream_lines` (1 to 1000) and
      `mock_event_gap_ms` (0 to 30000) to stream one text delta per line at a
      chosen interval; these fields are only for the stand-in's proof mode.
  * `POST /v1/messages/count_tokens`: the same key rule; `{"input_tokens": N}`.
  * Every other request is `404` and recorded as unexpected: a proof that
    must show a path never reached it looks there.
  * `GET /_mock/log`: what it has seen, as JSON. Each request's method, path,
    its query, the NAMES of its headers, the values of `anthropic-version`,
    `anthropic-beta`, `content-type`, `accept`, `user-agent` and `x-app`, whether it carried an
    `Authorization` header at all, whether `x-api-key` was the real key,
    something else, or missing, whether any header's value held one of the
    --dummy strings (the guest's own stand-in credentials), its body's size,
    its status, its `max_tokens` and `stream`, and for a stream each event's name and the milliseconds after
    the request that it was written, the whole stream's length and sha256, and
    whether the client hung up before it was over.

A second, scripted behaviour, off unless --script-tool-use is given (the held stack's, for a CLI that is
an MCP client): when a `POST /v1/messages` carries a `tools` array with a tool whose name ends with
--tool-suffix (default `whoami`; the CLI names an MCP tool mcp__<server>__<tool>),
  * its first answer is an assistant message of one `tool_use` block for that tool, `stop_reason`
    `tool_use` (for a streamed request: content_block_start, an input_json_delta of `{}`,
    content_block_stop, message_delta, message_stop);
  * once the conversation holds a `tool_result` (in the last message), the answer is a short text,
    `tool result: <the tool_result's text, 300 bytes at most>`, `stop_reason` `end_turn`, so that
    whoever reads the CLI's final answer sees what the tool said.
A request with no such tool is answered as it always was. The log says `scripted` for such a request.

What it never does: write the key, or any header's value but those named
above, anywhere.

Usage:
  scripts/mock_model_api.py --listen 127.0.0.1:19476 --key-file model.key \\
      [--dummy guest-dummy] [--event-gap-ms 300]
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY_MAX = 32 << 20
SEEN_VALUES = ("anthropic-version", "anthropic-beta", "content-type", "accept", "user-agent", "x-app")


class State:
    def __init__(self, args):
        with open(args.key_file, "rb") as f:
            self.key = f.read().strip()
        if not self.key:
            sys.exit("mock_model_api: --key-file is empty")
        self.dummies = [d.encode() for d in args.dummy]
        self.gap = args.event_gap_ms / 1000.0
        self.script = args.script_tool_use
        self.suffix = args.tool_suffix
        self.lock = threading.Lock()
        self.requests = []

    def begin(self, handler, path, query):
        names = sorted({k.lower() for k in handler.headers.keys()})
        key = handler.headers.get("x-api-key")
        if key is None:
            verdict = "missing"
        elif hmac.compare_digest(key.encode(), self.key):
            verdict = "gateway"
        else:
            verdict = "other"
        dummy = any(d in v.encode() for d in self.dummies for v in handler.headers.values())
        entry = {
            "method": handler.command,
            "path": path,
            "query": query,
            "headers": names,
            "values": {n: handler.headers.get(n) for n in SEEN_VALUES if handler.headers.get(n) is not None},
            "x_api_key": verdict,
            "authorization": handler.headers.get("authorization") is not None,
            "dummy_seen": dummy,
            "started": time.monotonic(),
        }
        with self.lock:
            self.requests.append(entry)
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
    server_version = "mock-model-api"
    sys_version = ""

    def log_message(self, *args):
        pass

    def reply(self, entry, status, doc, headers=()):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if entry is not None:
            STATE.note(entry, status=status)
        self.wfile.write(body)

    def echo_headers(self):
        return [
            ("x-mock-anthropic-version", self.headers.get("anthropic-version", "")),
            ("x-mock-anthropic-beta", self.headers.get("anthropic-beta", "")),
        ]

    def serve(self):
        self.close_connection = True
        path, _, query = self.path.partition("?")
        if path == "/_mock/log" and self.command == "GET":
            return self.reply(None, 200, STATE.snapshot())
        entry = STATE.begin(self, path, query)
        try:
            self.route(entry, path)
        except (BrokenPipeError, ConnectionResetError):
            STATE.note(entry, aborted=True)
        finally:
            STATE.note(entry, done=True)

    def body(self, entry):
        raw = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding") or raw is None or not raw.isdigit() or int(raw) > BODY_MAX:
            self.reply(entry, 400, {"type": "error", "error": {"type": "invalid_request_error", "message": "a body with a Content-Length"}})
            return None
        data = self.rfile.read(int(raw))
        STATE.note(entry, body_bytes=len(data))
        try:
            doc = json.loads(data or b"{}")
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            self.reply(entry, 400, {"type": "error", "error": {"type": "invalid_request_error", "message": "a JSON object"}})
            return None
        return doc

    def route(self, entry, path):
        if self.command != "POST" or path not in ("/v1/messages", "/v1/messages/count_tokens"):
            return self.reply(entry, 404, {"type": "error", "error": {"type": "not_found_error", "message": "not here"}}, [("x-mock-unexpected", "1")])
        if entry["x_api_key"] != "gateway":
            STATE.note(entry, refused="credential")
            return self.reply(entry, 401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
        doc = self.body(entry)
        if doc is None:
            return
        if path == "/v1/messages/count_tokens":
            return self.reply(entry, 200, {"input_tokens": 14}, self.echo_headers())
        tools = doc.get("tools")
        if isinstance(tools, list):
            # Names only, so that a log says what a client offered (a tool's schema is not kept).
            STATE.note(entry, tool_names=[t.get("name") for t in tools[:200] if isinstance(t, dict) and isinstance(t.get("name"), str)][:200])
        scripted = self.scripted(doc) if STATE.script else None
        if scripted is not None:
            STATE.note(entry, scripted=scripted[0], stream=doc.get("stream") is True)
            return self.scripted_answer(entry, doc, scripted)
        tokens = doc.get("max_tokens", 3)
        tokens = tokens if isinstance(tokens, int) and 1 <= tokens <= 200 else 3
        STATE.note(entry, tokens=tokens, stream=doc.get("stream") is True)
        seen = f"version={self.headers.get('anthropic-version', '')} beta={self.headers.get('anthropic-beta', '')}"
        if doc.get("stream") is not True:
            return self.reply(
                entry,
                200,
                {
                    "id": "msg_mock",
                    "type": "message",
                    "role": "assistant",
                    "model": doc.get("model", "mock"),
                    "content": [{"type": "text", "text": seen}],
                    "stop_reason": "end_turn",
                    "stop_sequence": None,
                    "usage": {"input_tokens": 12, "output_tokens": tokens},
                },
                self.echo_headers(),
            )
        proof_lines = doc.get("mock_stream_lines")
        if doc.get("stream") is True and isinstance(proof_lines, int) and not isinstance(proof_lines, bool) and 1 <= proof_lines <= 1000:
            gap_ms = doc.get("mock_event_gap_ms", 300)
            if not isinstance(gap_ms, int) or isinstance(gap_ms, bool) or not 0 <= gap_ms <= 30000:
                return self.reply(entry, 400, {"type": "error", "error": {"type": "invalid_request_error", "message": "mock_event_gap_ms must be 0 to 30000"}})
            return self.stream_lines(entry, doc, proof_lines, gap_ms, seen)
        self.stream(entry, doc, tokens, seen)

    def scripted(self, doc):
        """None, or ("tool_use", tool name) or ("echo", text) for the scripted behaviour."""
        tools = doc.get("tools")
        names = [t.get("name") for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)] if isinstance(tools, list) else []
        match = [n for n in names if n.endswith(STATE.suffix)]
        if not match:
            return None
        msgs = doc.get("messages")
        last = msgs[-1] if isinstance(msgs, list) and msgs and isinstance(msgs[-1], dict) else {}
        content = last.get("content")
        if isinstance(content, list):
            for b in content:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    c = b.get("content")
                    if isinstance(c, list):
                        c = " ".join(x["text"] for x in c if isinstance(x, dict) and isinstance(x.get("text"), str))
                    return ("echo", ("tool result: " + str(c))[:300])
        return ("tool_use", match[0])

    def scripted_answer(self, entry, doc, scripted):
        kind, what = scripted
        if kind == "echo":
            if doc.get("stream") is True:
                return self.stream(entry, doc, 1, what)
            return self.reply(entry, 200, {"id": "msg_mock", "type": "message", "role": "assistant", "model": doc.get("model", "mock"),
                                           "content": [{"type": "text", "text": what}], "stop_reason": "end_turn", "stop_sequence": None,
                                           "usage": {"input_tokens": 12, "output_tokens": 5}}, self.echo_headers())
        block = {"type": "tool_use", "id": "toolu_mock01", "name": what, "input": {}}
        if doc.get("stream") is not True:
            return self.reply(entry, 200, {"id": "msg_mock", "type": "message", "role": "assistant", "model": doc.get("model", "mock"),
                                           "content": [block], "stop_reason": "tool_use", "stop_sequence": None,
                                           "usage": {"input_tokens": 12, "output_tokens": 5}}, self.echo_headers())
        message = {"id": "msg_mock", "type": "message", "role": "assistant", "model": doc.get("model", "mock"), "content": [],
                   "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 12, "output_tokens": 1}}
        events = [
            ("message_start", {"type": "message_start", "message": message}),
            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {**block, "input": {}}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}, "usage": {"output_tokens": 5}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        return self.send_events(entry, events)

    def stream(self, entry, doc, tokens, seen):
        message = {"id": "msg_mock", "type": "message", "role": "assistant", "model": doc.get("model", "mock"), "content": [], "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 12, "output_tokens": 1}}
        events = [
            ("message_start", {"type": "message_start", "message": message}),
            ("ping", {"type": "ping"}),
            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            ("ping", {"type": "ping"}),
        ]
        for i in range(tokens):
            text = seen if i == 0 else f" tok{i}"
            events.append(("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}))
        events += [
            ("ping", {"type": "ping"}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": tokens}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        return self.send_events(entry, events)

    def stream_lines(self, entry, doc, lines, gap_ms, seen):
        message = {"id": "msg_mock", "type": "message", "role": "assistant", "model": doc.get("model", "mock"), "content": [], "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 12, "output_tokens": lines}}
        events = [
            ("message_start", {"type": "message_start", "message": message}),
            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ]
        for i in range(lines):
            text = seen if i == 0 else f"line {i}"
            events.append(("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}))
        events += [
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": lines}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        gaps = [0] * len(events)
        for i in range(3, 2 + lines):
            gaps[i] = gap_ms
        STATE.note(entry, proof_lines=lines, proof_gap_ms=gap_ms)
        return self.send_events(entry, events, gaps_ms=gaps)

    def send_events(self, entry, events, gaps_ms=None):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        for k, v in self.echo_headers():
            self.send_header(k, v)
        self.end_headers()
        STATE.note(entry, status=200, streaming=True, events=[], stream_bytes=0)
        digest = hashlib.sha256()
        total = 0
        begun = entry["started"]
        for i, (name, data) in enumerate(events):
            if gaps_ms is not None and gaps_ms[i]:
                time.sleep(gaps_ms[i] / 1000.0)
            elif gaps_ms is None and i:
                time.sleep(STATE.gap)
            raw = sse(name, data)
            self.wfile.write(b"%x\r\n" % len(raw) + raw + b"\r\n")
            self.wfile.flush()
            digest.update(raw)
            total += len(raw)
            with STATE.lock:
                entry["events"].append({"name": name, "sent_ms": int((time.monotonic() - begun) * 1000)})
                entry["stream_bytes"] = total
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
        STATE.note(entry, stream_sha256=digest.hexdigest(), complete=True)

    do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


def main():
    global STATE
    ap = argparse.ArgumentParser(description="A stand-in model API: POST /v1/messages (JSON or a chunked event stream) and /v1/messages/count_tokens, behind an x-api-key.")
    ap.add_argument("--listen", default="127.0.0.1:0", help="loopback address and port (default: any free port)")
    ap.add_argument("--key-file", required=True, help="the one secret x-api-key this accepts: the gateway's")
    ap.add_argument("--dummy", action="append", default=["guest-dummy"], help="a string whose appearance in any header's value is recorded (the guest's own stand-in credentials); repeatable")
    ap.add_argument("--script-tool-use", action="store_true", help="the scripted tool_use / echo behaviour (see the top); off by default")
    ap.add_argument("--tool-suffix", default="whoami", help="with --script-tool-use: a tool whose name ends with this is called")
    ap.add_argument("--event-gap-ms", type=int, default=300, help="between two events of a stream")
    args = ap.parse_args()
    host, _, port = args.listen.rpartition(":")
    if host not in ("127.0.0.1", "localhost"):
        ap.error("--listen: loopback alone")
    STATE = State(args)
    server = Server((host, int(port)), Handler)
    print(f"mock_model_api listening on http://{host}:{server.server_address[1]} (uid {os.geteuid()})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

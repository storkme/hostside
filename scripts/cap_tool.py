#!/usr/bin/env -S python3 -I
"""A tool behind the capability gateway, in as little as will do (docs/cap.md,
*Writing a tool*).

It is the tool of the live proof (scripts/kvm_proof.sh), and an example to
copy. A tool is any HTTP/1.1 server on a Unix socket. What makes it a tool:

  * It admits one peer, the gateway, by the uid the kernel reports for the
    connection (--allow-uid). That check is what lets it believe the
    Capability-* headers: nobody else can send it any.
  * It reads who is calling from those headers, never from the request's
    own content:
        Capability-Client, Capability-Caller (vm | host), Capability-Name,
        Capability-Sandbox, Capability-Session (a vm's), Capability-Scope
        (the grant's scope, compact JSON, when it has one).
  * It answers with a Content-Length or chunked. An answer that just ends
    with its connection is refused by the gateway.

The gateway has already checked the grant, the method, the path's prefix,
the sizes and the quotas. What the call *means* is the tool's to decide,
and any credential it needs is its own to hold.

Here: a capability named `slow` streams a line every half second (to prove a
revoke cuts a call in flight); any other says back who the gateway said was
calling.

Usage:
  scripts/cap_tool.py --socket /run/hostside-tool/cap.sock --allow-uid <the gateway's uid>
"""

import argparse
import json
import os
import socket
import socketserver
import struct
import time
from http.server import BaseHTTPRequestHandler

ALLOW_UID = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def peer_uid(self):
        creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", creds)[1]

    def answer(self):
        if ALLOW_UID is not None and self.peer_uid() != ALLOW_UID:
            self.close_connection = True
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        cap = self.headers.get("Capability-Name", "")
        if cap == "slow":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for i in range(60):
                    line = f"tick-{i}\n".encode()
                    self.wfile.write(f"{len(line):x}\r\n".encode() + line + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.5)
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                self.close_connection = True
            return
        scope = self.headers.get("Capability-Scope")
        answer = json.dumps({
            "ok": True,
            "cap": cap,
            "caller": self.headers.get("Capability-Caller"),
            "principal": {
                "client": self.headers.get("Capability-Client"),
                "sandbox": self.headers.get("Capability-Sandbox"),
                "session": self.headers.get("Capability-Session"),
            },
            "scope": json.loads(scope) if scope else {},
            "method": self.command,
            "path": self.path,
            "body_bytes": len(body),
            # Every header the tool was sent, so a proof can see what did not arrive.
            "headers": sorted(k.lower() for k in self.headers.keys()),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = answer
    do_POST = answer


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    global ALLOW_UID
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--allow-uid", type=int, help="the one uid that may call: the gateway's")
    args = ap.parse_args()
    ALLOW_UID = args.allow_uid
    if os.path.lexists(args.socket):
        os.unlink(args.socket)
    server = Server(args.socket, Handler)
    # The file's mode admits anyone to connect; the uid check above is the control.
    os.chmod(args.socket, 0o666)
    print(f"cap_tool listening on {args.socket} (uid {os.geteuid()}, admits uid {ALLOW_UID})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

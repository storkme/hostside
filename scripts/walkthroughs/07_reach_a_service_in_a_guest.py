#!/usr/bin/env python3
"""Walkthrough 7: a host program reaches a service that runs inside a sandbox, which may be hostile.

The service is `python3 -m http.server` on the guest's own loopback (127.0.0.1:8080), started detached by a command,
serving a file under /work. The host reaches it through the broker: POST /v1/sandboxes/<name>/stream?port=8080 with
`Connection: upgrade` and `Upgrade: hostside-stream` (sent here as `sb-stream`, its old name, accepted through 0.2.x and removed in 0.3.0) on the client's socket answers 101, and from there the connection is raw
bytes both ways, one connection to the service. The walkthrough writes a plain HTTP/1.0 GET to it and reads the answer with
a bound on the bytes (a stream is not byte-capped), then puts scripts/hostside_forward.py in front of the same service for an
ordinary client. A second service, on another port, reads until EOF and answers with the count of bytes it read: the
client's half-close has to travel (the broker sends the guest a finish), so the walkthrough sends N bytes, ends its half,
and expects N back, directly and through the forwarder. The sandbox is on deny-all, the default profile, with no
grants: the service has the sandbox's network, which is none.
    python3 scripts/walkthroughs/07_reach_a_service_in_a_guest.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
from wlib import Unix, expect, open_stack, request, say

stack = open_stack()
PORT, TEXT, LIMIT = 8080, "hello from inside the sandbox\n", 65536   # LIMIT: the most this client reads of a service it does not trust
FORWARDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hostside_forward.py")
# compat(HS-36): switch to hostside-stream when compat goes (a broker of the last release knows only sb-stream)
UPGRADE = {"Connection": "upgrade", "Upgrade": "sb-stream"}
N = 256 * 256                                                          # the half-close check's bytes: 64 KiB, every value 256 times
PAYLOAD = bytes(range(256)) * 256
COUNTER = """\
import socket, sys
s = socket.socket()
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
while True:
    c, _ = s.accept()
    n = 0
    while True:                       # until the client ends its half: EOF
        data = c.recv(65536)
        if not data:
            break
        n += len(data)
    try:
        c.sendall(str(n).encode())    # the count of bytes read: it answers only once it saw the end
    except OSError:
        pass                          # a probe that connected and went away
    c.close()
"""


def open_stream(sb, query):
    """POST /v1/sandboxes/<name>/stream?<query> on the client's socket, as raw bytes (an upgrade is not for http.client):
    (the socket, the status, what came after the head)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(stack.api_sock)
    # compat(HS-36): switch to hostside-stream when compat goes (a broker of the last release knows only sb-stream)
    s.sendall(f"POST /v1/sandboxes/{sb.name}/stream?{query} HTTP/1.1\r\nHost: broker\r\n"
              "Connection: upgrade\r\nUpgrade: sb-stream\r\nContent-Length: 0\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:                                  # the head's end, wherever it is in what came
        chunk = s.recv(4096)
        if not chunk:
            break
        head += chunk
    lines, _, rest = head.partition(b"\r\n\r\n")
    return s, (int(lines.split(b"\r\n", 1)[0].split(b" ")[1]) if lines.startswith(b"HTTP/1.1 ") else 0), rest


def counted(sock, payload, first=b""):
    """N bytes, the client's half-close, then the answer read to its end. The counting service answers only once it saw
    EOF, so the count is the proof that the finish travelled; a lost one shows as a wait that timed out."""
    sock.settimeout(30)
    sock.sendall(payload)
    sock.shutdown(socket.SHUT_WR)                 # the client ends its half: the broker sends the guest a finish
    answer = first
    try:
        while len(answer) < LIMIT:
            chunk = sock.recv(min(4096, LIMIT - len(answer)))
            if not chunk:
                break
            answer += chunk
    except OSError as e:                          # the service is still reading: the end never came
        answer += f"<{e}>".encode()
    sock.close()
    return answer


def refused(sb, query):
    """A stream asked for, as http.client sees the broker's refusal: (status, the error's code, the error's JSON)."""
    st, _, out = request(stack.api_sock, "POST", f"/v1/sandboxes/{sb.name}/stream?{query}", headers=UPGRADE)
    return st, json.loads(out).get("error", {}).get("code"), out.decode()[:160]


def settled(path, n):
    """The forwarder's log once it says n streams opened and n closed (it logs the end once the broker closed the stream)."""
    for _ in range(50):
        text = open(path).read()
        if text.count(": opened") == text.count(": closed") == n:
            break
        time.sleep(0.1)
    return text


def stop(p):
    """SIGTERM: the forwarder's handler exits, so its finally runs and its socket file goes."""
    p.terminate()
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


with stack.sandbox(task="walkthrough-service") as sb:                 # deny-all, the default profile, and no grants: the service has neither
    try:
        code, _, err = sb.run(f"mkdir -p /work/www && echo '{TEXT.strip()}' > /work/www/index.html")
        expect(code == 0, "a file goes under /work, for the service to serve", err[-200:])
        service = ["python3", "-m", "http.server", str(PORT), "--bind", "127.0.0.1", "--directory", "/work/www"]
        st, _, out = request(stack.api_sock, "POST", f"/v1/sandboxes/{sb.name}/commands",
                             {"command": service[0], "args": service[1:], "detach": True, "timeout_ms": 600000})
        expect(st == 200, "the service starts detached, on the guest's loopback: " + " ".join(service), f"{st} {out[:200]!r}")
        # Wait until it listens with a check command in the guest (bash's /dev/tcp), not with a stream: a stream to a
        # port nothing listens on is a 502, which is for the refusals below.
        code, _, err = sb.run(f"for i in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/{PORT}) 2>/dev/null && exit 0; sleep 0.1; done; exit 1")
        expect(code == 0, "it listens on 127.0.0.1 (a check command in the guest polls it)", err[-200:])

        s, status, got = open_stream(sb, f"port={PORT}")
        expect(status == 101, f"POST /stream?port={PORT} with Connection: upgrade, Upgrade: sb-stream: 101", f"HTTP {status} {got[:200]!r}")
        s.sendall(b"GET /index.html HTTP/1.0\r\n\r\n")
        s.shutdown(socket.SHUT_WR)                                # the client ends its half: the broker sends the guest a finish
        while len(got) < LIMIT:
            chunk = s.recv(min(4096, LIMIT - len(got)))
            if not chunk:
                break
            got += chunk
        s.close()
        head, _, body = got.partition(b"\r\n\r\n")
        expect(head.startswith(b"HTTP/1.0 200 OK") and body == TEXT.encode(), "a plain HTTP/1.0 GET over the stream: the service's status line, then the file", f"{got[:300]!r}")
        say(f"  {head.decode('latin1').splitlines()[0]}, {len(body)} bytes, read to its end and no further than {LIMIT}")

        # A second service, on another port, that reads until EOF and then answers with the count: only the client's
        # half-close can end its read, so the count coming back is the proof that the finish reached it.
        code, _, err = sb.run("cat > /work/counter.py <<'EOF'\n" + COUNTER + "EOF")
        expect(code == 0, "the counting service's file goes under /work", err[-200:])
        counter = ["python3", "/work/counter.py", str(PORT + 1)]
        st, _, out = request(stack.api_sock, "POST", f"/v1/sandboxes/{sb.name}/commands",
                             {"command": counter[0], "args": counter[1:], "detach": True, "timeout_ms": 600000})
        expect(st == 200, "it starts detached, on another port of the guest's loopback: " + " ".join(counter), f"{st} {out[:200]!r}")
        code, _, err = sb.run(f"for i in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/{PORT + 1}) 2>/dev/null && exit 0; sleep 0.1; done; exit 1")
        expect(code == 0, "it listens (the probe connects and goes away; the service survives that)", err[-200:])

        s, status, got = open_stream(sb, f"port={PORT + 1}")
        expect(status == 101, f"POST /stream?port={PORT + 1}: 101", f"HTTP {status} {got[:200]!r}")
        answer = counted(s, PAYLOAD, got)
        expect(answer == str(N).encode(), f"the client's half-close travels: {N} bytes, then the end, and the service answers {N}", answer[:100])
        say(f"  {N} bytes, the client's half-close, {answer.decode('latin1')} back")

        say("\nwhat is refused, and by whom:")
        st, code, out = refused(sb, "port=1080")
        expect(st == 403 and code == "broker_refused", "the broker: port 1080, the bridge every guest tool reaches its proxy through, is reserved", f"{st} {out}")
        say(f"  {st} {out}")
        st, code, out = refused(sb, f"port={PORT + 2}")
        expect(st == 502 and code == "broker_upstream", f"the guest's agent: port {PORT + 2}, where nothing listens (it could not connect)", f"{st} {out}")
        say(f"  {st} {out}")
        st, code, out = refused(sb, "unix=/tmp/none.sock")
        expect(st == 403 and code == "broker_refused", "the broker: a Unix socket outside /run/ and /work/", f"{st} {out}")
        say(f"  {st} {out}")

        say("\nthrough scripts/hostside_forward.py, as an ordinary client (http.client over its Unix socket; a socket over its TCP one):")
        with tempfile.TemporaryDirectory() as tmp:
            listen, log, tcp_log = os.path.join(tmp, "forward.sock"), os.path.join(tmp, "forwarder.log"), os.path.join(tmp, "forwarder-tcp.log")
            fwd = [sys.executable, FORWARDER, "--sock", stack.api_sock, "--sandbox", sb.name]
            for where, why in (("0.0.0.0:0", "a loopback address only"), ("127.0.0.1:70000", "a port 0..65535")):
                r = subprocess.run(fwd + ["--port", str(PORT), "--listen-tcp", where], capture_output=True, text=True)
                expect(r.returncode != 0 and why in r.stderr, f"the forwarder itself refuses to listen on {where}", r.stderr.strip()[-200:])
            with open(log, "w") as out:
                p = subprocess.Popen(fwd + ["--port", str(PORT), "--listen-unix", listen], stdout=out, stderr=subprocess.STDOUT)
            # The second listens on TCP, port 0: the system picks the port, and the forwarder's log says which. localhost,
            # in any case, is 127.0.0.1.
            with open(tcp_log, "w") as out:
                q = subprocess.Popen(fwd + ["--port", str(PORT + 1), "--listen-tcp", "LOCALHOST:0"], stdout=out, stderr=subprocess.STDOUT)
            try:
                for _ in range(100):                              # each says where it listens once it listens
                    text, text_unix = open(tcp_log).read(), open(log).read()
                    m = re.search(r"^sb_forward\.py: 127\.0\.0\.1:(\d+) -> ", text, re.M)
                    if (m and f"{listen} -> " in text_unix) or p.poll() is not None or q.poll() is not None:
                        break
                    time.sleep(0.1)
                try:
                    mode = stat.S_IMODE(os.stat(listen).st_mode)
                except OSError:
                    mode = None
                expect(p.poll() is None and mode == 0o600, "the forwarder listens on a socket of its own (0600, in a temp dir)", open(log).read()[-300:])
                expect(q.poll() is None and m is not None, "and another on TCP, LOCALHOST:0 (127.0.0.1, and a port the system picked, which its log says)", text[-300:])
                for i in (1, 2):
                    c = Unix(listen)
                    c.request("GET", "/index.html")
                    r = c.getresponse()
                    body = r.read()
                    c.close()
                    expect(r.status == 200 and body == TEXT.encode(), f"request {i}: {r.status} {r.reason}, and the file", f"{r.status} {body[:100]!r}")
                c = socket.create_connection(("127.0.0.1", int(m.group(1))), timeout=30)
                answer = counted(c, PAYLOAD)
                expect(answer == str(N).encode(), f"through the forwarder, the client's half-close travels: {N} bytes, then the count back", answer[:100])
                text, text_tcp = settled(log, 2), settled(tcp_log, 1)
                expect(text.count(": opened") == 2 == text.count(": closed") and text_tcp.count(": opened") == 1 == text_tcp.count(": closed"),
                       "each forwarder closed every stream it opened (2 and 1: its log says so, so the broker's slots are free)", (text + text_tcp)[-300:])
            finally:
                stop(p)
                stop(q)
            expect(p.returncode == 0 and q.returncode == 0 and not os.path.lexists(listen), "stopped by SIGTERM, both left cleanly, and the socket went with its forwarder", open(log).read()[-300:])
            say("".join("  " + line for line in open(log).readlines()))
            say("".join("  " + line for line in open(tcp_log).readlines()))
    finally:
        st, _, _ = request(stack.api_sock, "POST", f"/v1/sandboxes/{sb.name}/stop")
        say(f"\nstopped ({st}); deleted as the block ends, whatever happened above")

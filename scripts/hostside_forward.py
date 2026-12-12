#!/usr/bin/env python3
"""hostside_forward.py: an ordinary client (curl, a browser, a database client) reaches a service that runs inside a sandbox.

    python3 scripts/hostside_forward.py --sock /run/hostside/<client>/api.sock --sandbox <name> \\
        (--port N | --unix /work/app.sock) (--listen-unix PATH | --listen-tcp 127.0.0.1:PORT)
    curl --unix-socket PATH http://localhost/      # a client of a --listen-unix listener
    curl http://127.0.0.1:PORT/                    # a client of a --listen-tcp one

Each connection to the listener is a stream of its own: POST /v1/sandboxes/<name>/stream (Connection: upgrade,
Upgrade: sb-stream) on the client's socket, 101, then the bytes both ways, with half-close (a client that shuts its
write side ends the service's read side, and the service's end reaches the client). Both sockets are closed when the
stream ends, however it ends: a half-close both ways, a reset on either side, a client gone. A failed upgrade closes
that connection and logs one line with the broker's status and code. Standard library only.

What it rests on (SPEC.md, *Stream*, *Capabilities*):
- Trust: anyone who can connect to the listener reaches the guest's service, so --listen-tcp takes loopback addresses
  alone and --listen-unix makes its socket 0600. Where it listens is yours to choose.
- The stream is opened by the host, by a caller of the client's own socket: a guest cannot open one toward the host.
- The service has the sandbox's network profile and its grants, and no more: a hostile one reaches what that profile
  allows, and may call the sandbox's grants through /run/hostside/cap.sock.
- A stream's target is in the guest: never a socket of the runner's or the capability gateway's.
- A stream is not byte-capped (stream_byte_cap is for command output and file reads): a client of a service it does
  not trust bounds what it reads itself.
- Each open connection holds one of the client's long-call slots (long_calls_max) while it is open: close what you open.
- Bytes from the client keep the sandbox from idling (last_used, at most once every 30 s); bytes from the guest do
  not, and an open stream is not a call in progress for the idle rule.
"""
import argparse
import ipaddress
import json
import os
import signal
import socket
import sys
import threading
import urllib.parse

# compat(HS-36): switch to hostside-stream when compat goes (a broker of the last release knows only sb-stream)
CHUNK = 65536
UPGRADE = ("POST /v1/sandboxes/{name}/stream?{query} HTTP/1.1\r\nHost: broker\r\n"
           "Connection: upgrade\r\nUpgrade: sb-stream\r\nContent-Length: 0\r\n\r\n")


def log(line):
    print(line, file=sys.stderr, flush=True)


class Refused(Exception):
    """The broker did not switch: its status, its code and its message are the text."""


def close(*socks):
    """Shut down both ways, then close. The shutdown is what wakes a pump of this stream still blocked in recv: a close
    alone would not (a descriptor another thread is blocked on stays in use in the kernel), and races with it."""
    for s in socks:
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()


def open_stream(sock_path, name, query):
    """A socket to the broker, switched to a stream: (the socket, the stream's bytes that came with the head).
    Refused when the broker answered something else: its JSON error is read whole, by its Content-Length."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(60)             # for the head alone: the broker answers 101 once the guest's agent has connected
        s.connect(sock_path)
        s.sendall(UPGRADE.format(name=name, query=query).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(CHUNK)
            if not chunk:
                break
            head += chunk
        lines, sep, rest = head.partition(b"\r\n\r\n")
        try:                          # the status line alone: the reason phrase may be left out (HTTP/1.1 101)
            status = int(lines.split(b"\r\n", 1)[0].split(b" ")[1])
        except (IndexError, ValueError):
            raise Refused(f"no status line from the broker: {head[:120]!r}") from None
        if status == 101 and sep:
            s.settimeout(None)
            return s, rest
        length = 0
        for line in lines.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length" and v.strip().isdigit():
                length = int(v)
                break
        while len(rest) < length:
            chunk = s.recv(length - len(rest))
            if not chunk:
                break
            rest += chunk
    except OSError:                   # the client's socket, a timeout, an answer cut short: what was read is not enough
        close(s)
        raise
    except Refused:
        close(s)
        raise
    close(s)
    try:
        error = json.loads(rest).get("error", {})
        raise Refused(f"HTTP {status} {error.get('code')}: {error.get('message')}")
    except (ValueError, AttributeError):
        raise Refused(f"HTTP {status}: {rest[:120]!r}") from None


def pump(src, dst, both):
    """Bytes one way. At the source's end the destination's write side is shut (a half-close). At an error both are
    shut down, both ways: that wakes the other pump, blocked in recv, and serve closes them once both have returned."""
    try:
        while True:
            data = src.recv(CHUNK)
            if not data:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            dst.sendall(data)
    except OSError:
        for s in both:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(conn, n, a, query):
    try:
        up, ahead = open_stream(a.sock, a.sandbox, query)
    except Refused as e:
        log(f"stream {n}: refused: {e}")
        close(conn)
        return
    except OSError as e:
        log(f"stream {n}: the client's socket: {e}")
        close(conn)
        return
    log(f"stream {n}: opened")
    try:
        conn.settimeout(None)
        conn.sendall(ahead)
        ways = [threading.Thread(target=pump, args=(s, d, (conn, up)), daemon=True) for s, d in ((conn, up), (up, conn))]
        for t in ways:
            t.start()
        for t in ways:
            t.join()
    finally:                          # however the stream ended, once both pumps are back: nobody is left on either socket
        close(conn, up)
        log(f"stream {n}: closed")


def listener(a):
    """The listening socket and where it is. TCP is for loopback addresses alone, and says why it refuses another."""
    if a.listen_unix:
        if os.path.lexists(a.listen_unix):
            sys.exit(f"hostside_forward.py: {a.listen_unix} exists: a server of yours may be on it; remove it first")
        mask = os.umask(0o077)        # 0600 from its first moment: nobody connects in the gap before a chmod
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(a.listen_unix)
        finally:
            os.umask(mask)
        os.chmod(a.listen_unix, 0o600)
        return s, a.listen_unix
    host, _, port = a.listen_tcp.rpartition(":")
    host = "127.0.0.1" if host.lower() == "localhost" else host.strip("[]")
    try:
        addr, port = ipaddress.ip_address(host), int(port)
    except ValueError:
        addr = None
    if addr is None or not addr.is_loopback:
        sys.exit(f"hostside_forward.py: --listen-tcp {a.listen_tcp}: a loopback address only (127.0.0.1:PORT, [::1]:PORT; "
                 "localhost is 127.0.0.1): anyone who can connect to the listener reaches the guest's service")
    if not 0 <= port <= 65535:
        sys.exit(f"hostside_forward.py: --listen-tcp {a.listen_tcp}: a port 0..65535 (0: the system picks one, and the log says which)")
    s = socket.socket(socket.AF_INET6 if addr.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    port = s.getsockname()[1]         # given 0, the system's choice: that is the one to tell
    return s, f"[{host}]:{port}" if addr.version == 6 else f"{host}:{port}"


def main():
    ap = argparse.ArgumentParser(description="A local socket that reaches a service inside a sandbox: one stream per connection.")
    ap.add_argument("--sock", required=True, help="the broker's API socket of a client: the caller's own")
    ap.add_argument("--sandbox", required=True, help="the sandbox's name (sw-<client>-<n>)")
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("--port", type=int, help="a TCP port on the guest's loopback (neither 1080 nor 2500)")
    target.add_argument("--unix", help="a Unix socket in the guest, under /run/ or /work/")
    listen = ap.add_mutually_exclusive_group(required=True)
    listen.add_argument("--listen-unix", help="listen on this Unix socket, made 0600")
    listen.add_argument("--listen-tcp", help="listen on this loopback address and port (127.0.0.1:PORT, [::1]:PORT; "
                                            "localhost is 127.0.0.1; 0: the system picks the port, and the log says which)")
    a = ap.parse_args()
    if a.port is not None and not 1 <= a.port <= 65535:
        sys.exit("hostside_forward.py: --port must be 1..65535")
    query = urllib.parse.urlencode({"port": a.port} if a.port is not None else {"unix": a.unix})
    try:
        srv, where = listener(a)
        srv.listen(64)
    except OSError as e:
        sys.exit(f"hostside_forward.py: cannot listen there: {e}")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))       # so the finally below runs and the socket file goes
    log(f"hostside_forward.py: {where} -> {a.sandbox} {query}; Ctrl-c stops")
    n = 0
    try:
        while True:
            conn, _ = srv.accept()
            n += 1
            threading.Thread(target=serve, args=(conn, n, a, query), daemon=True).start()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        srv.close()
        if a.listen_unix:
            os.unlink(a.listen_unix)


if __name__ == "__main__":
    main()

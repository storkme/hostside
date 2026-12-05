#!/usr/bin/env -S python3 -I
# Live smoke of a RUNNING broker over a unix socket, in the assistant's flow:
# status -> create (deps-npm) -> upload -> command with network -> tighten to
# deny-all -> command (network cut) -> widen refused -> read file -> stop
# (usage) -> gone. It boots a guest on the broker's runner for a few seconds.
# Run by hand only, as the socket's agent (the assistant's is the assistant-watch uid).
#
#   scripts/broker_smoke.py /run/sandbox-broker/assistant/api.sock
import http.client, io, json, socket, sys, tarfile, time

SOCK = sys.argv[1] if len(sys.argv) > 1 else "/run/sandbox-broker/assistant/api.sock"
results = []

class UnixConn(http.client.HTTPConnection):
    def __init__(self, path, timeout=120):
        super().__init__("broker", timeout=timeout)
        self.path_ = path
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path_)

def call(method, path, body=None, ctype="application/json", timeout=120):
    c = UnixConn(SOCK, timeout)
    data = body if isinstance(body, (bytes, bytearray)) or body is None else json.dumps(body).encode()
    c.request(method, path, body=data, headers={"Content-Type": ctype} if data is not None else {})
    r = c.getresponse()
    raw = r.read()
    ct = r.getheader("Content-Type", "")
    if "ndjson" in ct:
        return r.status, [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
    if "json" in ct and raw:
        return r.status, json.loads(raw)
    return r.status, raw

def check(label, ok, detail=""):
    results.append(ok)
    print(("ok  " if ok else "FAIL"), label, detail, flush=True)

def run(name, script):
    st, lines = call("POST", f"/v1/sandboxes/{name}/commands",
                     {"command": "bash", "args": ["-c", script], "timeout_ms": 60000})
    out = "".join(l.get("data", "") for l in lines if isinstance(l, dict) and l.get("stream") == "stdout") if isinstance(lines, list) else ""
    last = lines[-1] if isinstance(lines, list) and lines else lines
    return st, out.strip(), last

name = None
try:
    st, s = call("GET", "/v1/status")
    check("status", st == 200 and isinstance(s, dict), f"agent={s.get('agent')} profiles={s.get('profiles')}" if isinstance(s, dict) else str(s)[:200])

    st, sb = call("POST", "/v1/sandboxes", {"task": "smoke", "profile": "deps-npm", "vcpus": 1, "timeout_ms": 180000})
    check("create returns 201 running", st == 201 and sb.get("status") == "running", f"HTTP {st} {sb if st != 201 else ''}")
    if st != 201:
        sys.exit(1)
    name = sb["name"]
    print(f"     name={name} profile={sb.get('profile')} cwd={sb.get('cwd')} expires_at={sb.get('expires_at')}")
    check("cwd is the guest's workspace", sb.get("cwd") == "/work/sandbox", f"cwd={sb.get('cwd')}")
    import re
    leak = re.search(r'"v-[0-9a-f]{6}-[0-9]+"|\bs-[0-9]+\b', json.dumps(sb))
    check("no runner ids or sessions in the sandbox object", not leak)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b'{"name":"smoke","version":"0.0.0"}\n'
        ti = tarfile.TarInfo("package.json"); ti.size = len(data); ti.mtime = 0
        tf.addfile(ti, io.BytesIO(data))
    st, b = call("PUT", f"/v1/sandboxes/{name}/files?cwd={sb['cwd']}", buf.getvalue(), ctype="application/gzip")
    check("upload under an allowlist", st == 204, f"HTTP {st} {b if st != 204 else ''}")

    st, out, last = run(name, "npm view ms version 2>/dev/null || echo blocked")
    check("registry reachable under deps-npm", st == 200 and out and out != "blocked" and last.get("exit_code") == 0, f"out={out!r} last={last}")

    st, b = call("PUT", f"/v1/sandboxes/{name}/profile", {"profile": "deny-all"})
    check("tighten to deny-all", st == 200 and b.get("profile") == "deny-all", f"HTTP {st}")

    st, out, last = run(name, "timeout 8 curl -sS -o /dev/null https://registry.npmjs.org/ 2>/dev/null && echo reachable || echo cut")
    check("network cut after tighten", out == "cut", f"out={out!r}")

    st, b = call("PUT", f"/v1/sandboxes/{name}/profile", {"profile": "deps-npm"})
    check("widen refused (tighten-only)", st == 403 and b.get("error", {}).get("code") == "broker_widen", f"HTTP {st} {b}")

    st, b = call("GET", f"/v1/sandboxes/{name}/files?path=package.json&cwd={sb['cwd']}")
    check("read the uploaded file back", st == 200 and b == b'{"name":"smoke","version":"0.0.0"}\n', f"HTTP {st}")
    st, b = call("GET", f"/v1/sandboxes/{name}/files?path=nope.txt&cwd={sb['cwd']}")
    check("missing file is broker_no_such_file", st == 404 and b.get("error", {}).get("code") == "broker_no_such_file", f"HTTP {st}")

    st, b = call("POST", f"/v1/sandboxes/{name}/stop")
    u = b.get("usage") if isinstance(b, dict) else None
    check("stop returns usage", st == 200 and isinstance(u, dict) and u.get("active_cpu_ms") is not None, f"usage={u}")
    time.sleep(4)
    st, b = call("GET", f"/v1/sandboxes/{name}")
    check("non-persistent sandbox gone after stop", (st == 200 and b.get("status") == "gone") or st == 404, f"HTTP {st} status={b.get('status') if isinstance(b, dict) else b}")
    name = None

    st, s = call("GET", "/v1/status")
    check("status shows usage", st == 200 and (s.get("usage") or {}).get("cpu_ms", 0) > 0, f"usage={s.get('usage')}")
finally:
    if name:
        call("DELETE", f"/v1/sandboxes/{name}")
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)

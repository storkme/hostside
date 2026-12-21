#!/usr/bin/env python3
"""cli_live_check.py: every `hostside` command against a held stack (real guests), the shell included.

    mkdir -p "$HOSTSIDE_HOLD_DIR"; HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_DIR="$HOSTSIDE_HOLD_DIR" scripts/kvm_proof.sh &   # wait for HELD-OPEN STACK: up
    python3 scripts/cli_live_check.py --dir "$HOSTSIDE_HOLD_DIR" [--bin target/release/hostside]
    touch "$HOSTSIDE_HOLD_DIR/stop"                                                              # ends the stack

The client is client `dev` on $HOSTSIDE_HOLD_DIR/dev/api.sock. The script makes one kept sandbox, drives each command and
checks what it printed and how it exited, then deletes the sandbox whatever happened. The shell is driven through a
pseudo-terminal of the script's own (python's pty module), as a person's terminal would: it reads the prompt, asks
`stty size`, resizes the terminal and asks again, interrupts a `sleep` with Ctrl-C, ends with `exit 3` and checks
the exit status, and in a second session disconnects with `~.`. Each check prints `ok` or `FAIL`; the last line is
`cli_live_check: N/M checks passed`. Exit 0 only when all passed. Standard library only.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
import urllib.request

RESULTS = []


def check(cond, what, detail=""):
    RESULTS.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + what + ("" if cond or not detail else f"  ({detail})"), flush=True)
    return bool(cond)


class HS:
    def __init__(self, binary, sock, state_home, config_home):
        self.bin, self.sock = binary, sock
        self.env = {**os.environ, "XDG_STATE_HOME": state_home, "XDG_CONFIG_HOME": config_home}

    def _env(self, env):
        return self.env if env is None else {**self.env, **env}

    def __call__(self, *args, input=None, timeout=120, env=None):
        """(exit status, stdout, stderr) of `hostside --sock SOCK ARGS...`."""
        p = subprocess.run([self.bin, "--sock", self.sock, *args], input=input, capture_output=True, timeout=timeout, env=self._env(env))
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    def popen(self, *args, **kw):
        kw = {**kw, "env": self._env(kw.get("env"))}
        return subprocess.Popen([self.bin, "--sock", self.sock, *args], **kw)


def short(s, n=300):
    s = s.replace("\r", "\\r").replace("\n", "\\n")
    return s if len(s) <= n else s[:n] + "..."


# ---- the shell, through a pseudo-terminal -------------------------------------------------------------------

def set_size(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class Term:
    """`hostside shell` on a pseudo-terminal of this script's: what it prints, read as it comes."""

    def __init__(self, hs, box, rows=30, cols=100):
        self.master, self.slave = os.openpty()
        set_size(self.slave, rows, cols)
        self.before = termios.tcgetattr(self.slave)
        self.p = hs.popen("shell", box, stdin=self.slave, stdout=self.slave, stderr=self.slave, start_new_session=True,
                          preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
        self.out = b""

    def read_until(self, pattern, timeout=60):
        """Reads until `pattern` (a regex on the text so far) matches; the match, or None at the timeout."""
        end = time.monotonic() + timeout
        rx = re.compile(pattern)
        while True:
            m = rx.search(self.out.decode("utf-8", "replace"))
            if m:
                return m
            left = end - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([self.master], [], [], min(left, 0.5))
            if r:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    data = b""
                if not data:
                    if self.p.poll() is not None:
                        m = rx.search(self.out.decode("utf-8", "replace"))
                        return m
                    time.sleep(0.05)
                self.out += data

    def send(self, text):
        os.write(self.master, text.encode() if isinstance(text, str) else text)

    def resize(self, rows, cols):
        set_size(self.master, rows, cols)  # the kernel sends hostside its SIGWINCH

    def wait(self, timeout=30):
        end = time.monotonic() + timeout
        while self.p.poll() is None and time.monotonic() < end:
            r, _, _ = select.select([self.master], [], [], 0.2)
            if r:
                try:
                    self.out += os.read(self.master, 65536)
                except OSError:
                    pass
        if self.p.poll() is None:
            self.p.kill()
        return self.p.wait()

    def restored(self):
        """Whether the terminal's settings are as they were before the shell."""
        return termios.tcgetattr(self.slave) == self.before

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass


PROMPT = r"[$#] $"


def shell_checks(hs, box):
    t = Term(hs, box, rows=30, cols=100)
    try:
        check(t.read_until(PROMPT) is not None, "shell: a prompt from bash -l in the sandbox", short(t.out.decode(errors="replace")))
        t.send("stty size\r")
        check(t.read_until(r"30 100") is not None, "shell: the terminal's size reached the sandbox (30 100)", short(t.out.decode(errors="replace")[-300:]))
        t.resize(40, 120)
        time.sleep(1.0)
        t.send("stty size\r")
        check(t.read_until(r"40 120") is not None, "shell: a resize reached the sandbox (40 120)", short(t.out.decode(errors="replace")[-300:]))
        t.send("echo $TERM; tty\r")
        check(t.read_until(r"/dev/pts/\d+") is not None, "shell: a real pseudo-terminal in the sandbox (tty)", short(t.out.decode(errors="replace")[-300:]))
        mark = len(t.out)
        t.send("sleep 100\r")
        time.sleep(1.5)
        started = time.monotonic()
        t.send(b"\x03")
        t.send("echo after-interrupt\r")
        ok = t.read_until(r"[\r\n]after-interrupt\r?\n", timeout=10) is not None and time.monotonic() - started < 10
        check(ok, "shell: Ctrl-C interrupts the command in the sandbox, not hostside", short(t.out[mark:].decode(errors="replace")))
        t.send("echo hi; exit 3\r")
        code = t.wait()
        check(code == 3, "shell: exits with the shell's exit status (3)", f"exit {code}; {short(t.out.decode(errors='replace')[-300:])}")
        check(re.search(r"\bhi\r?\n", t.out.decode(errors="replace")) is not None, "shell: the output of the last command arrived")
        check(t.restored(), "shell: the local terminal's settings are restored")
    finally:
        t.close()

    t = Term(hs, box)
    try:
        check(t.read_until(PROMPT) is not None, "shell: a second session's prompt")
        t.send("\r~.")
        code = t.wait()
        text = t.out.decode(errors="replace")
        check(code == 255 and "disconnected" in text, "shell: ~. at a line's start disconnects (exit 255)", f"exit {code}; {short(text[-300:])}")
        check(t.restored(), "shell: the terminal is restored after ~.")
    finally:
        t.close()

    # Each helper removes its private dir and socket once its one client has connected, leaving no .hostside-* behind.
    st, out, err = hs("run", box, "--", "sh", "-c", "ls -Ad /work/.hostside-* 2>/dev/null | wc -l")
    check((st, out.strip()) == (0, "0"), "shell: no /work/.hostside-* left after the sessions", f"{st} {out!r} {err!r}")


# ---- the rest ---------------------------------------------------------------------------------------------

def forward_checks(hs, box, work):
    st, out, err = hs("run", box, "--detach", "--", "python3", "-m", "http.server", "8080", "--bind", "127.0.0.1",
                      "--directory", "/work/sandbox")
    check(st == 0 and out.strip().startswith("c-"), "forward: a service started in the sandbox (detached)", err)
    server = out.strip()
    # A TCP listener on a port of the system's choosing: its log names it.
    p = hs.popen("forward", box, "8080", "--listen-tcp", "127.0.0.1:0", stderr=subprocess.PIPE)
    try:
        line = p.stderr.readline().decode()
        m = re.search(r"127\.0\.0\.1:(\d+) ->", line)
        check(m is not None, "forward: --listen-tcp 127.0.0.1:0 says where it listens", line.strip())
        body = None
        for _ in range(40 if m else 0):
            try:
                body = urllib.request.urlopen(f"http://127.0.0.1:{m.group(1)}/tree/a.txt", timeout=10).read()
                break
            except Exception:
                time.sleep(0.5)
        check(body == b"alpha\n", "forward: an HTTP GET through the forward reaches the sandbox's service", repr(body))
    finally:
        p.send_signal(signal.SIGTERM)
        check(p.wait(timeout=10) == 0, "forward: SIGTERM stops it, exit 0")
    # A Unix listener: 0600, and removed at the end.
    path = os.path.join(work, "fwd.sock")
    p = hs.popen("forward", box, "8080", "--listen-unix", path, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if os.path.exists(path):
                break
            time.sleep(0.05)
        check(os.path.exists(path) and (os.stat(path).st_mode & 0o777) == 0o600, "forward: --listen-unix makes a 0600 socket")
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(20)
        s.connect(path)
        s.sendall(b"GET /tree/sub/b.txt HTTP/1.0\r\n\r\n")
        s.shutdown(socket.SHUT_WR)
        got = b""
        while len(got) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            got += chunk
        s.close()
        check(got.startswith(b"HTTP/1.0 200") and got.endswith(b"beta\n"), "forward: a raw request with a half-close, answered whole", short(got.decode(errors="replace")))
    finally:
        p.send_signal(signal.SIGINT)
        p.wait(timeout=10)
    check(not os.path.exists(path), "forward: the Unix listener's socket is removed when it stops")
    check(hs("forward", box, "8080", "--listen-tcp", "0.0.0.0:9999")[0] == 1, "forward: a non-loopback listener is refused")
    hs("kill", box, server)


def main():
    ap = argparse.ArgumentParser()
    # compat(HS-36): SB_HOLD_DIR is the old name of HOSTSIDE_HOLD_DIR; read second
    ap.add_argument("--dir", default=(os.environ.get("HOSTSIDE_HOLD_DIR") or os.environ.get("SB_HOLD_DIR", "")), help="the held stack's HOSTSIDE_HOLD_DIR")
    ap.add_argument("--bin", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "release", "hostside"))
    a = ap.parse_args()
    sock = os.path.join(a.dir, "dev", "api.sock")
    if not os.path.exists(sock):
        sys.exit(f"{sock} is not there: is the stack up (HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_DIR=... scripts/kvm_proof.sh)?")
    if not os.access(a.bin, os.X_OK):
        sys.exit(f"{a.bin}: build it first (cargo build --release --locked)")
    work = tempfile.mkdtemp(prefix="hs-live-")
    box = None
    hs = None
    try:
        state_home = os.path.join(work, "state")
        config_home = os.path.join(work, "config")
        os.makedirs(state_home, mode=0o700)
        os.makedirs(config_home, mode=0o700)
        os.chmod(state_home, 0o700)
        os.chmod(config_home, 0o700)
        hs = HS(os.path.abspath(a.bin), sock, state_home, config_home)
        st, out, err = hs("--version")
        print(f"# {out.strip()} against {sock}", flush=True)
        st, out, err = hs("status")
        check(st == 0 and "dev" in out, "status: the client's caps and usage", err)
        st, out, err = hs("new", "--task", "cli-live", "--keep", "--grant-set", "read", "--timeout", "20m", "--mem", "1G")
        box = out.strip()
        check(st == 0 and box.startswith("sw-dev-"), "new: a kept sandbox with a grant set, its name printed", f"{st} {out} {err}")
        st, out, err = hs("ls")
        row = next((l for l in out.splitlines() if l.startswith(box + " ")), "")
        check(st == 0 and "running" in row and "yes" in row and "1 GiB" in row, "ls: the sandbox, running, kept, 1 GiB", out)
        st, out, err = hs("show", box)
        check(st == 0 and re.search(r"^grants\s+.*git\.fetch", out, re.M) is not None, "show: its grants, from the set", out)
        st, out, err = hs("--json", "show", box)
        check(st == 0 and json.loads(out)["name"] == box, "--json show: the broker's object as it came")

        st, out, err = hs("run", box, "--", "sh", "-c", "echo out; echo err >&2; exit 3")
        check((st, out, err) == (3, "out\n", "err\n"), "run: stdout and stderr apart, the exit status (3)", f"{st} {out!r} {err!r}")
        st, out, err = hs("--json", "run", box, "--", "sh", "-c", "echo x")
        lines = [json.loads(l) for l in out.splitlines()]
        check(st == 0 and lines[-1].get("exit_code") == 0 and lines[0].get("stream") == "stdout", "--json run: the ND-JSON lines", out)
        st, out, err = hs("run", box, "--env", "A=1", "--cwd", "/work", "--", "sh", "-c", "echo $A; pwd")
        check((st, out) == (0, "1\n/work\n"), "run --env --cwd", f"{st} {out!r} {err!r}")
        st, out, err = hs("run", box, "--sudo", "--", "id", "-u")
        check((st, out) == (0, "0\n"), "run --sudo: as root", f"{st} {out!r}")
        st, out, err = hs("run", box, "--", "sh", "-c", "for i in 1 2 3; do echo $i; sleep 0.3; done")
        check((st, out) == (0, "1\n2\n3\n"), "run: output as it comes", f"{st} {out!r}")
        t0 = time.monotonic()
        st, out, err = hs("run", box, "--timeout", "2s", "--", "sleep", "30")
        check(st == 124 and "timeout" in err and time.monotonic() - t0 < 20, "run --timeout: killed, said, exit 124", f"{st} {err!r}")
        st, out, err = hs("run", box, "--", "no-such-command-here")
        check(st != 0, "run: a command that is not there fails", f"{st} {err!r}")

        st, out, err = hs("run", box, "--detach", "--", "sh", "-c", "sleep 1; echo done")
        cid = out.strip()
        check(st == 0 and cid.startswith("c-"), "run --detach: the command's id", f"{st} {out!r} {err!r}")
        st, out, err = hs("logs", box, cid)
        check((st, out) == (0, "done\n"), "logs: followed to the end, its exit status", f"{st} {out!r} {err!r}")
        st, out, err = hs("logs", box, cid, "--tail", "3")
        check((st, out) == (0, "ne\n"), "logs --tail 3: the last three bytes", f"{st} {out!r}")
        st, out, err = hs("cmds", box)
        check(st == 0 and out.startswith("ID") and cid in out, "cmds: the list", out)
        st, out, err = hs("cmds", box, cid)
        check(st == 0 and "finished" in out, "cmds BOX ID: one command", out)
        st, out, err = hs("run", box, "--detach", "--", "sleep", "300")
        long = out.strip()
        st, out, err = hs("kill", box, long, "--signal", "KILL")
        check(st == 0, "kill --signal KILL", err)
        time.sleep(1.0)
        st, out, err = hs("cmds", box, long)
        check("SIGKILL" in out, "kill: the command ended by SIGKILL", out)
        # Ctrl-C on an attached run stops the command in the sandbox too, says so, and exits 130.
        p = hs.popen("run", box, "--", "sleep", "300", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(2.0)
        p.send_signal(signal.SIGINT)
        try:
            _, err_b = p.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            _, err_b = p.communicate()
        err = err_b.decode(errors="replace")
        m = re.search(r"interrupted; sent SIGTERM to (c-\d+) in \S+, and it ended", err)
        check(p.returncode == 130 and m is not None, "run: Ctrl-C stops the command too, one line, exit 130", f"{p.returncode} {err!r}")
        if m:
            time.sleep(1.0)
            st, out, _ = hs("cmds", box, m.group(1))
            check("SIGTERM" in out, "run: the interrupted command ended by SIGTERM", out)

        # Files.
        tree = os.path.join(work, "tree")
        os.makedirs(os.path.join(tree, "sub"))
        with open(os.path.join(tree, "a.txt"), "w") as f:
            f.write("alpha\n")
        with open(os.path.join(tree, "sub", "b.txt"), "w") as f:
            f.write("beta\n")
        os.symlink("a.txt", os.path.join(tree, "link"))
        blob = os.urandom(300_000)
        with open(os.path.join(work, "blob.bin"), "wb") as f:
            f.write(blob)
        st, out, err = hs("cp", tree, f"{box}:/work/sandbox/")
        check(st == 0, "cp: a directory in", err)
        st, out, err = hs("run", box, "--", "sh", "-c", "cat tree/a.txt tree/sub/b.txt; readlink tree/link")
        check(out == "alpha\nbeta\na.txt\n", "cp: the tree arrived whole, its symlink a symlink", repr(out))
        st, out, err = hs("cp", os.path.join(work, "blob.bin"), f"{box}:data/blob.bin")
        check(st == 0, "cp: a binary file in, by a relative path", err)
        back = os.path.join(work, "back.bin")
        st, out, err = hs("cp", f"{box}:data/blob.bin", back)
        same = st == 0 and open(back, "rb").read() == blob
        check(same, "cp: the binary file out again, byte for byte", err)
        st, out, err = hs("run", box, "--", "sha256sum", "/work/sandbox/data/blob.bin")
        check(out.split()[:1] == [hashlib.sha256(blob).hexdigest()], "cp: the sandbox's sha256 matches", out)
        st, out, err = hs("cp", "-", f"{box}:/work/sandbox/in.txt", input=b"from stdin\n")
        st2, out2, _ = hs("cp", f"{box}:/work/sandbox/in.txt", "-")
        check(st == 0 and (st2, out2) == (0, "from stdin\n"), "cp: stdin in, stdout out", f"{st} {err} {st2} {out2!r}")
        st, out, err = hs("cp", f"{box}:/work/sandbox/tree", os.path.join(work, "x"))
        check(st == 1 and "broker_not_a_file" in err, "cp: a directory out is refused by the broker, said in one line", err)
        st, out, err = hs("cp", f"{box}:/work/nope.txt", os.path.join(work, "nope"))
        check(st == 1 and "broker_no_such_file" in err and not os.path.exists(os.path.join(work, "nope")), "cp: a missing file, and no local file made", err)

        forward_checks(hs, box, work)
        shell_checks(hs, box)

        st, out, err = hs("grants", box, "--no-grants")
        check(st == 0 and "grants (none)" in out, "grants --no-grants", f"{st} {out} {err}")
        st, out, err = hs("profile", box, "deny-all")
        check(st == 0 and "profile deny-all" in out, "profile: deny-all", f"{st} {out} {err}")
        st, out, err = hs("profile", box, "no-such-profile")
        check(st == 1 and err.startswith("hostside: broker_unknown_profile:") and len(err.splitlines()) == 1, "profile: an unknown one, refused in one line, exit 1", err)
        st, out, err = hs("extend", box, "5m")
        check(st == 0 and "session ends in" in out, "extend", f"{st} {out} {err}")
        st, out, err = hs("extend", box)
        check(st == 0 or "broker_quota" in err, "extend with no duration: the client's extend cap", f"{st} {out} {err}")
        st, out, err = hs("stop", box)
        check(st == 0 and out.startswith(f"{box} stopped") and "ran" in out, "stop: what the session used", f"{st} {out} {err}")
        st, out, err = hs("run", box, "--", "true")
        check(st == 255 and "broker_not_running" in err, "run on a stopped sandbox: the broker's word, exit 255", err)
        st, out, err = hs("resume", box)
        check(st == 0 and out.startswith(f"{box} running"), "resume", f"{st} {out} {err}")
        st, out, err = hs("run", box, "--", "cat", "/work/sandbox/tree/a.txt")
        check(out == "alpha\n", "resume: the kept workspace is there", repr(out))
    finally:
        if box and hs:
            st, out, err = hs("rm", box)
            check(st == 0 and out == "", "rm: deleted, nothing printed", err)
            st, out, err = hs("show", box)
            check(st == 1 and "broker_not_found" in err, "show after rm: broker_not_found, exit 1", err)
        shutil.rmtree(work, ignore_errors=True)
    n, ok = len(RESULTS), sum(RESULTS)
    print(f"cli_live_check: {ok}/{n} checks passed", flush=True)
    sys.exit(0 if ok == n else 1)


if __name__ == "__main__":
    main()

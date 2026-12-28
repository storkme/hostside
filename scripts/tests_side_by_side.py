#!/usr/bin/env python3
"""Runs a `cargo test` with its test binaries several at a time.

    scripts/tests_side_by_side.py [-j N] cargo test --workspace --locked --profile ci

`cargo test` runs one binary after another. This workspace has over 150, and most of them wait
(on a socket, a timeout) more than they compute, so a run spent most of its time on nothing.

It runs the same tests, in the same way:

1. `cargo test ... --tests` builds everything, with this script as cargo's `runner`: for each
   binary cargo would run, the runner writes down the command, the directory and the environment
   cargo gave it, and runs nothing.
2. Those commands run, N at a time (default: the cores it may use, but no more than 8, as each
   binary runs as many tests at once as there are cores), each through the runner that was set
   before (scripts/tests_in_memory.sh sets one). A binary's output goes to a file, and is printed
   whole when it ends, never mixed with another's.
3. `cargo test ... --doc` runs the documentation's tests, as cargo does.

Every binary runs, also after one has failed; the failed ones are named again at the end. Exit 0
only when every binary and the documentation's tests passed. A binary that cargo announced and
the runner did not write down, or the reverse, is a failure too, so none can be left out unseen.

It is for the whole workspace: a package without a library has no `--doc`, and options that choose
targets don't go with `--tests` and `--doc`, so those are refused. SIGINT and SIGTERM end what runs
and start nothing more.
"""
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

RUNNING = re.compile(r"^\s+Running (?:unittests )?\S+ \((.+)\)$")
COLOUR = re.compile(r"\x1b\[[0-9;]*m")
CHOOSES = ("-p", "--package", "--exclude", "--lib", "--bin", "--test", "--example", "--bench", "--all-targets", "--doc", "--no-run", "--")
running = {}  # the processes that were started and have not been waited for


def start(argv, **how):
    """Each in a session of its own, so that `end_all` reaches what it has started too."""
    p = subprocess.Popen(argv, start_new_session=True, **how)
    running[p.pid] = p
    return p


def ended(p):
    if p.poll() is None:
        return False
    running.pop(p.pid, None)
    return True


def end_all():
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, signal.SIG_IGN)
    for sig, seconds in ((signal.SIGTERM, 3), (signal.SIGKILL, 3)):
        for pid in running:
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                pass
        until = time.monotonic() + seconds
        while time.monotonic() < until and not all([p.poll() is not None for p in running.values()]):
            time.sleep(0.02)


def record(folder, argv):
    """As cargo's runner: note the binary's command and run nothing."""
    note = {"argv": argv, "cwd": os.getcwd(), "env": dict(os.environ)}
    fd, _ = tempfile.mkstemp(suffix=".json", dir=folder)
    with os.fdopen(fd, "w") as f:
        json.dump(note, f)
    return 0


def runner_variable():
    out = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout
    host = re.search(r"^host: (\S+)$", out, re.M).group(1)
    return f"CARGO_TARGET_{host.upper().replace('-', '_')}_RUNNER"


def collect(cargo, variable):
    """Builds the tests; the commands cargo would have run, and how many it announced."""
    me = os.path.abspath(__file__)
    with tempfile.TemporaryDirectory(prefix="tsbs") as folder:
        if re.search(r"\s", me + folder):
            sys.exit("tests_side_by_side: cargo splits its runner at spaces, and this checkout's path has one")
        env = dict(os.environ, **{variable: f"{me} --record {folder}"})
        p = start(cargo + ["--tests"], env=env, stderr=subprocess.PIPE, text=True)
        announced = 0
        for line in p.stderr:
            if RUNNING.match(COLOUR.sub("", line)):
                announced += 1
            else:
                sys.stderr.write(line)
                sys.stderr.flush()
        p.wait()
        ended(p)
        if p.returncode != 0:
            sys.exit(p.returncode if p.returncode > 0 else 1)
        notes = [json.loads(f.read_text()) for f in pathlib.Path(folder).glob("*.json")]
    return notes, announced


def label(note):
    name = re.sub(r"-[0-9a-f]{16}$", "", os.path.basename(note["argv"][0]))
    return f"{note['env'].get('CARGO_PKG_NAME', '?')} {name}"


def begin(note, prefix, variable, original):
    env = dict(note["env"])
    env.pop(variable, None)
    if original is not None:
        env[variable] = original
    out = tempfile.TemporaryFile()
    p = start(prefix + note["argv"], cwd=note["cwd"], env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
    return p, note, out, time.monotonic()


def run_all(notes, jobs, prefix, variable, original):
    """The commands, `jobs` at a time; each as it ends: the command, its exit code, output and seconds."""
    waiting, now = list(notes), []
    while waiting or now:
        while waiting and len(now) < jobs:
            now.append(begin(waiting.pop(0), prefix, variable, original))
        over = [one for one in now if ended(one[0])]
        now = [one for one in now if one not in over]
        for p, note, out, began in over:
            with out:
                yield note, p.returncode, out, time.monotonic() - began
        if not over:
            time.sleep(0.02)


def main(argv):
    if argv[:1] == ["--record"]:
        return record(argv[1], argv[2:])
    jobs = min(8, len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1)
    if argv[:1] == ["-j"]:
        jobs, argv = int(argv[1]), argv[2:]
    chosen = [a for a in argv if any(a == c or c != "--" and a.startswith((c + "=", c + "s")) for c in CHOOSES)]
    if argv[:2] != ["cargo", "test"] or "--workspace" not in argv or chosen or jobs < 1:
        print(__doc__, file=sys.stderr)
        if chosen:
            print(f"tests_side_by_side: not with {' '.join(chosen)}", file=sys.stderr)
        return 2
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda n, _: sys.exit(128 + n))
    try:
        return run(argv, jobs)
    finally:
        end_all()


def run(argv, jobs):
    variable = runner_variable()
    original = os.environ.get(variable)
    prefix = original.split() if original else []

    notes, announced = collect(argv, variable)
    if not notes or len(notes) != announced:
        print(f"tests_side_by_side: cargo announced {announced} test binaries and {len(notes)} were written down", file=sys.stderr)
        return 1
    # The biggest first: they tend to be the longest, and a long one started last is waited for alone.
    notes.sort(key=lambda n: -os.path.getsize(os.path.join(n["cwd"], n["argv"][0])))

    print(f"tests_side_by_side: {len(notes)} test binaries, {jobs} at a time", flush=True)
    began, failed, took = time.monotonic(), [], []
    for note, code, out, seconds in run_all(notes, jobs, prefix, variable, original):
        took.append((seconds, label(note)))
        print(f"\n     Ran {label(note)} in {seconds:.1f} s" + (f": FAILED, exit {code}" if code else ""), flush=True)
        out.seek(0)
        shutil.copyfileobj(out, sys.stdout.buffer)
        sys.stdout.flush()
        if code:
            failed.append(f"{label(note)} (exit {code})")
    print(f"\ntests_side_by_side: {len(notes)} binaries in {time.monotonic() - began:.0f} s; one by one, {sum(s for s, _ in took):.0f} s")
    for seconds, name in sorted(took, reverse=True)[:5]:
        print(f"  {seconds:6.1f} s  {name}")
    sys.stdout.flush()

    doc = start(argv + ["--doc"])
    doc.wait()
    ended(doc)
    if doc.returncode != 0:
        failed.append("the documentation's tests")
    for name in failed:
        print(f"tests_side_by_side: FAILED: {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

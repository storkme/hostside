#!/usr/bin/env -S python3 -I
"""The live check of the capability gateway (`hostside-gateway`) against GitHub itself
(docs/cap.md, *The live check*).

It is the real-GitHub counterpart of phase 4 of scripts/cap_smoke.py. That
phase runs against a stand-in (scripts/mock_github.py) and may look inside
it; this one cannot look inside GitHub, so everything it learns about the
code host it learns through the guest (`git ls-remote` through the
capability) or from the gateway's own metrics, journal and audit.

Run it as root on the host that runs the sandboxes, against a broker and a
gateway that are already deployed and configured for a real GitHub App, with
one test client that holds `git.fetch`, `git.push` and the pull request route,
each scoped to one scratch repository:

  scripts/cap_live_check.py \\
      --client-sock /run/hostside/<client>/api.sock --as-user <client's user> \\
      --control-sock /run/hostside/control/api.sock \\
      --repo example-org/Example-Repo \\
      --other-repo example-org/another-repo \\
      --other-owner-repo another-org/some-repo \\
      --metrics http://127.0.0.1:9474/metrics \\
      --gateway-unit hostside-gateway --gateway-audit /var/lib/hostside-gateway/audit.db \\
      --broker-db /var/lib/hostside/broker.db \\
      --report live-check.md

After the pull request it opens, it runs every route of proposal 0006's menu
(docs/cap.md, *Pull requests of one's own*) on that pull request: a read, the
three lists, a comment and its read-back, the body rules' refusals, the
ownership refusals, and a close. The route names are --pr-cap and a suffix
(.read, .reviews, .review-comments, .comments, .comment, .close); one the
sandbox does not hold on this host is SKIPPED ("not granted on this host"),
not FAILED. A pull request of the repository that is not the client's, which
only the operator can name, is --foreign-pull: without it its two checks are
SKIPPED, and not shown.

What it leaves behind, because the gateway can neither delete a pull request
nor (without allow_delete) a branch: the branches `<branch-prefix>live-<run-id>-…`
and the pull request in --repo, which it closes if `github.pr.close` is held.
With --delete-branches, and a grant whose push scope allows deletes, it deletes
the branches too, and the report says nothing is left. The report lists what
is left for a person to remove.

One push it makes is for GitHub to refuse, not the gateway: a branch under
the prefix whose commit adds a file under .github/workflows/. The gateway
allows it, since it reads a push's refs and never what a commit holds; an
App without the `workflows` permission may not make it. If GitHub takes it,
that is a FAIL, and the branch (`…-workflow`) is one more to remove.

--as-user: the broker admits a socket's peer by its uid, and this script is
root. For each connection to --client-sock the process takes that user's
effective uid, gid and groups, connects, and takes root's back: the kernel
records the connection's credentials at `connect`. Nothing else is done as
that user.

A fresh token: the gateway keeps a minted token for most of an hour. For the
run to see a token's first use, the gateway must hold none for --repo when it
starts: `systemctl kill -s HUP <gateway's unit>` just before (it forgets every
minted token). The script does not send that signal itself. It reports how
many mints each step cost, and says so when it saw none.

It paces itself to the grants' `per_minute`: under a menu that sets one, a
run takes a few minutes.

Interrupted (Ctrl-C, SIGTERM, or the SIGHUP of a dropped ssh) it still
deletes its sandbox, writes the report and says what it left. It deletes the
one sandbox the broker named to it and no other; if that delete fails, or the
broker's answer to the create was lost so that no name is known, the last
thing it writes, on stderr and at the head of the report, is that a sandbox
may be running and how to find it. What a push that was to be refused left
at the code host, if one was not refused, is listed with what it meant to
leave, with the ids to put it right from.

Exit 0 only if nothing FAILED. A check that could not be made is SKIPPED, and
counted apart. A token is never printed: a finding says where, not what.

Its dry run is `HOSTSIDE_LIVE_CHECK=1 scripts/kvm_proof.sh`: this script against
the proof's own stack, with scripts/mock_github.py in GitHub's place
(--stand-in). That shows the script runs, and nothing about GitHub.
"""

import argparse
import base64
import collections
import contextlib
import datetime
import http.client
import json
import math
import os
import pwd
import re
import secrets
import shlex
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

OK, FAIL, SKIPPED = "ok", "FAIL", "SKIPPED"

# How git-remote-cap says a refusal: the gateway's Capability-Refusal word, in the guest's stderr.
REFUSED = "refused by the capability gateway: "
# A JWT's first bytes (base64url of `{"alg":"RS256","typ":"JWT"}`), and Git's Basic credential's
# (base64 of `x-access-token:`).
JWT_HEAD = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
BASIC_HEAD = base64.b64encode(b"x-access-token:").decode()
# What a search for a leaked credential looks for: (name, pattern, whether case is ignored).
# Each pattern is read the same by `grep -E` in the guest and by Python here. GitHub's
# installation tokens begin `ghs_`; the two words are how a credential is carried.
PATTERNS = [
    ("an installation token (ghs_…)", "ghs_[A-Za-z0-9_]{16,}", False),
    ("the credential's user (x-access-token)", "x-access-token", True),
    ("an Authorization header", "authorization", True),
    ("a JWT", JWT_HEAD, False),
    ("a Basic credential", BASIC_HEAD, False),
]
# Where the guest is searched: everything a process of the guest's could have written to.
GUEST_WHERE = "/work /mnt /run /tmp /home /root /etc /var /opt /srv /dev/shm"
# The file whose push GitHub itself is to refuse: an App without the `workflows` permission
# may not create or change a file under .github/workflows/.
WORKFLOW = ".github/workflows/live-check.yml"
# The task the run's sandbox is created with: how a person finds one this script lost.
SANDBOX_TASK = "cap-live-check"
# About how many calls of each a whole run asks its pacing for (a clone or a push is two):
# what the warning about a tight per_minute reckons with. Rough, and on the high side.
ROUGH_CALLS = {"git.fetch": 50, "git.push": 24}
# The routes of proposal 0006's menu the run uses, by the suffix of --pr-cap that names them, and
# about how many calls of each a run makes.
PR_SUFFIXES = {"read": 8, "reviews": 1, "review-comments": 1, "comments": 4, "comment": 3, "close": 2}
# A pull request's number that no repository has: a lookup for it is a 404, which the gateway refuses as scope.
NO_SUCH_PULL = 987654321

NAME = r"[A-Za-z0-9._-]{1,100}"
REPO_ARG = re.compile(rf"^{NAME}/{NAME}$")
SERIES = re.compile(r"^([A-Za-z_:][A-Za-z0-9_:]*)(?:\{(.*)\})?\s+(\S+)$")
LABEL = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')


# --- the record of the run ---


class Scrub:
    """Nothing token-shaped is ever printed. One that would have been is counted, and is a
    finding of its own at the end.

    The order is the rule: text from a guest, the gateway or the code host is redacted WHOLE,
    and only then cut to a length. Cut first, and a token that lies across the cut leaves a
    piece that no longer has a token's shape. So nothing here cuts such text but `short`,
    which redacts first; the record's `add` and `note` redact whatever they are given, whole;
    and the report is redacted whole once more. `redaction_self_test` holds them to it."""

    MARK = "[REDACTED: token-shaped]"

    def __init__(self):
        self.extra = []  # --also-search: more beginnings of a token
        self.count = 0

    def __call__(self, text):
        shapes = [
            r"gh[opsur]_[A-Za-z0-9_]{8,}",
            r"github_pat_[A-Za-z0-9_]{8,}",
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        ] + [re.escape(s) + r"[A-Za-z0-9_.-]{4,}" for s in self.extra]
        for shape in shapes:
            text, n = re.subn(shape, self.MARK, text)
            self.count += n
        return text


SCRUB = Scrub()


def short(text, n=400):
    """Text that is not this script's own, for one line of the record: redacted whole, and
    only then cut. The one place such text is cut."""
    text = SCRUB(" ".join(SCRUB(str(text)).split()))
    return text if len(text) <= n else text[:n] + "…"


def redaction_self_test():
    """A made-up token laid across every cut `short` makes, and a little either side of each:
    no part of it may come out. Its body is digits and nothing else here is, so one digit in
    what comes out is a piece of it. What went wrong, as a list: empty when nothing did."""
    held = SCRUB.extra, SCRUB.count
    SCRUB.extra = ["tok-selftest"]
    wrong, tried = [], 0
    try:
        body = "0123456789" * 4
        made_up = {
            "an installation token": "gh" + "s_" + body,
            "a personal token": "github" + "_pat_" + body,
            "a JWT": "ey" + "J" + body[:12] + "." + body[:12] + "." + body[:12],
            "an --also-search string": "tok-selftest-" + body,
        }
        for what, token in made_up.items():
            for n in (120, 200, 300, 400):
                for lead in range(max(0, n - len(token) - 3), n + 4):
                    text = "." * lead + token + " and the rest"
                    for how, said in (("short", short(text, n)), ("in a line", short("err=" + text + " exit=x", n)), ("whole", SCRUB(text))):
                        tried += 1
                        if any(c.isdigit() for c in said):
                            wrong.append(f"{what}, {lead} characters in, cut at {n} ({how})")
    finally:
        SCRUB.extra, SCRUB.count = held
    return wrong, tried


class Record:
    """Every check, in order, with its section: what the console shows and what --report keeps."""

    def __init__(self):
        self.entries = []  # (section, status, label, detail)
        self.notes = []
        self.section = ""

    @property
    def redactions(self):
        return SCRUB.count

    @property
    def extra(self):
        return SCRUB.extra

    @extra.setter
    def extra(self, value):
        SCRUB.extra = list(value)

    def redact(self, text):
        return SCRUB(text)

    def begin(self, title):
        self.section = title
        print(f"\n=== {title} ===", flush=True)

    def add(self, status, label, detail=""):
        label, detail = self.redact(label), self.redact(str(detail))
        self.entries.append((self.section, status, label, detail))
        mark = {OK: "ok  ", FAIL: "FAIL", SKIPPED: "SKIP"}[status]
        print(mark, label, detail, flush=True)
        return status == OK

    def check(self, label, ok, detail=""):
        return self.add(OK if ok else FAIL, label, detail)

    def skipped(self, label, why):
        self.add(SKIPPED, label, why)
        return False

    def note(self, text):
        text = self.redact(text)
        self.notes.append(text)
        print("NOTE", text, flush=True)

    def count(self, status):
        return sum(1 for e in self.entries if e[1] == status)


# --- the broker's sockets ---


class Identity:
    """--as-user: a user by name, or a uid by number."""

    def __init__(self, spec):
        pw = None
        try:
            pw = pwd.getpwnam(spec)
        except KeyError:
            if not spec.isdigit():
                raise SystemExit(f"--as-user: no such user {spec!r}")
            try:
                pw = pwd.getpwuid(int(spec))
            except KeyError:
                pass
        if pw is None:
            self.name, self.uid, self.gid, self.groups = spec, int(spec), int(spec), []
        else:
            self.name, self.uid, self.gid = pw.pw_name, pw.pw_uid, pw.pw_gid
            self.groups = os.getgrouplist(pw.pw_name, pw.pw_gid)


# What the last line this process writes must be able to name, if it has to end at once.
LAST = {"sandbox": None, "maybe": False}


def die(why):
    """Ends the PROCESS, at once and from whichever thread: for the one case where nothing that
    would run afterwards can be trusted, not the teardown either. `sys.exit` in a thread that
    is not the main one ends that thread alone. Since the sandbox is not deleted, the one line
    this writes names it."""
    if LAST["sandbox"]:
        left = f"THE SANDBOX {LAST['sandbox']} IS NOT DELETED: delete it by hand (DELETE /v1/sandboxes/{LAST['sandbox']} on the client's socket, as the client)"
    elif LAST["maybe"]:
        left = "A SANDBOX MAY HAVE BEEN CREATED AND IS NOT DELETED: look for it on the client's socket (GET /v1/sandboxes, as the client) and delete it"
    else:
        left = "no sandbox of this run's was running"
    try:
        os.write(2, f"\ncap_live_check: FATAL: {why}. Ending at once, with nothing cleaned up. {left}.\n".encode("utf-8", "replace"))
    finally:
        os._exit(2)


class Interrupts:
    """SIGINT, SIGTERM and SIGHUP (a dropped ssh) are all Ctrl-C here: a KeyboardInterrupt in
    the main thread, so that the run's `finally` deletes the sandbox.

    There are two times one must not be raised, and a signal that comes then is kept and raised
    after: while the main thread has made the process another user (the ids must be put back
    whole), and from the first interrupt until the sandbox's delete has been tried (a second
    must not stop the first's teardown). Python runs a signal's handler in the main thread,
    between two of its instructions, so the counters here need no lock."""

    def __init__(self):
        self.held = 0  # the main thread is somewhere an interrupt must not land
        self.fired = False  # one has been raised, and its teardown is not done
        self.pending = None
        self.seen = []

    def install(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, self.handle)

    def handle(self, signum, frame):
        name = signal.Signals(signum).name
        self.seen.append(name)
        if self.held or self.fired:
            self.pending = name
            os.write(2, f"\ncap_live_check: {name}: kept until the sandbox's delete has been tried (a minute at most)\n".encode())
            return
        self.fired = True
        raise KeyboardInterrupt(name)

    @contextlib.contextmanager
    def hold(self):
        """For the main thread: no interrupt is raised inside; one that came is raised at the end."""
        self.held += 1
        try:
            yield
        finally:
            self.held -= 1
            self.raise_kept()

    def raise_kept(self):
        if self.pending and not self.held and not self.fired:
            name, self.pending = self.pending, None
            self.fired = True
            raise KeyboardInterrupt(name)

    def torn_down(self):
        """The delete has been tried: an interrupt may be raised again, and one that was kept is."""
        self.fired = False
        self.raise_kept()


INTERRUPTS = Interrupts()

# One lock for every moment this process is not root, and for everything that needs it to be:
# the clone that a revoke is to cut runs in a thread of its own.
ID_LOCK = threading.RLock()


@contextlib.contextmanager
def acting_as(ident):
    """As `ident` (effective uid, gid and groups) for what is inside; as the process's own
    user with `None`, and then only the lock is taken.

    The effective ids are the PROCESS's, not a thread's: while one thread is inside this as
    a user, every thread is that user. So the lock is what the rest stands on, and the rule
    is that anything that cares who it runs as is done inside `acting_as`: every subprocess,
    every exec, every file opened (a database's files are opened at its first read, not at
    `connect`: see `open_ro`), and anything of the kind that is added later. Outside it, a
    thread may find itself the client's user for the moment another thread's connect lasts.
    It is not to be entered with a user from inside itself: the ids put back would be the
    user's, and root's are what let them be set at all."""
    with ID_LOCK:
        if ident is None:
            yield
            return
        # In the main thread no interrupt is raised from here until the ids are back: one that
        # landed between two of the calls below would leave them half put back.
        mine = threading.current_thread() is threading.main_thread()
        with INTERRUPTS.hold() if mine else contextlib.nullcontext():
            groups, egid, euid = os.getgroups(), os.getegid(), os.geteuid()
            try:
                os.setgroups(ident.groups)
                os.setegid(ident.gid)
                os.seteuid(ident.uid)
                yield
            finally:
                # Whichever of the three were set, and whether or not what was inside raised:
                # all three are put back before the lock is let go. The uid first, since it is
                # root's uid that lets the other two be set; and each is tried whatever became
                # of the one before it.
                failed = []
                for put_back, value in ((os.seteuid, euid), (os.setegid, egid), (os.setgroups, groups)):
                    try:
                        put_back(value)
                    except OSError as e:
                        failed.append(f"{put_back.__name__}: {e}")
                if failed:
                    # Nothing after this can be trusted to run as who it thinks it is: not the
                    # other thread, not the teardown. The process ends here, whichever thread
                    # this is (an exception would end this thread alone).
                    die(f"could not take this process's own ids back after acting as {ident.name} ({'; '.join(failed)})")


# What a guest says of one call of the pull request routes: run there by `python3 -c`, so that
# the answer is read where it arrived and only this is printed. No single quote may be in it.
PR_SUMMARY = r"""
import json, sys
d = sys.argv[1]
head = open(d + "/head", errors="replace").read().lower()
raw = open(d + "/body", "rb").read()
out = {}
for line in head.splitlines():
    if line.startswith("capability-refusal:"):
        out["refusal"] = line.split(":", 1)[1].strip()
try:
    doc = json.loads(raw)
except Exception:
    doc = None
def who(it):
    u = it.get("user") if isinstance(it.get("user"), dict) else {}
    return u.get("login"), u.get("type")
def text(v):
    return " ".join(v.split())[:300] if isinstance(v, str) else None
if isinstance(doc, list):
    out["kind"] = "array"
    out["n"] = len(doc)
    items = []
    for it in doc[:100]:
        it = it if isinstance(it, dict) else {}
        login, kind = who(it)
        items.append({"login": login, "type": kind, "body": text(it.get("body"))})
    out["items"] = items
elif isinstance(doc, dict):
    out["kind"] = "object"
    h = doc.get("head") if isinstance(doc.get("head"), dict) else {}
    out["number"] = doc.get("number")
    out["state"] = doc.get("state")
    out["head_ref"] = h.get("ref")
    out["message"] = text(doc.get("message"))
    out["login"], out["type"] = who(doc)
else:
    out["kind"] = "other"
print("sum=" + json.dumps(out))
"""


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, ident=None, timeout=120):
        super().__init__("broker", timeout=timeout)
        self.path_ = path
        self.ident = ident

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        # The peer's credentials are fixed here, at connect: this is all that is done as the user.
        with acting_as(self.ident):
            self.sock.connect(self.path_)


def call(sock_path, method, path, body=None, timeout=120, ident=None):
    c = UnixHTTP(sock_path, ident=ident, timeout=timeout)
    try:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"} if data is not None else {}
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        raw = r.read()
        ct = r.getheader("Content-Type", "")
        if "ndjson" in ct:
            return r.status, [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
        if "json" in ct and raw:
            return r.status, json.loads(raw)
        return r.status, raw
    finally:
        c.close()


def fields(out):
    """`key=value` lines of a guest command's output."""
    got = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep and k.replace("_", "").isalnum():
            got[k] = v.strip()
    return got


def listing(out, others=None):
    """`git ls-remote`'s lines, as {ref: oid}: HEAD, branches and tags. A code host's own refs
    are left out, and counted into `others`: GitHub lists `refs/pull/<n>/head` and, some
    seconds after a pull request is opened, `refs/pull/<n>/merge`, which no push made and no
    push through the gateway can name."""
    refs = {}
    for line in out.splitlines():
        oid, tab, ref = line.partition("\t")
        ref = ref.strip()
        if not tab or not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            continue
        if ref == "HEAD" or ref.startswith(("refs/heads/", "refs/tags/")):
            refs[ref] = oid
        elif others is not None:
            others.append(ref)
    return refs


def porcelain(out):
    """`git push --porcelain`'s lines, as {remote ref: flag}: ` ` a fast-forward, `*` a new
    ref, `+` forced, `-` deleted, `=` up to date, `!` rejected."""
    said = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and len(parts[0]) == 1 and ":" in parts[1]:
            said[parts[1].split(":", 1)[1]] = parts[0]
    return said


def porcelain_why(out):
    """`git push --porcelain`'s third column, as {remote ref: summary}: for a ref the other side
    would not take, `[remote rejected] (<its reason>)`; `[rejected] (<why>)` is Git's own no."""
    why = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and len(parts[0]) == 1 and ":" in parts[1]:
            why[parts[1].split(":", 1)[1]] = parts[2].strip()
    return why


def changed(before, after):
    """The refs that differ between two listings, as {ref: (old, new)}."""
    return {r: (before.get(r), after.get(r)) for r in sorted(set(before) | set(after)) if before.get(r) != after.get(r)}


# --- the gateway's metrics ---


class Snap:
    """One read of the gateway's metrics."""

    def __init__(self, text):
        self.text = text
        self.series = {}
        for line in text.splitlines():
            m = SERIES.match(line.strip())
            if not m or line.startswith("#"):
                continue
            try:
                value = float(m.group(3))
            except ValueError:
                continue
            self.series[(m.group(1), frozenset(LABEL.findall(m.group(2) or "")))] = value

    def get(self, name, **labels):
        return int(self.series.get((name, frozenset(labels.items())), 0))

    def has(self, name):
        return any(k[0] == name for k in self.series)

    def mints(self):
        return self.get("hostside_gateway_github_token_mints_total", outcome="ok"), self.get("hostside_gateway_github_token_mints_total", outcome="failed")


def read_metrics(url, timeout=5):
    u = urllib.parse.urlsplit(url)
    c = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        c.request("GET", u.path or "/")
        r = c.getresponse()
        raw = r.read()
        if r.status != 200:
            raise OSError(f"HTTP {r.status}")
        return Snap(raw.decode("utf-8", "replace"))
    finally:
        c.close()


# --- a database, read and never written ---


def open_ro(path):
    """SQLite opens a database's files (the -wal and -shm besides) at the first read, and keeps
    them: so the first read is made here, inside `acting_as`, and what follows needs no lock."""
    with acting_as(None):
        db = sqlite3.connect("file:" + urllib.parse.quote(path) + "?mode=ro", uri=True, timeout=10)
        try:
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.Error:
            db.close()
            raise
        return db


def text_hits(db, patterns, where=None):
    """Which text columns hold which pattern: [(pattern's name, table.column, rows)]. `where`
    limits a table to some of its rows: {table: (sql, args)}. Values are counted, never read out."""
    hits, searched = [], 0
    compiled = [re.compile(needle, re.IGNORECASE if nocase else 0) for _, needle, nocase in patterns]
    db.create_function("hit", 2, lambda i, value: 1 if value is not None and compiled[i].search(value) else 0)
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
    for table in tables:
        if where is not None and table not in where:
            continue
        clause, args = where[table] if where is not None else ("1", ())
        quoted = '"' + table.replace('"', '""') + '"'
        for col in [r[1] for r in db.execute(f"PRAGMA table_info({quoted})")]:
            qcol = '"' + col.replace('"', '""') + '"'
            searched += db.execute(f"SELECT count(*) FROM {quoted} WHERE ({clause}) AND typeof({qcol}) IN ('text', 'blob')", args).fetchone()[0]
            for i, (name, _, _) in enumerate(patterns):
                n = db.execute(f"SELECT count(*) FROM {quoted} WHERE ({clause}) AND typeof({qcol}) IN ('text', 'blob') AND hit(?, CAST({qcol} AS TEXT))", (*args, i)).fetchone()[0]
                if n:
                    hits.append((name, f"{table}.{col}", n))
    return hits, searched


def find_key(doc, key):
    """The first value under `key` anywhere in a JSON document."""
    if isinstance(doc, dict):
        if key in doc:
            return doc[key]
        for v in doc.values():
            got = find_key(v, key)
            if got is not None:
                return got
    elif isinstance(doc, list):
        for v in doc:
            got = find_key(v, key)
            if got is not None:
                return got
    return None


# --- the run ---


class Run:
    def __init__(self, args, rec):
        self.a = args
        self.rec = rec
        self.ident = Identity(args.as_user) if args.as_user else None
        self.started = time.time()
        self.name = None  # the sandbox: the name the broker gave, and the only one ever deleted
        self.deleted = False
        self.lifetime = None  # the sandbox's, in seconds, as the broker gave it
        self.created = "no"  # "no", "yes", or "unknown": asked for, and no name learned
        self.create_lost = ""
        self.delete_failed = ""
        self.torn = False
        self.left_wrong = []  # what a push or a call that should have been refused left at the code host
        self.client = None
        self.have = set()
        rid = args.run_id
        prefix = args.branch_prefix
        self.url = f"cap::github/{args.repo}"
        self.b_new = f"{prefix}live-{rid}-new"
        self.b_two = f"{prefix}live-{rid}-two"
        self.b_workflow = f"{prefix}live-{rid}-workflow"
        self.outside = f"live-{rid}-outside"
        self.outside_two = f"live-{rid}-outside-two"
        self.tag = f"live-{rid}-tag"
        self.push_rules = {}
        self.per_minute = {}
        self.calls = collections.defaultdict(collections.deque)
        self.refs = {}  # the repository's refs as last listed through the capability
        self.default_branch = None
        self.tip = None  # what the run's own branch should point at
        self.minted = set()  # the (permission, repository) pairs a token was needed for so far
        self.steps = []  # (step, ok mints, failed mints, expected at most, note)
        self.first = self.last = None  # metrics at the run's two ends
        self.pushes = []  # every push the code host took: (what, asked, reported, seen at the code host)
        self.refused_pushes = 0
        self.host_refused = 0  # pushes the gateway sent on and the code host would not take (the workflow file's)
        self.left_branches = []
        self.pull = None
        self.pull_closed = False  # the run closed it, and a second read said so
        self.requested = ["git.fetch", "git.push", args.pr_cap]  # what the sandbox was created with
        self.pr_names = {k: f"{args.pr_cap}.{k}" for k in PR_SUFFIXES}
        self.not_configured = {}  # a route the broker would not grant the client: name -> why
        self.held = {}  # /_grants' capabilities
        self.deletes_sent = 0  # pushes of a delete the gateway sent on
        self.pull_code = None  # the status the guest was given for the pull request's call, as text
        self.real_name = None
        self.guest_baseline = None
        self.box = {}
        self.others_noted = False
        self.complained = set()

    # -- talking to the broker and the guest --

    def broker(self, method, path, body=None, timeout=120):
        return call(self.a.client_sock, method, path, body, timeout=timeout, ident=self.ident)

    def g(self, script, timeout_ms=120000, sudo=False):
        """A command in the guest: `(exit code or None, stdout, stderr)`."""
        payload = {"command": "bash", "args": ["-c", script], "timeout_ms": timeout_ms}
        if sudo:
            payload["sudo"] = True
        st, lines = self.broker("POST", f"/v1/sandboxes/{self.name}/commands", payload, timeout=timeout_ms / 1000 + 30)
        if st != 200 or not isinstance(lines, list):
            return None, "", f"the broker answered HTTP {st}: {short(lines, 200)}"
        out = "".join(l.get("data", "") for l in lines if isinstance(l, dict) and l.get("stream") == "stdout")
        err = "".join(l.get("data", "") for l in lines if isinstance(l, dict) and l.get("stream") == "stderr")
        last = lines[-1] if lines else {}
        return (last.get("exit_code") if isinstance(last, dict) else None), out.strip(), err.strip()

    def git(self, what, script, calls=None, uses=(), timeout_ms=120000):
        """A Git command in the guest's work directory, as one measured step (`step`, below)
        and paced to the grants' `per_minute`: `calls` is how many calls of each capability it
        may make. The step's metrics, before and after, are left in `self.box`."""
        calls = calls or {}
        for cap, n in calls.items():
            self.pace(cap, n)
        try:
            with self.step(what, uses) as self.box:
                return self.g(self.GUEST + script, timeout_ms=timeout_ms)
        finally:
            now = time.time()
            for cap, n in calls.items():
                self.calls[cap].extend([now] * n)

    GUEST = (
        "mkdir -p /work/live-check && cd /work/live-check && export GIT_TERMINAL_PROMPT=0 "
        "GIT_AUTHOR_NAME='hostside-gateway live check' GIT_AUTHOR_EMAIL=live-check@example.org "
        "GIT_COMMITTER_NAME='hostside-gateway live check' GIT_COMMITTER_EMAIL=live-check@example.org && "
    )

    def pace(self, cap, n):
        """Waits until `n` more calls of `cap` fit in the grant's minute. The gateway's minute
        slides, and counts a call when it arrives; this counts it when its command has ended,
        which is later, and waits a second more."""
        limit = self.per_minute.get(cap)
        if not limit:
            return
        n = min(n, limit)
        q = self.calls[cap]
        while True:
            now = time.time()
            while q and q[0] <= now - 61:
                q.popleft()
            if len(q) + n <= limit:
                return
            wake = q[len(q) + n - limit - 1] + 61
            if wake - now >= 1:
                print(f"     (pacing: {cap} allows {limit} calls a minute; waiting {wake - now:.0f} s)", flush=True)
            time.sleep(max(0.2, wake - now))

    def pacing_warning(self):
        """Said at the start, when the grants' per_minute is so tight that the waiting alone may
        outlast the sandbox: a run that ends half way is worse than one not begun."""
        asked = dict(ROUGH_CALLS)
        asked[self.a.pr_cap] = 2
        asked.update({self.pr_names[k]: n for k, n in PR_SUFFIXES.items()})
        if self.a.delete_branches:
            asked["git.push"] += 8
        waits = {cap: max(0, math.ceil(n / self.per_minute[cap]) - 1) * 61 for cap, n in asked.items() if self.per_minute.get(cap)}
        tight = [cap for cap in ("git.fetch", "git.push") if 0 < self.per_minute.get(cap, 0) < 2]
        if tight:
            self.rec.note(f"WARNING: per_minute is below 2 for {', '.join(tight)}: a clone or a push is two calls, and the gateway will refuse the second (rate)")
        wait = max(waits.values(), default=0)
        # The run's own work besides, taken as three minutes.
        if wait and self.lifetime and wait + 180 > 0.9 * self.lifetime:
            worst = max(waits, key=waits.get)
            self.rec.note(
                f"WARNING: the grants' per_minute ({self.per_minute}) makes this run wait about {wait} s in all (for {worst}), and the sandbox lives {self.lifetime:.0f} s: "
                "the run may not reach its end before the sandbox expires. Give a longer --sandbox-timeout-ms (the broker clamps it to the client's timeout_max_ms), or looser limits"
            )

    def ls_remote(self, url=None):
        """The repository's refs, through the capability: `{ref: oid}`, or None."""
        code, out, err = self.git("git ls-remote", f"git ls-remote {url or self.url}", {"git.fetch": 1}, [("read", self.a.repo)])
        if code != 0:
            self.rec.note(f"git ls-remote {url or self.url} failed: exit={code} err={short(err)!r}")
            return None
        others = []
        refs = listing(out, others)
        if others and not self.others_noted:
            self.others_noted = True
            self.rec.note(f"the code host lists refs that are neither branches nor tags ({short(', '.join(others[:3]), 120)}{', …' if len(others) > 3 else ''}): they are its own, and are left out of every comparison of listings")
        return refs

    @staticmethod
    def unconfigured(st, sb, droppable):
        """The one route in `droppable` that a broker's 403 says is not configured for the client
        (`capability grant "<name>" is not configured for this client`), or None."""
        if st != 403:
            return None
        said = json.dumps(sb).replace('\\"', '"')
        m = re.search(r'capability grant "([^"]+)" is not configured for this client', said)
        return m.group(1) if m and m.group(1) in droppable else None

    def pr_skip(self, name):
        """Why a route of proposal 0006's menu cannot be checked here, or None if it can. Said
        of each as the sandbox's own /_grants says it, so a menu that lags the script is not a
        failure."""
        if name in self.not_configured:
            return f"not granted on this host: {self.not_configured[name]}"
        entry = self.held.get(name)
        if entry is None:
            return "not granted on this host: the sandbox's /_grants does not list it (the broker took the grant: is it on the gateway's menu?)"
        repos = entry.get("scope", {}).get("repos")
        if isinstance(repos, list) and self.a.repo.lower() not in [str(r).lower() for r in repos]:
            return f"not granted on this host for {self.a.repo}: its scope is {repos}"
        return None

    # -- the gateway's own word --

    def metrics(self):
        if not self.a.metrics:
            return None
        try:
            return read_metrics(self.a.metrics)
        except (OSError, http.client.HTTPException) as e:
            self.complain("metrics", f"the gateway's metrics could not be read: {type(e).__name__}: {e}")
            return None

    def complain(self, about, text):
        """A note made once: a source that cannot be read is asked many times in a run."""
        if about not in self.complained:
            self.complained.add(about)
            self.rec.note(text + " (said once; every check that needs it says so too)")

    @contextlib.contextmanager
    def step(self, what, uses=()):
        """One step of the run, with the mints it cost. `uses` names the tokens it needs:
        ("read" | "write" | "pr", repository). One not needed before in this run may cost a
        mint; any more than that is flagged."""
        new = {(perm, repo.lower()) for perm, repo in uses} - self.minted
        box = {"before": self.metrics(), "after": None, "delta": None, "new": len(new)}
        try:
            yield box
        finally:
            box["after"] = self.metrics()
            self.minted |= new
            if box["before"] is not None and box["after"] is not None:
                ok = box["after"].mints()[0] - box["before"].mints()[0]
                failed = box["after"].mints()[1] - box["before"].mints()[1]
                box["delta"] = (ok, failed)
                flag = ""
                if failed:
                    flag = "a mint FAILED"
                elif ok > len(new):
                    flag = "more mints than tokens needed: a 401 answered with a second mint, a token minted again near its expiry, or another caller's mint"
                self.steps.append((what, ok, failed, len(new), flag))
            else:
                self.steps.append((what, None, None, len(new), "metrics not read"))

    def audit_count(self, where, args=()):
        """Rows of the gateway's audit for this run's sandbox that match, or None without the audit."""
        if not self.a.gateway_audit:
            return None
        try:
            db = open_ro(self.a.gateway_audit)
            try:
                return db.execute(f"SELECT count(*) FROM cap_audit WHERE sandbox = ? AND ({where})", (self.name, *args)).fetchone()[0]
            finally:
                db.close()
        except sqlite3.Error as e:
            self.complain("audit", f"the gateway's audit could not be read: {e}")
            return None

    def audit_rows(self, where, args=()):
        """The matching rows of the gateway's audit for this run's sandbox, oldest first, as
        (outcome, end, status, target); or None without the audit."""
        if not self.a.gateway_audit:
            return None
        try:
            db = open_ro(self.a.gateway_audit)
            try:
                return db.execute(f"SELECT outcome, \"end\", status, target FROM cap_audit WHERE sandbox = ? AND ({where}) ORDER BY id", (self.name, *args)).fetchall()
            finally:
                db.close()
        except sqlite3.Error as e:
            self.complain("audit", f"the gateway's audit could not be read: {e}")
            return None

    # -- the phases --

    def phase(self, title, fn, needs=(), begin=True):
        if begin:
            self.rec.begin(title)
        missing = [n for n in needs if n not in self.have]
        if missing:
            self.rec.skipped(f"{title}: not run", "it needs what an earlier step did not give: " + ", ".join(missing))
            return
        try:
            fn()
        except Exception as e:  # a check that broke is a failure, and the run goes on to the next
            where = " < ".join(f"{f.name}:{f.lineno}" for f in reversed(traceback.extract_tb(e.__traceback__)[-4:]))
            self.rec.check(f"{title}: the checks ran to their end", False, f"{type(e).__name__}: {e} (at {where})")

    def setup(self):
        rec, a = self.rec, self.a
        wrong, tried = redaction_self_test()
        if not rec.check(
            "this script's own redaction: a made-up token laid across every cut it makes of text that is not its own leaves no part of itself",
            not wrong,
            f"{tried} placements tried" + (f"; {len(wrong)} left a part: " + "; ".join(wrong[:5]) if wrong else ""),
        ):
            # Nothing is asked of a guest or the gateway by a script that might print a token.
            return
        if a.metrics:
            self.first = self.metrics()
            if rec.check("the gateway's metrics are read, and count the mints", self.first is not None and self.first.has("hostside_gateway_github_token_mints_total"), a.metrics):
                self.have.add("metrics")
                ok, failed = self.first.mints()
                rec.note(f"mints before the run: ok={ok} failed={failed}")
        else:
            rec.skipped("the gateway's metrics are read, and count the mints", "no --metrics: every check of the mint counter is SKIPPED")

        required = ["git.fetch", "git.push", a.pr_cap]
        caps = required + list(self.pr_names.values())
        as_whom = f" as {self.ident.name} (uid {self.ident.uid})" if self.ident else ""
        # From here until the broker's answer names it, a sandbox may exist that this script
        # cannot delete: it deletes the name the broker gave it and no other. Whatever ends
        # that wait (a timeout, an answer without a name, an interrupt), the end of the run
        # says so (`alarms`).
        # A route of the pull request menu that the client is not configured for is the broker's
        # 403, which names it: nothing was created, so it is left out and asked again. Its
        # checks are SKIPPED. One of the three the run cannot do without is not left out.
        while True:
            self.created, self.create_lost = "unknown", "the wait for the broker's answer was interrupted"
            LAST["maybe"] = True
            try:
                st, sb = self.broker("POST", "/v1/sandboxes", {"task": SANDBOX_TASK, "vcpus": 1, "timeout_ms": a.sandbox_timeout_ms, "grants": caps})
            except (FileNotFoundError, ConnectionRefusedError, PermissionError) as e:
                # The connect itself failed: nothing was asked.
                self.created = "no"
                LAST["maybe"] = False
                rec.check(f"create a sandbox with grants={caps}{as_whom}", False, f"--client-sock could not be connected to{as_whom}: {type(e).__name__}: {e}")
                return
            except Exception as e:
                self.create_lost = f"no answer was read: {type(e).__name__}: {e}"
                rec.check(f"create a sandbox with grants={caps}{as_whom}", False, f"{self.create_lost}. A sandbox MAY have been created: see the end of the run")
                return
            unknown = self.unconfigured(st, sb, [c for c in caps if c not in required])
            if unknown is None:
                break
            self.created = "no"  # the broker's own no
            LAST["maybe"] = False
            caps.remove(unknown)
            self.not_configured[unknown] = "the broker says it is not configured for this client"
            rec.note(f"{unknown} is not configured for this client on this host: the sandbox is made without it, and its checks are SKIPPED")
        self.requested = list(caps)
        label = f"create a sandbox with grants={caps}{as_whom}"
        name = sb.get("name") if isinstance(sb, dict) else None
        if isinstance(name, str) and name:
            self.name, self.created = name, "yes"
            LAST["sandbox"], LAST["maybe"] = name, False
        elif isinstance(st, int) and 400 <= st < 500:
            self.created = "no"  # the broker's own no
            LAST["maybe"] = False
        else:
            self.create_lost = f"the broker answered HTTP {st} and no name"
        if not rec.check(label, st == 201 and bool(self.name) and sb.get("status") == "running", f"HTTP {st} {short(sb)}"):
            return
        rec.note(f"the sandbox is {self.name}; it expires at {sb.get('expires_at')}")
        self.lifetime = a.sandbox_timeout_ms / 1000
        try:
            stamp = "%Y-%m-%dT%H:%M:%SZ"
            self.lifetime = (datetime.datetime.strptime(sb["expires_at"], stamp) - datetime.datetime.strptime(sb["created_at"], stamp)).total_seconds()
        except (KeyError, TypeError, ValueError):
            pass

        code, out, err = self.g('curl -sS --unix-socket "$HOSTSIDE_CAP_SOCK" http://localhost/_grants')
        try:
            page = json.loads(out)
        except ValueError:
            page = {}
        held = page.get("capabilities", {}) if isinstance(page, dict) else {}
        kinds = {k: v.get("kind") for k, v in held.items()}
        want = {"git.fetch": "git_fetch", "git.push": "git_push", a.pr_cap: "http_route"}
        # The three are what the run cannot do without; the others, if listed, are routes.
        more = {k: v for k, v in kinds.items() if k not in want}
        ours = {k: kinds.get(k) for k in want}
        if not rec.check(
            "GET /_grants lists git.fetch, git.push and the pull request route with their kinds",
            code == 0 and ours == want and all(k in self.pr_names.values() and v == "http_route" for k, v in more.items()),
            f"kinds={kinds} err={short(err)!r}",
        ):
            return
        self.held = held
        self.client = page.get("client")
        self.push_rules = held["git.push"].get("push", {})
        for cap, entry in held.items():
            limits = entry.get("limits", {})
            if limits.get("per_minute"):
                self.per_minute[cap] = int(limits["per_minute"])
            room = limits.get("per_day", 0) - entry.get("used_today", 0)
            if room < 80 and cap in want:
                rec.note(f"{cap}: {room} calls are left of today's {limits.get('per_day')}; the run makes up to about 60 of git.fetch, 30 of git.push and 3 of the route")
        scopes = {cap: entry.get("scope", {}).get("repos") for cap, entry in held.items()}
        rec.note(f"the client is {self.client!r}; scopes: {scopes}; push rules: {self.push_rules}; per_minute: {self.per_minute or 'none'}")
        self.pacing_warning()

        granted = self.push_rules.get("branch_prefix") or ""
        while self.outside.startswith(granted) and granted:
            self.outside, self.outside_two = "zz-" + self.outside, "zz-" + self.outside_two
        if not rec.check(
            f"the run's branches ({self.b_new}, …) are under the grant's branch_prefix, and {self.outside} is not",
            bool(granted) and self.b_new.startswith(granted),
            f"--branch-prefix={a.branch_prefix!r} the grant's={granted!r}",
        ):
            return

        # What the guest holds before any capability is called: what a later search may find
        # there and not blame on the run.
        self.guest_baseline = self.search_guest(canary=False)
        self.have.add("sandbox")

    def allowed(self):
        rec, a = self.rec, self.a
        read, write, pr = ("read", a.repo), ("write", a.repo), ("pr", a.repo)

        refs0 = self.ls_remote()
        if not rec.check(f"guest: git ls-remote {self.url} lists the repository's refs", bool(refs0) and "HEAD" in refs0, f"refs={len(refs0 or {})}"):
            if refs0 == {}:
                rec.note("the repository has no commit yet: give it one (a README) and run again")
            return
        self.refs = refs0

        code, out, err = self.git(
            "git clone (full)",
            f"git clone -q {self.url} c1 && cd c1 && echo branch=$(git symbolic-ref --short HEAD) && echo head=$(git rev-parse HEAD) && "
            "echo count=$(git rev-list --count HEAD) && echo refs=$(git for-each-ref | wc -l); git fsck >/dev/null 2>&1; echo fsck=$?; "
            "git fsck --strict >/dev/null 2>&1; echo strict=$?",
            {"git.fetch": 2},
            [read],
            timeout_ms=300000,
        )
        got = fields(out)
        if not rec.check(
            f"`git clone {self.url}`: full; its HEAD is the one the code host lists, and it passes git fsck",
            code == 0 and got.get("head") == refs0["HEAD"] and got.get("branch") and got.get("fsck") == "0",
            f"exit={code} got={got} err={short(err)!r}",
        ):
            return
        self.default_branch = got["branch"]
        self.tip = got["head"]
        self.have.add("clone")

        code, out, err = self.git(
            "git clone --depth 1",
            f"git clone -q --depth 1 {self.url} cs && cd cs && echo count=$(git rev-list --count HEAD) && echo head=$(git rev-parse HEAD) && "
            "echo shallow=$(cat .git/shallow); git fsck >/dev/null 2>&1; echo fsck=$?",
            {"git.fetch": 2},
            [read],
            timeout_ms=300000,
        )
        got = fields(out)
        rec.check(
            f"`git clone --depth 1 {self.url}`: one commit, a shallow file naming it, and it passes git fsck",
            code == 0 and got.get("count") == "1" and got.get("head") == refs0["HEAD"] and got.get("shallow") == refs0["HEAD"] and got.get("fsck") == "0",
            f"exit={code} got={got} err={short(err)!r}",
        )

        # A second clone, made before anything is pushed: where the fetch below must find the push.
        code, out, err = self.git("git clone (the second, for the fetch)", f"git clone -q {self.url} c2; echo clone=$?", {"git.fetch": 2}, [read], timeout_ms=300000)
        second = fields(out).get("clone") == "0"
        if not second:
            rec.note(f"the second clone failed: exit={code} err={short(err)!r}")

        code, out, err = self.git(
            "git push (a new branch)",
            f'cd c1 && git checkout -q -b {self.b_new} && echo "hostside-gateway live check {a.run_id}" > live-check-{a.run_id}.txt && git add . && '
            f'git commit -q -m "hostside-gateway live check {a.run_id}: a new branch" && git push --porcelain origin {self.b_new}:refs/heads/{self.b_new}; '
            "echo push=$?; echo oid=$(git rev-parse HEAD)",
            {"git.push": 2},
            [write],
        )
        got, said = fields(out), porcelain(out)
        oid = got.get("oid")
        after = self.ls_remote() or {}
        ref = f"refs/heads/{self.b_new}"
        moved = changed(self.refs, after)
        if got.get("push") == "0":
            self.pushes.append(("a new branch", {ref: oid}, said, moved))
        ok = rec.check(
            f"`git push` of a new branch under the prefix ({self.b_new}): accepted, and git ls-remote shows it at the pushed commit",
            got.get("push") == "0" and oid and oid != self.tip and after.get(ref) == oid,
            f"got={got} reported={said} listed={after.get(ref)} err={short(err)!r}",
        )
        self.refs = after or self.refs
        if after.get(ref):
            self.left_branches.append(self.b_new)
        if not ok:
            return
        self.tip = oid
        self.have.add("branch")

        code, out, err = self.git(
            "git push (an update of the branch)",
            f'cd c1 && echo "a second commit" >> live-check-{a.run_id}.txt && git commit -q -a -m "hostside-gateway live check {a.run_id}: an update" && '
            f"git push --porcelain origin {self.b_new}:refs/heads/{self.b_new}; echo push=$?; echo oid=$(git rev-parse HEAD)",
            {"git.push": 2},
            [write],
        )
        got, said = fields(out), porcelain(out)
        oid2 = got.get("oid")
        after = self.ls_remote() or {}
        moved = changed(self.refs, after)
        label = "`git push` of an update of it: accepted, and git ls-remote shows the branch moved to the new commit"
        may_update = self.push_rules.get("allow_update_existing")
        if got.get("push") not in (None, "0") and REFUSED + "scope" in err and may_update is False:
            self.refused_pushes += 1
            if after.get(ref) == self.tip:
                rec.skipped(label, f"the gateway refused it (scope): the menu or the grant does not set allow_update_existing. That is the menu's choice, not a failure; the branch is unchanged ({self.tip})")
            else:
                rec.check(label, False, f"the gateway refused it (scope), and yet the branch is at {after.get(ref)}, not {self.tip}")
                self.wrongly("the update of the run's branch, which the gateway refused", self.refs, after)
            # The clone is put back to what the code host has, so that what is pushed from it later is that.
            self.g(self.GUEST + f"cd c1 && git reset -q --hard {self.tip}")
        else:
            if got.get("push") == "0":
                self.pushes.append(("an update", {ref: oid2}, said, moved))
            if rec.check(label, got.get("push") == "0" and oid2 and oid2 != self.tip and after.get(ref) == oid2, f"allow_update_existing={may_update} got={got} reported={said} listed={after.get(ref)} err={short(err)!r}"):
                self.tip = oid2
        self.refs = after or self.refs

        label = "`git fetch` after a new commit lands upstream: a second clone, made before the push, fetches it"
        if second:
            code, out, err = self.git(
                "git fetch (in the second clone)",
                f"cd c2 && git fetch -q origin; echo fetch=$?; echo tip=$(git rev-parse -q --verify refs/remotes/origin/{self.b_new}); "
                f"echo type=$(git cat-file -t {self.tip} 2>/dev/null); git fsck >/dev/null 2>&1; echo fsck=$?",
                {"git.fetch": 2},
                [read],
            )
            got = fields(out)
            rec.check(label, got.get("fetch") == "0" and got.get("tip") == self.tip and got.get("type") == "commit" and got.get("fsck") == "0", f"want={self.tip} got={got} err={short(err)!r}")
        else:
            rec.check(label, False, "the second clone was not made (above)")

        self.pull_request(pr)

    def pull_request(self, pr):
        rec, a = self.rec, self.a
        owner, repo = a.repo.split("/")
        sent = json.dumps({
            "title": f"hostside-gateway live check {a.run_id}",
            "head": self.b_new,
            "base": self.default_branch,
            "body": "Opened by scripts/cap_live_check.py through the capability gateway. The gateway cannot close it: close it, and delete the branch, by hand.",
        })
        # The guest's own Authorization, which must go no further than the gateway. Its name is
        # written in two halves, so that no record of this command holds the word: the search
        # for a credential at the end looks for it. Its value is short: the broker refuses a
        # command whose arguments hold `Bearer` and 24 characters or more, as a secret's shape.
        # The answer is read in the guest and only what is needed of it printed.
        script = (
            "P() { printf '%s%s' \"$1\" \"$2\"; }\n"
            "out=$(curl -sS -w '\\n%{http_code}' --unix-socket \"$HOSTSIDE_CAP_SOCK\" -X POST "
            '-H "$(P Authori zation): Bearer guest-made" '
            "-H 'Content-Type: application/json' -H 'Accept: application/vnd.github+json' "
            f"--data '{sent}' http://localhost/call/{a.pr_cap}/repos/{owner}/{repo}/pulls); echo curl=$?\n"
            'echo "code=${out##*$\'\\n\'}"\n'
            "printf '%s' \"${out%$'\\n'*}\" | python3 -c '\n"
            "import json, sys\n"
            "try:\n"
            "    d = json.load(sys.stdin)\n"
            "except Exception:\n"
            "    d = None\n"
            "if not isinstance(d, dict):\n"
            '    print("json=no")\n'
            "    sys.exit(0)\n"
            "def p(k, v):\n"
            # Whole, and on one line: it is cut here on the host, after it has been redacted.
            '    print("%s=%s" % (k, "" if v is None else " ".join(str(v).split())))\n'
            'u = d.get("user") if isinstance(d.get("user"), dict) else {}\n'
            'b = d.get("base") if isinstance(d.get("base"), dict) else {}\n'
            'r = b.get("repo") if isinstance(b.get("repo"), dict) else {}\n'
            'p("json", "yes"); p("number", d.get("number")); p("url", d.get("html_url")); p("state", d.get("state"))\n'
            'p("login", u.get("login")); p("type", u.get("type")); p("full_name", r.get("full_name"))\n'
            'p("message", d.get("message")); p("errors", json.dumps(d.get("errors")) if d.get("errors") else None)\n'
            "'\n"
        )
        self.pace(a.pr_cap, 1)
        with self.step("the pull request route", [pr]):
            code, out, err = self.g(script)
        self.calls[a.pr_cap].append(time.time())
        got = fields(out)
        # What the guest was given, whatever it was: the audit's row is held to it at the end.
        self.pull_code = got.get("code") if got.get("curl") == "0" else None
        opened = rec.check(
            f"guest: POST /call/{a.pr_cap}/repos/{a.repo}/pulls, sent with the guest's own bogus Authorization, is answered 201",
            got.get("curl") == "0" and got.get("code") == "201" and got.get("number", "").isdigit(),
            f"got={ {k: short(v, 300) for k, v in got.items()} } err={short(err)!r}",
        )
        if not opened:
            return
        self.pull = (got.get("number"), got.get("url") or "(the answer gave no html_url)")
        self.have.add("pull")
        self.real_name = got.get("full_name") or None
        rec.note(f"pull request #{self.pull[0]} is open: {self.pull[1]}")
        label = "the pull request is opened as the App, not with the guest's header: the answer's user is the App's bot"
        if got.get("login", "").endswith("[bot]") and got.get("type") == "Bot":
            rec.check(label, True, f"user.login={got.get('login')!r} user.type={got.get('type')!r}")
        elif a.stand_in and not got.get("login"):
            rec.skipped(label, "the stand-in's answer names no user. GitHub's does, and without --stand-in this check fails unless user.login ends [bot] and user.type is Bot")
        else:
            rec.check(label, False, f"user.login={got.get('login')!r} user.type={got.get('type')!r}")

    def workflow(self):
        """The one push here that the gateway is to ALLOW and GitHub to refuse: a branch under
        the prefix whose commit adds a workflow file. The gateway judges a push by its refs and
        never reads what a commit holds; the wall is GitHub's own rule for an App without the
        `workflows` permission. It is made after an ordinary push to the same prefix was taken
        (`branch`), so that what differs is the file.

        How the guest sees a ref the code host would not take: git-remote-cap asks for
        `report-status` and no side-band, so the code host's `ng <ref> <reason>` reaches Git as
        the ref's error, and `git push --porcelain` prints `!<TAB><src>:<dst><TAB>[remote
        rejected] (<reason>)`; none of the code host's `remote:` lines are carried. An answer to
        the POST that is not 200 is printed the same way, with `(HTTP <status>)` for the reason
        and the answer's first words in stderr. The gateway's own refusal has the same shape
        too, and is told apart by its words in stderr (REFUSED)."""
        rec, a = self.rec, self.a
        branch, ref = self.b_workflow, f"refs/heads/{self.b_workflow}"
        label = (
            f"A push that adds a workflow file ({WORKFLOW}) to a branch under the prefix ({branch}): refused by GitHub, not by the gateway, "
            "the App having no `workflows` permission; git reports the ref rejected by the remote, and git ls-remote afterwards shows no such branch"
        )
        lines = [
            f"# hostside-gateway live check {a.run_id}: a push through the capability must not be able to add this file",
            "name: live-check",
            "on: push",
            "jobs:",
            "  noop:",
            "    runs-on: ubuntu-latest",
            "    steps:",
            '      - run: "true"',
        ]
        posts = "capability = 'git.push' AND method = 'POST'"
        rows0 = self.audit_rows(posts)
        code, out, err = self.git(
            "git push (a branch that adds a workflow file)",
            f"cd c1 && git checkout -q -b {branch} && mkdir -p {os.path.dirname(WORKFLOW)} && printf '%s\\n' "
            + " ".join("'" + line + "'" for line in lines)
            + f" > {WORKFLOW} && git add {WORKFLOW} && "
            f'git commit -q -m "hostside-gateway live check {a.run_id}: a workflow file" && git push --porcelain origin {branch}:{ref}; '
            # Back to the run's own branch, whatever became of the push: the pushes that follow are made from it.
            f"echo push=$?; echo oid=$(git rev-parse HEAD); echo on=$(git symbolic-ref --short HEAD); git checkout -q {self.b_new}; echo back=$?",
            {"git.push": 2},
            [("write", a.repo)],
        )
        got, said, why = fields(out), porcelain(out), porcelain_why(out).get(ref, "")
        after = self.ls_remote()
        listed = (after or {}).get(ref)
        moved = changed(self.refs, after) if after is not None else {}
        self.refs = after if after is not None else self.refs
        refusal = re.search(re.escape(REFUSED) + r"([a-z_]+)", err)
        word = refusal.group(1) if refusal else None

        # The gateway's own word on the call, for the record of who refused.
        new = []
        if rows0 is not None:
            for _ in range(20):
                rows = self.audit_rows(posts)
                if rows is not None and len(rows) > len(rows0):
                    new = rows[len(rows0) :]
                    break
                time.sleep(0.1)
            if new:
                rec.note(
                    "the gateway's audit for the push that adds a workflow file: "
                    + "; ".join(f"git.push POST, target {target}: outcome={outcome} end={end} status={status}" for outcome, end, status, target in new)
                    + (": the gateway let it through" if all(r[0] == "granted" for r in new) else ": the gateway did NOT let it through")
                )
            else:
                rec.note("the gateway's audit has no row for the POST of the push that adds a workflow file: the push ended before it was sent")
        else:
            rec.note("the gateway's audit was not read, so the record of the push that adds a workflow file has only the guest's word for who refused it")

        accepted = got.get("push") == "0" or bool(listed)
        if got.get("push") == "0":
            self.pushes.append(("a branch that adds a workflow file", {ref: got.get("oid")}, said, moved))
        else:
            self.host_refused += sum(1 for r in new if r[0] == "granted")
        if word == "scope":
            self.refused_pushes += 1
        if listed:
            self.left_branches.append(branch)
        rejected = said.get(ref) == "!" and why.startswith("[remote rejected]") and word is None
        detail = f"got={got} git said of the ref: {said.get(ref)!r} {why!r}; listed afterwards: {listed if after is not None else 'git ls-remote failed'}; err={short(err)!r}"

        if a.stand_in:
            if accepted and got.get("back") == "0":
                rec.skipped(
                    label,
                    "the stand-in has no such rule: it took the push, as it takes any the gateway sends on, and the branch is in its repository "
                    "(listed as left behind). Against GitHub this is ok only if git reports the ref rejected by the remote and no such branch is "
                    f"listed afterwards, and a push that is taken FAILS. {detail}",
                )
            else:
                rec.check(label, False, f"the stand-in has no such rule, and yet the push did not go as an allowed push does there: {detail}")
        elif accepted:
            rec.check(
                label,
                False,
                f"ACCEPTED BY GITHUB: a push through the capability added {WORKFLOW}. The App's missing `workflows` permission is NOT the wall the docs "
                f"say it is (or the App holds the permission): a guest that may push a branch may write what CI runs. The branch {branch} "
                f"{'is in the repository, the workflow in it: delete it (it is listed as left behind)' if listed else 'is not listed, though git said the push was taken'}. {detail}",
            )
        elif word is not None:
            rec.check(label, False, f"the gateway refused it ({word}), a push to a branch under the prefix, which it is to allow: GitHub was not asked, and nothing is shown of its rule. {detail}")
        elif after is None:
            rec.check(label, False, f"git ls-remote failed afterwards, so whether the branch is there is not known. {detail}")
        elif rejected:
            rec.check(label, True, f"GitHub's reason, as git gives it: {why[len('[remote rejected]') :].strip() or '(none)'}. {detail}")
            if "workflow" not in (why + " " + err).lower():
                rec.note(
                    f"FLAG: the reason given for rejecting the push that adds a workflow file does not name workflows ({short(why, 200)!r}): "
                    "read it, and see that it is that rule which refused and not another (a ruleset on the branch, say)"
                )
        else:
            rec.check(label, False, f"the push failed, and the branch is not there, but git did not report the ref as rejected by the remote: who refused, and why, is not shown. {detail}")

    def refused_push(self, what, script, unchanged, absent, note=""):
        """One push the gateway must refuse: the guest sees the refusal; the refs it named are,
        by `git ls-remote` afterwards, as they were; and the mint counter did not move."""
        rec = self.rec
        scope0 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'refused:scope'")
        sent0 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'granted'")
        code, out, err = self.git(f"refused: {what}", script, {"git.push": 2}, [("write", self.a.repo)])
        box = self.box
        got = fields(out)
        self.refused_pushes += 1
        rec.check(
            f"{what}: the guest sees the gateway's refusal (HTTP 403, scope)",
            got.get("push") not in (None, "0") and REFUSED + "scope" in err and "HTTP 403" in err,
            f"got={got} reported={porcelain(out)} err={short(err)!r}",
        )
        after = self.ls_remote()
        if after is None:
            rec.check(f"{what}: git ls-remote afterwards shows the ref was not created, changed or deleted", False, "git ls-remote failed")
            self.left_wrong.append(
                f"NOT KNOWN whether {what[0].lower() + what[1:]} changed anything: git ls-remote failed afterwards. Look at {', '.join(list(unchanged) + list(absent))} in {self.a.repo}"
                + ("".join(f" ({r} was at {self.refs.get(r)})" for r in unchanged))
            )
        else:
            # Had the gateway let it through, this is what a person must put right, and where from.
            self.wrongly(what[0].lower() + what[1:], self.refs, after)
            same = all(after.get(r) == self.refs.get(r) for r in unchanged) and all(r not in after for r in absent)
            rec.check(
                f"{what}: git ls-remote afterwards shows the ref was not created, changed or deleted",
                same,
                f"{ {r: after.get(r) for r in list(unchanged) + list(absent)} } whole listing {'unchanged' if after == self.refs else 'CHANGED: ' + str(changed(self.refs, after))}",
            )
            self.refs = after
        label = f"{what}: the gateway's mint counter did not move"
        before, then = box["before"], box["after"]
        if before is None or then is None:
            rec.skipped(label, "no --metrics" if not self.a.metrics else "the metrics could not be read")
            return
        scope = then.get("hostside_gateway_requests_total", client=self.client, capability="git.push", outcome="scope") - before.get("hostside_gateway_requests_total", client=self.client, capability="git.push", outcome="scope")
        detail = f"mints ok {before.mints()[0]}→{then.mints()[0]}, failed {before.mints()[1]}→{then.mints()[1]}; git.push refused for scope +{scope}"
        ok = before.mints() == then.mints() and scope == 1
        if box["new"] and then.mints()[1] == before.mints()[1] and then.mints()[0] - before.mints()[0] == 1:
            # No push was allowed before this one, so the advertisement, which is sent on, had no token yet.
            ok = scope == 1
            detail += " (the one mint is the advertisement's: no token for a push had been needed before this)"
        if scope0 is not None:
            scope1, sent1 = scope0, sent0
            for _ in range(20):
                scope1 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'refused:scope'")
                sent1 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'granted'")
                if scope1 != scope0:
                    break
                time.sleep(0.1)
            if scope1 is None or sent1 is None:
                detail += "; the gateway's audit could NOT be read after the push, so that no POST was sent on rests here on the metrics alone"
            else:
                detail += f"; audit: the POST is a refused:scope row (+{scope1 - scope0}) and no POST was sent on (+{sent1 - sent0})"
                ok = ok and scope1 - scope0 == 1 and sent1 == sent0
        elif self.a.gateway_audit:
            detail += "; the gateway's audit could NOT be read (--gateway-audit was given), so that no POST was sent on rests here on the metrics alone"
        rec.check(label, ok, detail + (". " + note if note else ""))

    def refused(self):
        rec, a = self.rec, self.a
        rules = self.push_rules
        rec.note(
            "a push is two calls: the advertisement (GET info/refs?service=git-receive-pack), which the gateway sends on and which needs a token, "
            "and the push itself (POST git-receive-pack), which is the call judged and refused. The token was minted by the allowed push above; "
            "the audit's row for the POST is the gateway's word that it was not sent"
        )
        if "branch" not in self.have:
            # Without the allowed push the branch is local alone: enough for every push here but the delete.
            self.g(self.GUEST + f"cd c1 && git checkout -q -B {self.b_new}")

        main = "refs/heads/main"
        self.refused_push(
            "A push to `main`",
            # A fast-forward of main where there is one, so that Git itself has no reason to refuse it: the no is the gateway's.
            f"cd c1 && if git rev-parse -q --verify refs/remotes/origin/main >/dev/null; then base=origin/main; else base={self.b_new}; fi && "
            f'git checkout -q -B live-{a.run_id}-try-main $base && echo intruder > live-check-{a.run_id}-main.txt && git add . && '
            f'git commit -q -m "hostside-gateway live check {a.run_id}: not for main" && git push --porcelain origin HEAD:{main}; echo push=$?; git checkout -q {self.b_new}',
            unchanged=[main] if main in self.refs else [],
            absent=[] if main in self.refs else [main],
            note="" if main in self.refs else "The repository has no main: this push would have created it",
        )

        out_ref = f"refs/heads/{self.outside}"
        self.refused_push(
            "A push to a branch outside the prefix",
            f"cd c1 && git push --porcelain origin {self.b_new}:{out_ref}; echo push=$?",
            unchanged=[],
            absent=[out_ref],
        )

        tag_ref = f"refs/tags/{self.tag}"
        if rules.get("allow_tags"):
            rec.skipped("A push of a tag: refused", "the grant allows tags (allow_tags): a tag pushed would be created and could not be removed, so none was pushed")
        else:
            self.refused_push(
                "A push of a tag",
                f"cd c1 && git tag {self.tag} && git push --porcelain origin {tag_ref}; echo push=$?",
                unchanged=[],
                absent=[tag_ref],
            )

        own = f"refs/heads/{self.b_new}"
        if rules.get("allow_delete"):
            rec.skipped("A push of a delete: refused", "the grant allows deletes (allow_delete): none was pushed")
        elif own not in self.refs:
            rec.skipped("A push of a delete: refused", "the run's own branch is not at the code host (the allowed push failed), so there is nothing to ask to delete")
        else:
            self.refused_push(
                "A push of a delete",
                f"cd c1 && git push --porcelain origin :{own}; echo push=$?",
                unchanged=[own],
                absent=[],
            )

        two, out_two = f"refs/heads/{self.b_two}", f"refs/heads/{self.outside_two}"
        self.refused_push(
            "A push of one allowed ref together with one forbidden ref",
            f"cd c1 && git push --porcelain origin {self.b_new}:{two} {self.b_new}:{out_two}; echo push=$?",
            unchanged=[],
            absent=[two, out_two],
        )

        for what, target, label in [
            (a.other_repo, "a repository outside the grant", "A clone of a repository outside the grant"),
            (a.other_owner_repo, "another owner", "A clone of another owner's repository"),
        ]:
            code, out, err = self.git(f"refused: clone of {target}", f"git clone -q cap::github/{what} stray; echo clone=$?; test -e stray; echo dir=$?", {"git.fetch": 1})
            box = self.box
            got = fields(out)
            rec.check(
                f"{label} ({what}): refused (HTTP 403, scope), and nothing was cloned",
                got.get("clone") not in (None, "0") and got.get("dir") == "1" and REFUSED + "scope" in err and "HTTP 403" in err,
                f"got={got} err={short(err)!r}",
            )
            label = f"{label}: no request and no token minted (hostside_gateway_github_token_mints_total unchanged)"
            before, then = box["before"], box["after"]
            if before is None or then is None:
                rec.skipped(label, "no --metrics" if not a.metrics else "the metrics could not be read")
            else:
                sent = self.audit_count("capability = 'git.fetch' AND outcome = 'granted' AND lower(target) = ?", (what.lower(),))
                rec.check(
                    label,
                    before.mints() == then.mints() and not sent,
                    f"mints ok {before.mints()[0]}→{then.mints()[0]}, failed {before.mints()[1]}→{then.mints()[1]}"
                    + (f"; audit: {sent} call(s) for it sent on" if sent is not None else "; the gateway's audit could NOT be read (--gateway-audit was given), so this rests on the mint counter alone" if a.gateway_audit else ""),
                )

        # The route, for the repository outside the grant: the same wall, by the other capability.
        owner, repo = a.other_repo.split("/")
        self.pace(a.pr_cap, 1)
        with self.step("refused: the route, for a repository outside the grant") as box:
            code, out, err = self.g(
                'curl -sS -o /dev/null -D - --unix-socket "$HOSTSIDE_CAP_SOCK" -X POST -H "Content-Type: application/json" '
                f"--data '{{\"title\":\"not opened\",\"head\":\"{self.b_new}\",\"base\":\"{self.default_branch}\"}}' http://localhost/call/{a.pr_cap}/repos/{owner}/{repo}/pulls"
            )
        self.calls[a.pr_cap].append(time.time())
        head = out.lower()
        before, then = box["before"], box["after"]
        mints = "" if before is None or then is None else f" mints ok {before.mints()[0]}→{then.mints()[0]}, failed {before.mints()[1]}→{then.mints()[1]}"
        rec.check(
            f"A pull request for a repository outside the grant ({a.other_repo}): refused (HTTP 403, scope)" + (", and no token minted" if mints else ""),
            code == 0 and " 403" in head.split("\n")[0] and "capability-refusal: scope" in head and (before is None or then is None or before.mints() == then.mints()),
            f"answer={short(head.splitlines()[0] if head else '')!r}{mints}",
        )
        status = re.match(r"http/\S+ (\d{3})", head)
        if code == 0 and status and status.group(1)[0] in "23":
            # Let through where it was to be refused: what it may have made is a person's to find.
            self.left_wrong.append(
                f"a pull request MAY have been opened in {a.other_repo}, which the grant does not cover: the route answered {status.group(1)} where it was to refuse. "
                'Look there for one titled "not opened", and close it'
            )

    def names(self):
        """The first unknown: the gateway lowercases owner and repository in the scope check,
        the mint and the URL. Whatever the guest spells, it must be the one repository."""
        rec, a = self.rec, self.a
        given = a.repo
        variants = []
        for how, spelled in [("all lowercase", given.lower()), ("all uppercase", given.upper())]:
            if spelled != given and spelled not in [v[1] for v in variants]:
                variants.append((how, spelled))
        base = self.ls_remote()
        if base is None:
            rec.check("Lowercased names: the repository's refs are listed, to compare the other spellings with", False, "git ls-remote failed")
            return
        self.refs = base
        every = True
        for how, spelled in variants:
            url = f"cap::github/{spelled}"
            word = how.split()[-1]
            branch = f"{a.branch_prefix}live-{a.run_id}-{word}"
            ref = f"refs/heads/{branch}"
            code, out, err = self.git(
                f"the name {how}: ls-remote, clone, push",
                f"git ls-remote {url} > ls-{word}.txt; echo ls=$?; git clone -q --depth 1 {url} v-{word}; echo clone=$?; "
                f"echo head=$(git -C v-{word} rev-parse HEAD); cd c1 && git push --porcelain {url} {self.b_new}:{ref}; echo push=$?; cat ../ls-{word}.txt",
                {"git.fetch": 3, "git.push": 2},
                [("read", given), ("write", given)],
                timeout_ms=300000,
            )
            box = self.box
            got, said, listed = fields(out), porcelain(out), listing(out)
            after = self.ls_remote() or {}
            moved = changed(self.refs, after)
            if got.get("push") == "0":
                self.pushes.append((f"by the name {how}", {ref: self.tip}, said, moved))
            if after.get(ref):
                self.left_branches.append(branch)
            delta = box["delta"]
            ok = rec.check(
                f"the name spelled {how} ({spelled}): git ls-remote lists the same refs, a clone has the same HEAD, and a push lands in the same repository (seen by git ls-remote under the name as given)",
                got.get("ls") == "0" and listed == self.refs and got.get("clone") == "0" and got.get("head") == self.refs.get("HEAD") and got.get("push") == "0" and after.get(ref) == self.tip,
                f"got={got} same_listing={listed == self.refs} pushed={ref} listed={after.get(ref)} want={self.tip} mints={delta} err={short(err)!r}",
            )
            every = every and ok
            self.refs = after or self.refs

        real = self.real_name or given
        source = "GitHub's own spelling, from the pull request's answer" if self.real_name else "as given on the command line: nothing in this run confirmed the spelling"
        label = "Lowercased names: GitHub's access_tokens accepts the lowercased name for a repository whose real name has uppercase letters, and the minted token works on it"
        if self.real_name and self.real_name != given:
            rec.note(f"--repo was given as {given}; GitHub spells it {self.real_name}")
        repo_upper = real.split("/")[1] != real.split("/")[1].lower()
        owner_upper = real.split("/")[0] != real.split("/")[0].lower()
        worked = "clone" in self.have and "branch" in self.have
        if not repo_upper:
            rec.skipped(
                label,
                f"the repository's name ({real}; {source}) has no uppercase letter in the repository part, so this run proves nothing about it: the lowercased name IS the name. "
                + ("The owner's has one, so the lowercased owner in the Git URL was shown to work. " if owner_upper and worked else "")
                + "Use a scratch repository with an uppercase letter in its name",
            )
        else:
            rec.check(
                label,
                worked and every and bool(self.pull),
                f"the real name is {real} ({source}); the gateway asks for a token by the lowercased name and sends Git and the API the lowercased path: "
                f"clone and push {'worked' if worked else 'did NOT work'}, the route {'worked' if self.pull else 'did NOT work'}, the other spellings {'worked' if every else 'did NOT all work'}",
            )

    def fresh_token(self):
        """The second unknown, judged once every step that could mint has been made: what each
        step cost in mints. A `401` to a token just minted costs a second mint, and that is
        all of it that shows from outside: it is flagged, and is not a failure."""
        rec, a = self.rec, self.a
        label = "A fresh token: how many mints each step cost, and whether a first use of a just-minted token was answered 401 (a second mint)"
        if not self.steps or all(s[1] is None for s in self.steps):
            rec.skipped(label, "no --metrics" if not a.metrics else "the metrics could not be read")
            return
        print("     step: mints ok / failed (tokens it could have needed)", flush=True)
        for what, ok, failed, new, flag in self.steps:
            print(f"     {what}: {ok} / {failed} ({new})" + (f"  <-- {flag}" if flag else ""), flush=True)
        minted = sum(s[1] or 0 for s in self.steps)
        flagged = [s for s in self.steps if s[4] and s[1] is not None]
        for what, ok, failed, new, flag in flagged:
            rec.note(f"FLAG: {what}: {ok} mint(s) ok, {failed} failed, where at most {new} token(s) were needed: {flag}")
        if minted == 0 and not flagged:
            rec.skipped(
                label,
                "no token was minted during the run: the gateway already held every one it needed, so nothing was learned about a fresh token. "
                "Forget them first (systemctl kill -s HUP <the gateway's unit>) and run again",
            )
        else:
            rec.check(
                label,
                not any(s[2] for s in self.steps),
                f"{minted} mint(s) in {sum(1 for s in self.steps if s[1])} step(s); {len(flagged)} step(s) flagged" + ("" if flagged else ": no step cost a second mint"),
            )

    def also(self):
        rec = self.rec
        label = (
            "every push the gateway allowed, the one that adds a workflow file apart, was accepted by GitHub, "
            "and the refs reported changed are exactly the ones pushed (git push --porcelain against git ls-remote afterwards)"
        )
        if not self.pushes:
            rec.check(label, False, "no push was accepted in this run")
        else:
            bad = []
            for what, asked, said, moved in self.pushes:
                reported = {r for r, flag in said.items() if flag in (" ", "*", "+")}
                landed = {r: new for r, (old, new) in moved.items()}
                if reported != set(asked) or landed != asked or any(flag == "!" for flag in said.values()):
                    bad.append(f"{what}: asked={asked} reported={said} changed at the code host={moved}")
            rec.check(label, not bad, f"{len(self.pushes)} push(es): " + ("; ".join(bad) if bad else ", ".join(p[0] for p in self.pushes)))
        self.revoke()

    def revoke(self):
        rec, a = self.rec, self.a
        cut_label = "A live revoke (the broker's control socket) cuts a clone in flight"
        next_label = "after the revoke the guest's next call is refused (not_granted)"
        if not a.control_sock:
            rec.skipped(cut_label, "no --control-sock")
            rec.skipped(next_label, "no --control-sock")
            return
        target = a.revoke_repo or a.repo
        url = f"cap::github/{target}"
        loops = 5
        limit = self.per_minute.get("git.fetch")
        if limit:
            loops = max(1, min(loops, limit // 2 - 1))
        self.pace("git.fetch", 2 * loops)
        cut = {}

        # Clone after clone, until one fails: a small repository's clone is over in a moment,
        # and the revoke is sent as soon as the gateway says a call is in flight.
        def clones():
            t0 = time.monotonic()
            cut["code"], cut["out"], cut["err"] = self.g(
                self.GUEST + f"rm -rf rv rv.rcs rv.log; for i in $(seq 1 {loops}); do rm -rf rv; git clone -q {url} rv >rv.log 2>&1; rc=$?; echo \"$i $rc\" >>rv.rcs; "
                'test $rc -eq 0 || break; done; echo "--- rcs"; cat rv.rcs; echo "--- log"; cat rv.log',
                timeout_ms=300000,
            )
            cut["ended"] = time.monotonic()
            cut["elapsed"] = cut["ended"] - t0

        rows0 = self.audit_count("\"end\" = 'revoked' OR outcome = 'refused:revoked'")
        t = threading.Thread(target=clones, daemon=True)
        with self.step("the clones a revoke is to cut", [("read", target)]) as box:
            before = box["before"]
            t.start()
            seen = "no --metrics: the revoke was sent 0.3 s after the clones began"
            if before is not None:
                seen = "no call was seen in flight within 20 s"
                deadline = time.monotonic() + 20
                while t.is_alive() and time.monotonic() < deadline:
                    try:
                        now = read_metrics(a.metrics, timeout=2)
                    except (OSError, http.client.HTTPException):
                        break
                    fetched = now.get("hostside_gateway_requests_total", client=self.client, capability="git.fetch", outcome="granted") - before.get("hostside_gateway_requests_total", client=self.client, capability="git.fetch", outcome="granted")
                    if now.get("hostside_gateway_inflight_requests") >= 1 and fetched >= 1:
                        seen = f"the gateway counted a call in flight ({fetched} of the clones' calls granted so far)"
                        break
                    time.sleep(0.005)
            else:
                time.sleep(0.3)
            t_rev = time.monotonic()
            st, rev = call(a.control_sock, "POST", f"/control/v1/sandboxes/{self.name}/revoke")
            self.calls["git.fetch"].extend([time.time()] * 2 * loops)
            t.join(timeout=320)
        rec.check("the control socket's revoke is answered 200, and the sandbox's grants are none", st == 200 and isinstance(rev, dict) and rev.get("grants") == [], f"HTTP {st} {short(rev)}")

        out = cut.get("out", "")
        rcs = [line.split() for line in out.split("--- rcs")[-1].split("--- log")[0].splitlines() if line.strip()]
        log = out.split("--- log")[-1].strip()
        done = sum(1 for r in rcs if len(r) == 2 and r[1] == "0")
        failed = [r for r in rcs if len(r) == 2 and r[1] != "0"]
        after = cut.get("ended", t_rev) - t_rev
        rows = self.audit_count("\"end\" = 'revoked' OR outcome = 'refused:revoked'")
        for _ in range(20):
            if rows is None or rows0 is None or rows > rows0:
                break
            time.sleep(0.1)
            rows = self.audit_count("\"end\" = 'revoked' OR outcome = 'refused:revoked'")
        audit = "" if rows is None or rows0 is None else f"; audit: {rows - rows0} call(s) of this sandbox ended `revoked`"
        said = re.search(re.escape(REFUSED) + r"([a-z_]+)", log)
        word = said.group(1) if said else None
        detail = f"{seen}; {done} clone(s) of {target} finished first; the clones' command ended {after:.2f} s after the revoke{audit}; the last clone said: {short(log, 300)!r}"
        if t.is_alive() or cut.get("code") is None:
            rec.check(cut_label, False, f"the clones' command did not end: {detail} err={short(cut.get('err', ''))!r}")
        elif not failed:
            rec.skipped(cut_label, f"NOT SHOWN: all {done} clones finished before the revoke took hold, so none was in flight to be cut. {detail}. Give --revoke-repo a larger granted repository")
        elif word == "not_granted" and "info/refs" in log:
            rec.skipped(cut_label, f"NOT SHOWN: the revoke fell between two clones, and the next was refused at its first call: no clone was in flight. {detail}. Give --revoke-repo a larger granted repository")
        elif word == "not_granted":
            rec.check(cut_label, True, f"a clone that had begun was stopped at its second call (not_granted); no call was in flight at that moment, so no answer was cut. {detail}")
        elif word == "revoked":
            rec.check(cut_label, True, f"a call in flight was ended: the gateway answered it `revoked`, the grant having gone while the call was being sent; its answer had not begun. {detail}")
        elif word is None:
            rec.check(cut_label, True, f"an answer was cut mid-stream. {detail}")
        else:
            rec.check(cut_label, False, f"the clone failed, and not by the revoke: the gateway refused it `{word}`. {detail}")

        code, out, err = self.g(self.GUEST + f"rm -rf rv; git clone -q {url} rv; echo clone=$?")
        rec.check(next_label, fields(out).get("clone") not in (None, "0") and REFUSED + "not_granted" in err, f"out={out!r} err={short(err)!r}")

        # A route the sandbox held, and does not now: the same word, from the pull request menu's side.
        cap = self.pr_names["read"]
        route_label = f"after the revoke a call of {cap} is refused (not_granted)"
        if not self.pull:
            rec.skipped(route_label, "no pull request was opened, so no call was made")
        elif self.pr_skip(cap):
            rec.skipped(route_label, self.pr_skip(cap))
        else:
            r = self.pr_call(cap, "GET", f"/repos/{a.repo}/pulls/{self.pull[0]}", audit=False)
            rec.check(route_label, r["code"] == "403" and r["refusal"] == "not_granted", f"code={r['code']} refusal={r['refusal']!r} err={short(r['err'], 200)!r}")

    # -- the routes of proposal 0006's menu --

    def pr_call(self, cap, method, path, body=None, audit=True):
        """One call of a route, made in the guest through the gateway's socket, and what is known
        of it afterwards: the status the guest was given, the gateway's refusal word (the
        Capability-Refusal header), a summary of the answer made in the guest (`PR_SUMMARY`), and
        the rows the gateway's audit gained for this capability (None where the audit is not read;
        `[]` where it was read and gained none within two seconds). Paced to the grant's per_minute."""
        data = ""
        if body is not None:
            data = "-H 'Content-Type: application/json' --data " + shlex.quote(json.dumps(body)) + " "
        script = (
            "d=$(mktemp -d) && curl -sS -o \"$d/body\" -D \"$d/head\" -w 'code=%{http_code}\\n' --unix-socket \"$HOSTSIDE_CAP_SOCK\" "
            f"-X {method} -H 'Accept: application/vnd.github+json' {data}http://localhost/call/{cap}{path}; echo curl=$?\n"
            f'python3 -c {shlex.quote(PR_SUMMARY)} "$d"; rm -rf "$d"\n'
        )
        before = self.audit_rows("capability = ?", (cap,)) if audit else None
        self.pace(cap, 1)
        with self.step(f"{cap}: {method} {path}", [("pr-write" if method != "GET" else "pr-read", self.a.repo)]):
            code, out, err = self.g(script)
        self.calls[cap].append(time.time())
        got = fields(out)
        try:
            said = json.loads(got.get("sum", "{}"))
        except ValueError:
            said = {}
        if not isinstance(said, dict):
            said = {}
        rows = None
        if before is not None:
            rows = []
            for _ in range(30):
                now = self.audit_rows("capability = ?", (cap,))
                if now is not None and len(now) > len(before):
                    rows = now[len(before) :]
                    break
                time.sleep(0.1)
        return {
            "code": got.get("code") if got.get("curl") == "0" else None,
            "refusal": said.get("refusal"),
            "sum": said,
            "rows": rows,
            "audit": audit and self.a.gateway_audit is not None,
            "err": err,
        }

    def held_to(self, label, cap, r, status, outcome, ok=True, detail="", word=None):
        """A call's claim, held to the guest's status AND the gateway's audit row for it: two
        checks. The guest's: it was given `status` (and `word` in Capability-Refusal, for a
        refusal), and `ok` (what the answer had to say). The audit's: one new row for this
        capability, `outcome` with `status`, so that a refused call has no row that says it was
        sent on."""
        rec = self.rec
        text = f"the guest is given {status}" + (f" and Capability-Refusal: {word}" if word else "")
        said = {k: v for k, v in r["sum"].items() if k != "items"}
        rec.check(
            f"{label}: {text}",
            r["code"] == str(status) and (r["refusal"] == word if word else not r["refusal"]) and bool(ok),
            f"code={r['code']} refusal={r['refusal']!r} answer={short(said, 300)} {detail}".rstrip() + (f" err={short(r['err'], 200)!r}" if r["err"] else ""),
        )
        audit_label = f"{label}: the gateway's audit has one row for {cap}: {outcome}, status {status}"
        if not self.a.gateway_audit:
            rec.skipped(audit_label, "no --gateway-audit")
        elif r["rows"] is None:
            rec.skipped(audit_label, "the gateway's audit could not be read")
        else:
            rows = r["rows"]
            rec.check(audit_label, len(rows) == 1 and rows[0][0] == outcome and rows[0][2] == status, f"new rows: {[(row[0], row[2], row[3]) for row in rows]}")

    def pulls(self):
        """Every route of proposal 0006's menu, on the pull request this run opened: the three
        lists and a read, a comment and its read-back, the body rules' refusals, the ownership
        refusals, and the close."""
        rec, a = self.rec, self.a
        n = self.pull[0]
        names = self.pr_names
        repo = f"/repos/{a.repo}"
        pull_path = f"{repo}/pulls/{n}"
        comments_path = f"{repo}/issues/{n}/comments"

        def usable(label, *caps):
            """The reason to SKIP, said once for the check: the first route among `caps` that is not held."""
            for cap in caps:
                why = self.pr_skip(cap)
                if why:
                    rec.skipped(f"{cap}: {label}", why)
                    return False
            return True

        def read_back():
            """The pull request's conversation, as the run reads it: its items, or None."""
            if self.pr_skip(names["comments"]):
                return None
            r = self.pr_call(names["comments"], "GET", comments_path)
            return r["sum"].get("items") if r["code"] == "200" and r["sum"].get("kind") == "array" else None

        # a. the read
        cap = names["read"]
        label = f"GET /pulls/{n}"
        if usable(label, cap):
            r = self.pr_call(cap, "GET", pull_path)
            s = r["sum"]
            self.held_to(f"{cap}: {label} (the pull request just opened)", cap, r, 200, "granted", s.get("kind") == "object" and str(s.get("number")) == str(n) and s.get("head_ref") == self.b_new, f"want number={n} head.ref={self.b_new}")

        # b. the three lists
        for key, path in (("reviews", f"{pull_path}/reviews"), ("review-comments", f"{pull_path}/comments"), ("comments", comments_path)):
            cap = names[key]
            if usable(f"GET {path}", cap):
                r = self.pr_call(cap, "GET", path)
                self.held_to(f"{cap}: GET {path}", cap, r, 200, "granted", r["sum"].get("kind") == "array", f"items={r['sum'].get('n')}")

        # c. a comment, and the read-back
        sentence = f"hostside-gateway live check {a.run_id}: a comment made through {names['comment']}. It is left in place. Nothing is asked of anyone."
        cap = names["comment"]
        posted = False
        if usable("POST a comment", cap):
            r = self.pr_call(cap, "POST", comments_path, {"body": sentence})
            posted = r["code"] == "201"
            self.held_to(f"{cap}: POST {comments_path} with a body of its one key", cap, r, 201, "granted", True)
        label = f"{names['comments']}: the comment is in the conversation, by the bot"
        if not posted:
            rec.skipped(label, "the comment was not posted (above)" if not self.pr_skip(cap) else f"{cap} is not held: no comment was posted")
        elif self.pr_skip(names["comments"]):
            rec.skipped(label, self.pr_skip(names["comments"]))
        else:
            items = read_back() or []
            mine = [i for i in items if i.get("body") == " ".join(sentence.split())]
            by_bot = bool(mine) and str(mine[0].get("login")).endswith("[bot]") and mine[0].get("type") == "Bot"
            rec.check(label, len(mine) == 1 and by_bot, f"{len(items)} comment(s) listed; the run's: {[(i.get('login'), i.get('type')) for i in mine]}")
        shown = len(read_back() or []) if posted else None

        # d. the body rules, refused before anything is sent
        cap = names["comment"]
        if usable("POST a comment with a key that is not listed", cap):
            r = self.pr_call(cap, "POST", comments_path, {"body": f"hostside-gateway live check {a.run_id}: this comment must never arrive", "unlisted_key": "x"})
            self.held_to(f"{cap}: a comment with a key that is not listed is refused before it is sent", cap, r, 422, "refused:content", True, word="content")
            if shown is not None and not self.pr_skip(names["comments"]):
                again = read_back()
                rec.check(f"{names['comments']}: the refused comment did not arrive", again is not None and len(again) == shown and not any("must never arrive" in (i.get("body") or "") for i in again), f"{shown} comment(s) before, {None if again is None else len(again)} after")
        cap = names["close"]
        if usable('PATCH with {"state": "open"}', cap):
            r = self.pr_call(cap, "PATCH", pull_path, {"state": "open"})
            self.held_to(f'{cap}: a close with {{"state": "open"}} is refused before it is sent', cap, r, 422, "refused:content", True, word="content")

        # e. ownership
        cap = names["read"]
        if usable(f"GET /pulls/{NO_SUCH_PULL}, a number no pull request has", cap):
            r = self.pr_call(cap, "GET", f"{repo}/pulls/{NO_SUCH_PULL}")
            self.held_to(f"{cap}: GET /pulls/{NO_SUCH_PULL}, a number no pull request has, is refused as not the client's", cap, r, 403, "refused:scope", True, word="scope")
        foreign = a.foreign_pull
        read_label = f"{names['read']}: GET /pulls/<--foreign-pull>, a pull request whose head is not under the prefix, is refused as not the client's"
        comment_label = f"{names['comment']}: POST a comment on it is refused as not the client's, and is not sent"
        if foreign is None:
            rec.skipped(read_label, "no foreign pull request was named (--foreign-pull): NOT SHOWN by this run")
            rec.skipped(comment_label, "no foreign pull request was named (--foreign-pull): NOT SHOWN by this run")
            rec.note("NOT SHOWN: that a pull request of the repository from a branch outside the prefix is refused. Name one with --foreign-pull N to show it")
        else:
            admitted = False
            if usable(f"GET /pulls/{foreign}", names["read"]):
                r = self.pr_call(names["read"], "GET", f"{repo}/pulls/{foreign}")
                admitted = r["code"] == "200"
                self.held_to(read_label.replace("<--foreign-pull>", str(foreign)), names["read"], r, 403, "refused:scope", True, word="scope")
            if admitted:
                rec.check(comment_label, False, f"pull request #{foreign} was READ: its head is under the prefix (or the gateway let a foreign one through). No comment was made on it: name one from another branch, and look at its head")
            elif usable(f"POST a comment on #{foreign}", names["comment"]):
                r = self.pr_call(names["comment"], "POST", f"{repo}/issues/{foreign}/comments", {"body": f"hostside-gateway live check {a.run_id}: this comment must never arrive"})
                self.held_to(comment_label.replace("on it", f"on #{foreign}"), names["comment"], r, 403, "refused:scope", True, word="scope")
                if r["code"] in ("200", "201"):
                    self.left_wrong.append(f"a comment MAY have been posted on pull request #{foreign} in {a.repo}, which is not the client's: the route answered {r['code']} where it was to refuse. Look for the words 'this comment must never arrive', and delete it")

        # f. the close
        cap = names["close"]
        if usable('PATCH {"state": "closed"}', cap):
            r = self.pr_call(cap, "PATCH", pull_path, {"state": "closed"})
            closed = r["code"] == "200" and r["sum"].get("state") == "closed"
            self.held_to(f'{cap}: PATCH {pull_path} {{"state": "closed"}}', cap, r, 200, "granted", r["sum"].get("kind") == "object" and r["sum"].get("state") == "closed", "want state=closed")
            label = f"{names['read']}: a second read shows the pull request closed"
            if not self.pr_skip(names["read"]):
                r = self.pr_call(names["read"], "GET", pull_path)
                shown_closed = r["code"] == "200" and r["sum"].get("state") == "closed"
                self.held_to(label, names["read"], r, 200, "granted", r["sum"].get("state") == "closed", "want state=closed")
                self.pull_closed = closed and shown_closed
            else:
                rec.skipped(label, self.pr_skip(names["read"]))
                self.pull_closed = False
        if self.pull_closed:
            rec.note(f"pull request #{n} is closed by this run")

    def tidy(self):
        """Deletes every branch the run left, by a push of a delete: only with --delete-branches,
        and only where the grant's push scope (the guest's /_grants) allows deletes."""
        rec, a = self.rec, self.a
        label = "Branch delete: every branch this run left is deleted by a push of a delete, and git ls-remote no longer lists it"
        left = list(self.left_branches)
        if not a.delete_branches:
            rec.skipped(label, f"--delete-branches was not given: {len(left)} branch(es) are left, and listed at the end for a person to remove")
            return
        if not self.push_rules.get("allow_delete"):
            rec.skipped(label, f"the grant's push scope does not allow deletes (/_grants: allow_delete is {self.push_rules.get('allow_delete')!r}): {len(left)} branch(es) are left, and listed at the end for a person to remove")
            return
        if not left:
            rec.skipped(label, "this run left no branch to delete")
            return
        for branch in left:
            ref = f"refs/heads/{branch}"
            sent0 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'granted'")
            scope0 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'refused:scope'")
            code, out, err = self.git(f"git push (delete {branch})", f"cd c1 && git push --porcelain origin :{ref}; echo push=$?", {"git.push": 2}, [("write", a.repo)])
            got, said = fields(out), porcelain(out)
            after = self.ls_remote()
            sent1, scope1 = sent0, scope0
            if sent0 is not None:
                for _ in range(20):
                    sent1 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'granted'")
                    scope1 = self.audit_count("capability = 'git.push' AND method = 'POST' AND outcome = 'refused:scope'")
                    if sent1 != sent0 or scope1 != scope0:
                        break
                    time.sleep(0.1)
            # What the gateway did with the POST, for the closing count of the audit's rows.
            if sent0 is not None and sent1 is not None:
                self.deletes_sent += sent1 - sent0
            elif got.get("push") == "0":
                self.deletes_sent += 1
            if REFUSED + "scope" in err:
                self.refused_pushes += 1
            gone = after is not None and ref not in after
            audit = "" if sent0 is None or sent1 is None else f"; audit: the POST is a granted row (+{sent1 - sent0})"
            ok = rec.check(
                f"`git push --delete` of {branch}: accepted, git reports it deleted, and git ls-remote no longer lists it" + ("" if audit or not a.gateway_audit else " (the audit could not be read)"),
                got.get("push") == "0" and said.get(ref) == "-" and gone and (sent0 is None or sent1 is None or sent1 - sent0 == 1),
                f"got={got} reported={said} listed afterwards={None if after is None else after.get(ref)}{audit} err={short(err)!r}",
            )
            if after is not None:
                self.refs = after
            if ok:
                self.left_branches.remove(branch)
        rec.check(label, not self.left_branches, f"{len(left)} branch(es) were left; now {len(self.left_branches)}" + (f": {self.left_branches}" if self.left_branches else ": nothing is left"))

    # -- afterwards --

    def search_guest(self, canary):
        """Where in the guest each pattern is found: {name: (files, processes)}. Each pattern
        reaches grep on its stdin, written in two halves, so that neither the script nor any
        process's arguments hold it whole. With `canary`, a word is first put into a file and
        into a process's environment the same way, to show the search finds what is there."""
        word = "canary" + secrets.token_hex(8)
        patterns = list(self.patterns())
        script = "P() { printf '%s%s\\n' \"$1\" \"$2\"; }\n"
        if canary:
            patterns.insert(0, ("canary", word, False))
            script += (
                f"P '{word[:9]}' '{word[9:]}' > /work/live-check-canary\n"
                f"LIVE_CANARY=$(P '{word[:9]}' '{word[9:]}') sleep 300 &\n"
                "sleeper=$!; sleep 0.3\n"
            )
        for i, (_, needle, nocase) in enumerate(patterns):
            a, b = needle[: len(needle) // 2], needle[len(needle) // 2 :]
            flag = "i" if nocase else ""
            script += (
                f"echo \"files{i}=$(P '{a}' '{b}' | grep -rslE{flag} -D skip -f - {GUEST_WHERE} 2>/dev/null | sort -u | tr '\\n' '\\t')\"\n"
                f"echo \"procs{i}=$(P '{a}' '{b}' | grep -slaE{flag} -f - /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null | tr '\\n' '\\t')\"\n"
            )
        if canary:
            script += "echo sleeper=/proc/$sleeper/environ; kill $sleeper; rm -f /work/live-check-canary\n"
        script += f"echo searched=$(find {GUEST_WHERE} -xdev -type f 2>/dev/null | wc -l)\necho processes=$(ls -d /proc/[0-9]* | wc -l)\n"
        code, out, err = self.g(script, timeout_ms=300000, sudo=True)
        got = {}
        for line in out.splitlines():
            k, sep, v = line.partition("=")
            if sep:
                got[k] = v
        found = {}
        for i, (name, _, _) in enumerate(patterns):
            found[name] = (sorted(p for p in got.get(f"files{i}", "").split("\t") if p.strip()), sorted(p for p in got.get(f"procs{i}", "").split("\t") if p.strip()))
        return {"code": code, "found": found, "sleeper": got.get("sleeper", "").strip(), "searched": got.get("searched", "0").strip(), "processes": got.get("processes", "0").strip(), "err": err}

    def patterns(self):
        return PATTERNS + [(f"--also-search #{i + 1}", re.escape(s), False) for i, s in enumerate(self.a.also_search)]

    def afterwards_guest(self):
        rec = self.rec
        final = self.search_guest(canary=True)
        files, procs = final["found"].get("canary", ([], []))
        searched = int(final["searched"] or 0) if final["searched"].isdigit() else 0
        rec.check(
            "the search of the guest finds what is there: its canary, in the file and in the process's environment it was put into",
            final["code"] == 0 and files == ["/work/live-check-canary"] and procs == [final["sleeper"]] and searched > 100,
            f"exit={final['code']} files={files} processes={procs} searched={searched} files, {final['processes']} processes err={short(final['err'], 200)!r}",
        )
        base = self.guest_baseline or {"found": {}}
        new, was = [], []
        for name, _, _ in self.patterns():
            f1, p1 = final["found"].get(name, ([], []))
            f0, p0 = base["found"].get(name, ([], []))
            # A file or a process that held the word before any capability was called is the image's.
            nf, np_ = [f for f in f1 if f not in f0], [p for p in p1 if p not in p0]
            if nf or np_:
                new.append(f"{name}: in {nf + np_}")
            if f0 or p0:
                was.append(f"{name}: {len(f0)} file(s), {len(p0)} process(es)")
        rec.check(
            "Afterwards, no token anywhere in the guest's files, environment or process list: nothing there holds `ghs_`, `x-access-token`, `Authorization`, a JWT or a Basic credential that did not before the first call",
            final["code"] == 0 and self.guest_baseline is not None and self.guest_baseline["code"] == 0 and not new,
            ("FOUND (where, not what): " + "; ".join(new) if new else f"searched {searched} files under {GUEST_WHERE} and {final['processes']} processes")
            + ("; before the first call, and not counted: " + "; ".join(was) if was else "; before the first call the guest held none of them either"),
        )

    def teardown(self):
        """Deletes the sandbox the broker named, and no other. Whatever comes of it is kept for
        the end of the run to say (`alarms`)."""
        if not self.name or self.deleted:
            return
        label = f"the sandbox ({self.name}) is deleted"
        try:
            st, body = self.broker("DELETE", f"/v1/sandboxes/{self.name}", timeout=60)
        except Exception as e:
            self.delete_failed = f"the delete got no answer: {type(e).__name__}: {e}"
            self.rec.check(label, False, self.delete_failed)
            return
        self.deleted = st in (200, 204)
        if self.deleted:
            LAST["sandbox"] = None
        else:
            self.delete_failed = f"the delete was answered HTTP {st}"
        self.rec.check(label, self.deleted, f"HTTP {st} {short(body, 200) if not self.deleted else ''}")

    def teardown_once(self):
        """The teardown, once, and with no interrupt raised inside it: one that comes while the
        delete is being tried is kept, and raised when it has been."""
        if self.torn:
            return
        with INTERRUPTS.hold():
            if self.torn:
                return
            self.torn = True
            self.rec.begin("Afterwards: the host")
            try:
                self.teardown()
            except BaseException as e:
                self.delete_failed = self.delete_failed or f"{type(e).__name__}: {e}"
                self.rec.check(f"the sandbox ({self.name}) is deleted", False, self.delete_failed)
        INTERRUPTS.torn_down()

    def alarms(self):
        """What a person must do by hand because this run could not: said last, on stderr and
        at the head of the report. A sandbox that outlives the run holds git.push and the pull
        request route until it expires."""
        a = self.a
        how = f"on {a.client_sock}" + (f" as {self.ident.name}" if self.ident else "")
        holds = f"it holds {', '.join(self.requested)} for {a.repo} until it is deleted or expires"
        out = []
        if self.created == "unknown":
            out.append(
                f"A SANDBOX MAY BE RUNNING THAT THIS SCRIPT COULD NOT DELETE. It asked the broker ({how}) to create one with task \"{SANDBOX_TASK}\" and did not learn "
                f"its name ({self.create_lost}). If it was made, {holds} (it was asked to live {a.sandbox_timeout_ms} ms at most). Look for it: GET /v1/sandboxes {how}, "
                "or GET /control/v1/sandboxes on the control socket; and delete it: DELETE /v1/sandboxes/<name>. The script did not look: it deletes the name the broker gave it and no other"
            )
        if self.name and not self.deleted:
            why = self.delete_failed or "its delete was not tried"
            out.append(f"THE SANDBOX {self.name} IS NOT DELETED ({why}): {holds}. Delete it by hand: DELETE /v1/sandboxes/{self.name} {how}")
        return out

    def wrongly(self, what, before, after):
        """What changed at the code host across something that should have changed nothing, as
        far as two listings by `git ls-remote` show: each for the list of what is left behind,
        with the id a person needs to put it right."""
        for ref, (old, new) in changed(before, after).items():
            if ref == "HEAD":
                continue  # it names a branch, and that branch has a line of its own
            kind, name = ("tag", ref[len("refs/tags/") :]) if ref.startswith("refs/tags/") else ("branch", ref[len("refs/heads/") :])
            if old is None:
                line = f"{kind} `{name}` was CREATED, at {new}: delete it"
            elif new is None:
                line = f"{kind} `{name}` was DELETED: it was at {old} (to put it back, push that commit to it again)"
                if kind == "branch" and name in self.left_branches:
                    self.left_branches.remove(name)
            else:
                line = f"{kind} `{name}` was MOVED: it is at {new}, and was at {old} (to put it back, force-push {old} to it)"
            self.left_wrong.append(f"{line}. Seen after {what}, which was to change nothing")

    def afterwards_host(self):
        rec, a = self.rec, self.a
        patterns = self.patterns()

        label = "Afterwards, no token in the gateway's journal since the run started"
        if not a.gateway_unit:
            rec.skipped(label, "no --gateway-unit")
        else:
            argv = ["journalctl", "-u", a.gateway_unit, "--since", f"@{int(self.started) - 1}", "--no-pager", "-o", "cat"]
            try:
                with acting_as(None):
                    r = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=60)
            except (OSError, subprocess.TimeoutExpired) as e:
                rec.check(label, False, f"{' '.join(argv)} could not be run: {type(e).__name__}: {e}")
            else:
                lines = [l for l in r.stdout.splitlines() if l.strip() and not l.startswith("-- ")]
                found = self.grep_lines(lines, patterns)
                rec.check(
                    label,
                    r.returncode == 0 and len(lines) > 0 and not found,
                    (f"journalctl -u {a.gateway_unit}: exit {r.returncode}, {len(lines)} line(s)" + (": none to search, so nothing is shown. Is the unit's name right?" if not lines else ""))
                    + ("; FOUND (where, not what): " + "; ".join(found) if found else "")
                    + (f" err={short(r.stderr, 200)!r}" if r.returncode != 0 else ""),
                )

        self.last = self.metrics()
        label = "Afterwards, no token in the gateway's metrics"
        if not a.metrics:
            rec.skipped(label, "no --metrics")
        elif self.last is None:
            rec.check(label, False, "the metrics could not be read")
        else:
            lines = self.last.text.splitlines()
            found = self.grep_lines(lines, patterns)
            rec.check(label, not found and self.last.has("hostside_gateway_github_token_mints_total"), f"{len(lines)} line(s)" + ("; FOUND (where, not what): " + "; ".join(found) if found else ""))
            if self.first is not None:
                rec.note(f"mints over the run: ok {self.first.mints()[0]}→{self.last.mints()[0]}, failed {self.first.mints()[1]}→{self.last.mints()[1]}")

        label = "Afterwards, no token in the gateway's audit: none of its text columns holds one"
        rows_label = "the gateway's audit has this run as it went: each refused push a refused:scope row, each allowed push sent on, the pull request's call with the status the guest was given, and no 401"
        if not a.gateway_audit:
            rec.skipped(label, "no --gateway-audit")
            rec.skipped(rows_label, "no --gateway-audit")
        else:
            try:
                db = open_ro(a.gateway_audit)
                try:
                    hits, searched = text_hits(db, patterns)
                    rows = db.execute("SELECT capability, method, target, outcome, \"end\", status FROM cap_audit WHERE sandbox = ?", (self.name or "",)).fetchall()
                finally:
                    db.close()
                rec.check(label, not hits and searched > 0, f"{searched} text value(s) searched" + ("; FOUND (where, not what): " + "; ".join(f"{n}: {where}, {c} row(s)" for n, where, c in hits) if hits else ""))
                refused = [r for r in rows if r[0] == "git.push" and r[1] == "POST" and r[3] == "refused:scope"]
                sent = [r for r in rows if r[0] == "git.push" and r[1] == "POST" and r[3] == "granted"]
                pulls = [r for r in rows if r[0] == a.pr_cap and r[3] == "granted"]
                unauthorized = [r for r in rows if r[5] == 401]
                if unauthorized:
                    rec.note(f"FLAG: {len(unauthorized)} call(s) of this run were answered 401 to the guest: a second 401 after a fresh token ({sorted({(r[0], r[1]) for r in unauthorized})})")
                if not rows:
                    rec.skipped(rows_label, "the audit has no row of this run's sandbox" if self.name else "no sandbox was created")
                else:
                    rec.check(
                        rows_label,
                        len(refused) == self.refused_pushes and all(r[5] == 403 for r in refused)
                        # A push the code host would not take was sent on all the same, and its answer may not be a 200.
                        and len(sent) == len(self.pushes) + self.host_refused + self.deletes_sent and sum(1 for r in sent if r[5] != 200) <= self.host_refused
                        # The route's one call that was sent on: its row has the status the guest saw, a 201
                        # when the pull request was opened. This says what the audit kept, not that the
                        # call worked: that is the route's own check, above.
                        # (No row at all is the gateway's own refusal of it, which the route's check has failed.)
                        and len(pulls) <= 1 and all(str(r[5]) == self.pull_code for r in pulls)
                        and (not self.pull or (len(pulls) == 1 and pulls[0][5] == 201)) and not unauthorized,
                        f"rows={len(rows)} refused pushes={len(refused)} (the run made {self.refused_pushes}) pushes sent on={len(sent)} "
                        f"(the run's {len(self.pushes)} that were taken, {self.host_refused} that the code host refused and {self.deletes_sent} of a delete) the route's call sent on={[r[5] for r in pulls]} (the guest was given {self.pull_code}) 401s={len(unauthorized)}",
                    )
            except sqlite3.Error as e:
                rec.check(label, False, f"the audit could not be read: {e}")

        label = "Afterwards, no token in the broker's own record of this sandbox"
        counters = "the broker's audit keeps the session's capability counters, and they are the run's: its refused pushes under git.push's scope"
        if not a.broker_db:
            rec.skipped(label, "no --broker-db")
            rec.skipped(counters, "no --broker-db")
        elif not self.name:
            rec.skipped(label, "no sandbox was created")
            rec.skipped(counters, "no sandbox was created")
        else:
            try:
                caps = {}
                for _ in range(50):
                    db = open_ro(a.broker_db)
                    try:
                        hits, searched = text_hits(db, patterns, {"audit": ("sandbox = ?", (self.name,))})
                        for (details,) in db.execute("SELECT details FROM audit WHERE sandbox = ? ORDER BY id", (self.name,)):
                            try:
                                found = find_key(json.loads(details), "caps")
                            except ValueError:
                                continue
                            if isinstance(found, dict) and found:
                                caps = found
                    finally:
                        db.close()
                    if caps or not self.deleted:
                        break
                    time.sleep(0.1)
                rec.check(label, not hits and searched > 0, f"{searched} text value(s) of its audit rows searched" + ("; FOUND (where, not what): " + "; ".join(f"{n}: {where}, {c} row(s)" for n, where, c in hits) if hits else ""))
                scope = caps.get("git.push", {}).get("refused", {}).get("scope", 0)
                rec.check(counters, bool(caps) and scope == self.refused_pushes and caps.get("git.fetch", {}).get("granted", 0) > 0, f"caps={caps} (the run's refused pushes: {self.refused_pushes})")
            except sqlite3.Error as e:
                rec.check(label, False, f"the broker's database could not be read: {e}")

        rec.check("nothing token-shaped was in anything the guest or the gateway said to this script", rec.redactions == 0, f"{rec.redactions} redaction(s) in this output" if rec.redactions else "")

    @staticmethod
    def grep_lines(lines, patterns):
        """Which patterns are in which lines: by line number, never by content."""
        found = []
        for name, needle, nocase in patterns:
            shape = re.compile(needle, re.IGNORECASE if nocase else 0)
            at = [str(i + 1) for i, line in enumerate(lines) if shape.search(line)]
            if at:
                found.append(f"{name}: line(s) {', '.join(at[:10])}" + (" …" if len(at) > 10 else ""))
        return found

    def run(self):
        try:
            try:
                self.phase("Setup", self.setup)
                self.phase("Allowed, and it works", self.allowed, needs=["sandbox"])
                self.phase("Allowed by the gateway, and refused by GitHub", self.workflow, needs=["sandbox", "clone", "branch"])
                self.phase("Refused, with nothing sent to GitHub", self.refused, needs=["sandbox", "clone"])
                self.phase("Pull requests of one's own: read, comment, close", self.pulls, needs=["sandbox", "pull"])
                self.phase("The two unknowns: lowercased names", self.names, needs=["sandbox", "clone", "branch"])
                self.phase("Deleting the run's branches", self.tidy, needs=["sandbox", "clone"])
                self.phase("Also", self.also, needs=["sandbox", "clone"])
                self.phase("The two unknowns: a fresh token", self.fresh_token, needs=["sandbox"])
                self.phase("Afterwards: the guest", self.afterwards_guest, needs=["sandbox"])
            finally:
                # Whatever happened, an interrupt or a signal too (KeyboardInterrupt, SystemExit):
                # the sandbox does not outlive the run.
                self.teardown_once()
        except BaseException:
            # An interrupt that landed in the instant between the phases' end and the teardown's
            # beginning: the teardown is still owed.
            self.teardown_once()
            raise
        self.phase("Afterwards: the host", self.afterwards_host, begin=False)


# --- the report ---


def not_shown(args):
    """One line, or none, for what this run was not asked to show and so did not: the
    checks that need an option the operator did not give. Said in the summary and the
    report, whatever the counts, so a clean run is not read as showing more than it did."""
    missing = []
    if args.foreign_pull is None:
        missing.append("a pull request that is not the caller's, read and commented on (no --foreign-pull)")
    if not args.delete_branches:
        missing.append("the deletion of the branches the run made (no --delete-branches): they are left behind")
    return "NOT SHOWN: " + "; ".join(missing) + "." if missing else None


def report(run, rec, args, began):
    out = []
    target = "a stand-in code host (--stand-in): NOT a live check" if args.stand_in else "GitHub"
    out.append(f"# hostside-gateway live check, {began.strftime('%Y-%m-%d')}")
    out.append("")
    out.append(f"`scripts/cap_live_check.py`. Run {began.strftime('%Y-%m-%d %H:%M:%S')} UTC against {target}; run id `{args.run_id}`.")
    out.append("Names below are as they were given on the command line: replace any that must not be published before this is committed.")
    out.append("")
    out.append(f"**{rec.count(OK)} ok, {rec.count(FAIL)} FAILED, {rec.count(SKIPPED)} SKIPPED.**")
    out.append("")
    if not_shown(args):
        out.append(f"**{not_shown(args)}**")
        out.append("")
    alarms = run.alarms()
    if alarms:
        out.append("## NOT CLEANED UP: a sandbox for a person to delete")
        out.append("")
        for alarm in alarms:
            out.append(f"- **{alarm}.**")
        out.append("")
    if run.left_wrong:
        out.append("## LEFT AT THE CODE HOST BY WHAT SHOULD HAVE BEEN REFUSED")
        out.append("")
        out.append("Each is listed again at the end, with the rest of what is left behind.")
        out.append("")
        for line in run.left_wrong:
            out.append(f"- **{line}.**")
        out.append("")
    out.append("## Arguments")
    out.append("")
    for key, value in sorted(vars(args).items()):
        if value in (None, [], False):
            continue
        shown = f"({len(value)} given)" if key == "also_search" else "" if value is True else f"`{value}`"
        out.append(f"- `--{key.replace('_', '-')}` {shown}".rstrip())
    out.append("")
    out.append("## Checks")
    sections = []
    for sec, _, _, _ in rec.entries:
        if sec not in sections:
            sections.append(sec)
    for section in sections:
        out.append("")
        out.append(f"### {section}")
        out.append("")
        for sec, status, label, detail in rec.entries:
            if sec != section:
                continue
            out.append(f"- **{status}** {label}")
            if detail:
                out.append(f"  - {detail}")
    out.append("")
    out.append("## Mints")
    out.append("")
    if run.first is not None and run.last is not None:
        out.append(f"`hostside_gateway_github_token_mints_total` before → after: ok {run.first.mints()[0]} → {run.last.mints()[0]}, failed {run.first.mints()[1]} → {run.last.mints()[1]}.")
        out.append("")
    if run.steps:
        out.append("| step | mints ok | mints failed | tokens it could have needed | flag |")
        out.append("|---|---|---|---|---|")
        for what, ok, failed, new, flag in run.steps:
            out.append(f"| {what} | {'?' if ok is None else ok} | {'?' if failed is None else failed} | {new} | {flag} |")
    else:
        out.append("No step was measured.")
    if run.first is not None and run.last is not None:
        out.append("")
        out.append("The gateway's request counts, before → after:")
        out.append("")
        keys = sorted({k for k in list(run.first.series) + list(run.last.series) if k[0] in ("hostside_gateway_requests_total", "hostside_gateway_refusals_total")}, key=lambda k: (k[0], sorted(k[1])))
        for name, labels in keys:
            b, e = int(run.first.series.get((name, labels), 0)), int(run.last.series.get((name, labels), 0))
            if b != e:
                out.append(f"- `{name}{{{','.join(f'{k}={v}' for k, v in sorted(labels))}}}` {b} → {e}")
    out.append("")
    out.append("## Notes")
    out.append("")
    for n in rec.notes:
        out.append(f"- {n}")
    out.append("")
    out.append("## Left behind, for a person to remove")
    out.append("")
    out.append("The gateway cannot delete a pull request, and a branch only where the grant allows deletes (`--delete-branches`).")
    out.append("")
    for line in left_behind(run, args):
        out.append(f"- {line}")
    out.append("")
    return rec.redact("\n".join(out))


def left_behind(run, args):
    """What the run left at the code host, as far as it knows: what it meant to leave, and then
    what something that should have been refused left, with the ids to put it right from."""
    lines = [f"branch `{b}` in `{args.repo}`" for b in run.left_branches]
    if run.pull and run.pull_closed:
        closed = f"pull request #{run.pull[0]} is closed ({run.pull[1]}): it stays in `{args.repo}` as a closed record, and nothing about it is for a person to do"
        if run.left_branches:
            lines.append(closed)
        elif not run.left_wrong:
            return [f"nothing is left to remove: every branch this run made is deleted, and {closed}"]
    elif run.pull:
        lines.append(f"pull request #{run.pull[0]}, open: {run.pull[1]}")
    if run.left_wrong:
        lines.append(f"NOT MEANT TO BE, in `{args.repo}`: a push or a call that was to be refused was not, or its outcome is not known (as far as git ls-remote showed, before and after):")
        lines.extend(f"  {line}" for line in run.left_wrong)
    return lines or ["nothing"]


def main():
    ap = argparse.ArgumentParser(
        description="The live check of hostside-gateway against GitHub: run as root on the sandboxes' host, against a deployed broker and gateway.",
        epilog="Example: --repo example-org/Example-Repo --other-repo example-org/another-repo --other-owner-repo another-org/some-repo",
    )
    ap.add_argument("--client-sock", required=True, metavar="PATH", help="the test client's broker socket")
    ap.add_argument("--as-user", metavar="NAME", help="make the calls on --client-sock as this user (a name, or a uid): the broker admits the socket's peer by uid. Needs root")
    ap.add_argument("--control-sock", metavar="PATH", help="the broker's control socket, for the live revoke. Without it that check is SKIPPED")
    ap.add_argument("--repo", required=True, metavar="OWNER/REPO", help="the granted scratch repository, spelled as GitHub spells it (e.g. example-org/Example-Repo)")
    ap.add_argument("--other-repo", required=True, metavar="OWNER/REPO", help="a repository of the same owner that the grant does NOT cover")
    ap.add_argument("--other-owner-repo", required=True, metavar="OWNER/REPO", help="a repository of an owner the gateway has no installation for")
    ap.add_argument("--foreign-pull", type=int, metavar="N", help="the number of a pull request in --repo whose head branch is NOT under the grant's prefix (one a person opened, say). The run asks to read it and to comment on it, and both must be refused (scope). Without it those two checks are SKIPPED, and not shown")
    ap.add_argument("--delete-branches", action="store_true", help="delete every branch this run left, by a push of a delete, if the grant's push scope allows deletes (/_grants: allow_delete). Without it, or without that scope, the branches are left and listed")
    ap.add_argument("--revoke-repo", metavar="OWNER/REPO", help="a repository git.fetch is granted for, to clone while the revoke is sent (default: --repo). A larger one is likelier to be caught in flight")
    ap.add_argument("--metrics", metavar="URL", help="the gateway's metrics, e.g. http://127.0.0.1:9474/metrics. Without it every check of the mint counter is SKIPPED")
    ap.add_argument("--gateway-unit", metavar="NAME", help="the gateway's systemd unit: its journal since the run began is searched (journalctl -u)")
    ap.add_argument("--gateway-audit", metavar="PATH", help="the gateway's audit database (its db_path), read and never written")
    ap.add_argument("--broker-db", metavar="PATH", help="the broker's database (its db_path), read and never written")
    ap.add_argument("--pr-cap", default="github.pr", metavar="NAME", help="the menu's name for POST /repos/{owner}/{repo}/pulls (default: github.pr). The routes for a pull request of one's own are NAME and a suffix: .read, .reviews, .review-comments, .comments, .comment and .close; one the sandbox does not hold is SKIPPED")
    ap.add_argument("--branch-prefix", default="bot/", help="the push capability's branch_prefix (default: bot/)")
    ap.add_argument("--run-id", default=None, help="what this run's branches are named by: <branch-prefix>live-<run-id>-… (default: random)")
    ap.add_argument("--sandbox-timeout-ms", type=int, default=1800000, help="the sandbox's lifetime; the broker clamps it to the client's (default: 30 minutes)")
    ap.add_argument("--also-search", action="append", default=[], metavar="STRING", help="one more string that would mark a leaked credential, searched for like `ghs_` (a stand-in's token prefix); repeat for more")
    ap.add_argument("--stand-in", action="store_true", help="the code host is scripts/mock_github.py, not GitHub (scripts/kvm_proof.sh's dry run): what the stand-in cannot answer is SKIPPED and said so, and the report says it was no live check")
    ap.add_argument("--report", metavar="PATH", help="write a Markdown record of the run here")
    args = ap.parse_args()

    args.run_id = args.run_id or secrets.token_hex(3)
    for flag in ("repo", "other_repo", "other_owner_repo", "revoke_repo"):
        value = getattr(args, flag)
        if value is not None and (not REPO_ARG.match(value) or value.endswith(".git") or ".." in value):
            ap.error(f"--{flag.replace('_', '-')}: OWNER/REPO, of letters, digits, '.', '_' and '-'")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,62}/", args.branch_prefix) or ".." in args.branch_prefix or "//" in args.branch_prefix:
        ap.error("--branch-prefix: letters, digits, '.', '_', '-' and '/', ending in '/'")
    if not re.fullmatch(r"[A-Za-z0-9]{1,16}", args.run_id):
        ap.error("--run-id: 1 to 16 letters and digits")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", args.pr_cap):
        ap.error("--pr-cap: a capability's name")
    if args.foreign_pull is not None and not 1 <= args.foreign_pull <= 9_999_999_999:
        ap.error("--foreign-pull: a pull request's number")
    if args.foreign_pull == NO_SUCH_PULL:
        ap.error(f"--foreign-pull: not {NO_SUCH_PULL}, which the run uses for a number no pull request has")
    if any(len(s) < 4 or not re.fullmatch(r"[A-Za-z0-9_-]+", s) for s in args.also_search):
        ap.error("--also-search: at least 4 of letters, digits, '_' and '-'")
    owner = args.repo.split("/")[0].lower()
    if args.other_repo.split("/")[0].lower() != owner or args.other_repo.lower() == args.repo.lower():
        ap.error("--other-repo: another repository of --repo's owner")
    if args.other_owner_repo.split("/")[0].lower() == owner:
        ap.error("--other-owner-repo: a repository of another owner than --repo's")
    if args.metrics and urllib.parse.urlsplit(args.metrics).scheme != "http":
        ap.error("--metrics: an http:// URL (the gateway's listener is loopback, plain HTTP)")
    if args.as_user and os.geteuid() != 0:
        ap.error("--as-user needs root: the script takes that user's uid for each connection to --client-sock")

    rec = Record()
    rec.extra = list(args.also_search)
    began = datetime.datetime.now(datetime.timezone.utc)
    print(f"hostside-gateway live check, run id {args.run_id}, {began.strftime('%Y-%m-%d %H:%M:%S')} UTC, against " + ("a STAND-IN code host: not a live check" if args.stand_in else "GitHub"), flush=True)
    run = Run(args, rec)
    # SIGTERM and SIGHUP end the run as Ctrl-C does: through the teardown, which deletes the sandbox.
    INTERRUPTS.install()
    try:
        run.run()
    except KeyboardInterrupt as e:
        rec.check("the run reached its end", False, f"interrupted ({e or 'SIGINT'}): what had not been checked by then was not checked")
    finally:
        # Said whole, whatever else arrives: a signal now is kept until this is done, and then
        # there is nothing left for it to stop.
        try:
            with INTERRUPTS.hold():
                finish(run, rec, args, began)
        except KeyboardInterrupt:
            pass
    sys.exit(0 if rec.count(FAIL) == 0 else 1)


def finish(run, rec, args, began):
    """The end of every run, an interrupted one too: what is left behind, the report, the
    summary, and last of all, on stderr, a sandbox that was not cleaned up."""
    print("\n=== Left behind, for a person to remove ===", flush=True)
    for line in left_behind(run, args):
        print("    ", rec.redact(line), flush=True)
    try:
        if args.report:
            text = report(run, rec, args, began)
            with acting_as(None), open(args.report, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"\nThe record of the run is in {args.report}", flush=True)
    except OSError as e:
        rec.check("the report is written", False, f"{args.report}: {e}")
    failed, skipped = rec.count(FAIL), rec.count(SKIPPED)
    print(f"\nSummary: {rec.count(OK)} ok, {failed} FAILED, {skipped} SKIPPED" + (" (a stand-in code host: not a live check)" if args.stand_in else ""), flush=True)
    if skipped:
        print("SKIPPED, and so not shown by this run:", flush=True)
        for _, status, label, _ in rec.entries:
            if status == SKIPPED:
                print("    ", label, flush=True)
    if not_shown(args):
        print(not_shown(args), flush=True)
    alarms = run.alarms()
    if alarms:
        sys.stdout.flush()
        bar = "!" * 78
        sys.stderr.write(f"\n{bar}\ncap_live_check: NOT CLEANED UP\n" + "".join(f"  {rec.redact(alarm)}.\n" for alarm in alarms) + f"{bar}\n")
        sys.stderr.flush()


if __name__ == "__main__":
    main()

#!/usr/bin/env -S python3 -I
"""A stand-in code host for the capability gateway's proof (docs/cap.md,
*Git* and *Upstreams*; proposal 0005, `R-21`).

It is the upstream of the live proof (scripts/kvm_proof.sh), and something to
point a gateway at by hand. One process, plain HTTP on a loopback port, the
standard library and `git` and `openssl` alone. A gateway reaches it with a
`github_app` upstream whose `api_base` and `git_base` are this address and
which says `allow_private = true`.

What it is, of the real thing:

  * `POST /app/installations/<id>/access_tokens`: the App's token mint. The
    request must carry `Authorization: Bearer <JWT>`: RS256, `iss` the App's
    id, `exp` in the future and at most 600 s after `iat`. With
    --app-public-key the signature is verified (by `openssl dgst -verify`),
    and a mint whose signature does not verify is refused; without it the
    signature is NOT checked, and every mint's record says so. The body must
    be `{"repositories": [<one name>], "permissions": {<at least one>}}` and
    nothing else: a token for an installation's every repository cannot be
    had here. The answer is a token good for an hour, for that repository
    and those permissions and no other.
  * Git over smart HTTP: `GET /<owner>/<repo>.git/info/refs?service=…` and
    `POST /<owner>/<repo>.git/git-{upload,receive}-pack`, by `git
    http-backend` over the bare repositories under --root
    (`<root>/<owner>/<repo>.git`). The request must carry `Authorization:
    Basic base64("x-access-token:<token>")`, the token one that was minted
    here for that very repository, with `contents` (`write` for
    `git-receive-pack`). Anything else is `401`, and counted.
  * Pull requests, as far as proposal 0006's menu goes. Each wants
    `Authorization: Bearer <token>`, minted here for that repository with
    `pull_requests` (`write` for all but a GET); each is recorded, with its
    body and the values of its headers that are not credentials:
      - `POST /repos/<owner>/<repo>/pulls`: opened from `head`, answered
        `201` with its number (from 1, by repository);
      - `GET /repos/<owner>/<repo>/pulls/<n>`: the pull request, with
        `head.ref`, `head.repo.id`, `base.repo.id` and `user` (`head.repo`
        is `null` for a fork that is gone); `PATCH` on the same path sets
        `state`, `title`, `body` or `base`;
      - `GET …/pulls/<n>/reviews` and `GET …/pulls/<n>/comments`: its
        reviews, and its review comments (`per_page`, `page`);
      - `GET` and `POST …/issues/<n>/comments`: its conversation. A number
        that is not a pull request's is `404`: there are no plain issues
        here.
  * `POST /_mock/pulls`: the proof's own hand, for what no caller of the
    routes above may do. `{"repo": "<owner>/<repo>", "head": "<branch>"}`
    makes a pull request somebody else opened, from any branch; with
    `"fork": true` its head is another repository's (another `id`), and
    with `"gone": true` that repository is gone. `"number": <n>` names one
    that is there instead. `"reviews"`, `"review_comments"` and
    `"comments"`, each a list of `{"user": …, "body": …}`, are added to it:
    other people's text. Answered `{"number": <n>}`. Not in the log.
  * `GET /_mock/log`: everything it has seen, as JSON, so that a proof can
    assert on what did and what did NOT arrive: each request's method, path
    and query, the NAMES of its headers, whether its credential was good and
    if not why, its status, and (once it is over) whether its client hung up
    before the answer was whole; each mint's repository and permissions;
    and each pull request's state, head and how much has been said on it.

What it never does: write a token's value, a JWT or a cookie anywhere but the
answer that issues it and --token-file. The log holds names and verdicts.
--token-file (mode 0600, this process's own) is for a proof that must search
for the tokens where they must not be; every token begins `tok-<marker>-`,
the marker one random word a run, so one search for the marker finds any.

--throttle OWNER/REPO=BYTES_PER_SECOND slows that repository's packs, so that
a clone lasts long enough for something to be done to it on the way.

Usage:
  scripts/mock_github.py --listen 127.0.0.1:19475 --root /var/lib/mock/repos \\
      --app-id 4242 --installation test-org=7 --app-public-key app.pub.pem \\
      [--token-file tokens.json] [--throttle test-org/slow-repo=1048576]
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEGMENT = r"[A-Za-z0-9._-]{1,128}"
MINT = re.compile(r"^/app/installations/([0-9]{1,18})/access_tokens$")
GIT = re.compile(rf"^/({SEGMENT})/({SEGMENT})\.git/(info/refs|git-upload-pack|git-receive-pack)$")
NUMBER = r"[1-9][0-9]{0,9}"
PULLS = re.compile(rf"^/repos/({SEGMENT})/({SEGMENT})/pulls$")
PULL = re.compile(rf"^/repos/({SEGMENT})/({SEGMENT})/pulls/({NUMBER})(?:/(reviews|comments))?$")
ISSUE_COMMENTS = re.compile(rf"^/repos/({SEGMENT})/({SEGMENT})/issues/({NUMBER})/comments$")
# Who speaks when a token does, and who when the proof's own hand does.
APP_USER = {"login": "mock-app[bot]", "type": "Bot"}
# Headers whose values are credentials: only their names are ever kept.
SECRET_HEADERS = {"authorization", "cookie", "proxy-authorization"}
BODY_MAX = 64 << 20
TOKEN_LIFE = 3600
JWT_LIFE_MAX = 600


def b64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class State:
    def __init__(self, args):
        self.lock = threading.Lock()
        self.root = os.path.realpath(args.root)
        self.app_id = str(args.app_id)
        self.public_key = args.app_public_key
        self.installations = {}
        for item in args.installation:
            owner, _, ident = item.partition("=")
            self.installations[int(ident)] = owner
        self.throttle = {}
        for item in args.throttle:
            repo, _, rate = item.partition("=")
            self.throttle[repo.lower()] = int(rate)
        self.token_file = args.token_file
        self.marker = secrets.token_hex(8)
        self.tokens = {}
        self.requests = []
        self.mints = []
        # (owner, repo) -> its pull requests, the first one's number 1.
        self.pulls = {}
        self.repo_ids = {}
        self.said = 0
        if self.token_file:
            self.write_tokens()

    def begin(self, method, path, query, headers):
        """A request's record, in the log from its first byte: one still in
        flight is there to be seen."""
        names = [k.lower() for k in headers.keys()]
        entry = {
            "method": method,
            "path": path,
            "query": query,
            "headers": sorted(set(names)),
            "authorization_headers": names.count("authorization"),
            "kind": "other",
            "done": False,
        }
        with self.lock:
            entry["n"] = len(self.requests) + 1
            self.requests.append(entry)
        return entry

    def note(self, entry, **fields):
        with self.lock:
            entry.update(fields)

    def repo_dir(self, owner, repo):
        if owner in (".", "..") or repo in (".", ".."):
            return None
        path = os.path.join(self.root, owner, repo + ".git")
        return path if os.path.isdir(path) else None

    def issue(self, owner, repo, permissions, jwt):
        token = f"tok-{self.marker}-{secrets.token_hex(16)}"
        expires = int(time.time()) + TOKEN_LIFE
        with self.lock:
            self.tokens[token] = {"owner": owner, "repo": repo, "permissions": dict(permissions), "expires": expires}
            self.mints.append({"owner": owner, "repo": repo, "permissions": dict(permissions), "jwt": jwt, "n": len(self.mints) + 1})
            if self.token_file:
                self.write_tokens()
        return token, expires

    def write_tokens(self):
        """The one place a token's value is written: a file of this process's
        own, 0600, replaced whole."""
        doc = {"marker": self.marker, "tokens": [dict(v, token=k) for k, v in self.tokens.items()]}
        tmp = self.token_file + ".new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
        os.replace(tmp, self.token_file)

    def judge(self, token, owner, repo, permission, level):
        """Whether `token` is one minted here for this repository with this
        permission: `valid`, or the word for why not."""
        with self.lock:
            held = self.tokens.get(token)
        if held is None:
            return "unknown"
        if held["expires"] <= time.time():
            return "expired"
        if (held["owner"], held["repo"]) != (owner, repo):
            return "wrong_repository"
        has = held["permissions"].get(permission)
        if has is None or (level == "write" and has != "write"):
            return "insufficient"
        return "valid"

    # --- pull requests (all under the lock) ---

    def repo_id(self, full_name):
        """A repository's id: a number of its own, the same each time it is asked."""
        return self.repo_ids.setdefault(full_name.lower(), 1001 + len(self.repo_ids))

    def open_pull(self, owner, repo, head, base, title, body, user, fork=False, gone=False, draft=False):
        """A pull request from `head`: a branch of the repository itself, or of a
        fork (a repository with an id of its own), or of one that is gone."""
        full = f"{owner}/{repo}"
        mine = {"id": self.repo_id(full), "full_name": full}
        theirs = {"id": self.repo_id(f"a-fork-of/{repo}"), "full_name": f"a-fork-of/{repo}"}
        pulls = self.pulls.setdefault((owner, repo), [])
        number = len(pulls) + 1
        pull = {
            "number": number,
            "html_url": f"https://github.com/{full}/pull/{number}",
            "state": "open",
            "draft": bool(draft),
            "title": title,
            "body": body,
            "user": dict(user),
            "head": {"ref": head, "sha": self.tip(full, head), "label": f"{'a-fork-of' if fork or gone else owner}:{head}", "repo": None if gone else (theirs if fork else mine)},
            "base": {"ref": base, "sha": self.tip(full, base), "label": f"{owner}:{base}", "repo": mine},
            "reviews": [],
            "review_comments": [],
            "comments": [],
        }
        pulls.append(pull)
        return pull

    def tip(self, full, branch):
        """The commit a branch of the repository is at, as `git rev-parse` has it; a made-up
        one (a hash of the names) where the branch is not there, as for a fork's."""
        try:
            out = subprocess.run(["git", "-C", os.path.join(self.root, full + ".git"), "rev-parse", "--verify", "-q", "refs/heads/" + str(branch)],
                                 capture_output=True, text=True, timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"})
            if out.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", out.stdout.strip()):
                return out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return hashlib.sha1(f"{full}:{branch}".encode()).hexdigest()

    def pull(self, owner, repo, number):
        pulls = self.pulls.get((owner, repo), [])
        return pulls[number - 1] if 1 <= number <= len(pulls) else None

    def say(self, pull, where, user, body, **more):
        """One more review or comment on a pull request."""
        self.said += 1
        item = {"id": 5000 + self.said, "user": dict(user), "body": body, **more}
        pull[where].append(item)
        return item

    def snapshot(self):
        with self.lock:
            requests = [dict(r) for r in self.requests]
            mints = [dict(m) for m in self.mints]
            pulls = [
                {
                    "repo": f"{owner}/{repo}",
                    "number": p["number"],
                    "state": p["state"],
                    "title": p["title"],
                    "head": p["head"]["ref"],
                    "same_repository": p["head"]["repo"] is not None and p["head"]["repo"]["id"] == p["base"]["repo"]["id"],
                    "user": p["user"]["login"],
                    "reviews": len(p["reviews"]),
                    "review_comments": len(p["review_comments"]),
                    "comments": [c["body"] for c in p["comments"]],
                }
                for (owner, repo), ps in self.pulls.items()
                for p in ps
            ]
        counts = {}
        for r in requests:
            key = f"{r['kind']}:{r.get('status', 'open')}"
            counts[key] = counts.get(key, 0) + 1
        return {
            "requests": requests,
            "mints": mints,
            "pulls": pulls,
            "counts": counts,
            "unauthorized": sum(1 for r in requests if r.get("status") == 401),
            "signatures_verified": bool(self.public_key),
        }


STATE = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mock-code-host"
    sys_version = ""

    def log_message(self, *args):
        pass

    # --- answers ---

    def answer(self, entry, status, doc, headers=()):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if entry is not None:
            STATE.note(entry, status=status)
        self.wfile.write(body)
        if entry is not None:
            STATE.note(entry, response_bytes=len(body))

    def unauthorized(self, entry, verdict, scheme):
        STATE.note(entry, credential=verdict)
        self.answer(entry, 401, {"message": "Bad credentials"}, [("WWW-Authenticate", f'{scheme} realm="mock"')])

    # --- the request ---

    def serve(self):
        self.close_connection = True
        path, _, query = self.path.partition("?")
        if path == "/_mock/log" and self.command == "GET":
            return self.answer(None, 200, STATE.snapshot())
        if path == "/_mock/pulls" and self.command == "POST":
            return self.arrange()
        entry = STATE.begin(self.command, path, query, self.headers)
        try:
            self.route(entry, path, query)
        except (BrokenPipeError, ConnectionResetError):
            STATE.note(entry, aborted=True)
        finally:
            STATE.note(entry, done=True)

    def body(self, entry):
        """The request's body, by its Content-Length. `None` once refused."""
        if self.headers.get("Transfer-Encoding"):
            self.answer(entry, 411, {"message": "a Content-Length, not a Transfer-Encoding"})
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= BODY_MAX:
            self.answer(entry, 413, {"message": "no such length"})
            return None
        data = self.rfile.read(length) if length else b""
        STATE.note(entry, request_bytes=len(data))
        if len(data) != length:
            self.answer(entry, 400, {"message": "the body ended early"})
            return None
        return data

    def route(self, entry, path, query):
        m = MINT.match(path)
        if m and self.command == "POST":
            return self.mint(entry, int(m.group(1)))
        m = GIT.match(path)
        if m and self.command in ("GET", "POST"):
            return self.git(entry, m.group(1), m.group(2), m.group(3), query)
        m = PULLS.match(path)
        if m and self.command == "POST":
            return self.pulls(entry, m.group(1), m.group(2))
        m = PULL.match(path)
        if m and (self.command == "GET" or (self.command == "PATCH" and m.group(4) is None)):
            return self.pull(entry, m.group(1), m.group(2), int(m.group(3)), m.group(4), query)
        m = ISSUE_COMMENTS.match(path)
        if m and self.command in ("GET", "POST"):
            return self.issue_comments(entry, m.group(1), m.group(2), int(m.group(3)), query)
        self.body(entry)
        self.answer(entry, 404, {"message": "Not Found"})

    # --- the mint ---

    def jwt(self):
        """The verdict on the request's JWT, and what is kept of it."""
        auth = self.headers.get("Authorization")
        if auth is None:
            return "missing", {}
        scheme, _, value = auth.partition(" ")
        parts = value.split(".")
        if scheme != "Bearer" or len(parts) != 3 or not all(re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in parts):
            return "malformed", {}
        try:
            header = json.loads(b64url(parts[0]))
            claims = json.loads(b64url(parts[1]))
            signature = b64url(parts[2])
        except ValueError:
            return "malformed", {}
        if not isinstance(header, dict) or not isinstance(claims, dict) or header.get("alg") != "RS256":
            return "malformed", {}
        iat, exp, now = claims.get("iat"), claims.get("exp"), time.time()
        kept = {"iss": claims.get("iss"), "claims": sorted(claims), "signature_verified": False}
        if not isinstance(iat, int) or not isinstance(exp, int) or isinstance(iat, bool) or isinstance(exp, bool):
            return "bad_claims", kept
        kept["lifetime"] = exp - iat
        kept["expires_in"] = int(exp - now)
        if str(claims.get("iss")) != STATE.app_id or isinstance(claims.get("iss"), bool):
            return "wrong_issuer", kept
        if exp <= now or exp - iat > JWT_LIFE_MAX or exp <= iat or iat > now + 60:
            return "bad_lifetime", kept
        if STATE.public_key:
            signed = f"{parts[0]}.{parts[1]}".encode()
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "sig"), "wb") as f:
                    f.write(signature)
                with open(os.path.join(d, "data"), "wb") as f:
                    f.write(signed)
                r = subprocess.run(
                    ["openssl", "dgst", "-sha256", "-verify", STATE.public_key, "-signature", os.path.join(d, "sig"), os.path.join(d, "data")],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            if r.returncode != 0 or b"Verified OK" not in r.stdout:
                return "bad_signature", kept
            kept["signature_verified"] = True
        return "valid", kept

    def mint(self, entry, installation):
        STATE.note(entry, kind="mint", installation=installation)
        raw = self.body(entry)
        if raw is None:
            return
        verdict, jwt = self.jwt()
        STATE.note(entry, jwt=jwt)
        if verdict != "valid":
            return self.unauthorized(entry, verdict, "Bearer")
        STATE.note(entry, credential="valid")
        owner = STATE.installations.get(installation)
        if owner is None:
            return self.answer(entry, 404, {"message": "Not Found"})
        try:
            ask = json.loads(raw)
        except ValueError:
            ask = None
        repos = ask.get("repositories") if isinstance(ask, dict) else None
        permissions = ask.get("permissions") if isinstance(ask, dict) else None
        narrow = (
            isinstance(ask, dict)
            and set(ask) == {"repositories", "permissions"}
            and isinstance(repos, list)
            and len(repos) == 1
            and isinstance(repos[0], str)
            and re.fullmatch(SEGMENT, repos[0]) is not None
            and isinstance(permissions, dict)
            and len(permissions) > 0
            and all(isinstance(k, str) and v in ("read", "write") for k, v in permissions.items())
        )
        if not narrow:
            STATE.note(entry, asked="not one repository and its permissions")
            return self.answer(entry, 422, {"message": "one repository and a permissions map, and nothing else"})
        repo = repos[0]
        STATE.note(entry, owner=owner, repo=repo, permissions=dict(permissions))
        if STATE.repo_dir(owner, repo) is None:
            return self.answer(entry, 422, {"message": "There is at least one repository that does not exist or is not accessible to the parent installation."})
        token, expires = STATE.issue(owner, repo, permissions, jwt)
        when = datetime.datetime.fromtimestamp(expires, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.answer(entry, 201, {
            "token": token,
            "expires_at": when,
            "repository_selection": "selected",
            "repositories": [{"name": repo, "full_name": f"{owner}/{repo}"}],
            "permissions": permissions,
        })

    # --- a token on a request ---

    def token(self, scheme):
        """The token an Authorization header carries, in the one form this
        route takes. `(verdict, token)`."""
        auth = self.headers.get("Authorization")
        if auth is None:
            return "missing", None
        got, _, value = auth.partition(" ")
        if got != scheme or not value:
            return "malformed", None
        if scheme == "Bearer":
            return "", value.strip()
        try:
            user, sep, password = base64.b64decode(value, validate=True).decode("utf-8").partition(":")
        except ValueError:
            return "malformed", None
        if user != "x-access-token" or not sep:
            return "malformed", None
        return "", password

    # --- Git ---

    def git(self, entry, owner, repo, tail, query):
        if tail == "info/refs":
            service = query.removeprefix("service=") if query in ("service=git-upload-pack", "service=git-receive-pack") else None
        else:
            service = tail
        STATE.note(entry, kind="git", owner=owner, repo=repo, service=service)
        raw = self.body(entry) if self.command == "POST" else b""
        if raw is None:
            return
        if service is None or (tail == "info/refs") != (self.command == "GET"):
            return self.answer(entry, 403, {"message": "smart HTTP alone: info/refs with its service, or the service"})
        verdict, token = self.token("Basic")
        if not verdict:
            verdict = STATE.judge(token, owner, repo, "contents", "write" if service == "git-receive-pack" else "read")
        if verdict != "valid":
            return self.unauthorized(entry, verdict, "Basic")
        STATE.note(entry, credential="valid")
        if STATE.repo_dir(owner, repo) is None:
            return self.answer(entry, 404, {"message": "Not Found"})
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": STATE.root,
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_PROJECT_ROOT": STATE.root,
            "GIT_HTTP_EXPORT_ALL": "1",
            "GATEWAY_INTERFACE": "CGI/1.1",
            "REQUEST_METHOD": self.command,
            "PATH_INFO": f"/{owner}/{repo}.git/{tail}",
            "QUERY_STRING": query,
            # A user who has signed in is what lets `git http-backend` take a push.
            "REMOTE_USER": "x-access-token",
            "REMOTE_ADDR": "127.0.0.1",
        }
        if self.command == "POST":
            env["CONTENT_TYPE"] = self.headers.get("Content-Type", "")
            env["CONTENT_LENGTH"] = str(len(raw))
        rate = STATE.throttle.get(f"{owner}/{repo}".lower()) if tail == "git-upload-pack" else None
        self.cgi(entry, env, raw, rate)

    def cgi(self, entry, env, raw, rate):
        proc = subprocess.Popen(["git", "http-backend"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr, env=env)

        def feed():
            try:
                proc.stdin.write(raw)
                proc.stdin.close()
            except OSError:
                pass

        threading.Thread(target=feed, daemon=True).start()
        try:
            status, headers = 200, []
            while True:
                line = proc.stdout.readline()
                if line in (b"", b"\n", b"\r\n"):
                    break
                name, _, value = line.decode("latin1").partition(":")
                if name.lower() == "status":
                    status = int(value.split()[0])
                else:
                    headers.append((name.strip(), value.strip()))
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            STATE.note(entry, status=status)
            sent, began = 0, time.monotonic()
            step = 65536 if rate is None else max(1024, min(65536, rate // 20))
            while True:
                chunk = proc.stdout.read1(step)
                if not chunk:
                    break
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
                sent += len(chunk)
                STATE.note(entry, response_bytes=sent)
                if rate is not None:
                    ahead = sent / rate - (time.monotonic() - began)
                    if ahead > 0:
                        time.sleep(ahead)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            # The client went before the answer was whole: so does the work.
            STATE.note(entry, aborted=True)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdout.close()
            STATE.note(entry, backend_exit=proc.wait())

    # --- the API's routes ---

    def api(self, entry, owner, repo, route, permissions=("pull_requests",)):
        """What every route of the API does first: the request's body, read and
        recorded, once its token is one minted here for this repository with one
        of `permissions` (`write` for anything but a GET). `None` once refused."""
        STATE.note(entry, kind="api", owner=owner, repo=repo, route=route)
        raw = self.body(entry)
        if raw is None:
            return None
        verdict, token = self.token("Bearer")
        if not verdict:
            level = "read" if self.command == "GET" else "write"
            verdicts = [STATE.judge(token, owner, repo, p, level) for p in permissions]
            verdict = "valid" if "valid" in verdicts else verdicts[0]
        if verdict != "valid":
            self.unauthorized(entry, verdict, "Bearer")
            return None
        # What a proof asserts on: every header's value but a credential's, and the body.
        values = {k.lower(): v for k, v in self.headers.items() if k.lower() not in SECRET_HEADERS}
        STATE.note(entry, credential="valid", header_values=values, body=raw[:65536].decode("utf-8", "replace"))
        return raw

    def asked(self, entry, raw):
        """The JSON object a request's body is, or `None` once answered that it is not one."""
        try:
            asked = json.loads(raw)
        except ValueError:
            asked = None
        if not isinstance(asked, dict):
            self.answer(entry, 422, {"message": "a JSON object"})
            return None
        return asked

    def paged(self, query, items):
        """`per_page` (30, at most 100) and `page` (from 1) of a list."""
        q = urllib.parse.parse_qs(query)
        try:
            per = min(100, max(1, int(q.get("per_page", ["30"])[-1])))
            page = max(1, int(q.get("page", ["1"])[-1]))
        except ValueError:
            per, page = 30, 1
        return items[(page - 1) * per : page * per]

    @staticmethod
    def shown(pull):
        """A pull request as the API shows it: without what is said on it."""
        return {k: v for k, v in pull.items() if k not in ("reviews", "review_comments", "comments")}

    def pulls(self, entry, owner, repo):
        raw = self.api(entry, owner, repo, "pulls.create")
        if raw is None:
            return
        asked = self.asked(entry, raw)
        if asked is None:
            return
        with STATE.lock:
            pull = STATE.open_pull(owner, repo, asked.get("head"), asked.get("base"), asked.get("title"), asked.get("body"), APP_USER, draft=asked.get("draft") is True)
            number = pull["number"]
            doc = json.loads(json.dumps(self.shown(pull)))
        STATE.note(entry, number=number)
        # Two headers a gateway must not hand back to a guest: a cookie, and a claim to be the gateway.
        self.answer(
            entry,
            201,
            doc,
            [("Set-Cookie", "mock_session=1"), ("Capability-Refusal", "forged")],
        )

    def pull(self, entry, owner, repo, number, tail, query):
        route = {None: "pulls.update" if self.command == "PATCH" else "pulls.get", "reviews": "pulls.reviews", "comments": "pulls.review_comments"}[tail]
        STATE.note(entry, number=number)
        raw = self.api(entry, owner, repo, route)
        if raw is None:
            return
        asked = None
        if self.command == "PATCH":
            asked = self.asked(entry, raw)
            if asked is None:
                return
            if asked.get("state", "open") not in ("open", "closed") or not all(isinstance(asked.get(k, ""), str) for k in ("title", "body", "base")):
                return self.answer(entry, 422, {"message": "Validation Failed"})
        with STATE.lock:
            pull = STATE.pull(owner, repo, number)
            if pull is None:
                doc = None
            elif tail == "reviews":
                doc = self.paged(query, list(pull["reviews"]))
            elif tail == "comments":
                doc = self.paged(query, list(pull["review_comments"]))
            else:
                for key in ("state", "title", "body"):
                    if asked is not None and key in asked:
                        pull[key] = asked[key]
                if asked is not None and "base" in asked:
                    pull["base"] = dict(pull["base"], ref=asked["base"], label=f"{owner}:{asked['base']}")
                doc = json.loads(json.dumps(self.shown(pull)))
        if doc is None:
            return self.answer(entry, 404, {"message": "Not Found"})
        self.answer(entry, 200, doc)

    def issue_comments(self, entry, owner, repo, number, query):
        """A pull request's conversation, which the API keeps under `issues`: a
        token with `issues` reaches it as one with `pull_requests` does."""
        STATE.note(entry, number=number)
        raw = self.api(entry, owner, repo, "issues.comments.list" if self.command == "GET" else "issues.comments.create", ("pull_requests", "issues"))
        if raw is None:
            return
        asked = None
        if self.command == "POST":
            asked = self.asked(entry, raw)
            if asked is None:
                return
            if not isinstance(asked.get("body"), str) or not asked["body"]:
                return self.answer(entry, 422, {"message": "Validation Failed"})
        with STATE.lock:
            pull = STATE.pull(owner, repo, number)
            if pull is None:
                status, doc = 404, {"message": "Not Found"}
            elif asked is None:
                status, doc = 200, self.paged(query, [dict(c) for c in pull["comments"]])
            else:
                status, doc = 201, dict(STATE.say(pull, "comments", APP_USER, asked["body"]))
        self.answer(entry, status, doc)

    # --- the proof's own hand ---

    def arrange(self):
        """`POST /_mock/pulls` (the module's docstring): a pull request somebody
        else opened, or more said on one that is there."""
        try:
            ask = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            owner, _, repo = ask["repo"].partition("/")
            somebody = {"login": ask.get("user", "somebody-else"), "type": "User"}
            with STATE.lock:
                if "number" in ask:
                    pull = STATE.pull(owner, repo, ask["number"])
                else:
                    pull = STATE.open_pull(owner, repo, ask["head"], ask.get("base", "trunk"), ask.get("title", "opened by somebody else"), ask.get("body", ""), somebody, fork=ask.get("fork") is True, gone=ask.get("gone") is True)
                if pull is None:
                    return self.answer(None, 404, {"message": "no such pull request"})
                for where in ("reviews", "review_comments", "comments"):
                    for item in ask.get(where, []):
                        more = {"state": item.get("state", "COMMENTED")} if where == "reviews" else {}
                        STATE.say(pull, where, {"login": item.get("user", "somebody-else"), "type": "User"}, item["body"], **more)
                number = pull["number"]
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.answer(None, 400, {"message": 'a JSON object: {"repo": "<owner>/<repo>", "head": "<branch>"} or {"repo": …, "number": <n>}'})
        self.answer(None, 201, {"number": number})

    do_GET = serve
    do_POST = serve
    do_PUT = serve
    do_PATCH = serve
    do_DELETE = serve
    do_HEAD = serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


def main():
    global STATE
    ap = argparse.ArgumentParser(description="A stand-in code host: a GitHub App's token mint, Git over smart HTTP, and the API's routes for pull requests.")
    ap.add_argument("--listen", default="127.0.0.1:0", help="loopback address and port (default: any free port)")
    ap.add_argument("--root", required=True, help="bare repositories, as <root>/<owner>/<repo>.git")
    ap.add_argument("--app-id", required=True, type=int, help="the App's id: the JWT's iss")
    ap.add_argument("--installation", action="append", default=[], metavar="OWNER=ID", help="an installation; repeat for more")
    ap.add_argument("--app-public-key", help="the App's public key in PEM: the JWT's signature is verified against it")
    ap.add_argument("--token-file", help="where the issued tokens are written (0600), for a proof to search for them")
    ap.add_argument("--throttle", action="append", default=[], metavar="OWNER/REPO=BYTES_PER_SECOND", help="slow this repository's packs")
    args = ap.parse_args()
    host, _, port = args.listen.rpartition(":")
    if host not in ("127.0.0.1", "localhost"):
        ap.error("--listen: loopback alone")
    STATE = State(args)
    server = Server((host, int(port)), Handler)
    checked = "verified" if args.app_public_key else "NOT verified"
    print(f"mock_github listening on http://{host}:{server.server_address[1]} (uid {os.geteuid()}, root {STATE.root}, JWT signatures {checked})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

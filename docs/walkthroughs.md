# Walkthroughs: what the broker and its gateway do, by running them

Seven short scripts, each against a local stack that holds stand-ins for everything real: no service account, no key,
no network. Each one shows one feature and what is refused, and by whom. The scripts are the page's
source: [scripts/walkthroughs/run_all.py](../scripts/walkthroughs/run_all.py) runs six of them, checks the page against all seven, and fails if one stops passing, or
if a script block below differs from its file. It is run by hand against a held stack; the prose between the blocks
is not checked by anything. Walkthrough 6 is opt-in and apart: it makes real requests to the public crate registry,
so `run_all.py` never runs it and it does nothing unless it is started on purpose.

The scripts need the held stack below. The steps of walkthroughs 6 and 7 do not need its grants, though: on an ordinary client with no grants
they work as `hostside` commands (`hostside new`, `hostside profile`, `hostside run`; and `hostside forward BOX PORT`, which does what
`scripts/hostside_forward.py` does in walkthrough 7), within the client's own size limits, which may be smaller than the 2 vCPUs, 4 GB and 24 GB disk walkthrough 6 asks for.

The names the walkthroughs use (`jira.mcp`, `tools.mcp`, the grant sets `read`, `work`, `tools`, `think`, `agent`) are
the held stack's own, not a recommended interface; a deployment names its own. The held stack itself is described in
[cap.md](cap.md) (*A local stack to develop a consumer against*).

## Before you start

You need the built binaries and the guest image (see the README), Docker, and `/dev/kvm`. Start the stack in one
terminal and leave it:

```
mkdir -p "$HOME/walkthroughs-stack"
export HOSTSIDE_HOLD_DIR=$HOME/walkthroughs-stack          # an existing directory of yours, with no dev/ in it
HOSTSIDE_HOLD=1 scripts/kvm_proof.sh
```

Run it from the repository root. It takes the binaries from `target/release` of the checkout (from
`$CARGO_TARGET_DIR/release` if that is set) and the image from `image/out`; `HOSTSIDE_BIN_DIR` and `HOSTSIDE_IMAGE_DIR` name
other places. Each of the three, where set, must be an absolute path (the directories are bind-mounted). `HOSTSIDE_HOLD_DIR` is an absolute path too, of the characters `A-Z a-z 0-9 . _ / + -` only. It prints
`HELD-OPEN STACK: up` when it is ready, and stops when `touch $HOSTSIDE_HOLD_DIR/stop`. The walkthroughs talk to
`$HOSTSIDE_HOLD_DIR/dev/api.sock` (the broker, as client `dev`), `dev/cap.sock` (the gateway, as the same caller) and
`dev/tool.sock` (where a client offers its own tools). Run a walkthrough from the repository root, with the standard
library only:

```
python3 scripts/walkthroughs/01_publish_a_branch.py --dir "$HOSTSIDE_HOLD_DIR"
```

or six of them together: `python3 scripts/walkthroughs/run_all.py --dir "$HOSTSIDE_HOLD_DIR"`. Walkthroughs 1, 2, 3, 5 and 7 need
nothing more. Walkthrough 4 runs a model CLI in the guest, and needs the stack started with one more switch,
`HOSTSIDE_CLAUDE_BIN=$(readlink -f "$(command -v claude)")` (Anthropic's CLI, a native executable; the link is resolved
because the file itself goes on a disk); without it walkthrough 4 prints why and is skipped, and walkthrough 5 uses the
sets `read` and `work` in place of `think` and `agent`. Only one walkthrough should run at a time against a stack, and
each deletes the sandbox it made. They share one small client, [wlib.py](../scripts/walkthroughs/wlib.py), that is harness, not reading material; a walkthrough
reads without it.

Walkthroughs 1, 2 and 4 end by saying what it would take to put a real service behind the same capability. These are
switches of the stack, not of the walkthrough; the walkthroughs refuse to push, open pull requests, call a hosted service or
call a model unless the gateway says the service behind is the stand-in (they exit 2), because a walkthrough is not a
thing to run against a real repository.

## 1. A sandbox publishes a branch

**What it shows.** A sandbox is a Firecracker guest with no network and no credential. It clones a repository,
commits, pushes a branch under `bot/`, and opens a pull request, all through the gateway (`git-remote-cap` and
`curl` on the guest's one socket). The gateway holds the credential and decides, per grant, which repository and
which branches.

**Start the stack:** as above.

<!-- script: 01_publish_a_branch.py -->
```python
#!/usr/bin/env python3
"""Walkthrough 1: a sandbox clones, commits, pushes a `bot/` branch and opens a pull request of its own.

The sandbox is a Firecracker guest with no network and no credential. Everything it does to the code host goes
through the gateway, which holds the GitHub App key and decides what a call may do: here, one repository and
branches under `bot/`.
    python3 scripts/walkthroughs/01_publish_a_branch.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import secrets
import json
from wlib import expect, failed, open_stack, refusal, say

REPO, BRANCH = "test-org/test-repo", "bot/walkthrough-" + secrets.token_hex(3)
stack = open_stack()
with stack.sandbox(task="walkthrough-publish", grant_set="work") as sb:        # git.fetch, git.push, github.pr (and reads)
    stack.only_stand_in(sb)
    say(f"grants: {sb.doc['grants']}")

    code, out, _ = sb.run(f"cd /work/sandbox && git clone -q cap::github/{REPO} && cd test-repo && git symbolic-ref --short HEAD")
    expect(code == 0, "clone cap::github/" + REPO)
    default = out.strip()

    code, out, _ = sb.run(f"""cd /work/sandbox/test-repo && git checkout -q -b {BRANCH} && echo hello > walkthrough.txt && git add walkthrough.txt &&
        git -c user.name=walkthrough -c user.email=walkthrough@example.org commit -q -m 'a commit from walkthrough 1' &&
        git push --porcelain --no-verify -- cap::github/{REPO} {BRANCH}:refs/heads/{BRANCH}""")
    expect(code == 0 and "[new branch]" in out, f"push {BRANCH}", out[-200:])

    status, _, body = sb.call("POST", f"github.pr/repos/{REPO}/pulls",
                              {"title": "A pull request from walkthrough 1", "head": BRANCH, "base": default, "draft": True})
    expect(status == 201, "open a pull request through github.pr", f"{status} {body[:200]}")
    say("  -> " + json.loads(body)["html_url"] + " (the stand-in has no such page)")

    say("\nwhat is refused, and by whom (the gateway, from the grant's scope):")
    code, _, err = sb.run(f"cd /work/sandbox/test-repo && git push --no-verify -- cap::github/{REPO} HEAD:refs/heads/{default}")
    expect(failed(code) and "refused by the capability gateway: scope" in err, f"push to {default} is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
    code, _, err = sb.run("cd /work/sandbox && git clone -q cap::github/test-org/big-repo")
    expect(failed(code) and "refused by the capability gateway: scope" in err, "a clone of a second repository, test-org/big-repo, is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
```

**What you see.** Each `ok` is a step that held. The push prints a new branch, the pull request comes back with a
number and a `html_url` (a stand-in's: GitHub's form, though no such page exists), then two refusals.

**What is refused, and by whom.** A push to the default branch, by the gateway, because the ref is outside the
prefix `bot/`. A clone of any other repository, by the gateway, because it is outside the grant's scope. In both
cases the sandbox gets an HTTP 403 and a one-line reason that says what would work instead. The refused request
never reached the code host (the push's listing of the remote's refs, which the grant allows, did).

**Limits.** The stand-in's pull requests have GitHub's shape in the fields that matter, not all its fields. The gateway
judges where a ref may move, not its history.

**The real service.** `HOSTSIDE_HOLD_GH_*` (an App's id, an installation, a key file, one repository or up to four, and
optionally a branch prefix) puts a real code host behind the same capabilities; this walkthrough will then refuse to run.

## 2. A host caller uses a hosted MCP service, holding no credential

**What it shows.** A process on the host, the caller, calls a hosted service speaking MCP (the streamable-HTTP
transport) through the gateway: initialize, `tools/list`, one `tools/call`. The service's bearer token is a file only the
gateway reads; the caller sends none, and if it sends one of its own the gateway does not pass it on.

**Start the stack:** as above (the stand-in is `scripts/mock_mcp.py`).

<!-- script: 02_hosted_mcp_service.py -->
```python
#!/usr/bin/env python3
"""Walkthrough 2: a host process uses a hosted MCP service through the gateway, holding no credential of the service's.

The process on the host calls its own socket, `cap.sock`, as client `dev`. The capability `jira.mcp` is an
`http_route` to the service; the gateway adds the bearer token, which is a file only it can read. Here the service
is the stack's stand-in (scripts/mock_mcp.py). On a stack whose `jira.mcp` points at a real service (HOSTSIDE_HOLD_MCP_BASE)
this walkthrough refuses to run (exit 2): it expects the stand-in's path and tools. The check for a real service is
scripts/dev_stack_mcp_check.py --real-upstream.
    python3 scripts/walkthroughs/02_hosted_mcp_service.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import json
from wlib import STAND_IN_MCP, expect, open_stack, request, rpc, say, sse_json

stack = open_stack()
stack.only_stand_in(None, "jira.mcp", STAND_IN_MCP)          # asked of the gateway on the host's own socket, before any call
ASK = {"Accept": "application/json, text/event-stream"}      # what a streamable-HTTP MCP server asks of a client


def call(doc=None, session=None, http="POST"):
    headers = dict(ASK, **({"Mcp-Session-Id": session} if session else {}))
    return request(stack.cap_sock, http, "/call/jira.mcp/v2/mcp", doc, headers)       # no Authorization header: none is held


status, headers, body = call(rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "walkthrough", "version": "0"}}))
session = headers.get("mcp-session-id")
expect(status == 200 and session, "initialize: a session id comes back", f"{status}")
say("  server: " + sse_json(body)["result"]["serverInfo"]["name"])

status, _, _ = call(rpc("notifications/initialized"), session)
expect(status == 202, "notifications/initialized is accepted (202)", f"{status}")

status, _, body = call(rpc("tools/list", 2), session)
names = [t["name"] for t in sse_json(body)["result"]["tools"]]
expect(status == 200 and {"echo", "whoami"} <= set(names), "tools/list", f"{status} {names[:5]}")
say(f"  {len(names)} tools, among them {names[:3]}")

status, _, body = call(rpc("tools/call", 3, {"name": "echo", "arguments": {"text": "hello from the host"}}), session)
text = sse_json(body)["result"]["content"][0]["text"]
expect(status == 200 and "hello from the host" in text, "tools/call echo", f"{status} {text}")
say("  the tool said: " + text)

# The same call with a made-up Authorization header of our own: the gateway does not pass it on, and holds its own.
status, _, body = request(stack.cap_sock, "POST", "/call/jira.mcp/v2/mcp", rpc("tools/list", 4), dict(ASK, **{"Mcp-Session-Id": session, "Authorization": "Bearer not-the-token"}))
expect(status == 200, "a caller's own Authorization header changes nothing (it is dropped, the gateway's token is sent)", f"{status}")

say("\nwhat is refused, and by whom (the gateway):")
status, h, _ = call(session=session, http="GET")
expect(status == 405, "GET on the route is refused: the capability lists POST and DELETE", f"{status}")
say(f"  {status} Capability-Refusal: {h.get('capability-refusal')}")
status, h, _ = request(stack.cap_sock, "POST", "/call/github.pr/repos/test-org/test-repo/pulls", {"title": "x"})
expect(status == 403, "a capability this caller was not granted is refused", f"{status}")
say(f"  {status} Capability-Refusal: {h.get('capability-refusal')}")

status, _, _ = call(session=session, http="DELETE")
expect(status in (200, 204), "DELETE ends the session", f"{status}")
```

**What you see.** A session id, the stand-in's tools, and the echo of the call. The gateway added the `Authorization`
header; nothing in the walkthrough holds it.

**What is refused, and by whom.** A `GET` on the route, by the gateway, because the capability lists `POST` and
`DELETE`; a capability this caller was not granted, by the gateway, `not_granted`.

**Limits.** The gateway does not read MCP: it carries bytes, counts calls (not tokens or money), and cuts a call
at its capability ceiling's `max_secs` (600 seconds when left out). Filtering tools is the server's job, or the caller's.

**The real service.** `HOSTSIDE_HOLD_MCP_BASE`, `HOSTSIDE_HOLD_MCP_PATH` and `HOSTSIDE_HOLD_MCP_TOKEN_FILE` point `jira.mcp` at a
hosted service with a token in a file. This walkthrough then refuses to run (exit 2), before it calls the service: it
expects the stand-in's path (`/v2/mcp`) and tools (`echo`, `whoami`).
`scripts/dev_stack_mcp_check.py --real-upstream` is the check made for a real service.

## 3. A client offers its own tools to its sandboxes

**What it shows.** The client listens on `tool.sock`, an MCP server of its own. The capability `tools.mcp` is a
`backend` on that socket. A guest on the grant set `tools` reaches it through the gateway, which stamps who is
calling (`Capability-Client`, `-Caller`, `-Name`, `-Sandbox`, `-Session`), and the guest reaches nothing else.

**Start the stack:** as above.

<!-- script: 03_own_tools_in_a_guest.py -->
```python
#!/usr/bin/env python3
"""Walkthrough 3: a client offers its own tools to its sandboxes, and a guest uses them without reaching anything else.

The client (this process) listens on `tool.sock`. The capability `tools.mcp` is a `backend` on that socket: a guest's
call reaches it through the gateway, which stamps who is calling (Capability-* headers) and is the one peer the
server admits. The guest holds the grant set `tools`, which is that capability and nothing else.
    python3 scripts/walkthroughs/03_own_tools_in_a_guest.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import json
from wlib import GATEWAY_UID, ToolServer, expect, failed, open_stack, request, rpc, say, sse_json

stack = open_stack()


def greet(arguments, who):
    "Greets by name."
    return f"hello, {arguments.get('name', 'you')}"


def whoami(arguments, who):
    "Says what the gateway stamped on this call."
    return json.dumps(who, sort_keys=True)


tools = ToolServer(stack.tool_sock, {"greet": greet, "whoami": whoami}, allow_uids=[GATEWAY_UID])
try:
    with stack.sandbox(task="walkthrough-tools", grant_set="tools") as sb:
        say(f"grants: {sb.doc['grants']}")
        mcp = lambda doc: sb.call("POST", "tools.mcp/mcp", doc, ["Accept: application/json, text/event-stream"])

        status, _, body = mcp(rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "guest", "version": "0"}}))
        expect(status == 200, "the guest initializes the client's server through the gateway", f"{status} {body[:100]}")
        status, _, body = mcp(rpc("tools/list", 2))
        names = [t["name"] for t in sse_json(body)["result"]["tools"]]
        expect(names == ["greet", "whoami"], "the guest lists the client's tools", str(names))
        status, _, body = mcp(rpc("tools/call", 3, {"name": "whoami", "arguments": {}}))
        stamped = json.loads(sse_json(body)["result"]["content"][0]["text"])
        expect(stamped.get("capability-sandbox") == sb.name and stamped.get("capability-client") == "dev", "the server is told who is calling", str(stamped))
        say(f"  stamped by the gateway: {stamped}")

        say("\nwhat is refused, and by whom:")
        status, h, _ = sb.call("POST", "jira.mcp/v2/mcp", rpc("initialize", 1))
        expect(status == 403, "the guest cannot call the hosted service: that capability is not in its grants", f"{status}")
        say(f"  gateway: {status} Capability-Refusal: {h.get('capability-refusal')}")
        code, _, err = sb.run("curl -sS -m 8 https://example.org -o /dev/null")
        expect(failed(code) and "response 403" in err, "the guest's own egress is refused (profile deny-all: its proxy lets nothing out)", f"exit {code}: {err[-200:]}")
        say("  " + (err.strip().splitlines() or [""])[-1])
        status, _, _ = request(stack.tool_sock, "POST", "/mcp", rpc("initialize", 1), {"Accept": "application/json"})
        expect(status == 403, "any other process on the host that connects to tool.sock is turned away by the server itself (SO_PEERCRED)", f"{status}")
finally:
    tools.close()
```

**What you see.** The guest lists the client's two tools, and the server prints what the gateway stamped on a call:
this sandbox's name, never anything the guest wrote.

**What is refused, and by whom.** The hosted service (walkthrough 2's), by the gateway: not in the guest's grants. The
internet, by the guest's profile: `deny-all`, so its proxy lets nothing out. Another process on the host that
connects to `tool.sock`, by the client's own server, which reads the peer's uid from the socket and admits only the
gateway.

**Limits.** The server shown trusts the stamp because only the gateway can reach it; its socket mode is open and the
check is the uid, which is what makes it safe, not the file. A server whose directory others can write is not that.

## 4. A model CLI in a deny-all guest

**What it shows.** Anthropic's CLI runs in a guest with no network. Its model API is the capability `model.messages`:
a route to the API with the key in a file only the gateway reads (the CLI is given a dummy, because it insists on
one). Its MCP tools are walkthrough 3's, over a small relay inside the guest (`hostside-gateway-relay`, a TCP port that forwards to the
guest's socket) because the CLI speaks HTTP to a URL, not to a socket.

**Start the stack:** with `HOSTSIDE_CLAUDE_BIN` (see *Before you start*). Without it the walkthrough prints a line that begins
``SKIP this stack has no grant set `agent` `` and exits 3, which the runner counts as a skip.

<!-- script: 04_model_cli_in_a_guest.py -->
```python
#!/usr/bin/env python3
"""Walkthrough 4: a model CLI in a deny-all guest, with the model API and the client's tools, and no key of its own.

The guest runs Anthropic's CLI (the stack's HOSTSIDE_CLAUDE_BIN) against the gateway: `model.messages` is a route to the
model API, with the API key in a file only the gateway reads (the CLI is given a dummy), and `tools.mcp` is the client's
own tool server (walkthrough 3). Here the model is the stack's stand-in, which scripts one tool call and then repeats the
tool's answer. On a stack started with HOSTSIDE_HOLD_MODEL_* (a real model API) this walkthrough refuses to run (exit 2): it
asserts the stand-in's echo and would spend money.
    python3 scripts/walkthroughs/04_model_cli_in_a_guest.py --dir "$HOSTSIDE_HOLD_DIR"
Needs the stack started with HOSTSIDE_CLAUDE_BIN=<the CLI's file>; without it the walkthrough says so and skips.
"""
import json
from wlib import GATEWAY_UID, STAND_IN_MODEL, ToolServer, expect, open_stack, say, skip

stack = open_stack()
if "agent" not in stack.status()["grant_sets"]:
    skip("this stack has no grant set `agent`: start it with HOSTSIDE_CLAUDE_BIN=<the CLI's file> (docs/walkthroughs.md, walkthrough 4)")

tools = ToolServer(stack.tool_sock, {"whoami": lambda arguments, who: "caller " + who["capability-caller"] + ", sandbox " + who["capability-sandbox"]}, [GATEWAY_UID])
try:
    with stack.sandbox(task="walkthrough-cli", grant_set="agent", mem_mb=1024, disk_mb=2048, vcpus=2, timeout_ms=900000) as sb:
        stack.only_stand_in(sb, "model.messages", STAND_IN_MODEL)
        say(f"grants: {sb.doc['grants']}")
        code, out, err = sb.run("mkdir -p /work/sandbox && cp /opt/bundle/claude /work/sandbox/claude && chmod 0755 /work/sandbox/claude && HOME=/home/sandbox /work/sandbox/claude --version", 180000)
        expect(code == 0, "the CLI is in the guest (a read-only bundle disk), version " + out.strip(), err[-200:])

        base = "http://127.0.0.1:18787"      # $HOSTSIDE_CAP_URL: the guest agent's own port, answering as $HOSTSIDE_CAP_SOCK does, for clients that take a base URL; nothing to start
        mcp_json = json.dumps({"mcpServers": {"bot": {"type": "http", "url": base + "/call/tools.mcp/mcp"}}})
        code, out, err = sb.run('test "$HOSTSIDE_CAP_URL" = ' + base + ' && (exec 3<>/dev/tcp/127.0.0.1/18787)')
        expect(code == 0, "the guest's capability URL is set and answering from boot, with no relay started", out[-200:] + err[-200:])
        code, out, err = sb.run(f"""cd /work/sandbox && echo '{mcp_json}' > mcp.json
            export HOME=/home/sandbox CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 NO_COLOR=1 ENABLE_TOOL_SEARCH=false \\
                   ANTHROPIC_API_KEY=guest-dummy-key ANTHROPIC_BASE_URL={base}/call/model.messages
            timeout -k 5 170 ./claude -p 'Call the whoami tool of the MCP server named bot, then say what it answered.' \\
                   --mcp-config mcp.json --strict-mcp-config --allowedTools mcp__bot__whoami --output-format json < /dev/null""", 200000)
        result = json.loads(out.strip().splitlines()[0]).get("result", "") if code == 0 and out.strip() else ""
        say("  the CLI said: " + result)
        expect(sb.name in result and "caller vm" in result, "the model asked for the client's tool, the gateway carried the call, the CLI told the answer", err[-200:])
        expect(any(m == "tools/call" for _, m, _ in tools.seen), "the client's own server saw the tools/call, from the gateway's uid", str(tools.seen[-3:]))
        code, out, _ = sb.run("env | grep -c -i -E 'sk-ant|sk-mock' || true")
        expect(out.strip() == "0", "a fresh shell in the guest holds no model key", out)
finally:
    tools.close()
```

**What you see.** The stand-in model asks for the `whoami` tool once and then repeats the tool's answer; the CLI
prints it, and the client's server saw the call arrive from the gateway.

**What is refused, and by whom.** Everything outside the grant set `agent`, by the gateway; the internet, by the
profile. The guest never held a key.

**Limits.** The gateway does not read a messages body, so it cannot hold a model to one name or tell a tool use from
text: it counts calls and enforces body sizes. Say which model to use in the CLI's flags, and put the spend limit on the
key. The walkthrough's model is a stand-in that scripts one tool use; it shows the plumbing, not a model.

**The real service.** `HOSTSIDE_HOLD_MODEL_BASE`, `HOSTSIDE_HOLD_MODEL_KEY_FILE` and `HOSTSIDE_HOLD_MODEL_PER_DAY` put a real model API
behind `model.messages`, with an API key in a file; this walkthrough will then refuse to run (exit 2), because it
asserts the stand-in's scripted answer and would spend money. An API key is the one pattern shown here: do not run
an agent that others can instruct on someone's personal or subscription credentials.

## 5. Narrow while working, wider to publish

**What it shows.** A sandbox that is working holds a small grant set: it can read the code host (and, on `think`,
use the client's tools and the model), but cannot push or open a pull request. When there is something to publish, the client (the one that holds the broker's
socket) widens that sandbox's grants with `PUT /v1/sandboxes/<name>/grants`, the sandbox pushes, and the client
narrows it again. What a sandbox may do is whatever its grant set is at that moment, set from outside.

**Start the stack:** with `HOSTSIDE_CLAUDE_BIN`, the narrow set is `think` and the wide one `agent`; without it, `read` and `work`.
The walkthrough prints which.

<!-- script: 05_narrow_then_wide.py -->
```python
#!/usr/bin/env python3
"""Walkthrough 5: narrow while working, wider to publish.

A sandbox holds a small grant set while the client works in it: it can read the code host (and, on `think`, use the
client's tools and the model), but cannot push or open a pull request. To publish, the client (the process that holds the broker's socket) widens the sandbox's
grants with PUT /v1/sandboxes/<name>/grants, the sandbox pushes, and the client narrows it again. The sandbox never
holds a credential, and what it may do is whatever the broker's grant sets say at that moment.
    python3 scripts/walkthroughs/05_narrow_then_wide.py --dir "$HOSTSIDE_HOLD_DIR"
With HOSTSIDE_CLAUDE_BIN the narrow set is `think` (reads, the client's tools and the model) and the wide one `agent`; without it
they are `read` and `work`. The walkthrough says which.
"""
import secrets
from wlib import expect, failed, open_stack, refusal, say

stack = open_stack()
sets = stack.status()["grant_sets"]
narrow, wide = ("think", "agent") if "think" in sets else ("read", "work")
say(f"narrow = {narrow}, wide = {wide}")
REPO, BRANCH = "test-org/test-repo", "bot/walkthrough5-" + secrets.token_hex(3)
PUSH = f"cd /work/sandbox/test-repo && git push --porcelain --no-verify -- cap::github/{REPO} HEAD:refs/heads/{BRANCH}"

with stack.sandbox(task="walkthrough-narrow", grant_set=narrow) as sb:
    stack.only_stand_in(sb)
    expect("git.push" not in sb.doc["grants"], f"on {narrow} the sandbox holds no git.push", str(sb.doc["grants"]))
    code, _, err = sb.run(f"cd /work/sandbox && git clone -q cap::github/{REPO} && cd test-repo && echo work > notes.txt && git add notes.txt && "
                          "git -c user.name=walkthrough -c user.email=walkthrough@example.org commit -q -m 'work done on the narrow set'")
    expect(code == 0, "it can still clone and commit locally", err[-200:])

    code, _, err = sb.run(PUSH)
    expect(failed(code) and "refused by the capability gateway: not_granted" in err, "a push on the narrow set is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
    status, h, _ = sb.call("POST", f"github.pr/repos/{REPO}/pulls", {"title": "x", "head": BRANCH, "base": "trunk"})
    expect(status == 403, "so is opening a pull request", f"{status}")
    say(f"  gateway: {status} Capability-Refusal: {h.get('capability-refusal')}")

    status, doc = sb.grants(wide)                                          # the client widens: PUT grants
    expect(status == 200 and "git.push" in doc["grants"], f"the client widens the sandbox to {wide}", f"{status}")
    code, out, err = sb.run(PUSH)
    expect(code == 0 and "[new branch]" in out, f"the push goes through on {wide}", err[-200:])

    status, doc = sb.grants(narrow)                                        # and narrows it again
    expect(status == 200 and "git.push" not in doc["grants"], f"the client narrows it back to {narrow}", f"{status}")
    code, _, err = sb.run(PUSH.replace(BRANCH, BRANCH + "-again"))
    expect(failed(code) and "refused by the capability gateway: not_granted" in err, "a push is refused again", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
```

**What you see.** A clone and a local commit succeed on the narrow set; the push and the pull request are refused;
after the widening the push goes through; after the narrowing it is refused again.

**What is refused, and by whom.** On the narrow set, both writes, by the gateway: `not_granted`, because the capability
is not in the sandbox's grants. The gateway reads the sandbox's grants at each call, so the change is at once.

**Limits.** The pattern is the client's: it decides when to widen, and a prompt injected into the sandbox cannot widen
itself, because the grants API is on the broker's socket, which a guest cannot reach. Widening is the client's only
if its `widen` is `own-profiles` (`switch` is the key's old name), and only by naming one of its configured grant sets: `{"grants": [...]}` with a
name the sandbox does not hold is refused `403 broker_widen`, as is any widening by a `tighten-only` client. The
guest's git helper refuses an unforced push that is not a fast-forward, as Git does, but that is the courtesy of an
honest client: the gateway judges where a ref may move, not its history, so a forced push, or a client that is not
the helper, still moves a branch under the prefix. A branch that must not be rewound is protected at the code host.

## 6. A Rust build with a dependency window (opt-in: real network)

**This walkthrough makes real requests**, from a guest through the stack's proxy, with no credential of any kind: a few
to the public crate registry (`index.crates.io`, `static.crates.io`), to fetch one tiny crate. It is not part of
`run_all.py`, and without `--real-network` it prints why and exits 3.

**What it shows.** A sandbox the size of a real build (2 vCPUs, 4 GB, a 24 GB disk) starts on `deny-all`. The client
opens the profile `deps-rust`, an allowlist of the registry's two hosts, with `PUT /v1/sandboxes/<name>/profile`; the
guest runs `cargo fetch`; the client cuts the sandbox back to `deny-all`; the build and the program run offline.
The program is built and run after the cut. What the walkthrough does not show, because its one crate has no build
script: `cargo fetch` only downloads, so a dependency's build script would first run in the build, after the cut too.

**Start the stack:** a stack of its own (stop the other first, or use another directory), with a profile and bigger
sandboxes:

```
HOSTSIDE_HOLD_PROFILES=deps-rust HOSTSIDE_HOLD_PROFILE_OPEN_SECS=1800 HOSTSIDE_HOLD_MEM_MB_MAX=4096 HOSTSIDE_HOLD_DISK_MB_MAX=24576 HOSTSIDE_HOLD=1 scripts/kvm_proof.sh
```

then `python3 scripts/walkthroughs/06_rust_build_in_a_window.py --dir "$HOSTSIDE_HOLD_DIR" --real-network`. On a stack without
these switches the walkthrough prints which are missing and exits 3. `HOSTSIDE_HOLD_PROFILE_OPEN_SECS` (301 to 86400; 900
without it) is how long a sandbox may stay on a `deps-*` profile; the walkthrough needs seconds, a real project's fetch
may need the longer window. The two sizes are ceilings for the client `dev`; a create still asks for what it wants.

<!-- script: 06_rust_build_in_a_window.py -->
```python
#!/usr/bin/env python3
"""Walkthrough 6 (opt-in): a Rust build in a guest, with the network open only while the dependencies are fetched.

THIS ONE MAKES REAL REQUESTS, from the guest through the stack's proxy, with no credential of any kind: a few to the
public crate registry (index.crates.io, static.crates.io), to fetch one tiny crate. run_all.py never runs it, and it
does nothing without --real-network.

A sandbox starts on `deny-all`. The client opens the profile `deps-rust` (an allowlist of the registry's two hosts),
the guest runs `cargo fetch`, the client cuts the sandbox back to `deny-all`, and the build runs offline: what is
compiled and run has no network.
    python3 scripts/walkthroughs/06_rust_build_in_a_window.py --dir "$HOSTSIDE_HOLD_DIR" --real-network
Needs the stack started with HOSTSIDE_HOLD_PROFILES=deps-rust HOSTSIDE_HOLD_MEM_MB_MAX=4096 HOSTSIDE_HOLD_DISK_MB_MAX=24576 (see the
page); without them the walkthrough says so and skips.
"""
import json
from wlib import expect, failed, open_stack, request, say, skip

stack = open_stack()
status = stack.status()
caps = status["caps"]
if "deps-rust" not in status["profiles"] or caps["mem_mb_max"] < 4096 or caps["disk_mb_max"] < 24576:
    skip("this stack has no profile `deps-rust`, or only small sandboxes: start it with HOSTSIDE_HOLD_PROFILES=deps-rust HOSTSIDE_HOLD_MEM_MB_MAX=4096 HOSTSIDE_HOLD_DISK_MB_MAX=24576 (docs/walkthroughs.md, walkthrough 6)")
if not stack.real_network:
    skip("this walkthrough makes real requests to the public crate registry: to run it, add --real-network")

REGISTRY = "curl -sS -m 20 -o /dev/null -I https://index.crates.io/config.json"
TINY = "cd /work/sandbox/tiny && "
NO = "response 403"                                           # the proxy's answer to a CONNECT for a host off the list, as curl reports it


def profile(sb, name):                                        # the client moves the sandbox between its profiles
    st, _, out = request(stack.api_sock, "PUT", f"/v1/sandboxes/{sb.name}/profile", {"profile": name})
    return st, json.loads(out or b"{}").get("profile")


# The size of a real build (2 vCPUs, 4 GB, a 24 GB disk), and no grant at all: this sandbox needs no capability.
with stack.sandbox(task="walkthrough-build", vcpus=2, mem_mb=4096, disk_mb=24576, timeout_ms=900000) as sb:
    code, _, err = sb.run("""cd /work/sandbox && cargo new -q tiny && cd tiny && echo 'itoa = "=1.0.1"' >> Cargo.toml &&
        echo 'fn main() { println!("built offline: {}", itoa::Buffer::new().format(6 * 7)); }' > src/main.rs""")
    expect(code == 0, "a new project with one dependency, the crate itoa", err[-200:])
    code, _, err = sb.run(REGISTRY)
    expect(failed(code) and NO in err, "on deny-all the registry is out of reach", f"exit {code}: {err[-200:]}")
    say("  " + (err.strip().splitlines() or [""])[-1])

    st, now = profile(sb, "deps-rust")                                     # the window opens: PUT profile
    expect(st == 200 and now == "deps-rust", "the client opens the window: profile deps-rust", f"{st} {now}")
    code, _, err = sb.run(TINY + "cargo fetch", 150000)
    expect(code == 0, "cargo fetch gets the dependency from the registry, through the proxy", err[-300:])
    code, _, err = sb.run("curl -sS -m 20 -o /dev/null https://example.org")
    expect(failed(code) and NO in err, "on deps-rust any other host is still refused (the proxy holds the list)", f"exit {code}: {err[-200:]}")
    say("  " + (err.strip().splitlines() or [""])[-1])

    st, now = profile(sb, "deny-all")                                      # and closes, before anything fetched is run
    expect(st == 200 and now == "deny-all", "the client cuts the sandbox back to deny-all", f"{st} {now}")
    code, _, err = sb.run(REGISTRY)
    expect(failed(code) and NO in err, "the registry is out of reach again", f"exit {code}: {err[-200:]}")
    code, out, err = sb.run(TINY + "cargo build --offline && ./target/debug/tiny", 300000)
    expect(code == 0 and "built offline: 42" in out, "cargo build --offline, and the program runs", err[-300:])
    say("  " + out.strip().splitlines()[-1])

    say("\nwhat is refused, and by whom (the broker):")
    over = {"task": "walkthrough-too-big", "profile": "deny-all", "mem_mb": caps["mem_mb_max"] + 1}
    st, h, out = request(stack.api_sock, "POST", "/v1/sandboxes", over)
    if st == 201:
        request(stack.api_sock, "DELETE", "/v1/sandboxes/" + json.loads(out)["name"])
    expect(st == 403 and b"broker_quota" in out, f"a create that asks for more memory than the client's ceiling ({caps['mem_mb_max']} MB)", f"{st}")
    say(f"  {st} {out.decode()[:200]}")
```

**What you see.** The registry is out of reach, then `cargo fetch` succeeds, then the registry is out of reach again
and `cargo build --offline` still builds; the program prints `built offline: 42`.

**What is refused, and by whom.** The registry on `deny-all`, and any other host on `deps-rust`, by the guest's
proxy: the guest has no network device, and the proxy holds the profile's list (curl reports a failed `CONNECT`,
403). A create that asks for more memory than the client's ceiling, by the broker: `403 broker_quota`, never
clamped. A window that is left open, by the broker's sweep: it cuts the sandbox back to `deny-all` at its next pass
(every 120 s) once the window's time is up, counted from when the sandbox left `deny-all`, whatever is running, with
a `warning` notice five minutes before and a `done` (`cut_network`) after ([SPEC.md](../SPEC.md), *Notices*); the
walkthrough closes its own window and does not wait for that.

**Limits.** An allowlist is not a closed network: while the window is open, anything in the sandbox that can reach
an allowed host could carry the workspace out to it, so open it for the fetch and for nothing else. A client cannot
renew a window, only cut it and open it again. Two guests may run at once, so the stack writes the runner a memory
budget for two of the ceiling, and a disk is a sparse file that grows as the guest writes: the real limit is the
disk under the stack. The registry's hosts are a closed set of the held stack's (`HOSTSIDE_HOLD_PROFILES` takes names, not hosts); a
deployment lists its own in the broker's config.

## 7. A host program reaches a service inside the sandbox

**What it shows.** A service that runs inside the guest, started by a command with `detach: true` and listening on
the guest's own loopback: `python3 -m http.server` on `127.0.0.1:8080`, serving a file under `/work`. Nothing outside
the guest can reach that port, and the guest's network is `deny-all`. A program on the host reaches it through the
broker: `POST /v1/sandboxes/<name>/stream?port=8080` with `Connection: upgrade` and `Upgrade: hostside-stream` (the walkthrough still sends `sb-stream`, its old name, so it works
with a broker of the last release too) on the
client's socket answers `101`, and from there the connection is raw bytes in both ways, one connection to the service.
The walkthrough writes a plain HTTP/1.0 request to it, ends its half, and reads the answer with a bound on the bytes.
Then a second service, on another port, that reads until EOF and answers with the count of bytes it read: the walkthrough
sends N bytes, ends its half, and expects N back, which shows that the client's half-close reached the service (the
broker sends the guest a finish). Then [scripts/hostside_forward.py](../scripts/hostside_forward.py) listens on a socket of its
own and opens a stream per connection, so an ordinary client (curl, a browser, a database client) uses the service
without knowing the broker is there: two requests over its Unix socket, and the half-close check once more over its
TCP one (port 0: the system's pick, which its log says). It waits for the services to listen with a check command in
the guest (bash's `/dev/tcp`), not with a stream: a stream to a port nothing listens on is the 502 shown below.

**Start the stack:** as above.

<!-- script: 07_reach_a_service_in_a_guest.py -->
```python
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
```

**What you see.** `101`, then the service's `HTTP/1.0 200 OK` and the file; `65536` back for 65536 bytes and the
client's half-close; three refusals; then, through the forwarders, two requests, each a stream of its own, and the
count once more over TCP; their logs show every stream opened and closed, and they leave cleanly on SIGTERM, the
Unix one's socket gone with it (the forwarders are stopped before the sandbox).

**What is refused, and by whom.** The broker, before the guest is asked: port 1080, `403 broker_refused`, the bridge
on the guest's loopback through which every guest tool reaches its proxy (port 2500, the agent's own vsock port, and
the reserved directories `/run/hostside` and `/work/.sb`, with anything under them: `/run/hostside` is the agent's, holding
`/run/hostside/cap.sock`, the guest's end of every capability call; `/work/.sb` is the agent's too, root's `0700`, where
uploads are staged, the overlay's upper lives and commands keep their logs); and a Unix socket outside `/run/` and
`/work/`, `403 broker_refused`. The guest's agent: a port nothing listens on, which comes back `502 broker_upstream`
(`could not connect to the guest target`: the agent's `io_error`, a failure of the guest, not a refusal). And the
forwarder itself: a listener on anything but loopback, or on a port no TCP has.

**Limits.** A stream is opened by the host, and only by a caller of the client's own socket: the guest cannot open
one toward the host (its ways out are its proxy, by name, under its profile, and, where it has grants,
`/run/hostside/cap.sock`, the capability socket of *Capabilities*). A stream's target is in the guest, reached through the
guest's agent alone: it is never a socket of the runner's or the capability gateway's (the broker does dial the
runner's own API socket, `/run/hostside-runner/api.sock`, for every create and call, a stream included; that is the road,
not the target). Each stream is one connection to the service and holds one of the client's `long_calls_max` slots
while it is open, so a client closes what it opens. A stream is not byte-capped (`stream_byte_cap` is for command
output and file reads), so a client of a service it does not trust bounds what it reads itself, as the walkthrough does.
Bytes from the client touch `last_used`, at most once every 30 s; bytes from the guest do not, and an open stream is
not a call in progress for the idle rule, so a stream to a service that is not itself a running command (a boot
daemon's) does not keep its sandbox alive by its talk alone (the walkthrough's services are detached commands, which are
running commands, and do). When the client ends its half, the broker sends the guest a finish and waits up to 30 s
for the guest's half to finish, then resets and closes both. The service has the sandbox's network profile and
grants, and nothing more: a hostile one reaches what `deny-all` allows, which is nothing, and whatever the client
uploaded, and may call the sandbox's grants (this sandbox has none).

## To come

- The real code host with a list of repositories (`HOSTSIDE_HOLD_GH_REPO` takes one, or up to four, separated by commas):
  no walkthrough yet. It cannot run on the stand-in, and every repository of the list is pushable under the prefix by any
  sandbox that holds `git.push`.
- A shared branch for several sessions: no walkthrough yet. The guest's git helper refuses an unforced non-fast-forward
  push ([cap.md](cap.md), *Git*), so a stale session is told `fetch first` or `non-fast-forward`; a walkthrough can show
  that, and must say that a forced push is not stopped by the gateway.

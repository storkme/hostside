# Recipes: what the broker and its gateway do, by running them

Five short scripts, each against a local stack that holds stand-ins for everything real: no service account, no key,
no network. Each one shows one feature and what is refused, and by whom. The scripts are the page's
source: [scripts/recipes/run_all.py](../scripts/recipes/run_all.py) runs the five and fails if one stops passing, or
if a script block below differs from its file. It is run by hand against a held stack; the prose between the blocks
is not checked by anything. A sixth recipe is opt-in and apart: it makes real requests to the public crate registry,
so `run_all.py` never runs it and it does nothing unless it is started on purpose.

The names the recipes use (`jira.mcp`, `tools.mcp`, the grant sets `read`, `work`, `tools`, `think`, `agent`) are
the held stack's own, not a recommended interface; a deployment names its own. The held stack itself is described in
[cap.md](cap.md) (*A local stack to develop a consumer against*).

## Before you start

You need the built binaries and the guest image (see the README), Docker, and `/dev/kvm`. Start the stack in one
terminal and leave it:

```
mkdir -p "$HOME/recipes-stack"
export SB_HOLD_DIR=$HOME/recipes-stack          # an existing directory of yours, with no dev/ in it
SB_HOLD=1 scripts/kvm_proof.sh
```

Run it from the repository root. It takes the binaries from `target/release` of the checkout (from
`$CARGO_TARGET_DIR/release` if that is set) and the image from `image/out`; `SB_BIN_DIR` and `SB_IMAGE_DIR` name
other places. Each of the three, where set, must be an absolute path (the directories are bind-mounted). `SB_HOLD_DIR` is an absolute path too, of the characters `A-Z a-z 0-9 . _ / + -` only. It prints
`HELD-OPEN STACK: up` when it is ready, and stops when `touch $SB_HOLD_DIR/stop`. The recipes talk to
`$SB_HOLD_DIR/dev/api.sock` (the broker, as agent `dev`), `dev/cap.sock` (the gateway, as the same caller) and
`dev/tool.sock` (where an agent offers its own tools). Run a recipe from the repository root, with the standard
library only:

```
python3 scripts/recipes/01_publish_a_branch.py --dir "$SB_HOLD_DIR"
```

or the first five together: `python3 scripts/recipes/run_all.py --dir "$SB_HOLD_DIR"`. Recipes 1, 2, 3 and 5 need
nothing more. Recipe 4 runs a model CLI in the guest, and needs the stack started with one more switch,
`SB_CLAUDE_BIN=$(readlink -f "$(command -v claude)")` (Anthropic's CLI, a native executable; the link is resolved
because the file itself goes on a disk); without it recipe 4 prints why and is skipped, and recipe 5 uses the
sets `read` and `work` in place of `think` and `agent`. Only one recipe should run at a time against a stack, and
each deletes the sandbox it made. They share one small client, [rlib.py](../scripts/recipes/rlib.py), that is harness, not reading material; a recipe
reads without it.

Recipes 1, 2 and 4 end by saying what it would take to put a real service behind the same capability. These are
switches of the stack, not of the recipe; the recipes refuse to push, open pull requests, call a hosted service or
call a model unless the gateway says the service behind is the stand-in (they exit 2), because a recipe is not a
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
"""Recipe 1: a sandbox clones, commits, pushes a `bot/` branch and opens a pull request of its own.

The sandbox is a Firecracker guest with no network and no credential. Everything it does to the code host goes
through the gateway, which holds the GitHub App key and decides what a call may do: here, one repository and
branches under `bot/`.
    python3 scripts/recipes/01_publish_a_branch.py --dir "$SB_HOLD_DIR"
"""
import secrets
import json
from rlib import expect, failed, open_stack, refusal, say

REPO, BRANCH = "test-org/test-repo", "bot/recipe-" + secrets.token_hex(3)
stack = open_stack()
with stack.sandbox(task="recipe-publish", grant_set="work") as sb:        # git.fetch, git.push, github.pr (and reads)
    stack.only_stand_in(sb)
    say(f"grants: {sb.doc['grants']}")

    code, out, _ = sb.run(f"cd /work/sandbox && git clone -q cap::github/{REPO} && cd test-repo && git symbolic-ref --short HEAD")
    expect(code == 0, "clone cap::github/" + REPO)
    default = out.strip()

    code, out, _ = sb.run(f"""cd /work/sandbox/test-repo && git checkout -q -b {BRANCH} && echo hello > recipe.txt && git add recipe.txt &&
        git -c user.name=recipe -c user.email=recipe@example.org commit -q -m 'a commit from recipe 1' &&
        git push --porcelain --no-verify -- cap::github/{REPO} {BRANCH}:refs/heads/{BRANCH}""")
    expect(code == 0 and "[new branch]" in out, f"push {BRANCH}", out[-200:])

    status, _, body = sb.call("POST", f"github.pr/repos/{REPO}/pulls",
                              {"title": "A pull request from recipe 1", "head": BRANCH, "base": default, "draft": True})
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

**The real service.** `SB_HOLD_GH_*` (an App's id, an installation, a key file, one repository or up to four, and
optionally a branch prefix) puts a real code host behind the same capabilities; this recipe will then refuse to run.

## 2. A host agent uses a hosted MCP service, holding no credential

**What it shows.** A process on the host, the agent, calls a hosted service speaking MCP (the streamable-HTTP
transport) through the gateway: initialize, `tools/list`, one `tools/call`. The service's bearer token is a file only the
gateway reads; the agent sends none, and if it sends one of its own the gateway does not pass it on.

**Start the stack:** as above (the stand-in is `scripts/mock_mcp.py`).

<!-- script: 02_hosted_mcp_service.py -->
```python
#!/usr/bin/env python3
"""Recipe 2: a host process uses a hosted MCP service through the gateway, holding no credential of the service's.

The process on the host calls its own socket, `cap.sock`, as agent `dev`. The capability `jira.mcp` is an
`http_route` to the service; the gateway adds the bearer token, which is a file only it can read. Here the service
is the stack's stand-in (scripts/mock_mcp.py). On a stack whose `jira.mcp` points at a real service (SB_HOLD_MCP_BASE)
this recipe refuses to run (exit 2): it expects the stand-in's path and tools. The check for a real service is
scripts/dev_stack_mcp_check.py --real-upstream.
    python3 scripts/recipes/02_hosted_mcp_service.py --dir "$SB_HOLD_DIR"
"""
import json
from rlib import STAND_IN_MCP, expect, open_stack, request, rpc, say, sse_json

stack = open_stack()
stack.only_stand_in(None, "jira.mcp", STAND_IN_MCP)          # asked of the gateway on the host's own socket, before any call
ASK = {"Accept": "application/json, text/event-stream"}      # what a streamable-HTTP MCP server asks of a client


def call(doc=None, session=None, http="POST"):
    headers = dict(ASK, **({"Mcp-Session-Id": session} if session else {}))
    return request(stack.cap_sock, http, "/call/jira.mcp/v2/mcp", doc, headers)       # no Authorization header: none is held


status, headers, body = call(rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "recipe", "version": "0"}}))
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
header; nothing in the recipe holds it.

**What is refused, and by whom.** A `GET` on the route, by the gateway, because the capability lists `POST` and
`DELETE`; a capability this caller was not granted, by the gateway, `not_granted`.

**Limits.** The gateway does not read MCP: it carries bytes, counts calls (not tokens or money), and cuts a call
at 300 seconds. Filtering tools is the server's job, or the agent's.

**The real service.** `SB_HOLD_MCP_BASE`, `SB_HOLD_MCP_PATH` and `SB_HOLD_MCP_TOKEN_FILE` point `jira.mcp` at a
hosted service with a token in a file. This recipe then refuses to run (exit 2), before it calls the service: it
expects the stand-in's path (`/v2/mcp`) and tools (`echo`, `whoami`).
`scripts/dev_stack_mcp_check.py --real-upstream` is the check made for a real service.

## 3. An agent offers its own tools to its sandboxes

**What it shows.** The agent listens on `tool.sock`, an MCP server of its own. The capability `tools.mcp` is a
`backend` on that socket. A guest on the grant set `tools` reaches it through the gateway, which stamps who is
calling (`Capability-Agent`, `-Caller`, `-Name`, `-Sandbox`, `-Session`), and the guest reaches nothing else.

**Start the stack:** as above.

<!-- script: 03_own_tools_in_a_guest.py -->
```python
#!/usr/bin/env python3
"""Recipe 3: an agent offers its own tools to its sandboxes, and a guest uses them without reaching anything else.

The agent (this process) listens on `tool.sock`. The capability `tools.mcp` is a `backend` on that socket: a guest's
call reaches it through the gateway, which stamps who is calling (Capability-* headers) and is the one peer the
server admits. The guest holds the grant set `tools`, which is that capability and nothing else.
    python3 scripts/recipes/03_own_tools_in_a_guest.py --dir "$SB_HOLD_DIR"
"""
import json
from rlib import GATEWAY_UID, ToolServer, expect, failed, open_stack, request, rpc, say, sse_json

stack = open_stack()


def greet(arguments, who):
    "Greets by name."
    return f"hello, {arguments.get('name', 'you')}"


def whoami(arguments, who):
    "Says what the gateway stamped on this call."
    return json.dumps(who, sort_keys=True)


tools = ToolServer(stack.tool_sock, {"greet": greet, "whoami": whoami}, allow_uids=[GATEWAY_UID])
try:
    with stack.sandbox(task="recipe-tools", grant_set="tools") as sb:
        say(f"grants: {sb.doc['grants']}")
        mcp = lambda doc: sb.call("POST", "tools.mcp/mcp", doc, ["Accept: application/json, text/event-stream"])

        status, _, body = mcp(rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "guest", "version": "0"}}))
        expect(status == 200, "the guest initializes the agent's server through the gateway", f"{status} {body[:100]}")
        status, _, body = mcp(rpc("tools/list", 2))
        names = [t["name"] for t in sse_json(body)["result"]["tools"]]
        expect(names == ["greet", "whoami"], "the guest lists the agent's tools", str(names))
        status, _, body = mcp(rpc("tools/call", 3, {"name": "whoami", "arguments": {}}))
        stamped = json.loads(sse_json(body)["result"]["content"][0]["text"])
        expect(stamped.get("capability-sandbox") == sb.name and stamped.get("capability-agent") == "dev", "the server is told who is calling", str(stamped))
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

**What you see.** The guest lists the agent's two tools, and the server prints what the gateway stamped on a call:
this sandbox's name, never anything the guest wrote.

**What is refused, and by whom.** The hosted service (recipe 2's), by the gateway: not in the guest's grants. The
internet, by the guest's profile: `deny-all`, so its proxy lets nothing out. Another process on the host that
connects to `tool.sock`, by the agent's own server, which reads the peer's uid from the socket and admits only the
gateway.

**Limits.** The server shown trusts the stamp because only the gateway can reach it; its socket mode is open and the
check is the uid, which is what makes it safe, not the file. A server whose directory others can write is not that.

## 4. A model CLI in a deny-all guest

**What it shows.** Anthropic's CLI runs in a guest with no network. Its model API is the capability `model.messages`:
a route to the API with the key in a file only the gateway reads (the CLI is given a dummy, because it insists on
one). Its MCP tools are recipe 3's, over a small relay inside the guest (`sb-cap-relay`, a TCP port that forwards to the
guest's socket) because the CLI speaks HTTP to a URL, not to a socket.

**Start the stack:** with `SB_CLAUDE_BIN` (see *Before you start*). Without it the recipe prints a line that begins
``SKIP this stack has no grant set `agent` `` and exits 3, which the runner counts as a skip.

<!-- script: 04_model_cli_in_a_guest.py -->
```python
#!/usr/bin/env python3
"""Recipe 4: a model CLI in a deny-all guest, with the model API and the agent's tools, and no key of its own.

The guest runs Anthropic's CLI (the stack's SB_CLAUDE_BIN) against the gateway: `model.messages` is a route to the
model API, with the API key in a file only the gateway reads (the CLI is given a dummy), and `tools.mcp` is the agent's
own tool server (recipe 3). Here the model is the stack's stand-in, which scripts one tool call and then repeats the
tool's answer. On a stack started with SB_HOLD_MODEL_* (a real model API) this recipe refuses to run (exit 2): it
asserts the stand-in's echo and would spend money.
    python3 scripts/recipes/04_model_cli_in_a_guest.py --dir "$SB_HOLD_DIR"
Needs the stack started with SB_CLAUDE_BIN=<the CLI's file>; without it the recipe says so and skips.
"""
import json
from rlib import GATEWAY_UID, STAND_IN_MODEL, ToolServer, expect, open_stack, say, skip

stack = open_stack()
if "agent" not in stack.status()["grant_sets"]:
    skip("this stack has no grant set `agent`: start it with SB_CLAUDE_BIN=<the CLI's file> (docs/recipes.md, recipe 4)")

tools = ToolServer(stack.tool_sock, {"whoami": lambda arguments, who: "caller " + who["capability-caller"] + ", sandbox " + who["capability-sandbox"]}, [GATEWAY_UID])
try:
    with stack.sandbox(task="recipe-cli", grant_set="agent", mem_mb=1024, disk_mb=2048, vcpus=2, timeout_ms=900000) as sb:
        stack.only_stand_in(sb, "model.messages", STAND_IN_MODEL)
        say(f"grants: {sb.doc['grants']}")
        code, out, err = sb.run("mkdir -p /work/sandbox && cp /opt/bundle/claude /work/sandbox/claude && chmod 0755 /work/sandbox/claude && HOME=/home/sandbox /work/sandbox/claude --version", 180000)
        expect(code == 0, "the CLI is in the guest (a read-only bundle disk), version " + out.strip(), err[-200:])

        base = "http://127.0.0.1:18787"      # sb-cap-relay: a TCP port in the guest that forwards to $SB_CAP_SOCK, for clients that cannot speak to a socket
        mcp_json = json.dumps({"mcpServers": {"bot": {"type": "http", "url": base + "/call/tools.mcp/mcp"}}})
        code, out, err = sb.run(f"cd /work/sandbox; setsid sb-cap-relay --port 18787 > relay.log 2>&1 < /dev/null &\n"
                                "for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/18787) 2>/dev/null && exit 0; sleep 0.1; done; cat relay.log; exit 1")
        expect(code == 0, "sb-cap-relay is listening in the guest", out[-200:] + err[-200:])
        code, out, err = sb.run(f"""cd /work/sandbox && echo '{mcp_json}' > mcp.json
            export HOME=/home/sandbox CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 NO_COLOR=1 ENABLE_TOOL_SEARCH=false \\
                   ANTHROPIC_API_KEY=guest-dummy-key ANTHROPIC_BASE_URL={base}/call/model.messages
            timeout -k 5 170 ./claude -p 'Call the whoami tool of the MCP server named bot, then say what it answered.' \\
                   --mcp-config mcp.json --strict-mcp-config --allowedTools mcp__bot__whoami --output-format json < /dev/null""", 200000)
        result = json.loads(out.strip().splitlines()[0]).get("result", "") if code == 0 and out.strip() else ""
        say("  the CLI said: " + result)
        expect(sb.name in result and "caller vm" in result, "the model asked for the agent's tool, the gateway carried the call, the CLI told the answer", err[-200:])
        expect(any(m == "tools/call" for _, m, _ in tools.seen), "the agent's own server saw the tools/call, from the gateway's uid", str(tools.seen[-3:]))
        code, out, _ = sb.run("env | grep -c -i -E 'sk-ant|sk-mock' || true")
        expect(out.strip() == "0", "a fresh shell in the guest holds no model key", out)
finally:
    tools.close()
```

**What you see.** The stand-in model asks for the `whoami` tool once and then repeats the tool's answer; the CLI
prints it, and the agent's server saw the call arrive from the gateway.

**What is refused, and by whom.** Everything outside the grant set `agent`, by the gateway; the internet, by the
profile. The guest never held a key.

**Limits.** The gateway does not read a messages body, so it cannot hold a model to one name or tell a tool use from
text: it counts calls and enforces body sizes. Say which model to use in the CLI's flags, and put the spend limit on the
key. The recipe's model is a stand-in that scripts one tool use; it shows the plumbing, not a model.

**The real service.** `SB_HOLD_MODEL_BASE`, `SB_HOLD_MODEL_KEY_FILE` and `SB_HOLD_MODEL_PER_DAY` put a real model API
behind `model.messages`, with an API key in a file; this recipe will then refuse to run (exit 2), because it
asserts the stand-in's scripted answer and would spend money. An API key is the one pattern shown here: do not run
an agent that others can instruct on someone's personal or subscription credentials.

## 5. Narrow while working, wider to publish

**What it shows.** A sandbox that is working holds a small grant set: it can read the code host (and, on `think`,
use the agent's tools and the model), but cannot push or open a pull request. When there is something to publish, the agent (the one that holds the broker's
socket) widens that sandbox's grants with `PUT /v1/sandboxes/<name>/grants`, the sandbox pushes, and the agent
narrows it again. What a sandbox may do is whatever its grant set is at that moment, set from outside.

**Start the stack:** with `SB_CLAUDE_BIN`, the narrow set is `think` and the wide one `agent`; without it, `read` and `work`.
The recipe prints which.

<!-- script: 05_narrow_then_wide.py -->
```python
#!/usr/bin/env python3
"""Recipe 5: narrow while working, wider to publish.

A sandbox holds a small grant set while the agent works in it: it can read the code host (and, on `think`, use the
agent's tools and the model), but cannot push or open a pull request. To publish, the agent (the process that holds the broker's socket) widens the sandbox's
grants with PUT /v1/sandboxes/<name>/grants, the sandbox pushes, and the agent narrows it again. The sandbox never
holds a credential, and what it may do is whatever the broker's grant sets say at that moment.
    python3 scripts/recipes/05_narrow_then_wide.py --dir "$SB_HOLD_DIR"
With SB_CLAUDE_BIN the narrow set is `think` (reads, the agent's tools and the model) and the wide one `agent`; without it
they are `read` and `work`. The recipe says which.
"""
import secrets
from rlib import expect, failed, open_stack, refusal, say

stack = open_stack()
sets = stack.status()["grant_sets"]
narrow, wide = ("think", "agent") if "think" in sets else ("read", "work")
say(f"narrow = {narrow}, wide = {wide}")
REPO, BRANCH = "test-org/test-repo", "bot/recipe5-" + secrets.token_hex(3)
PUSH = f"cd /work/sandbox/test-repo && git push --porcelain --no-verify -- cap::github/{REPO} HEAD:refs/heads/{BRANCH}"

with stack.sandbox(task="recipe-narrow", grant_set=narrow) as sb:
    stack.only_stand_in(sb)
    expect("git.push" not in sb.doc["grants"], f"on {narrow} the sandbox holds no git.push", str(sb.doc["grants"]))
    code, _, err = sb.run(f"cd /work/sandbox && git clone -q cap::github/{REPO} && cd test-repo && echo work > notes.txt && git add notes.txt && "
                          "git -c user.name=recipe -c user.email=recipe@example.org commit -q -m 'work done on the narrow set'")
    expect(code == 0, "it can still clone and commit locally", err[-200:])

    code, _, err = sb.run(PUSH)
    expect(failed(code) and "refused by the capability gateway: not_granted" in err, "a push on the narrow set is refused", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
    status, h, _ = sb.call("POST", f"github.pr/repos/{REPO}/pulls", {"title": "x", "head": BRANCH, "base": "trunk"})
    expect(status == 403, "so is opening a pull request", f"{status}")
    say(f"  gateway: {status} Capability-Refusal: {h.get('capability-refusal')}")

    status, doc = sb.grants(wide)                                          # the agent widens: PUT grants
    expect(status == 200 and "git.push" in doc["grants"], f"the agent widens the sandbox to {wide}", f"{status}")
    code, out, err = sb.run(PUSH)
    expect(code == 0 and "[new branch]" in out, f"the push goes through on {wide}", err[-200:])

    status, doc = sb.grants(narrow)                                        # and narrows it again
    expect(status == 200 and "git.push" not in doc["grants"], f"the agent narrows it back to {narrow}", f"{status}")
    code, _, err = sb.run(PUSH.replace(BRANCH, BRANCH + "-again"))
    expect(failed(code) and "refused by the capability gateway: not_granted" in err, "a push is refused again", f"exit {code}: {err[-200:]}")
    say("  " + refusal(err))
```

**What you see.** A clone and a local commit succeed on the narrow set; the push and the pull request are refused;
after the widening the push goes through; after the narrowing it is refused again.

**What is refused, and by whom.** On the narrow set, both writes, by the gateway: `not_granted`, because the capability
is not in the sandbox's grants. The gateway reads the sandbox's grants at each call, so the change is at once.

**Limits.** The pattern is the agent's: it decides when to widen, and a prompt injected into the sandbox cannot widen
itself, because the grants API is on the broker's socket, which a guest cannot reach. Widening is the agent's only
if its `switch` is `own-profiles`, and only by naming one of its configured grant sets: `{"grants": [...]}` with a
name the sandbox does not hold is refused `403 broker_widen`, as is any widening by a `tighten-only` agent. The
guest's git helper refuses an unforced push that is not a fast-forward, as Git does, but that is the courtesy of an
honest client: the gateway judges where a ref may move, not its history, so a forced push, or a client that is not
the helper, still moves a branch under the prefix. A branch that must not be rewound is protected at the code host.

## 6. A Rust build with a dependency window (opt-in: real network)

**This recipe makes real requests**, from a guest through the stack's proxy, with no credential of any kind: a few
to the public crate registry (`index.crates.io`, `static.crates.io`), to fetch one tiny crate. It is not part of
`run_all.py`, and without `--real-network` it prints why and exits 3.

**What it shows.** A sandbox the size of a real build (2 vCPUs, 4 GB, a 24 GB disk) starts on `deny-all`. The agent
opens the profile `deps-rust`, an allowlist of the registry's two hosts, with `PUT /v1/sandboxes/<name>/profile`; the
guest runs `cargo fetch`; the agent cuts the sandbox back to `deny-all`; the build and the program run offline.
The program is built and run after the cut. What the recipe does not show, because its one crate has no build
script: `cargo fetch` only downloads, so a dependency's build script would first run in the build, after the cut too.

**Start the stack:** a stack of its own (stop the other first, or use another directory), with a profile and bigger
sandboxes:

```
SB_HOLD_PROFILES=deps-rust SB_HOLD_PROFILE_OPEN_SECS=1800 SB_HOLD_MEM_MB_MAX=4096 SB_HOLD_DISK_MB_MAX=24576 SB_HOLD=1 scripts/kvm_proof.sh
```

then `python3 scripts/recipes/06_rust_build_in_a_window.py --dir "$SB_HOLD_DIR" --real-network`. On a stack without
these switches the recipe prints which are missing and exits 3. `SB_HOLD_PROFILE_OPEN_SECS` (301 to 86400; 900
without it) is how long a sandbox may stay on a `deps-*` profile; the recipe needs seconds, a real project's fetch
may need the longer window. The two sizes are ceilings for the agent `dev`; a create still asks for what it wants.

<!-- script: 06_rust_build_in_a_window.py -->
```python
#!/usr/bin/env python3
"""Recipe 6 (opt-in): a Rust build in a guest, with the network open only while the dependencies are fetched.

THIS ONE MAKES REAL REQUESTS, from the guest through the stack's proxy, with no credential of any kind: a few to the
public crate registry (index.crates.io, static.crates.io), to fetch one tiny crate. run_all.py never runs it, and it
does nothing without --real-network.

A sandbox starts on `deny-all`. The agent opens the profile `deps-rust` (an allowlist of the registry's two hosts),
the guest runs `cargo fetch`, the agent cuts the sandbox back to `deny-all`, and the build runs offline: what is
compiled and run has no network.
    python3 scripts/recipes/06_rust_build_in_a_window.py --dir "$SB_HOLD_DIR" --real-network
Needs the stack started with SB_HOLD_PROFILES=deps-rust SB_HOLD_MEM_MB_MAX=4096 SB_HOLD_DISK_MB_MAX=24576 (see the
page); without them the recipe says so and skips.
"""
import json
from rlib import expect, failed, open_stack, request, say, skip

stack = open_stack()
status = stack.status()
caps = status["caps"]
if "deps-rust" not in status["profiles"] or caps["mem_mb_max"] < 4096 or caps["disk_mb_max"] < 24576:
    skip("this stack has no profile `deps-rust`, or only small sandboxes: start it with SB_HOLD_PROFILES=deps-rust SB_HOLD_MEM_MB_MAX=4096 SB_HOLD_DISK_MB_MAX=24576 (docs/recipes.md, recipe 6)")
if not stack.real_network:
    skip("this recipe makes real requests to the public crate registry: to run it, add --real-network")

REGISTRY = "curl -sS -m 20 -o /dev/null -I https://index.crates.io/config.json"
TINY = "cd /work/sandbox/tiny && "
NO = "response 403"                                           # the proxy's answer to a CONNECT for a host off the list, as curl reports it


def profile(sb, name):                                        # the agent moves the sandbox between its profiles
    st, _, out = request(stack.api_sock, "PUT", f"/v1/sandboxes/{sb.name}/profile", {"profile": name})
    return st, json.loads(out or b"{}").get("profile")


# The size of a real build (2 vCPUs, 4 GB, a 24 GB disk), and no grant at all: this sandbox needs no capability.
with stack.sandbox(task="recipe-build", vcpus=2, mem_mb=4096, disk_mb=24576, timeout_ms=900000) as sb:
    code, _, err = sb.run("""cd /work/sandbox && cargo new -q tiny && cd tiny && echo 'itoa = "=1.0.1"' >> Cargo.toml &&
        echo 'fn main() { println!("built offline: {}", itoa::Buffer::new().format(6 * 7)); }' > src/main.rs""")
    expect(code == 0, "a new project with one dependency, the crate itoa", err[-200:])
    code, _, err = sb.run(REGISTRY)
    expect(failed(code) and NO in err, "on deny-all the registry is out of reach", f"exit {code}: {err[-200:]}")
    say("  " + (err.strip().splitlines() or [""])[-1])

    st, now = profile(sb, "deps-rust")                                     # the window opens: PUT profile
    expect(st == 200 and now == "deps-rust", "the agent opens the window: profile deps-rust", f"{st} {now}")
    code, _, err = sb.run(TINY + "cargo fetch", 150000)
    expect(code == 0, "cargo fetch gets the dependency from the registry, through the proxy", err[-300:])
    code, _, err = sb.run("curl -sS -m 20 -o /dev/null https://example.org")
    expect(failed(code) and NO in err, "on deps-rust any other host is still refused (the proxy holds the list)", f"exit {code}: {err[-200:]}")
    say("  " + (err.strip().splitlines() or [""])[-1])

    st, now = profile(sb, "deny-all")                                      # and closes, before anything fetched is run
    expect(st == 200 and now == "deny-all", "the agent cuts the sandbox back to deny-all", f"{st} {now}")
    code, _, err = sb.run(REGISTRY)
    expect(failed(code) and NO in err, "the registry is out of reach again", f"exit {code}: {err[-200:]}")
    code, out, err = sb.run(TINY + "cargo build --offline && ./target/debug/tiny", 300000)
    expect(code == 0 and "built offline: 42" in out, "cargo build --offline, and the program runs", err[-300:])
    say("  " + out.strip().splitlines()[-1])

    say("\nwhat is refused, and by whom (the broker):")
    over = {"task": "recipe-too-big", "profile": "deny-all", "mem_mb": caps["mem_mb_max"] + 1}
    st, h, out = request(stack.api_sock, "POST", "/v1/sandboxes", over)
    if st == 201:
        request(stack.api_sock, "DELETE", "/v1/sandboxes/" + json.loads(out)["name"])
    expect(st == 403 and b"broker_quota" in out, f"a create that asks for more memory than the agent's ceiling ({caps['mem_mb_max']} MB)", f"{st}")
    say(f"  {st} {out.decode()[:200]}")
```

**What you see.** The registry is out of reach, then `cargo fetch` succeeds, then the registry is out of reach again
and `cargo build --offline` still builds; the program prints `built offline: 42`.

**What is refused, and by whom.** The registry on `deny-all`, and any other host on `deps-rust`, by the guest's
proxy: the guest has no network device, and the proxy holds the profile's list (curl reports a failed `CONNECT`,
403). A create that asks for more memory than the agent's ceiling, by the broker: `403 broker_quota`, never
clamped. A window that is left open, by the broker's sweep: it cuts the sandbox back to `deny-all` at its next pass
(every 120 s) once the window's time is up, counted from when the sandbox left `deny-all`, whatever is running, with
a `warning` notice five minutes before and a `done` (`cut_network`) after ([SPEC.md](../SPEC.md), *Notices*); the
recipe closes its own window and does not wait for that.

**Limits.** An allowlist is not a closed network: while the window is open, anything in the sandbox that can reach
an allowed host could carry the workspace out to it, so open it for the fetch and for nothing else. A client cannot
renew a window, only cut it and open it again. Two guests may run at once, so the stack writes the runner a memory
budget for two of the ceiling, and a disk is a sparse file that grows as the guest writes: the real limit is the
disk under the stack. The registry's hosts are a closed set of the held stack's (`SB_HOLD_PROFILES` takes names, not hosts); a
deployment lists its own in the broker's config.

## To come

- The real code host with a list of repositories (`SB_HOLD_GH_REPO` takes one, or up to four, separated by commas):
  no recipe yet. It cannot run on the stand-in, and every repository of the list is pushable under the prefix by any
  sandbox that holds `git.push`.
- A shared branch for several sessions: no recipe yet. The guest's git helper refuses an unforced non-fast-forward
  push ([cap.md](cap.md), *Git*), so a stale session is told `fetch first` or `non-fast-forward`; a recipe can show
  that, and must say that a forced push is not stopped by the gateway.

# 0014, worked examples: what lives where, and what is typed

A companion to [proposal 0014](0014-configuration-ownership.md) and its
[scenarios](0014-scenarios.md), 2026-12-15. For each scenario it shows the
files, with their paths and owners, and the commands in order.

How to read it:

- The forms are real. Config keys are those of `deploy/` and SPEC.md at
  `d3088e3`, and commands are those of [docs/cli.md](../cli.md).
- The values are made up: the client names (`review`, `chan`, `ci`,
  `agent`), the accounts (`dev` and the service accounts), the hosts
  (`*.example`), the repository and the numbers.
- A block headed **today** uses only keys today's build has. A block
  headed **with 0014** uses keys or fields that are proposed and not
  built. The blocks are excerpts: a profile or budget one names is defined
  elsewhere in the same file.
- Nothing here was run.

## 0. The map

### Where each thing lives

| Thing | Path | Whose file | Who edits it | Who reads it | In a repository? |
|---|---|---|---|---|---|
| The broker's config: clients, budgets, profiles, grants | `/etc/hostside/config.toml` | Root's | The operator | The broker, which runs as `hostside`, at its start | The host's own. `deploy/config.toml` here is an example. |
| The runner's config: what the machine can carry | `/etc/hostside/runner.toml` | Root's | The operator | The runner, which runs as root | As above |
| The gateway's menu: upstreams and capabilities | `/etc/hostside-gateway/config.toml`, and one fragment for each tool in its `conf_dir` | Root's or the gateway's own user's, not writable by group or others | The operator; a tool ships its own fragment | The gateway, which runs as `hostside-gateway` | As above |
| Key files | Under `/etc/hostside-gateway/`, named by an upstream's `auth` | The operator's | The operator | The gateway alone. Never the broker, never a guest. | No |
| A client's socket directory | `/run/hostside/<client>/`, made by a line in `/etc/tmpfiles.d/hostside-clients.conf` | `hostside`, group of the client's account, mode 2750 | The operator, one line for each client | n/a | The host's own |
| A client's socket | `/run/hostside/<client>/api.sock` | The broker's | Nobody | The one account the client's `listen.uid` names | No |
| The operator's socket | `/run/hostside/control/api.sock` | The broker's | Nobody | The account `[control] listen.uid` names, root in the example | No |
| Sandboxes, environments and the audit | `/var/lib/hostside/broker.db`, and the runner's disks | The broker's and the runner's | Nobody by hand | The operator, through `hostsided audit` and `hostsided ps` | No |
| A project's environment recipe | `.hostside/env/recipe.toml` and `setup.sh` in the project's checkout | The project's | The project's authors | `hostside environment build`, run by the caller | Yes, the project's |
| A tool's own choices: which profile, grants and sizes each job gets | The tool's code or its own config | The tool's | The tool's authors | The tool | Yes, the tool's |
| A person's choice of socket | `--sock PATH` or `$HOSTSIDE_SOCK` | Theirs | They do | The `hostside` CLI | No |
| Inside a guest | `/work/sandbox`, and the path of the gateway's socket | The guest's | Whatever runs there | Whatever runs there | A copy of what the caller put in |

### Who can do what

| Who | Reaches | Can | Cannot |
|---|---|---|---|
| The operator | The three config files; the control socket; the audit | Define clients and the menu. List every client's sandboxes, stop one, revoke its network and grants, release a hold, delete an environment. Read every audit row. | Run anything in a sandbox, or read anything from one |
| A client's user, or a tool running as that account | That client's socket | Everything on that client's own sandboxes and environments: create, run, open a shell, copy files, change the network and grants, stop, resume, delete | See or touch another client's sandboxes. Change the config. Reach a key. |
| A program in a guest | Its workspace; the names its profiles allow; the capabilities it was granted | Run as root in the guest. Call a capability through the gateway. | Reach any socket of the host. Read a key. Change its own network or grants. |
| A project's files | Nothing by themselves | Say how the project's environment is built | Grant anything. The caller chooses to build and use them. |

## Changing one thing

What you edit, and whether it needs root, for the changes that come up.

| You want to | Today | With 0014, for a trusted client |
|---|---|---|
| Give a build more memory | `mem` in the project's recipe. If that is over the client's cap (1024 MiB unless root wrote more): root's config and a restart. | `mem` in the project's recipe, within what the runner allows one guest. |
| Give a build or a job more vCPUs | The recipe or the request. Over 2: `max_vcpus` in a budget and `vcpus_max` in the runner's config, both root's, and restarts. | The recipe or the request, within what the runner allows one guest. |
| Let a build fetch from a new registry | A profile in root's config, its name in the client's `profiles`, a restart, then the name in the recipe. | The host's name in the project's recipe. |
| Let the tool's model CLI call a new API | A profile in root's config, its name in the client's `profiles`, a restart. | The host's name in the tool's own config. |
| Limit what one job may call | Not possible. A limit is for the whole client, in root's config. | A limit in the tool's request. |
| Keep more sandboxes or environments | `max_persistent` or `environments_max` in root's config, and a restart. | Nothing. The host's disk is the bound. |
| Use a new key or capability | The gateway's menu and the client's grants, both root's. | The same. Draft 0013 is about this. |
| Add a bot or a tool as a new client | A stanza, a socket path and a tmpfiles line, all root's. | Three lines and a printed tmpfiles line, still root's. |
| Ask for more than the runner allows one guest | The runner's config, root's. | The same. As installed that is 2 vCPUs and 1536 MiB. It is the operator's ceiling for the machine, set once, and with 0014 it is the only one. |

What stays root's with 0014 is what a program cannot be allowed to say
about itself: which account it is, that it is trusted, and which keys it
may use. The runner's limits for one guest stay root's too. They are sized
to the machine once, and the installed ones are small.

## 1. A foreman job

A review tool runs a model's CLI in a sandbox to review a commit.

### The files

**Root's broker config, today.** 22 lines. Each was a change on the box at
some point.

```toml
# /etc/hostside/config.toml        root's; a restart applies it
[profiles.vendor-a]
allow = ["api.vendor-a.example"]

[profiles.deps-rust]
allow = ["index.crates.io", "static.crates.io"]

[budgets.review]
max_running = 4
max_vcpus = 4

[clients.review]
budget = "review"
listen = { path = "/run/hostside/review/api.sock", uid = "dev" }
widen = "own-profiles"
persistent_allowed = true
max_persistent = 4
environments_max = 8
mem_mib_max = 4096
disk_mib_max = 8192
timeout_max_ms = 2700000
profiles = ["vendor-a", "deps-rust"]
secret_env_allow = ["VENDOR_A_LOGIN"]
grant_sets = { model = ["model.messages"] }

[clients.review.grants."model.messages"]
limits = { per_day = 1000000 }
```

**Where each of those lines goes with 0014.**

| Lines today | Whose knowledge it is | Where it lives with 0014 |
|---|---|---|
| `[profiles.deps-rust]` and its `allow` (2) | The project's: what its build fetches from | The project's recipe (`R-78`) |
| `[profiles.vendor-a]` and its `allow` (2) | The tool's: which API its model CLI calls | The tool's own config, sent in its requests (`R-76`) |
| `[budgets.review]`, `max_running`, and the client's `budget` (3) | The host's: how clients share the machine | Root's config, if the operator wants a shared cap. Optional. |
| `max_vcpus` (1) | A cap on an ask | Gone. The runner's limit bounds it (`R-75`). |
| `[clients.review]`, `listen` (2) | The host's: who the client is | Root's config. The socket's path is derived (`R-70`). |
| `[clients.review.grants."model.messages"]` (1) | The key holder's: which keys the client may use | Root's config, unchanged |
| `mem_mib_max`, `disk_mib_max`, `timeout_max_ms` (3) | Caps on asks | Gone. The asks are in the recipe and the tool's requests already, and the runner's limits bound them. |
| `persistent_allowed`, `max_persistent`, `environments_max` (3) | Caps on what is kept | Gone. The host's disk bounds them. |
| `profiles = […]` (1) | Which of root's names the client may use | Gone |
| `widen`, `secret_env_allow` (2) | Settings that loosen rules which judge the caller | Gone. The rules are lifted (`R-75`). |
| `grant_sets` (1) | A named set, defined here because a list of grants was refused | Not needed. A list in the request does. A client may still define sets. |
| `limits = { per_day = … }` (1) | A daily bound on the user's own key | Gone. There is no default to override (`R-77`). |
| | | New: `trusted = true` |

That is 3 lines that stay, 3 that are optional, 2 that move to the
project, 2 that move to the tool and 12 that go.

**Root's broker config, with 0014.** 4 lines, written once.

```toml
# /etc/hostside/config.toml        root's
[clients.review]
listen  = { uid = "dev" }          # the path is derived (R-70)
trusted = true                     # R-75

[clients.review.grants."model.messages"]   # which keys it may use stays written
```

**The project's recipe.** In the project's own repository. Today it can
only name the profile root defined.

```toml
# .hostside/env/recipe.toml        the project's; today
setup   = "setup.sh"
profile = "deps-rust"              # the hosts are in root's config
vcpus   = 2
mem     = "4G"
disk    = "8G"
timeout = "30m"

[sandbox]                          # what a sandbox made from it gets by default
profile = "deny-all"
grants  = []
mem     = "4G"
```

With 0014 it says the hosts itself (`R-78`; the key's name is not
settled).

```toml
# .hostside/env/recipe.toml        the project's; with 0014
setup   = "setup.sh"
allow   = ["index.crates.io", "static.crates.io"]   # what the build fetches from
vcpus   = 2
mem     = "4G"
disk    = "8G"
timeout = "30m"

[sandbox]
profile = "deny-all"
grants  = []
mem     = "4G"
```

**The tool's own config.** Hostside never reads this file. Its form is the
tool's business; this one is made up. It holds what only the tool knows:
which API each of its model CLIs calls, which key, and how big a job is.

```toml
# the review tool's own config        the tool's
socket = "/run/hostside/review/api.sock"
vcpus  = 4
mem    = "4G"

[cli.vendor-a]                     # logs in to its vendor and calls it directly
allow  = ["api.vendor-a.example"]  # was [profiles.vendor-a] in root's config
grants = []

[cli.vendor-b]                     # calls its model through the gateway
allow  = []
grants = ["model.messages"]
limits = { "model.messages" = { per_minute = 10 } }
```

**The socket's directory.** Today the operator writes this line. With 0014
`hostside-check` prints it.

```
# /etc/tmpfiles.d/hostside-clients.conf        root's
d /run/hostside/review 2750 hostside dev -
```

**The gateway's menu.** Unchanged by 0014. The key never leaves this side.

```toml
# /etc/hostside-gateway/config.toml        root's, or the gateway's own user's
[upstreams.model]
kind = "http"
base = "https://api.vendor-b.example"
auth = { kind = "header_file", header = "x-api-key", file = "/etc/hostside-gateway/keys/vendor-b.key" }

[capabilities."model.messages"]
kind = "http_route"
upstream = "model"
methods = ["POST"]
path_template = "/v1/messages"
ceiling = { per_day = 1000000, per_minute = 60, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 16777216, max_secs = 1800 }
```

With 0014 the operator could leave `per_day` out of that ceiling for a
trusted client and write no number at all (`R-77`).

### The commands

Foreman calls the API itself, except for the build. These are the same
steps as CLI lines, as the account `dev`.

```sh
export HOSTSIDE_SOCK=/run/hostside/review/api.sock

# 1. build the project's environment, if its recipe or dependencies changed
hostside environment build myproject ./env-tree --if-changed --json

# 2. a sandbox from it, for this job
box=$(hostside new --environment myproject \
        --profile deny-all --grant-set model --no-keep \
        --vcpus 4 --mem 4096M --timeout 40m --wait 1h \
        --task review-4f2a91c)

# 3. the commit's code in
hostside cp ./code "$box":/work/sandbox/

# 4. the worker, which calls its model through the gateway
hostside run "$box" -- review-cli --brief /work/sandbox/brief.md

# 5. the result out, and the sandbox gone
hostside cp "$box":/work/sandbox/result.md .
hostside rm "$box"
```

Step 2 as the request foreman sends today:

```json
{"source": {"environment": "myproject"}, "profile": "deny-all",
 "grant_set": "model", "vcpus": 4, "mem_mib": 4096,
 "persistent": false, "timeout_ms": 2410000, "wait_ms": 3600000}
```

**With 0014**, step 2 as the tool would send it, built from its own
config above. The new fields' names are not settled.

```json
{"source": {"environment": "myproject"},
 "allow": ["api.vendor-a.example"], "grants": [],
 "vcpus": 4, "mem_mib": 4096, "persistent": false,
 "timeout_ms": 2410000, "wait_ms": 3600000, "task": "review-4f2a91c"}
```

That is a job on the CLI that calls its vendor directly. For the CLI that
goes through the gateway, the same request has no network, one grant, and
a limit for this job alone:

```json
 "profile": "deny-all", "grants": ["model.messages"],
 "limits": {"model.messages": {"per_minute": 10}}
```

### What the guest sees

No key. A path to the gateway's socket. A call to
`/call/model.messages/v1/messages` there reaches the model, and
`GET /_grants` there lists what this sandbox may call and its limits.

### What is recorded

One `create` row in the broker's audit with the profiles, sizes, `task`,
grants, and the environment's name and build; one row for each command and
each file copied. The operator reads them:

```sh
hostsided audit --client review
```

## 2. Looking inside that job's sandbox

```sh
# as the account dev, which the client's socket admits
export HOSTSIDE_SOCK=/run/hostside/review/api.sock
hostside ls                          # the client's sandboxes, with TASK last
hostside show sw-review-12
hostside shell sw-review-12          # bash in the guest, as ssh would
hostside console sw-review-12 --tail 4K
```

```sh
# as the operator
hostsided control ls                 # every client's sandboxes
hostsided control stop sw-review-12  # or: revoke, release, unprotect
hostsided audit --client review --sandbox sw-review-12
# there is no control command that runs or reads anything in a sandbox
```

- Any other account cannot open `/run/hostside/review/`, and the broker
  would refuse its uid if it could.
- A shell opened this way is recorded as the client `review`. The audit
  does not know a person typed it.
- The sandbox must still exist. One made with `--no-keep` is deleted when
  its session ends; its console can be read for as long as
  `[logs] retention_secs` keeps it.

## 3. A channel bot

A bot reads messages from people and works in sandboxes.

### The files

```toml
# /etc/hostside/config.toml        root's
[clients.chan]
listen = { path = "/run/hostside/chan/api.sock", uid = "chan" }   # the bot's own service account
budget = "bots"
widen = "own-profiles"
persistent_allowed = true
max_persistent = 3
profiles = ["github", "deps-npm"]
grant_sets = { work = ["git.fetch", "git.push", "github.pr"] }

[clients.chan.scopes.repo]
repos = ["example-org/example-repo"]

[clients.chan.grants."git.fetch"]
scope = "repo"
[clients.chan.grants."git.push"]
scope = "repo"
limits = { per_minute = 5 }
[clients.chan.grants."github.pr"]
scope = "repo"
```

With 0014 and `trusted = true`, the sizes, counts, `widen` and `profiles`
lines could go. The grants and their `scope` stay: they say which key the
bot may use and on which repositories, and a written scope still holds.

```
# /etc/tmpfiles.d/hostside-clients.conf        root's
d /run/hostside/chan 2750 hostside chan -
```

**A tool of the bot's own behind the gateway.** One fragment, shipped by
the bot. Its guests can then call back into the bot, and the gateway
stamps which client, sandbox and session is calling.

```toml
# /etc/hostside-gateway/conf.d/chan-tools.toml        root's or the gateway's own user's
[upstreams.chan-tools]
kind = "unix"
socket = "/run/chan/tool.sock"       # the tool admits the gateway's uid alone

[capabilities."tools.mcp"]
kind = "backend"
upstream = "chan-tools"
methods = ["GET", "POST", "DELETE"]
allow_prefixes = ["/mcp"]
```

**The bot's own.** Its unit runs it as `chan`. Its keys for chat and
search are in its own environment. Its harness decides which tools its
model has.

### What the harness does

Only harness code calls the socket. In order, for one piece of work:

```
POST /v1/sandboxes                      {"task": "work", "profile": "github", "grant_set": "work", "persistent": true, …}
POST /v1/sandboxes/{name}/commands      a command the model wrote, run in the guest
PUT  /v1/sandboxes/{name}/profile       {"profile": "deny-all"}        close the network
PUT  /v1/sandboxes/{name}/grants        {"grants": []}                 drop the grants before a stop
POST /v1/sandboxes/{name}/stop
POST /v1/sandboxes/{name}/resume        {"grant_set": "work"}          later, for the same channel
```

### What can reach what

- The model picks among the harness's tools. It never sees the socket.
- Code the model wrote runs in the guest, or in a jail on the host that
  has no network and cannot see `/run`.
- The guest pushes through the gateway with a key it never holds.

## 4. A CI runner

A driver on the host runs a repository's tests for each push. No model and
no key go near the guest.

### The files

```toml
# /etc/hostside/config.toml        root's; with 0014
[clients.ci]
listen  = { uid = "ci" }
budget  = "ci"
trusted = true
```

Today the same client also needs its path, `persistent_allowed`,
`environments_max`, sizes and `profiles = ["deps-rust"]` written out.

The project's recipe is the one in scenario 1. The driver is the
consumer's own script, and the token that reports a result is in its
environment on the host.

### The driver

```sh
#!/bin/sh
# runs as the account ci, once for each push
set -eu
export HOSTSIDE_SOCK=/run/hostside/ci/api.sock
sha=$1

hostside environment build myproject .hostside/env --if-changed

box=$(hostside new --environment myproject --profile deny-all --no-grants \
        --no-keep --timeout 30m --wait 1h --task "ci-$(printf %.12s "$sha")")

hostside git push "$box"                       # the commit in

if hostside run "$box" -- sh -c 'cd /work/sandbox && cargo test --locked --offline'
then result=success
else result=failure
fi

hostside rm "$box"
report-result "$sha" "$result"                 # the consumer's own, with its own token
```

`hostside run` exits with the command's own status, so the `if` reads the
tests' result.

## 5. An agent started by a webhook

A pull request is opened, and a script starts a review agent in a sandbox.

### The files

```toml
# /etc/hostside/config.toml        root's
[clients.agent]
listen  = { uid = "agent" }        # with 0014
budget  = "agents"
trusted = true
grant_sets = { review = ["model.messages", "git.fetch", "github.pr"] }

[clients.agent.scopes.repo]
repos = ["example-org/example-repo"]

[clients.agent.grants."model.messages"]
[clients.agent.grants."git.fetch"]
scope = "repo"
[clients.agent.grants."github.pr"]
scope = "repo"
```

The model's key and the repository's key are both in the gateway's menu,
as in scenario 1.

### What the script does

It runs on the host as `agent`, and never reads the pull request's text.

```
POST /v1/sandboxes
{"task": "pr-42", "profile": "deny-all", "persistent": false, "timeout_ms": 1800000,
 "grant_set": "review",
 "narrow": {"git.fetch": {"repos": ["example-org/example-repo"]},
            "github.pr": {"repos": ["example-org/example-repo"]}}}
```

With 0014 the same request could carry a limit for this sandbox alone
(`R-77`; the field's name is not settled):

```
 "limits": {"model.messages": {"per_minute": 10, "concurrent": 2}}
```

```sh
hostside run "$box" -- review-agent --pull 42      # reads the pull request, in the guest
hostside rm "$box"
```

### What can reach what

- The agent runs as root in the guest, steered by whatever the pull
  request says. It has no network. It can call the model, fetch that one
  repository and comment on its pull requests, through the gateway, and
  nothing else.
- A `narrow` past the scope root wrote for the client is refused, for a
  trusted client too.
- If the operator revokes the sandbox, the script cannot give it its
  network or grants back.

## What 0014 moves

| | Today | With 0014, for a trusted client |
|---|---|---|
| Sizes, counts, session length | Root's config, one line each | The request. The runner's limits bound them. |
| Network destinations | A profile in root's config | The project's recipe for what its build needs, and the tool's requests for what the tool needs. Public names only. Root's profiles still work. |
| Which keys a client may use, and their scope | Root's config | Root's config, unchanged |
| A daily limit on a key | The menu's default or a written number | None unless the operator writes one |
| A limit for one sandbox | Not possible | The request |
| Changing a running sandbox's network or grants | Judged by the client's `widen` rule | The caller's own call |
| A new client | A stanza, a path and a tmpfiles line | A few lines, and a printed tmpfiles line |
| The menu, the keys, the socket rules, the operator's revoke | Root's | Root's, unchanged |

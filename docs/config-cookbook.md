# The config cookbook

*Eight common setups: setups 1 to 7 are the lines an operator adds to the files in
[deploy/](../deploy/), and [setup 8](#8-a-trusted-client-your-own-tool-on-your-own-machine) stands alone as a shorter config than deploy/'s client. Setups 1 to 7 take every snippet from deploy/ or from the
stacks `scripts/kvm_proof.sh` writes, with example names in place of the
proof's; setup 8's client is deploy/config.toml's commented example of a
trusted client, renamed `dev`. [config-map.md](config-map.md) says which values must agree across
the files; [walkthroughs.md](walkthroughs.md) shows the calls a client makes;
[quickstart.md](quickstart.md) has four setups as complete, small files.
If the client is a tool you run as yourself, [setup 8](#8-a-trusted-client-your-own-tool-on-your-own-machine)
is a few lines.*

**Checking.** Each program checks its own file, and each check needs a
different user:

| run | as | a pass prints |
|---|---|---|
| `/opt/hostside/hostsided --check-config` | any user that can read the file | `config OK: /etc/hostside/config.toml: N client(s), N runner(s)`, then a line per runner, the control socket if any, the clients' sizes and the audit's days |
| `hostside-runner --check-config` | root | `hostside-runner: /etc/hostside/runner.toml is valid`, then a line per thing it found (`listen.uid: hostside is uid …`, each file, the state filesystem's free bytes, any `warning:`) |
| `hostside-gateway --check-config /etc/hostside-gateway/config.toml` | `hostside-gateway` (`sudo -u hostside-gateway …`) | `ok: N capabilities, N upstreams, N host callers` |
| `hostside-check` | root (`sudo hostside-check`); any user, on any machine, with `--off-host` (below) | `ok:` per file, then `hostside-check: no errors, no warnings`: the three files against each other, after each one's own rules |

The first three read one file each. The fourth reads all three, so it is
the one that sees a grant off the menu, a runner socket the broker does not
name or a size the runner refuses; `sudo scripts/install.sh --check` runs
the four.

`hostside-check --json` prints one object in place of its lines, with the same
exit status: `{"ok": true, "findings": [{"level": "warning", "file":
"/etc/hostside/config.toml", "message": "..."}]}`. `ok` is false when there is an
error. `level` is `error`, `warning` or `note`, and a note may say what was not
checked. `file` is `null` for a finding that is in no file. A file that cannot be
read or is not TOML (exit 2) is an error in it, and is said on stderr too. A
wrong argument prints no object. `--tmpfiles` does not take it.

On a machine that is not the host (the laptop the files are written on, a CI
job) the fourth fails for reasons that are no mistake in the files: `no such
user "chatbot"`, a kernel that is not there or is `Permission denied`.
`hostside-check --off-host --broker … --runner … --gateway … --gateway-conf-dir DIR` reads and
compares the three files all the same, and leaves out what only the host can
answer: whether a user exists (a name stands for itself: two names are two
users), whether a kernel, image, binary, bundle or state directory is there, whose it is, its mode and its filesystem, and
`/etc/subuid` and `/etc/subgid`. `--gateway-conf-dir DIR` (a copy of the gateway's fragments on this machine) is there because without it a gateway file that names a `conf_dir` is not checked at all off the host. A grant off the menu, a size the runner
refuses and a socket the broker does not name are still errors, exit 1. A name the daemons refuse from its text alone (a NUL) is refused here too. Where the control
socket's, the clients' and a gateway's host callers' users are written both as numbers and
as names, a note says that whether a name is one of those numbers was not judged. Each
kind it left out is a `note: off-host: 3 users not looked up (…)` line, and
the last line says `partial (--off-host)`: the host's own run, without the
flag, is still owed before anything starts there. The gateway's
`conf_dir` is not read, here or not (what a directory of this machine holds
is the host's to say), so with a `conf_dir` in the gateway's file the gateway's file is not checked at all (its own rules, the grants against its menu and the capability sockets; one note says so, and the last line counts it among the notes that said what was not checked); with no `conf_dir` the menu is whole and everything is judged as on the host. To check a gateway file that has a `conf_dir`, copy its fragments to this machine and name the directory: `--off-host --gateway-conf-dir DIR` reads the fragments from `DIR` in place of the directory the file names, chooses and folds them in as the gateway does (the `.toml` files, in the order of their names; a name defined twice is an error), and then checks the file whole, with every grant judged against the menu the fragments complete. Their owner and mode are not looked at, and a note says so. It is an error if the file names no `conf_dir` or `DIR` cannot be read, and it is refused without `--off-host`, where the file's own `conf_dir` is what is read. `--off-host` is refused beside `--tmpfiles` and `--gateway-user`, exit 2.

Off the host only the files named are read: a file whose flag (`--broker`, `--runner`, `--gateway`) is not given is not read at all, whatever is at its installed path, and a note says so and names the flag that would give it, counted among the notes that said what was not checked. With none of the three flags there is nothing to check: exit 2. Without the broker's file the files are not compared. The last line names each file that was not checked at all, whether it was not given, was given and is not there, or is the gateway's file with a `conf_dir` and no `--gateway-conf-dir`, before the `partial` clause: `hostside-check: no errors, no warnings; 1 note said what was not checked; not checked at all: the gateway's file; partial (--off-host): …`.

## Changing the config without a restart

Edit `/etc/hostside/config.toml`, then:

```sh
sudo /opt/hostside/hostsided --reload   # the answer at the terminal
sudo systemctl reload hostsided         # the same, by the unit's ExecReload=
```

`systemctl reload` prints no answer, only that it failed when it did: the
answer is then in the service's log, `journalctl -u hostsided`. At the
terminal you see it at once.

`hostsided --reload [--config PATH] [--pid PID]` checks the whole file as
`--check-config` does. A file with a problem is refused there, with the same
lines, and the broker is not asked. A good file is sent on: SIGHUP to the
broker, which reads the file again, checks it again, and compares it with
what is in force. `--reload` prints the answer and exits 0 when the file is in
force, 1 when it is not:

```
hostsided: /etc/hostside/config.toml is in force (generation 2, sha256 3dc3…)
hostsided:   sweep.idle_secs: 600 -> 300
hostsided:   profiles.web: hosts added c.example; removed b.example
hostsided:   the next sweep, by this file: stops 2, deletes 0, cuts the network of 1 (by the file before: 0, 0, 0)
hostsided:   1 running without named network grants keep a host this file no longer gives, until their next change of network, resume or end of window
hostsided:   named network grants: new hosts sent to 3 running
hostsided:   5 running, no open call cut
```

**A reload does to a running sandbox what a restart on the same file does,
and cuts no open call**: a shell, an upload, a command's output and a create
waiting for room go on. Read the "next sweep" line before you walk away: a
shorter `idle_secs` or `persistent_unused_secs` can stop or delete sandboxes
at the next pass.

| you change | a sandbox that exists already |
|---|---|
| a profile's `open_secs`, or `network_open_secs` | goes by the new time from the next sweep. A shorter one can close its network then |
| `idle_secs`, `persistent_unused_secs`, `evictable` | goes by the new value from the next sweep. A shorter time can stop or delete it then |
| a profile's hosts, or a client's profiles | with named network grants: gets the new hosts at once. Without: keeps its hosts until its next change of network, its resume, or the end of its window |
| a client's `grants` | keeps those it holds until its next change of grants, one's timed end, or its resume |
| `timeout_max_ms`, `extend_max_ms` | keeps the end it has. Its next extend, resume and command go by the new limit |
| a budget, or `[limits]` | is not ended or slowed. Its next call goes by the new numbers |
| a client's `killed_first` | keeps the level it booted with. Its next boot (a create, a resume) goes by the new value, or by its create's own ask |

Taking a host out of a profile does not close it on a sandbox without named
grants: `hostsided control revoke` does, but it closes the sandbox's whole
network and takes all its grants, for good.

**Whole or nothing.** These need a restart, which cuts every open call:
`db_path`, `metrics_listen`, `[runners]`, `[control]`,
`secret_patterns_extra`, `sweep.interval_secs`, adding or removing a client,
and a client's `listen` and `runner`. A file that changes one of them is
refused whole, each such key named with why, and nothing changes:

```
hostsided: runners.host1.socket: changed, needs a restart (the broker's way to each runner is made at the start); a restart cuts every open call
hostsided: /etc/hostside/config.toml: refused, nothing changed (sweep.idle_secs: 600 -> 200 not applied either); in force: generation 2 (sha256 3dc3…)
```

**What is said, and where.** The answer names clients, profiles and hosts,
and the values of plain limits (numbers, `true`/`false`); of anything else
(a grant's scope, a path) it says `changed`. The broker's own log lines
have the keys' names alone; `systemctl reload` puts the whole answer in the
same log. A file that does not parse is answered with the line at fault, as
`--check-config` and a start do, whatever that line holds. Each reload that applies writes a `config` row in the audit
(`hostsided audit --kind config`): the old and the new sha256 and the keys
that changed. A start on other bytes than the last row's writes one too,
without keys. A refused reload writes none.

**What is in force** is in `/var/lib/hostside/in-force.json` (beside
`db_path`), 0600, the broker's user's: `pid`, `started`, `boot`,
`generation`, `path`, `sha256`, `since_ms`, `attempts`, and `last`, what the
last reload came to. Beside it, `in-force.lock`: the broker holds it for its
whole life. `--reload` signals only a broker that holds the lock, whose
record is in a directory only root and the broker's user can write, open to
nobody else, and names a process of the broker's user that started when the
record says; else it names what it refused and signals nothing. A broker
older than `--reload` writes no record, and is never signalled: it would end
at SIGHUP.

**SIGHUP** never ends the broker: `systemctl kill -s HUP hostsided` is a
reload. One in the first moments of a start is lost; `--reload` says the
broker is still starting. Reloads run one at a time. `--reload` waits 30 s
at most; the broker waits 10 s at most for the new hosts to reach sandboxes
with named grants, and says how many are still to come (busy, starting, or
on a runner that does not answer): it goes on trying after. One runner that
hangs, rather than refusing, can hold up the others' by three minutes. On a Mac,
`--reload` is not built yet: restart the broker.

## Private connection audit (HS-111)

`audit_connections = true` under `[clients.<name>]` enables bounded private
egress connection rows for that client's new sessions. It defaults to false.
Deploy this version's broker, runner and proxy together before enabling it
(an older part is never sent the field; a session an older proxy ran is
recorded off and lost). Read individual rows with `hostsided audit
--kind connection`; the session row flags loss and capping. Rows share audit
retention and can be lost on failure; [SPEC.md](../SPEC.md#connection-audit-hs-111) defines fields and limitations.

## First to go when memory runs out (HS-360)

A client whose sandboxes may go first, a batch job's beside a person's:

```toml
[clients.batch]
killed_first = true
```

When the host's memory, or the runner unit's `MemoryMax`, runs out, the
kernel ends that client's guests before any other process (their
Firecracker runs at `oom_score_adj` 1000; everything else the runner starts
at 0). Their `stopped` notice says `out_of_memory`, as any such end does; the
level is shown nowhere else. A create of any client may ask the same for
itself, `"killed_first": true` (`hostside new --killed-first`); a create of
this client cannot ask to be spared (`false` is refused, 400).

It is live: a reload applies it from each sandbox's next boot. It does not
protect anyone from a guest's own limit: a guest past its `mem_mib` and the
runner's overhead is ended whatever its level, and what it had not saved is
lost. It needs a Linux runner of this version: an older runner or a Mac's
refuses the boot (502), and only boots that carry it are refused.

## 1. One client that only runs commands

A client gets sandboxes with no network (`deny-all`, built in) and no capability. The runner and the units are deploy/'s as they are; no gateway is needed. (For a tool you run as yourself, [setup 8](#8-a-trusted-client-your-own-tool-on-your-own-machine) is shorter.)

`config.toml`:
```toml
[budgets.assistant]
max_vcpus = 2

[clients.assistant]
budget = "assistant"
listen = { path = "/run/hostside/assistant/api.sock", uid = "assistant-watch" }
timeout_max_ms = 2700000
timeout_default_ms = 300000   # 5 min: a create without --timeout; at most timeout_max_ms
disk_mib_default = 2048
```

`/etc/tmpfiles.d/hostside-clients.conf` (the operator's; docs/install.md):
```
d /run/hostside/assistant  2750 hostside assistant-watch -
```

**Check it:** the broker's and the runner's checks.

## 2. Dependency installs

A sandbox may open the network to a registry's hosts for a while, then goes back to `deny-all`; sized for a real Rust build. The proxy reads each connection's first TLS record and holds its server name to the name asked for (the runner's `tls_name_check`, `enforce` by default), so for a registry behind an edge shared with other sites the list is that registry's name, not the whole edge.

`config.toml`, with profiles defined at the top and named by the client:
```toml
[profiles.deps-npm]
allow = ["registry.npmjs.org"]

[profiles.deps-rust]
allow = ["index.crates.io", "static.crates.io"]
open_secs = 1800

[clients.assistant]
widen = "own-profiles"
mem_mib_max = 4096
disk_mib_max = 24576
profiles = ["deps-npm", "deps-rust"]
```

`widen = "own-profiles"` lets a running sandbox move between `deny-all` and the client's own listed allowlist profiles (never to `allow-all`). With `tighten-only` (the default, which is the only option when no profile is given) a running sandbox can only narrow: to a subset of what it has, or to `deny-all`. After a control `revoke` a sandbox is held to `tighten-only` whatever the client's `widen`. A profile is open for `[sweep] network_open_secs` (900 in deploy/), or its own `open_secs` (60 to 86400, and more than `[sweep].network_warn_secs`). A missing `profiles` key or an empty list gives `deny-all` alone. A listed name must be defined once under `[profiles.<name>]`; an unknown name, a duplicate, or `deny-all` in the list is a load error. The old per-client table and map forms are refused: `client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name). The sizes are walkthrough 6's, a build of 2 vCPUs, 4 GB and a 24 GB disk.

`runner.toml`, `[limits]` (what `kvm_proof.sh` derives for two such guests at once, and four disks kept or running):
```toml
mem_mib_max = 4096                 # the default is 2048
mem_budget_mib = 8640              # 2 x (4096 + 128 + 64 + 32)
disk_mib_max = 24576               # the default is 16384
disks_max_bytes = 113816633344     # (4 x 24576 + 10240) MiB
```

`hostside-runner.service`: `MemoryMax=` must hold `mem_budget_mib` plus the runner's own; deploy/ leaves the runner 512 MiB, which makes 9152 MiB here (`MemoryMax=9G` is 9216).

A client that saves the result as an environment (`hostside environment build`, [recipes.md](recipes.md)) needs two more lines, and a `max_persistent` above 0, which deploy/'s clients have (a client written from nothing needs that line too), because without them it may hold none:
```toml
persistent_allowed = true
environments_max = 2
```
Left out, `environments_max` is 0, and the first `PUT` of a new environment name is refused `broker_quota`: `assistant holds 0 environments, its environments_max (0); replace or delete one`. It needs `persistent_allowed`, since an environment is made from a kept sandbox; the broker's check refuses `environments_max` above 0 without it. (A trusted client, [setup 8](#8-a-trusted-client-your-own-tool-on-your-own-machine), needs no `environments_max`: its environments are not counted.)

**Check it:** the broker's and the runner's checks; the runner's says `warning:` when the state filesystem is smaller than `disks_max_bytes` and `state_reserve_bytes` together. **Runnable:** walkthrough 6 (`scripts/walkthroughs/06_rust_build_in_a_window.py`).

## 3. Push a branch to one repository and open a pull request

A sandbox clones one repository, pushes branches under `bot/` and opens pull requests from them, with no credential in the guest.

`hostside-gateway.toml`:
```toml
[upstreams.github]
kind = "github_app"
app_id = 123456
installations = { "example-org" = 98765432 }
private_key_file = "/etc/hostside-gateway/keys/github-app.pem"

[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "github"
permissions = { contents = "read" }

[capabilities."git.push"]
kind = "git_push"
upstream = "github"
permissions = { contents = "write" }
branch_prefix = "bot/"
allow_update_existing = true

[capabilities."github.pr"]
kind = "http_route"
upstream = "github"
permissions = { pull_requests = "write", contents = "read" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
allow_headers = ["content-type", "accept", "x-github-api-version"]
body_keys = ["title", "body", "head", "base", "draft"]
github_pull_head_prefix = "bot/"
github_pull_head_key = "head"
```

The App's key goes in `/etc/hostside-gateway/keys/github-app.pem`, owned by `hostside-gateway`, mode 0400, in a directory of its own at 0700. deploy/hostside-gateway.toml also has the reads and writes of one's own pull requests (`github.pr.read`, `github.pr.comment`, `github.pr.close`, …) as commented-out blocks: uncomment the ones you want and grant them the same way.

Each capability above leaves `ceiling` out: every key of it takes its kind's default (docs/cap.md, *Each kind's default ceiling*).

`runner.toml`, the key that turns capabilities on. It is a top-level key: put it before the first `[table]` of the file (above `[limits]`), because a line added at the end belongs to the last table and is refused there as an unknown key:
```toml
cap_service_uid = "hostside-gateway"
```

With `cap_service_uid` set, the other four keys (`cap_front`, `cap_uid_base`, `cap_front_sock`, `cap_register_sock`) take their defaults (docs/runner.md, *Config*).

`config.toml`, for the client:
```toml
[clients.chatbot-a]
# ...
grant_sets = { read = ["git.fetch"], work = ["git.fetch", "git.push", "github.pr"] }

[clients.chatbot-a.scopes.pr]
repos = ["example-org/example-repo"]
branch_prefix = "bot/"

[clients.chatbot-a.grants."git.fetch"]
scope = { repos = ["example-org/example-repo"] }
[clients.chatbot-a.grants."git.push"]
scope = "pr"
[clients.chatbot-a.grants."github.pr"]
scope = "pr"
```

A scope written once as `[clients.<name>.scopes.<name>]` is named by the grants that share it, saving a repeated table.

A create names a set (`"grant_set": "work"`) or a list (`"grants": [...]`); with neither it gets `default_grant_set` if the client has one, else no grant. The gateway's unit and tmpfiles snippet go in as deploy/ has them.

**Check it:** all three checks. **Runnable:** walkthrough 1 (publish a branch) and walkthrough 5 (narrow while working, wider to publish).

## 4. A model CLI in the sandbox, its key on the host

A coding CLI runs in a `deny-all` guest; its model calls go through the gateway, which adds the key.

`hostside-gateway.toml`:
```toml
[upstreams.model]
kind = "http"
base = "https://api.anthropic.com"
auth = { kind = "header_file", header = "x-api-key", file = "/etc/hostside-gateway/keys/anthropic.key" }
timeout_secs = 120

[capabilities."model.messages"]
kind = "http_route"
upstream = "model"
methods = ["POST"]
path_template = "/v1/messages"
allow_headers = ["content-type", "accept", "anthropic-version", "anthropic-beta"]
allow_query_keys = ["beta"]
ceiling = { per_day = 2000, per_minute = 30, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 16777216 }
```

Calls leave with `user-agent: hostside-gateway`. An API that wants a caller to say who it is (some public weather APIs ask for an application's name and a contact) gets the operator's own line, on its upstream: `user_agent = "example-bot/1.0 (+https://bot.example.com)"`. The guest's own `user-agent` is dropped either way.

deploy/hostside-gateway.toml also has `model.count_tokens`, as a commented-out block, and says what the operator takes on: anything in a sandbox holding the grant can spend the key, and the prompts leave for the provider whatever the profile. The key file is an API key (not a subscription login), owned by `hostside-gateway`, mode 0400.

The CLI reaches the guest as a bundle: a read-only ext4 image holding the CLI's binary, mounted at `/opt/bundle`. Its build lives in `scripts/kvm_proof.sh` today (`mke2fs -d` over a directory with the binary, then owned by root, mode 0444); nothing else in the repository makes one. `runner.toml` names it, on `state_dir`'s filesystem. `bundles` is a top-level key too, so it goes before the first `[table]` of the file, as `cap_service_uid` does: `bundles = { claude-bundle = "/var/lib/hostside-runner/images/claude-bundle.ext4" }`.

`config.toml` (with the runner's `cap_service_uid = "hostside-gateway"` from setup 3):
```toml
[clients.chatbot-a]
# ...
mem_mib_default = 1024
disk_mib_default = 2048
bundle = "claude-bundle"

[clients.chatbot-a.grants."model.messages"]
```

Grant `model.count_tokens` the same way if the menu has it. The grants have no scope: an `http` upstream's calls name no repository. Per command, the client runs the CLI in the guest with `ANTHROPIC_BASE_URL=$HOSTSIDE_CAP_URL/call/model.messages` (the CLI speaks to a URL, not to `$HOSTSIDE_CAP_SOCK`; the guest agent answers at `$HOSTSIDE_CAP_URL` from boot, so nothing is started) and a dummy `ANTHROPIC_API_KEY`.

**Check it:** all three checks; the runner's reports the bundle's file. **Runnable:** walkthrough 4.

## 5. An MCP server, or a home-made tool, as a capability

A hosted MCP service is reached with a token only the gateway holds; a tool of the host's own is offered to sandboxes on a Unix socket.

`hostside-gateway.toml`:
```toml
[upstreams.mcp]
kind = "http"
base = "https://mcp.example.com"
auth = { kind = "bearer_file", file = "/etc/hostside-gateway/keys/mcp.token" }
timeout_secs = 120

[capabilities."jira.mcp"]
kind = "http_route"
upstream = "mcp"
methods = ["POST", "DELETE"]
path_template = "/v2/mcp"
allow_headers = ["content-type", "accept", "mcp-session-id", "mcp-protocol-version"]
ceiling = { per_day = 10000, per_minute = 600, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 8388608 }

[upstreams.devtool]
kind = "unix"
socket = "/run/example-tool/cap.sock"
timeout_secs = 120

[capabilities."tools.mcp"]
kind = "backend"
upstream = "devtool"
methods = ["GET", "POST", "DELETE"]
allow_prefixes = ["/mcp"]
ceiling = { per_day = 10000, per_minute = 600, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 8388608 }

[host_callers.chatbot-a]
listen = { path = "/run/hostside-gateway/agents/chatbot-a/api.sock", uid = "chatbot" }
[host_callers.chatbot-a.grants."jira.mcp"]
```

An MCP server over streamable HTTP needs `mcp-session-id` and `mcp-protocol-version` in `allow_headers`, and `DELETE` to end a session. A host caller's grants live here, in hostside-gateway.toml's `[host_callers.<name>]`, with a socket of its own; a guest's live in config.toml. The tool's socket admits the gateway's uid; for a `backend` the grant's `scope` is handed to the tool as it is.

`/etc/tmpfiles.d/hostside-gateway-callers.conf` (the operator's; docs/install.md), for the host caller:
```
d /run/hostside-gateway/agents            0755 root   root    -
d /run/hostside-gateway/agents/chatbot-a  2750 hostside-gateway chatbot -
```

To give the tool to the client's sandboxes, add `[clients.chatbot-a.grants."tools.mcp"]` to config.toml (with the runner's `cap_service_uid = "hostside-gateway"` from setup 3).

**Check it:** the gateway's check (it judges the host caller's grants against the menu), and the broker's. **Runnable:** walkthrough 2 (a host caller and a hosted MCP service) and walkthrough 3 (a client's own tools in its sandboxes).

## 6. A second client with different limits

Another client, or another role of one client, with sizes, lifetimes and caps of its own.

`config.toml`:
```toml
[budgets.shared]
max_running = 6
cpu_ms_day = 1800000                # 30 min a UTC day

[clients.chatbot-a]
budget = "shared"
listen = { path = "/run/hostside/chatbot-a/api.sock", uid = "chatbot" }
widen = "own-profiles"
persistent_allowed = true
max_persistent = 3
mem_mib_max = 1536
disk_mib_max = 8192
```

Caps live on the group, shared by every client that names it; sizes, lifetimes and each client's list of top-level profiles are its own. Two clients may share a uid (deploy/'s `chatbot-a` and `chatbot-b`): the broker tells them apart by the socket. The runner's `mem_mib_max` and `disk_mib_max` must cover the new maxima (config-map.md).

`/etc/tmpfiles.d/hostside-clients.conf`:
```
d /run/hostside/chatbot-a  2750 hostside chatbot -
```

**Check it:** the broker's check lists each client's long calls, memory, disk, workspaces and runner.

### Two people on one server

One client and one budget each, so that neither one's sandboxes count against the other's caps. Here the two Linux users are `dev-a` and `dev-b`, and each runs `hostside` as themselves, with no options:

`config.toml`:
```toml
[budgets.dev-a]
max_running = 2
max_vcpus = 2
cpu_ms_day = 3600000                # 1 h of CPU a UTC day

[budgets.dev-b]
max_running = 2
max_vcpus = 2
cpu_ms_day = 3600000

[clients.dev-a]
budget = "dev-a"
listen = { path = "/run/hostside/dev-a/api.sock", uid = "dev-a" }
mem_mib_max = 1024
disk_mib_max = 4096

[clients.dev-b]
budget = "dev-b"
listen = { path = "/run/hostside/dev-b/api.sock", uid = "dev-b" }
mem_mib_max = 1024
disk_mib_max = 4096
```

`/etc/tmpfiles.d/hostside-clients.conf` (the group is each user's own):
```
d /run/hostside/dev-a  2750 hostside dev-a -
d /run/hostside/dev-b  2750 hostside dev-b -
```

Then make the directories, check, and restart the broker (running sandboxes go on):

```sh
sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf
sudo hostside-check
sudo systemctl restart hostsided
```

Each sees and can act on its own sandboxes alone: the socket is the identity, and only its user can connect to it. A budget is a cap and not a reservation: the runner's `slots` and `mem_budget_mib` are shared, so size them for both `max_running` together (four guests of 1024 MiB take 4864 MiB, counting 192 MiB for each on top; `mem_budget_mib` is 3584 when the file leaves it out), or one person can be refused while under their own cap. As written neither keeps a sandbox after it stops; add `persistent_allowed`, `max_persistent` and `environments_max` to a client that should.

## 7. The operator's control socket

The operator lists every sandbox, revokes one's grants, stops one and holds it stopped, releases it, or lifts a client's protection of one, over a socket no client can reach.

`config.toml`:
```toml
[control]
listen = { path = "/run/hostside/control/api.sock", uid = "root" }
stop_holds = true
```

`/etc/tmpfiles.d/hostside-clients.conf` (the line deploy/hostside.tmpfiles.conf shows, commented out):
```
d /run/hostside/control 0750 hostside root -
```

The uid is the operator's or a warden account's, never a client's (the broker refuses a client's uid unless `share_client_uid = true` is in `[control]`, for a machine where every listener runs as one uid), and the path is no client's. A stop deletes a non-persistent sandbox, as any stop does, and only a kept one can be held. To cut a running sandbox's network and keep it, use `revoke`: the guest stays up on `deny-all`, unless the runner refuses the change, and then it is stopped (a non-persistent one is deleted). With `stop_holds` (the default; `false` turns it off), a stop of a kept sandbox holds it: the client's resume and delete are refused with `broker_held` until `hostsided control release <sandbox>`, and the sweep does not delete it. `hostsided control ls|revoke <sandbox>|stop <sandbox>|release <sandbox>|unprotect <sandbox>` (the last lifts a client's protection of a template, so the client can resume and delete it again), run as that uid, finds the socket in the config (or `--socket PATH`).

Before an upgrade, `hostside --sock /run/hostside/control/api.sock drain --for 2h --reason 'kernel upgrade' --wait` (or the same with `HOSTSIDE_CONTROL_SOCK` set) starts no new sandboxes, so that the host empties: every client sees the reason and the time in `hostside status`, a create is refused with `cap: draining` (or waits, with `--wait`), and the command returns when nothing runs. It stops no sandbox, and ends by itself after `--for` (an hour when left out, a day at most); `hostside drain --off` ends it now. SPEC.md, *Draining a host*, has the rest.

**Check it:** the broker's check prints a `control: /run/hostside/control/api.sock` line.

## 8. A trusted client: your own tool on your own machine

A tool you run as yourself, such as an editor plugin, a script or a harness of your own, holds everything you hold; there is nothing in it to size down. Mark it `trusted` and write only who it is. It is not for a client that takes instructions from strangers (a chat bot, a reviewer of other people's code): you would not give that one everything it holds, so it is setup 6, with its limits written.

`config.toml`:
```toml
[clients.dev]
listen = { uid = "dev" }
trusted = true

[clients.dev.grants."model.messages"]
```

- `listen` with a uid and no `path`: the socket is `/run/hostside/dev/api.sock`, the client's name in the path. Its directory is a tmpfiles line as in setup 1; `sudo hostside-check --tmpfiles` prints it. `uid` is a user's name or its number. The `hostside` CLI looks for `/run/hostside/$USER/api.sock`, so a client named after the user that runs it needs no option; one named otherwise sets `HOSTSIDE_SOCK` or passes `--sock`.
- `trusted = true`: the key is `true` or `false`, and absent is `false`. A broker from before the key refuses a config that has it: the line goes in with the new broker, and comes out before a rollback to an older one.
- The grant is the third line only if the client calls a capability (the capability and the runner's `cap_service_uid` are setup 4's). Which capabilities a client may use stays written: a grant spends someone's key. A client with no budget shares no cap with another.

**A limit left out is the host's, or none.** The runner's `[limits]` are the only cap on a size: `vcpus_max`, `mem_mib_max`, `disk_mib_max` and `max_lifetime_secs` (deploy/ has 2 vCPUs, 1536 MiB, 16384 MiB and 8 days), so size them to the machine first. A create that asks for nothing still gets 1 vCPU, 512 MiB, a 2048 MiB disk and 5 minutes. A size over the runner's is refused `broker_bad_request` and names the maximum: `this host allows at most 1536 MiB of guest memory (the runner's mem_mib_max)`. Not counted at all: kept sandboxes, protected ones, environments, workspaces and the length of one extend; the runner's `disks_max_bytes` and `state_reserve_bytes` bound the disks. A grant's `per_day` is the one the capability's ceiling or the grant's `limits` writes, and none when neither does.

**What it may do that another client may not.**
- Name hosts of its own: `hostside new --allow api.example.com` (a host name or `*.` and one, not an address), or an `allow` list in the create or a profile change. This holds only while the client's config writes no `profiles`; with `profiles` written the client gets those and nothing of its own, and `hostside status` says `own hosts  no (profiles written)`. Without `trusted`: `only a trusted client may name its own hosts (allow); a profile from the operator that allows them would do`.
- Use every profile the config defines but an `allow-all` one, and change a sandbox's network or grants while it runs, unjudged: with `widen` left out it has no rule.
- Keep sandboxes (`persistent_allowed` is `true` unless written `false`, which keeps nothing), and keep environments (setup 2).
- Send a secret shape in a command: it is recorded in the audit, not refused. `secret_env_allow` is refused beside `trusted`.

**What it still cannot do.** Widen a sandbox the operator revoked; narrow past a grant's scope in the config; use a grant the config does not give it (`capability grant "x" is not configured for this client`, `broker_widen`). **A limit written beside `trusted` still holds**, `widen` included: that is how you keep a harness's sandboxes narrow.

**Check it:** the broker's check; with the client in it, it prints a line `client dev: trusted: vcpus the runner's vcpus_max, mem the runner's mem_mib_max, …, own hosts yes, widen not judged, …` that says where each limit comes from. The runner's check holds the sizes.

# The config cookbook

*Seven common setups, as the lines an operator adds to the files in
[deploy/](../deploy/). Every snippet is taken from deploy/ or from the
stacks `scripts/kvm_proof.sh` writes, with example names in place of the
proof's. [config-map.md](config-map.md) says which values must agree across
the files; [recipes.md](recipes.md) shows the calls a client makes;
[quickstart.md](quickstart.md) has four setups as complete, small files.*

**Checking.** Each program checks its own file, and each check needs a
different user:

| run | as | a pass prints |
|---|---|---|
| `sandbox-broker --check-config` | any user that can read the file | `config OK: /etc/sandbox-broker/config.toml: N agent(s), N runner(s)`, then a line per runner, the control socket if any, the agents' sizes and the audit's days |
| `sb-runner --check-config` | root | `sb-runner: /etc/sandbox-broker/runner.toml is valid`, then a line per thing it found (`listen.uid: sandbox-broker is uid …`, each file, the state filesystem's free bytes, any `warning:`) |
| `sb-cap --check-config /etc/sb-cap/config.toml` | `sb-cap` (`sudo -u sb-cap …`) | `ok: N capabilities, N upstreams, N host agents` |

## 1. One agent that only runs commands

A client gets sandboxes with no network (`deny-all`, built in) and no capability. The runner and the units are deploy/'s as they are; no gateway is needed.

`config.toml`:
```toml
[cap_groups.assistant]
max_vcpus = 2

[agents.assistant]
cap_group = "assistant"
listen = { kind = "unix", path = "/run/sandbox-broker/assistant/api.sock", uid = "assistant-watch" }
switch = "tighten-only"
timeout_max_ms = 2700000
extend_max_ms = 600000
mem_mb_default = 512
disk_mb_default = 2048
```

`/etc/tmpfiles.d/sandbox-broker-clients.conf` (the operator's; docs/install.md):
```
d /run/sandbox-broker/assistant  2750 sandbox-broker assistant-watch -
```

**Check it:** the broker's and the runner's checks.

## 2. Dependency installs

A sandbox may open the network to a registry's hosts for a while, then goes back to `deny-all`; sized for a real Rust build.

`config.toml`, in the agent's table:
```toml
switch = "own-profiles"
mem_mb_max = 4096
disk_mb_max = 24576
profiles.deps-npm = { allow = ["registry.npmjs.org"] }
profiles.deps-rust = { allow = ["index.crates.io", "static.crates.io"], open_secs = 1800 }
```

`switch = "own-profiles"` lets a running sandbox move between `deny-all` and the agent's own allowlist profiles (never to `allow-all`). With `tighten-only` a running sandbox can only narrow: to a subset of what it has, or to `deny-all`. After a control `revoke` a sandbox is held to `tighten-only` whatever the agent's switch. A profile is open for `[sweep] network_open_secs` (900 in deploy/), or its own `open_secs` (60 to 86400, and more than `[sweep] network_warn_secs`). The sizes are recipe 6's, a build of 2 vCPUs, 4 GB and a 24 GB disk.

`runner.toml`, `[limits]` (what `kvm_proof.sh` derives for two such guests at once, and four disks kept or running):
```toml
mem_mib_max = 4096                 # the default is 2048
mem_budget_mib = 8640              # 2 x (4096 + 128 + 64 + 32)
disk_mib_max = 24576               # the default is 16384
disks_max_bytes = 113816633344     # (4 x 24576 + 10240) MiB
```

`sb-runner.service`: `MemoryMax=` must hold `mem_budget_mib` plus the runner's own; deploy/ leaves the runner 512 MiB, which makes 9152 MiB here (`MemoryMax=9G` is 9216).

**Check it:** the broker's and the runner's checks; the runner's says `warning:` when the state filesystem is smaller than `disks_max_bytes` and `state_reserve_bytes` together. **Runnable:** recipe 6 (`scripts/recipes/06_rust_build_in_a_window.py`).

## 3. Push a branch to one repository and open a pull request

A sandbox clones one repository, pushes branches under `bot/` and opens pull requests from them, with no credential in the guest.

`sb-cap.toml`:
```toml
[upstreams.github]
kind = "github_app"
app_id = 123456
installations = { "example-org" = 98765432 }
private_key_file = "/etc/sb-cap/keys/github-app.pem"

[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "github"
permissions = { contents = "read" }
ceiling = { per_day = 200, per_minute = 20, concurrent = 4, body_max_bytes = 2097152, response_max_bytes = 268435456 }

[capabilities."git.push"]
kind = "git_push"
upstream = "github"
permissions = { contents = "write" }
branch_prefix = "bot/"
allow_update_existing = true
ceiling = { per_day = 100, per_minute = 10, concurrent = 2, pack_max_bytes = 16777216, response_max_bytes = 1048576 }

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
ceiling = { per_day = 50, per_minute = 5, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576 }
```

The App's key goes in `/etc/sb-cap/keys/github-app.pem`, owned by `sb-cap`, mode 0400, in a directory of its own at 0700. deploy/sb-cap.toml also has the reads and writes of one's own pull requests (`github.pr.read`, `github.pr.comment`, `github.pr.close`, …), granted the same way.

`runner.toml`, the five keys deploy/ has commented out:
```toml
cap_front = "/opt/sb-runner/sb-cap-front"
cap_uid_base = 920000
cap_front_sock = "/run/sb-cap/front.sock"
cap_register_sock = "/run/sb-cap/register.sock"
cap_service_uid = 950                 # id -u sb-cap
```

`config.toml`, for the agent:
```toml
[agents.chatbot-a]
# ...
grant_sets = { read = ["git.fetch"], work = ["git.fetch", "git.push", "github.pr"] }

[agents.chatbot-a.grants."git.fetch"]
scope = { repos = ["example-org/example-repo"] }
[agents.chatbot-a.grants."git.push"]
scope = { repos = ["example-org/example-repo"], branch_prefix = "bot/" }
[agents.chatbot-a.grants."github.pr"]
scope = { repos = ["example-org/example-repo"], branch_prefix = "bot/" }
```

A create names a set (`"grant_set": "work"`) or a list (`"grants": [...]`); with neither it gets `default_grant_set` if the agent has one, else no grant. The gateway's unit and tmpfiles snippet go in as deploy/ has them.

**Check it:** all three checks. **Runnable:** recipe 1 (publish a branch) and recipe 5 (narrow while working, wider to publish).

## 4. A model CLI in the sandbox, its key on the host

A coding CLI runs in a `deny-all` guest; its model calls go through the gateway, which adds the key.

`sb-cap.toml`:
```toml
[upstreams.model]
kind = "http"
base = "https://api.anthropic.com"
auth = { kind = "header_file", header = "x-api-key", file = "/etc/sb-cap/keys/anthropic.key" }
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

deploy/sb-cap.toml also has `model.count_tokens`, and says what the operator takes on: anything in a sandbox holding the grant can spend the key, and the prompts leave for the provider whatever the profile. The key file is an API key (not a subscription login), owned by `sb-cap`, mode 0400.

The CLI reaches the guest as a bundle: a read-only ext4 image holding the CLI's binary, mounted at `/opt/bundle`. Its build lives in `scripts/kvm_proof.sh` today (`mke2fs -d` over a directory with the binary, then owned by root, mode 0444); nothing else in the repository makes one. `runner.toml` names it, on `state_dir`'s filesystem: `bundles = { claude-bundle = "/var/lib/sb-runner/images/claude-bundle.ext4" }`.

`config.toml`, plus the runner's five `cap_*` keys of setup 3:
```toml
[agents.chatbot-a]
# ...
mem_mb_default = 1024
disk_mb_default = 2048
bundle = "claude-bundle"

[agents.chatbot-a.grants."model.messages"]
```

Grant `model.count_tokens` the same way if the menu has it. The grants have no scope: an `http` upstream's calls name no repository. Per command, the client starts `sb-cap-relay --port 18787` in the guest (the CLI speaks to a URL, not to `$SB_CAP_SOCK`) and runs the CLI with `ANTHROPIC_BASE_URL=http://127.0.0.1:18787/call/model.messages` and a dummy `ANTHROPIC_API_KEY`.

**Check it:** all three checks; the runner's reports the bundle's file. **Runnable:** recipe 4.

## 5. An MCP server, or a home-made tool, as a capability

A hosted MCP service is reached with a token only the gateway holds; a tool of the host's own is offered to sandboxes on a Unix socket.

`sb-cap.toml`:
```toml
[upstreams.mcp]
kind = "http"
base = "https://mcp.example.com"
auth = { kind = "bearer_file", file = "/etc/sb-cap/keys/mcp.token" }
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

[agents.chatbot-a]
listen = { path = "/run/sb-cap/agents/chatbot-a/api.sock", uid = "chatbot" }
[agents.chatbot-a.grants."jira.mcp"]
```

An MCP server over streamable HTTP needs `mcp-session-id` and `mcp-protocol-version` in `allow_headers`, and `DELETE` to end a session. A host caller's grants live here, in sb-cap.toml's `[agents.<name>]`, with a socket of its own; a guest's live in config.toml. The tool's socket admits the gateway's uid; for a `backend` the grant's `scope` is handed to the tool as it is.

`/etc/tmpfiles.d/sb-cap-callers.conf` (the operator's; docs/install.md), for the host caller:
```
d /run/sb-cap/agents            0755 root   root    -
d /run/sb-cap/agents/chatbot-a  2750 sb-cap chatbot -
```

To give the tool to the agent's sandboxes, add `[agents.chatbot-a.grants."tools.mcp"]` to config.toml (with setup 3's `cap_*` keys in runner.toml).

**Check it:** the gateway's check (it judges the host caller's grants against the menu), and the broker's. **Runnable:** recipe 2 (a host agent and a hosted MCP service) and recipe 3 (an agent's own tools in its sandboxes).

## 6. A second agent with different limits

Another client, or another role of one client, with sizes, lifetimes and caps of its own.

`config.toml`:
```toml
[cap_groups.shared]
max_running = 6
cpu_ms_day = 1800000                # 30 min a UTC day

[agents.chatbot-a]
cap_group = "shared"
listen = { kind = "unix", path = "/run/sandbox-broker/chatbot-a/api.sock", uid = "chatbot" }
switch = "own-profiles"
persistent_allowed = true
max_persistent = 3
timeout_max_ms = 1800000
extend_max_ms = 600000
mem_mb_max = 1536
mem_mb_default = 512
disk_mb_max = 8192
```

Caps live on the group, shared by every agent that names it; sizes, lifetimes and profiles are each agent's own. Two agents may share a uid (deploy/'s `chatbot-a` and `chatbot-b`): the broker tells them apart by the socket. The runner's `mem_mib_max` and `disk_mib_max` must cover the new maxima (config-map.md).

`/etc/tmpfiles.d/sandbox-broker-clients.conf`:
```
d /run/sandbox-broker/chatbot-a  2750 sandbox-broker chatbot -
```

**Check it:** the broker's check lists each agent's long calls, memory, disk, workspaces and runner.

## 7. The operator's control socket

The operator lists every sandbox, revokes one's grants, stops one and holds it stopped, or releases it, over a socket no agent can reach.

`config.toml`:
```toml
[control]
listen = { kind = "unix", path = "/run/sandbox-broker/control/api.sock", uid = "root" }
stop_holds = true
```

`/etc/tmpfiles.d/sandbox-broker-clients.conf` (the line deploy/sandbox-broker.tmpfiles.conf shows, commented out):
```
d /run/sandbox-broker/control 0750 sandbox-broker root -
```

The uid is the operator's or a warden account's, never an agent's (the broker refuses an agent's uid unless `share_agent_uid = true` is in `[control]`, for a machine where every listener runs as one uid), and the path is no agent's. With `stop_holds` (the default; `false` turns it off), a stop of a kept sandbox holds it: the agent's resume and delete are refused with `broker_held` until `sandbox-broker control release <sandbox>`, and the sweep does not delete it. `sandbox-broker control ls|revoke <sandbox>|stop <sandbox>|release <sandbox>`, run as that uid, finds the socket in the config (or `--socket PATH`).

**Check it:** the broker's check prints a `control: /run/sandbox-broker/control/api.sock` line.

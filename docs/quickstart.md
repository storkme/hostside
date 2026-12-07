# Quickstart: the config, from nothing

*Four setups, each one idea more than the one before. The files are in
[examples/](../examples/), complete: every key they leave out has a default.
A test loads each of them through the program that reads it, and holds this
page to the files.*

| setup | files | lines | new idea |
|---|---|---|---|
| 1. [Run commands](#1-run-commands) | 3 | 23 | a client, a sandbox, no network |
| 2. [Install dependencies](#2-install-dependencies) | 3 | 25 | a network profile, opened for a while |
| 3. [Open a pull request](#3-open-a-pull-request) | 4 | 80 | the capability gateway, and grants |
| 4. [A model CLI inside](#4-a-model-cli-inside) | 4 | 100 | a second upstream, and a bundle |

This page is the config and nothing else. Building the programs, the
kernel and the image, and installing them, is [install.md](install.md)'s:
`scripts/install.sh` puts the units and the tmpfiles lines of the programs'
own directories (`/run/sandbox-broker`, `/run/sb-cap`) in place, and makes
the users `sandbox-broker` and `sb-cap`. The client users, and the tmpfiles
lines of the clients' socket directories (`/etc/tmpfiles.d/sandbox-broker-clients.conf`,
and `/etc/tmpfiles.d/sb-cap-callers.conf` for a host caller of the gateway),
are yours to make.
[config-cookbook.md](config-cookbook.md) has more setups, as additions to
deploy/'s fuller files, and [config-map.md](config-map.md) says which values
must agree across the files.

## 1. Run commands

One client, `assistant`, gets sandboxes with no network and no capability.
Two programs: the broker, which the client talks to, and the runner, which
boots the microVMs.

`examples/01-run-commands/config.toml`:
```toml
db_path = "/var/lib/sandbox-broker/broker.db"

[runners.main]
socket = "/run/sb-runner/api.sock"

[cap_groups.default]

[agents.assistant]
cap_group = "default"
listen = { kind = "unix", path = "/run/sandbox-broker/assistant/api.sock", uid = "assistant" }
timeout_max_ms = 1800000
extend_max_ms = 600000
```

- `db_path`: the broker's database, in the directory systemd gives the service (`StateDirectory=sandbox-broker`, so `/var/lib/sandbox-broker`).
- `[runners.main] socket`: where the runner listens. The same path as the runner's `listen.path`.
- `[cap_groups.default]`: a budget group. Empty, it sets no cap; every agent must name one.
- `[agents.assistant]`: one client. `listen` is its own socket, and `uid` the only user that may connect to it: the socket is the client's identity, and there is no token.
- `timeout_max_ms`, `extend_max_ms`: the longest a session may run, extends included, and the most one extend adds. These two have no default.

`sandbox-broker --check-config /etc/sandbox-broker/config.toml` prints the most this agent may ask:
`agents: assistant 24 (1024 MiB mem, 4096 MiB disk, 8 workspaces, runner main); 24 long calls in all`.
A sandbox is 1024 MiB of memory and a 2048 MiB disk unless the create asks
otherwise, and its network is `deny-all`: no hostname at all.

`examples/01-run-commands/runner.toml`:
```toml
listen = { path = "/run/sb-runner/api.sock", uid = "sandbox-broker" }
state_dir = "/var/lib/sb-runner"
jailer = "/opt/sb-runner/jailer"
firecracker = "/opt/sb-runner/firecracker"
proxy = "/opt/sb-runner/sb-proxy"
kernel = "/var/lib/sb-runner/images/vmlinux-6.18.62"
image = "/var/lib/sb-runner/images/sandbox-base.ext4"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 4
```

- `listen`: the runner's socket, and the one user that may connect: the broker's.
- `state_dir`: the guests' disks. `kernel` and `image` must be on its filesystem.
- `jailer`, `firecracker`, `proxy`: the programs a guest is run with.
- `vm_uid_base`, `proxy_uid_base`: slot *n*'s guest and its proxy run as these uids plus *n*. Ranges no other user is in.
- `slots`: guests at once, at most.

Memory binds before `slots` here. The runner's default budget is
3584 MiB, and a guest costs its memory and 192 MiB more: two guests of
1024 MiB fit (2432), a third does not. `[limits] mem_budget_mib` raises it.

`examples/01-run-commands/sandbox-broker-clients.conf`:
```text
d /run/sandbox-broker/assistant  2750 sandbox-broker assistant -
```

The client's socket directory, one line per agent, which goes in
`/etc/tmpfiles.d/sandbox-broker-clients.conf`: the install wrote that file
as a commented template and never replaces it, and `assistant` is a user
you make. (`/run/sandbox-broker` itself is the program's line, in the
`/etc/tmpfiles.d/sandbox-broker.conf` the install put in place.) The
broker makes the socket 0660, and the leading 2 (setgid) gives it the
directory's group, the client's: without it the socket would be the
broker's group and the client could not connect.

As `assistant`:

```sh
c() { curl -s --unix-socket /run/sandbox-broker/assistant/api.sock "$@"; echo; }
c -X POST http://broker/v1/sandboxes -d '{"task":"hello"}'
c -X POST http://broker/v1/sandboxes/sw-assistant-1/commands -d '{"command":"echo","args":["hi"]}'
```

## 2. Install dependencies

The sandbox may open the network to a registry's hosts, and the broker
closes it again.

`examples/02-install-dependencies/config.toml` adds:
```toml
switch = "own-profiles"
profiles.deps-npm = { allow = ["registry.npmjs.org"] }
```

- `profiles.<name>`: a named list of hosts. The proxy on the host lets the guest reach these and refuses every other.
- `switch = "own-profiles"`: a running sandbox may move between `deny-all` and the agent's own profiles. The default, `tighten-only`, lets it only narrow.

Nothing else changes: the runner's file is the same. An opened profile is
cut back to `deny-all` after 900 s (`[sweep] network_open_secs`), or after
the profile's own `open_secs`.

Restart the broker with this config, create a sandbox and take its name
from the answer:

```sh
c -X POST http://broker/v1/sandboxes -d '{"task":"deps"}'
c -X PUT http://broker/v1/sandboxes/<name from the answer>/profile -d '{"profile":"deps-npm"}'
```

## 3. Open a pull request

The sandbox clones one repository, pushes branches under `bot/` and opens
pull requests from them. The credential is a GitHub App's key, held by a
third program, the capability gateway (`sb-cap`); the guest holds nothing.

`examples/03-open-a-pull-request/sb-cap.toml`:
```toml
db_path = "/var/lib/sb-cap/audit.db"

[listen]
front_sock = "/run/sb-cap/front.sock"
register_sock = "/run/sb-cap/register.sock"
runner_uid = "root"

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

- `[listen]`: `front_sock`, where each guest's capability front connects; `register_sock`, where the runner registers a guest and its grants; and `runner_uid`, the one user that may register.
- `[upstreams.github]`: where the credential is. The App's id, its installation for each owner, and its key file (owned by `sb-cap`, mode 0400).
- `[capabilities."<name>"]`: one thing a holder may do. Together they are the menu. `permissions` is what the minted token is cut down to; `ceiling` is the most any grant of it may allow; it has no default.
- `git.push` takes only branches under `branch_prefix`; `github.pr` only pull requests whose head is under `github_pull_head_prefix`, and only the body keys listed.

`examples/03-open-a-pull-request/runner.toml` adds:
```toml
cap_front = "/opt/sb-runner/sb-cap-front"
cap_uid_base = 920000
cap_front_sock = "/run/sb-cap/front.sock"
cap_register_sock = "/run/sb-cap/register.sock"
cap_service_uid = 950
```

`950` is the example's value. Replace it with `id -u sb-cap` on your host,
or create the user with that uid.

All five or none. The two sockets are the gateway's `[listen]` paths;
`cap_service_uid` is the gateway's uid, as a number (`id -u sb-cap`).

`examples/03-open-a-pull-request/config.toml` adds:
```toml
[agents.assistant.grants."git.fetch"]
scope = { repos = ["example-org/example-repo"] }

[agents.assistant.grants."git.push"]
scope = { repos = ["example-org/example-repo"], branch_prefix = "bot/" }

[agents.assistant.grants."github.pr"]
scope = { repos = ["example-org/example-repo"], branch_prefix = "bot/" }
```

A grant gives this agent's sandboxes one capability of the menu, narrowed
by `scope`: here one repository, and branches under `bot/`. The names must
be the menu's.

`/run/sb-cap`, the gateway's socket directory, is the program's own
tmpfiles line, in the `/etc/tmpfiles.d/sb-cap.conf` the install put in
place; the example adds none for it. (A host agent that called the gateway
itself would have its directory's line in
`/etc/tmpfiles.d/sb-cap-callers.conf`: [config-cookbook.md](config-cookbook.md),
setup 5.)

A create names the grants it wants. With none named it gets none here:
this agent has no `default_grant_set`.

```sh
c -X POST http://broker/v1/sandboxes -d '{"task":"pr","grants":["git.fetch","git.push","github.pr"]}'
```

In the sandbox, `git clone cap::github/example-org/example-repo` goes
through the gateway. Recipe 1 in [recipes.md](recipes.md) runs the whole
path, the refusals included.

## 4. A model CLI inside

A coding CLI runs in the sandbox with the network at `deny-all`. Its model
calls go through the gateway, which adds the key.

`examples/04-model-cli/sb-cap.toml` adds:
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

A second upstream, with the key in a header from a file, and one route of
it. Anything in a sandbox that holds the grant can spend the key, and what
it sends leaves for the provider whatever the network profile.

`examples/04-model-cli/runner.toml` adds:
```toml
bundles = { claude-bundle = "/var/lib/sb-runner/images/claude-bundle.ext4" }
```

`examples/04-model-cli/config.toml` adds:
```toml
bundle = "claude-bundle"
```

`examples/04-model-cli/config.toml` adds:
```toml
[agents.assistant.grants."model.messages"]
```

A bundle is a read-only image holding the CLI, mounted in the guest at
`/opt/bundle`. The grant has no scope: the route names no repository.
How the bundle is built, and what the client sets for each command, is in
[config-cookbook.md](config-cookbook.md), setup 4.

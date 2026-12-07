# Quickstart: the config, from nothing

*Four setups, each one idea more than the one before. The files are in
[examples/](../examples/), complete: every key they leave out has a default.
A test loads each of them through the program that reads it, and holds this
page to the files.*

| setup | files | lines | new idea |
|---|---|---|---|
| 1. [Run commands](#1-run-commands) | 3 | 21 | a client, a sandbox, no network |
| 2. [Install dependencies](#2-install-dependencies) | 3 | 49 | a network profile, opened for a while |
| 3. [Open a pull request](#3-open-a-pull-request) | 4 | 75 | the capability gateway, and grants |
| 4. [A model CLI inside](#4-a-model-cli-inside) | 4 | 95 | a second upstream, and a bundle |

This page is the config and nothing else. Building the programs, the
kernel and the image, and installing them, is [install.md](install.md)'s:
`scripts/install.sh` puts the units and the tmpfiles lines of the programs'
own directories (`/run/sandbox-broker`, `/run/sb-cap`) in place, makes the
users `sandbox-broker` and `sb-cap`, and installs the client, `hostside`,
at `/usr/local/bin/hostside` (its manual is [cli.md](cli.md)). The client
users, and the tmpfiles
lines of the clients' socket directories (`/etc/tmpfiles.d/sandbox-broker-clients.conf`,
and `/etc/tmpfiles.d/sb-cap-callers.conf` for a host caller of the gateway),
are yours to make.
[config-cookbook.md](config-cookbook.md) has more setups, as additions to
deploy/'s fuller files, and [config-map.md](config-map.md) says which values
must agree across the files.

## 1. Run commands

One client, `assistant`: in the config, one agent. It gets sandboxes with
no network and no capability. Two programs: the broker, which the client
talks to, and the runner, which boots the microVMs.

`examples/01-run-commands/config.toml`:
```toml
db_path = "/var/lib/sandbox-broker/broker.db"

[runners.main]
socket = "/run/sb-runner/api.sock"

[budgets.default]

[agents.assistant]
budget = "default"
listen = { path = "/run/sandbox-broker/assistant/api.sock", uid = "assistant" }
```

- `db_path`: the broker's database, in the directory systemd gives the service (`StateDirectory=sandbox-broker`, so `/var/lib/sandbox-broker`).
- `[runners.main] socket`: where the runner listens. The same path as the runner's `listen.path`.
- `[budgets.default]`: a budget. Empty, it sets no cap; every agent must name one.
- `[agents.assistant]`: one client. `listen` is its own socket, and `uid` the only user that may connect to it: the socket is the client's identity, and there is no token.

The keys the file leaves out have defaults: a session may run 30 minutes in
all, extends included, and one extend adds at most 10 (`timeout_max_ms`,
`extend_max_ms`).

`sandbox-broker --check-config /etc/sandbox-broker/config.toml` prints the most this agent may ask:
`agents: assistant 24 (1024 MiB mem, 4096 MiB disk, 8 workspaces, runner main); 24 long calls in all`.
A sandbox is 512 MiB of memory and a 2048 MiB disk unless the create asks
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
3584 MiB, and a guest costs its memory and 192 MiB more: five guests of
the default 512 MiB fit (3520), a sixth does not. `[limits] mem_budget_mib`
raises it.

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

The client's steps. Its own tooling runs as `assistant`, the user its
`uid` names: the socket is that user's, and hostside defaults to
`/run/sandbox-broker/$USER/api.sock`, so the client passes no options.
Here `sudo -u assistant` stands in for that tooling:

```sh
box=$(sudo -u assistant hostside new --task hello)   # prints the name, one line
sudo -u assistant hostside run "$box" -- sh -c 'uname -a > /work/sandbox/uname.txt'
sudo -u assistant hostside cp "$box:/work/sandbox/uname.txt" .
sudo -u assistant hostside rm "$box"
```

`new` prints the sandbox's name, one line, so `box=$(hostside new …)` holds
it. `run` streams the command's output as it comes and exits with the
command's own status. `cp` takes a file or a directory in and brings a file
out; one side is `BOX:PATH`. `rm` deletes the sandbox and its workspace.

## 2. Install dependencies

The sandbox may open the network to a registry's hosts, and the broker
closes it again.

`examples/02-install-dependencies/config.toml` adds:
```toml
widen = "own-profiles"
profiles.deps-npm = { allow = ["registry.npmjs.org"] }
```

- `profiles.<name>`: a named list of hosts. The proxy on the host lets the guest reach these and refuses every other.
- `widen = "own-profiles"`: a running sandbox may move between `deny-all` and the agent's own profiles. The default, `tighten-only`, lets it only narrow.

The file also carries commented profiles other installs asked for
(Playwright's browser CDN, Prisma's engines, a rustup toolchain), each with
the why of its being opt-in: uncomment the ones your projects need.

Nothing else changes: the runner's file is the same. An opened profile is
cut back to `deny-all` after 900 s (`[sweep] network_open_secs`), or after
the profile's own `open_secs`.

Restart the broker with this config, create a sandbox and move it onto the
profile:

```sh
box=$(sudo -u assistant hostside new --task deps)
sudo -u assistant hostside profile "$box" deps-npm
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

This file goes to `/etc/sb-cap/config.toml`, the path the gateway's unit
starts it with (deploy/sb-cap.service).

- `[listen]`: `front_sock`, where each guest's capability front connects; `register_sock`, where the runner registers a guest and its grants; and `runner_uid`, the one user that may register.
- `[upstreams.github]`: where the credential is. The App's id, its installation id for each owner, and its key file. Make the App as [*Registering the GitHub App*](cap.md#registering-the-github-app) says; its steps put the private key at the path `private_key_file` names, owned by `sb-cap`, mode 0400 — the gateway refuses a key its group or anyone else can read.
- `[capabilities."<name>"]`: one thing a holder may do. Together they are the menu. `permissions` is what the minted token is cut down to; `ceiling` is the most any grant of it may allow; it has no default.
- `git.push` takes only branches under `branch_prefix`; `github.pr` only pull requests whose head is under `github_pull_head_prefix`, and only the body keys listed.

`/run/sb-cap`, the gateway's socket directory, is the program's own
tmpfiles line, in the `/etc/tmpfiles.d/sb-cap.conf` the install put in
place; the example adds none for it. (A host agent that called the gateway
itself would have its directory's line in
`/etc/tmpfiles.d/sb-cap-callers.conf`: [config-cookbook.md](config-cookbook.md),
setup 5.)

`examples/03-open-a-pull-request/runner.toml` adds:
```toml
cap_service_uid = "sb-cap"
```

The gateway's user, by name (a number, `id -u sb-cap`'s, works too). Setting
it turns capabilities on, and the rest takes defaults: the front binary
beside the runner's own (`sb-cap-front` in the runner's directory, which a
deploy puts at `/opt/sb-runner`), the fronts' uid base 920000, and the two
sockets, the gateway's `[listen]` paths.

`examples/03-open-a-pull-request/config.toml` adds:
```toml
[agents.assistant.scopes.pr]
repos = ["example-org/example-repo"]
branch_prefix = "bot/"

[agents.assistant.grants."git.fetch"]
scope = { repos = ["example-org/example-repo"] }

[agents.assistant.grants."git.push"]
scope = "pr"

[agents.assistant.grants."github.pr"]
scope = "pr"
```

A grant gives this agent's sandboxes one capability of the menu, narrowed
by `scope`: here one repository, and branches under `bot/`. The names must
be the menu's. Two grants share one scope, so it is named once in
`[agents.assistant.scopes.pr]` and they take it as `scope = "pr"`.

A create names the grants it wants. With none named it gets none here:
this agent has no `default_grant_set`.

```sh
box=$(sudo -u assistant hostside new --task pr --grant git.fetch --grant git.push --grant github.pr)
sudo -u assistant hostside run "$box" -- git clone cap::github/example-org/example-repo
```

Recipe 1 in [recipes.md](recipes.md) runs the whole
path, the refusals included.

## 4. A model CLI inside

A coding CLI runs in the sandbox with the network at `deny-all`. Its model
calls go through the gateway, which adds the key. This setup needs a bundle
image — a read-only ext4 image holding the CLI, which the runner mounts
into the guest at `/opt/bundle` — and nothing in the repository builds one
but the proof script's step ([scripts/kvm_proof.sh](../scripts/kvm_proof.sh)),
which is these four lines:

```sh
mkdir -p /tmp/claude-root && cp claude /tmp/claude-root/claude   # the CLI's file, one file in the image's root
mke2fs -q -d /tmp/claude-root -t ext4 -F -b 4096 /var/lib/sb-runner/images/claude-bundle.ext4 640M
chown 0:0 /var/lib/sb-runner/images/claude-bundle.ext4
chmod 0444 /var/lib/sb-runner/images/claude-bundle.ext4
```

The image lands on the runner's `state_dir`'s filesystem, root's, 0444.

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

`bundle = "claude-bundle"` in `[agents.assistant]` names it, and the grant
turns the route on:

`examples/04-model-cli/config.toml` adds:
```toml
[agents.assistant.grants."model.messages"]
```

The grant has no scope: the route names no repository. What the client sets
for each command — the relay, the base URL, a dummy key — is in
[config-cookbook.md](config-cookbook.md), setup 4; recipe 4 runs it.

```sh
box=$(sudo -u assistant hostside new --task fix --grant model.messages)
sudo -u assistant hostside run "$box" -- sh -c 'cp /opt/bundle/claude /work/sandbox/claude && chmod 0755 /work/sandbox/claude && HOME=/home/sandbox /work/sandbox/claude --version'
sudo -u assistant hostside rm "$box"
```

(The bundle is read-only, so the CLI is copied to the workspace to run it.)

## The raw API

`hostside` is a thin client: every step above is one HTTP call on the
socket. The create of setup 1, raw:

```sh
curl -s --unix-socket /run/sandbox-broker/assistant/api.sock \
  -X POST http://broker/v1/sandboxes -d '{"task":"hello"}'
```

The routes, way by way, are [Ways out](../site/docs/src/channels.md); the
whole API — bodies, refusals, caps — is the [API
specification](../SPEC.md).

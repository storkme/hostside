# Quickstart: the config, from nothing

*Four setups, each one idea more than the one before. The files are in
[examples/](../examples/), complete: every key they leave out has a default.
A test loads each of them through the program that reads it, and holds this
page to the files.*

| setup | files | lines | new idea |
|---|---|---|---|
| 1. [Run commands](#1-run-commands) | 3 | 22 | a client, a sandbox, no network |
| 2. [Install dependencies](#2-install-dependencies) | 8 | 185 | a network profile, opened for a while |
| 3. [Open a pull request](#3-open-a-pull-request) | 4 | 79 | the capability gateway, and grants |
| 4. [A model CLI inside](#4-a-model-cli-inside) | 4 | 99 | a second upstream, and a bundle |

*Files and lines count every file of the setup's directory under
[examples/](../examples/) (setup 2 includes its two recipes), and every line
in them, comments and blank lines too.*

This page is the config and nothing else. Building the programs, the
kernel and the image, and installing them, is [install.md](install.md)'s:
`scripts/install.sh` puts the units and the tmpfiles lines of the programs'
own directories (`/run/hostside`, `/run/hostside-gateway`) in place, makes the
users `hostside` and `hostside-gateway`, and installs the client, `hostside`,
at `/usr/local/bin/hostside` (its manual is [cli.md](cli.md)). The client
users, and the tmpfiles
lines of the clients' socket directories (`/etc/tmpfiles.d/hostside-clients.conf`,
and `/etc/tmpfiles.d/hostside-gateway-callers.conf` for a host caller of the gateway),
are yours to make.
[config-cookbook.md](config-cookbook.md) has more setups, as additions to
deploy/'s fuller files, and [config-map.md](config-map.md) says which values
must agree across the files. Using a host from another machine, through an
SSH forward of a client's socket, is [remote.md](remote.md)'s.

Once the files are in place, before the units start, run `hostside-check`,
as root (`sudo hostside-check`; `sudo scripts/install.sh --check` runs it
after the three programs' own checks, and an install ends with it). Each
program's `--check-config` reads its own file alone, so a grant that is not
on the gateway's menu, or over its ceiling, a runner socket the broker does
not name, a bundle, a memory, a disk, a vCPU count or a session length the
runner refuses, all pass them and fail at the first create.
`hostside-check` runs the three checks, then reads the files together and
names each mistake by its file and key (`error: /etc/hostside/config.toml:
clients.assistant.grants."git.puush": not on the gateway's menu (has: …)`),
and its last line must begin `hostside-check: no errors, no warnings` before anything starts; it may go on to say what was not checked (`; N notes said what was not checked`), and off the host a successful run also says `; partial (--off-host)` and what that leaves owed. It takes
the installed paths by default; `--broker`, `--runner` and `--gateway` name
others, and a runner or gateway file that is not there is no error (a note
says which checks were skipped). Where the files are written on another
machine than the host, `hostside-check --off-host` (with the three paths; a
file whose path is not given is not read, and the last line names it) does
the comparing there, without the users and paths only the host has, and says
on its last line that it was partial: run it again on the host, as root,
before the units start. A gateway file with a `conf_dir` is not checked at all
there unless its fragments come too: `--gateway-conf-dir DIR` reads them from a
copy on that machine.

## The short way: `--starter`

For one person on one machine, the installer can write a config itself. One
command downloads the latest release, checks it and installs it so
([install.md](install.md), *One line*):

```sh
curl -fsSL https://hostside.dev/install.sh | sh
```

From an unpacked release download or a built checkout (both in
[install.md](install.md)), the same is `sudo scripts/install.sh --starter`,
from your own user. Then:

```sh
box=$(hostside new)
hostside run "$box" -- uname -a
hostside rm "$box"
```

It installs, writes `/etc/hostside/config.toml`, `/etc/hostside/runner.toml`
(sized to the machine) and your line of `hostside-clients.conf`, and starts
the broker and the runner. A sandbox has no network unless you name a host
(`hostside new --allow api.example.com`). Your client is `trusted`, so it
may keep sandboxes and hold environments already; do not hand its socket to
an agent that takes instructions from strangers. It refuses where a config is already there:
[install.md](install.md), *`--starter`*, says when and what it writes.

It also writes
`/etc/hostside-gateway/config.toml` and starts the gateway, which offers
nothing of its own: list a service and its key in your own
[capabilities file](capabilities-file.md), and a sandbox can call the service
while the key stays outside it. (A host first set up with 0.4.0 has no gateway:
[install.md](install.md) has the commands that add it.)

The setups below are the config by hand.

## 1. Run commands

One client, `assistant`: in the config, one client. It gets sandboxes with
no network and no capability. Two programs: the broker, which the client
talks to, and the runner, which boots the microVMs.

`examples/01-run-commands/config.toml`:
```toml
db_path = "/var/lib/hostside/broker.db"

[runners.main]
socket = "/run/hostside-runner/api.sock"

[budgets.default]

[clients.assistant]
budget = "default"
listen = { path = "/run/hostside/assistant/api.sock", uid = "assistant" }
timeout_default_ms = 300000   # 5 min: a create without --timeout; at most timeout_max_ms
```

- `db_path`: the broker's database, in the directory systemd gives the service (`StateDirectory=hostside`, so `/var/lib/hostside`).
- `[runners.main] socket`: where the runner listens. The same path as the runner's `listen.path`.
- `[budgets.default]`: a budget, the caps the clients that name it share. Empty, it sets no cap. A client that names none has a budget of its own with no cap, and shares none.
- `[clients.assistant]`: one client. `listen` is its own socket, and `uid` the only user that may connect to it: the socket is the client's identity, and there is no token.

The keys the file leaves out have defaults: a session may run 30 minutes in
all, extends included, and one extend adds at most 10 (`timeout_max_ms`,
`extend_max_ms`). A create without `--timeout` lives 5 minutes, unless
`timeout_default_ms` says otherwise.

`/opt/hostside/hostsided --check-config /etc/hostside/config.toml` prints the most this client may ask:
`clients: assistant 24 (1024 MiB mem, 4096 MiB disk, 8 workspaces, runner main); 24 long calls in all`.
A sandbox is 512 MiB of memory and a 2048 MiB disk unless the create asks
otherwise, and its network is `deny-all`: no hostname at all.

`examples/01-run-commands/runner.toml`:
```toml
listen = { path = "/run/hostside-runner/api.sock", uid = "hostside" }
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/vmlinux-6.18.62"
image = "/var/lib/hostside-runner/images/sandbox-base.ext4"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 4
```

- `listen`: the runner's socket, and the one user that may connect: the broker's.
- `state_dir`: the guests' disks. `kernel` and `image` must be on its filesystem.
- `jailer`, `firecracker`, `proxy`: the programs a guest is run with.
- `vm_uid_base`, `proxy_uid_base`: slot *n*'s guest and its proxy run as these uids plus *n*. Ranges no other user is in.
- `slots`: guests at once, at most.

`slots` binds first here: four guests of the default 512 MiB are 2816 MiB
against the runner's default budget of 3584 MiB. A guest costs its memory and
192 MiB more, so with more slots memory would bind: five guests fit (3520), a
sixth does not. `[limits] mem_budget_mib` raises it.

`examples/01-run-commands/hostside-clients.conf`:
```text
d /run/hostside/assistant  2750 hostside assistant -
```

The client's socket directory, one line per client, which goes in
`/etc/tmpfiles.d/hostside-clients.conf`: the install wrote that file
as a commented template and never replaces it, and `assistant` is a user
you make. (`/run/hostside` itself is the program's line, in the
`/etc/tmpfiles.d/hostside.conf` the install put in place.) The
broker makes the socket 0660, and the leading 2 (setgid) gives it the
directory's group, the client's: without it the socket would be the
broker's group and the client could not connect.

The client's steps. Its own tooling runs as `assistant`, the user its
`uid` names: the socket is that user's, and hostside defaults to
`/run/hostside/$USER/api.sock`, so the client passes no options.
Here `sudo -u assistant` stands in for that tooling:

```sh
box=$(sudo -u assistant hostside new --task hello)   # the name on stdout
sudo -u assistant hostside run "$box" -- sh -c 'uname -a > /work/sandbox/uname.txt'
sudo -u assistant hostside cp "$box:/work/sandbox/uname.txt" .
sudo -u assistant hostside rm "$box"
```

For client `assistant`, the first plain create is `assistant-1`.
With environment `py-deps`, `new --environment py-deps` and `up` count
from `py-deps-1` instead. Choose an exact name with `new --name review`
or `up --name review`. Each client keeps its own names forever, even
after deletion. Automatic numbering skips names already used.
`hostside shell review` shows `sandbox@review:/work/sandbox$` by default.

`new` puts the sandbox's name on stdout, one line, so `box=$(hostside new …)`
holds it. Unless `--json` is given, it prints two stderr lines: whether the
workspace is kept and its effective expiry after stopping, then when the
session ends. A client that may not keep sandboxes gets a throwaway and an
explanatory first line. `run`
streams the command's output as it comes and exits with the
command's own status. `cp` takes a file or a directory in and brings a file
out; one side is `BOX:PATH`. `rm` deletes the sandbox and its workspace.

**This client's sandboxes are not kept.** A plain client's sandbox is
deleted when it stops, whether by `hostside stop`, by an idle stop or at the
end of its session, and there is nothing to resume. It can hold no
environment either, so `hostside environment build` and `hostside up` are
refused. To allow both, add these to `[clients.assistant]` and restart the
broker:

```toml
persistent_allowed = true
max_persistent = 2      # kept sandboxes at once; a build uses one while it runs
environments_max = 2    # environments at once
```

[config-cookbook.md](config-cookbook.md), setups 2 and 6, show these among
deploy/'s settings. A `trusted` client, such as the one `--starter` writes,
may do both already.

If the client is a tool you run as yourself, a trusted client is shorter than
the lines above: [config-cookbook.md](config-cookbook.md), setup 8.

## 2. Install dependencies

The sandbox may open the network to a registry's hosts, and the broker
closes it again.

`examples/02-install-dependencies/config.toml` adds:
```toml
[profiles.deps-npm]
allow = ["registry.npmjs.org"]

[profiles.deps-py]
allow = ["pypi.org", "files.pythonhosted.org"]

[clients.assistant]
budget = "default"
listen = { path = "/run/hostside/assistant/api.sock", uid = "assistant" }
timeout_default_ms = 300000   # 5 min: a create without --timeout; at most timeout_max_ms
widen = "own-profiles"
profiles = ["deps-npm", "deps-py"]
```

- `[profiles.<name>]`: a named list of hosts, defined once at the top of the file. The proxy on the host lets the guest reach these and refuses every other. It also reads each connection's first TLS record and holds its server name to the name asked for (the runner's `tls_name_check`, `enforce` by default), so for a name served from an edge shared with other sites the list is that name and not the whole edge.
- `profiles = ["<name>", ...]`: the names this client may use. An unknown or duplicate name, or `deny-all` in the list, is a load error. No key or an empty list means `deny-all` alone. The former per-client table and map forms are refused with `client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name).
- `widen = "own-profiles"`: a running sandbox may move between `deny-all` and the client's own profiles. The default, `tighten-only`, lets it only narrow.

The file also carries commented profiles other installs asked for
(Playwright's browser CDN, Prisma's engines, a rustup toolchain), each with
the why of its being opt-in: uncomment the ones your projects need, then add
each name to the client's `profiles` list too.

Nothing else changes: the runner's file is the same. An opened profile is
cut back to `deny-all` after 900 s (`[sweep] network_open_secs`), or after
the profile's own `open_secs`.

Restart the broker with this config (`sudo systemctl restart hostsided`),
create a sandbox and move it onto the profile:

```sh
box=$(sudo -u assistant hostside new --task deps)
sudo -u assistant hostside profile "$box" deps-npm
```

### A Python project's tests

`deps-py` is the same thing for Python: PyPI's two hosts. A virtual
environment in the workspace belongs to the sandbox's user, so nothing here
needs `--sudo`. With the project in `my-project/`, where `assistant` can read
it:

```sh
box=$(sudo -u assistant hostside new --task tests --timeout 15m)
sudo -u assistant hostside cp my-project "$box:/work/sandbox/my-project"
sudo -u assistant hostside profile "$box" deps-py
sudo -u assistant hostside run "$box" -- sh -c 'cd /work/sandbox/my-project && python3 -m venv .venv && .venv/bin/pip install -e ".[test]"'
sudo -u assistant hostside profile "$box" deny-all
sudo -u assistant hostside run "$box" -- sh -c 'cd /work/sandbox/my-project && .venv/bin/python -m pytest'
sudo -u assistant hostside rm "$box"
```

`".[test]"` is the project and its `test` extra; for a project that lists its
dependencies in a file, install `-r requirements.txt pytest` instead. Without
the virtual environment `pip` installs under the user's `~/.local`, whose
`bin` is not on `PATH`.

### The dependencies, kept for the next sandbox

So that the next sandbox installs nothing, put the dependencies in an
[environment](recipes.md). This needs the three lines of
[setup 1](#1-run-commands) that let the client keep sandboxes and hold
environments. A recipe is a directory, here `py-deps/`, with two files;
`setup.sh` runs as root and must be executable.

`py-deps/recipe.toml`:
```toml
setup = "setup.sh"
profile = "deps-py"       # open while setup.sh runs

[sandbox]
profile = "deny-all"      # what a sandbox made from it gets
```

`py-deps/setup.sh`:
```sh
#!/bin/sh
set -eu
python3 -m venv /opt/venv
/opt/venv/bin/pip install pytest itsdangerous    # your project's dependencies
```

```sh
chmod +x py-deps/setup.sh
sudo -u assistant hostside environment build py-deps ./py-deps
box=$(sudo -u assistant hostside new --environment py-deps)
sudo -u assistant hostside cp my-project "$box:/work/sandbox/my-project"
sudo -u assistant hostside run "$box" -- sh -c 'cd /work/sandbox/my-project && PYTHONPATH=src /opt/venv/bin/python -m pytest'
sudo -u assistant hostside rm "$box"
```

`/opt/venv` is root's: the tests run from it as the sandbox's user, and
adding a package to it later takes `hostside run --sudo` with `deps-py` open.
`PYTHONPATH=src` is for a project that keeps its code under `src/`; the
environment holds the dependencies and not the project itself.

## 3. Open a pull request

The sandbox clones one repository, pushes branches under `bot/` and opens
pull requests from them. The credential is a GitHub App's key, held by a
third program, the capability gateway (`hostside-gateway`); the guest holds nothing.

`examples/03-open-a-pull-request/hostside-gateway.toml`:
```toml
db_path = "/var/lib/hostside-gateway/audit.db"

[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
runner_uid = "root"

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

This file goes to `/etc/hostside-gateway/config.toml`, the path the gateway's unit
starts it with (deploy/hostside-gateway.service).

- `[listen]`: `front_sock`, where each guest's capability front connects; `register_sock`, where the runner registers a guest and its grants; and `runner_uid`, the one user that may register.
- `[upstreams.github]`: where the credential is. The App's id, its installation id for each owner, and its key file. Make the App as [*Registering the GitHub App*](cap.md#registering-the-github-app) says; its steps put the private key at the path `private_key_file` names, owned by `hostside-gateway`, mode 0400 — the gateway refuses a key its group or anyone else can read.
- `[capabilities."<name>"]`: one thing a holder may do. Together they are the menu. `permissions` is what the minted token is cut down to; `ceiling` is the most any grant of it may allow; a key of it left out takes its kind's default ([cap.md](cap.md), *Each kind's default ceiling*).
- `git.push` takes only branches under `branch_prefix`; `github.pr` only pull requests whose head is under `github_pull_head_prefix`, and only the body keys listed.

`/run/hostside-gateway`, the gateway's socket directory, is the program's own
tmpfiles line, in the `/etc/tmpfiles.d/hostside-gateway.conf` the install put in
place; the example adds none for it. (A host caller that called the gateway
itself would have its directory's line in
`/etc/tmpfiles.d/hostside-gateway-callers.conf`: [config-cookbook.md](config-cookbook.md),
setup 5.)

`examples/03-open-a-pull-request/runner.toml` adds:
```toml
cap_service_uid = "hostside-gateway"
```

The gateway's user, by name (a number, `id -u hostside-gateway`'s, works too). Setting
it turns capabilities on, and the rest takes defaults: the front binary
beside the runner's own (`hostside-gateway-front` in the runner's directory, which a
deploy puts at `/opt/hostside-runner`), the fronts' uid base 920000, and the two
sockets, the gateway's `[listen]` paths.

`examples/03-open-a-pull-request/config.toml` adds:
```toml
[clients.assistant.scopes.pr]
repos = ["example-org/example-repo"]
branch_prefix = "bot/"

[clients.assistant.grants."git.fetch"]
scope = { repos = ["example-org/example-repo"] }

[clients.assistant.grants."git.push"]
scope = "pr"

[clients.assistant.grants."github.pr"]
scope = "pr"
```

A grant gives this client's sandboxes one capability of the menu, narrowed
by `scope`: here one repository, and branches under `bot/`. The names must
be the menu's. Two grants share one scope, so it is named once in
`[clients.assistant.scopes.pr]` and they take it as `scope = "pr"`. Neither
program can see a name that is not on the menu, each reading its own file
alone: `hostside-check` reads the two together and says so (the runner's
file too, which must have capabilities on for a client with grants).

A create names the grants it wants. With none named it gets none here:
this client has no `default_grant_set`.

```sh
box=$(sudo -u assistant hostside new --task pr --grant git.fetch --grant git.push --grant github.pr)
sudo -u assistant hostside run "$box" -- git clone cap::github/example-org/example-repo
```

Walkthrough 1 in [walkthroughs.md](walkthroughs.md) runs the whole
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
mke2fs -q -d /tmp/claude-root -t ext4 -F -b 4096 /var/lib/hostside-runner/images/claude-bundle.ext4 640M
chown 0:0 /var/lib/hostside-runner/images/claude-bundle.ext4
chmod 0444 /var/lib/hostside-runner/images/claude-bundle.ext4
```

The image lands on the runner's `state_dir`'s filesystem, root's, 0444.

`examples/04-model-cli/hostside-gateway.toml` adds:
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

A second upstream, with the key in a header from a file, and one route of
it. Anything in a sandbox that holds the grant can spend the key, and what
it sends leaves for the provider whatever the network profile.

`examples/04-model-cli/runner.toml` adds:
```toml
bundles = { claude-bundle = "/var/lib/hostside-runner/images/claude-bundle.ext4" }
```

`bundle = "claude-bundle"` in `[clients.assistant]` names it, and the grant
turns the route on:

`examples/04-model-cli/config.toml` adds:
```toml
[clients.assistant.grants."model.messages"]
```

The grant has no scope: the route names no repository. What the client sets
for each command — the relay, the base URL, a dummy key — is in
[config-cookbook.md](config-cookbook.md), setup 4; walkthrough 4 runs it.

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
curl -s --unix-socket /run/hostside/assistant/api.sock \
  -X POST http://broker/v1/sandboxes -d '{"task":"hello"}'
```

The routes, way by way, are [Ways out](../site/docs/src/channels.md); the
whole API — bodies, refusals, caps — is the [API
specification](../SPEC.md).

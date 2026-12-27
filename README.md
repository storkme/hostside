# hostside

Let an agent run code without handing it your keys.

hostside gives each client a Firecracker microVM of its own, on a Linux
host you run. Here a *client* is one identity of the broker: your tooling,
with a Unix socket of its own (`hostside-agent`, the program that is PID 1 in
every guest, is not that). The machine has a disk and a toolchain and nothing worth
stealing: no network card and, by default, no token or key. (The broker puts
none there, and refuses a command whose arguments or environment hold a
credential's shape. An operator can deliberately let named environment
variables of a command carry a credential into a guest, with
`secret_env_allow`. What a client uploads is taken as sent, and an operator
can have uploads that hold a credential's shape refused, with
`uploads_secret_check`; SPEC.md describes both.) Data can reach
anything beyond the host in exactly three ways, and each one is a process on
the host that checks, limits and records what goes through. The runner also
keeps each guest's serial console in a file on the host, readable by root
alone ([docs/runner.md](docs/runner.md)).

1. **Control.** Your tooling calls the broker's HTTP API to create a sandbox,
   run commands in it, put files in and read results out. The sandbox cannot
   start a call; it only answers.
2. **Network.** A proxy on the host lets a sandbox reach the hostnames its
   profile lists, and none by default.
3. **Capabilities.** A gateway on the host carries out named operations (a
   push to a branch, one API request) with credentials that stay on the host.

An agent that runs code runs what its model was talked into running, and a
README, a web page or a dependency's install script can steer it. The usual
answer is a token in the sandbox and an open network. Here, by default, the
credential stays on the host, the sandbox asks for one named thing, and the host checks
the request against what you allowed, does it, and keeps a record.
The landing page tells this with pictures. The broker has no
model in it and never reads command output it is not streaming to the client
that asked.

**Status: alpha.** It is self-hosted and runs on Linux with KVM only (x86-64
or arm64; on arm64 it has been tested on one machine type, AWS Graviton2).
It has had no outside security review and has not been audited. Read
[Security](#security) before you rely on it for anything.

## The parts

| part | what it is | read |
|---|---|---|
| broker (`crates/broker`) | the `/v1` API your tooling calls; caps, usage ledger and private audit in SQLite; the sweep of orphaned and expired sandboxes | [SPEC.md](SPEC.md) |
| runner (`crates/runner`) | starts and ends Firecracker guests through the jailer, their disks and deadlines, on a Unix socket API | [docs/runner.md](docs/runner.md) |
| guest agent (`crates/agent`, `hostside-agent`) | PID 1 of a guest: the protocol over vsock, detached commands, the loopback bridge | [docs/engine.md](docs/engine.md) |
| per-guest proxy (`crates/proxy`) | a checking SOCKS5 proxy, one process per guest, the guest's only way to the network | [docs/runner.md](docs/runner.md) |
| capability gateway (`crates/cap-gateway`, `hostside-gateway`) | judges each capability call against a menu and a grant, then carries it out | [docs/cap.md](docs/cap.md) |
| config check (`crates/check`, `hostside-check`) | the broker's, the runner's and the gateway's configs read together: what passes each program's own `--check-config` and fails at the first create | [docs/config-map.md](docs/config-map.md) |

[docs/layout.md](docs/layout.md) maps the source tree. Why it is built so is
in [docs/decisions/](docs/decisions/); [docs/README.md](docs/README.md) says
which document is the authority for what.

The broker speaks to its runners alone, each over its Unix socket, and to a
guest's agent through the runner's `open`: it dials nothing on the network.
`/opt/hostside/hostsided --check-config [PATH]` validates a config, refuses a key the
broker no longer knows, and starts nothing. Each program's `--check-config`
reads its own file alone; `hostside-check` (as root) runs the three and then
reads the three configs together, which is where a grant off the gateway's
menu or a runner socket the broker does not name shows.
A create boots a guest in about
1.8 s on the first host it was deployed to ([docs/runner.md](docs/runner.md),
[*Proving it*](docs/runner.md#proving-it)).

## Install

On Linux, x86-64 or arm64, with KVM and systemd:

```sh
curl -fsSL https://hostside.dev/install.sh | sh
```

[The script](site/install.sh) downloads the latest release, checks it, and runs its
installer with `sudo`, which sets hostside up for you and starts it. It needs no Docker
and no Rust. [docs/install.md](docs/install.md) has what it needs, the same steps by
hand, upgrades and removal. The rest of this page is for building from the source.

## Requirements

- Linux on x86-64 or arm64 with KVM: `/dev/kvm`, and cgroups v2. A guest's vsock needs
  no module or device on the host (it is Firecracker's own, over a Unix
  socket in the guest's jail), so `vhost_vsock` may stay unloaded. The
  runner runs as root (Firecracker's jailer needs it: it chroots and drops
  privileges before starting Firecracker) and gives each guest and each
  proxy a uid of its own.
- Docker with buildx, to build the guest image from a checkout and to run the live
  proof. Installing a release needs none. On
  Ubuntu `apt-get install docker.io docker-buildx`: `docker.io` alone has no
  BuildKit builder, which the image's Dockerfile needs. Docker's own packages
  work too (`docker-ce` with `docker-buildx-plugin`).
- Rust 1.100.1, through rustup: `rust-toolchain.toml` pins it, and rustup
  installs it at the first `cargo` in the checkout. Add the
  musl target of your architecture for `hostside-agent`, from inside the
  checkout, so that it goes to that toolchain and not your default one
  (`rustup target add "$(uname -m)-unknown-linux-musl"`). CI, a release and the
  guest image all build with that one version; the workspace uses edition
  2021.
- A C compiler and `strip` (on Ubuntu, `build-essential`): some crates compile
  C, and Rust links with it.
- `image/fetch-kernel.sh` downloads Firecracker's CI kernel 6.18.62 (28 MB)
  from `s3.amazonaws.com`, checked against a SHA-256 pinned in the script,
  and Firecracker v1.18.0 from its GitHub release, checked against
  SHA-256s pinned there too. Both go into `~/.cache/hostside/` by default
  (`$XDG_CACHE_HOME/hostside/` if that is set).
- Disk, roughly: 5 GB for a release build's `target/`, 2.2 GB for the docker
  image, and 1.6 GB for the guest's filesystem (`image/out/sandbox-base.ext4`,
  a sparse 4 GiB file). The tests leave small directories behind in the temp
  directory (`$TMPDIR`, else `/tmp`).

What each activity needs:

| activity | needs |
|---|---|
| `cargo test --workspace --locked` | the pinned Rust (through rustup) and a C linker; no KVM, docker or network at run time |
| `image/fetch-kernel.sh` | `curl`, `sha256sum`, `sed`, `grep`, `tar`, network access to the two hosts above |
| `image/build.sh` | docker with buildx; cargo with the musl target (it builds `hostside-agent` and four helpers, `git-remote-cap`, `hostside-gateway-relay`, `hostside-cap-mcp` and `hostside-pty`, static); `strip`; `taskset`; `git` (it stamps the build with the commit); network access for the docker build, which installs Ubuntu packages and downloads Rust and Node; root inside a container, which docker gives |
| `scripts/kvm_proof.sh` | the above done first; `/dev/kvm`, cgroups v2; a user who can run docker, who need not be able to open the device (docker's daemon, as root, gives it to the container). The container it starts runs the image `image/build.sh` tagged `sandbox-base:local` (or `HOSTSIDE_IMAGE_TAG`), which holds the Python 3, Git, OpenSSL, curl and e2fsprogs the script needs; the script builds and pulls nothing itself |

## Build and test

```sh
cargo build --release --locked
cargo test --workspace --locked
```

Run the tests as an unprivileged user: the gateway, the proxy and the
capability front each refuse to run as root. The broker binary is dynamic
glibc: `target/release/hostsided`. On a machine shared with other work,
`taskset -c 0-3` and `-j 4` keep cargo to four cores (optional).

The tests run the real broker against a fake runner in
[crates/broker/tests/common/fake_runner.rs](crates/broker/tests/common/fake_runner.rs): the runner's API
on a Unix socket, guests in memory, and behind `open` a fake agent
([crates/broker/tests/common/fake_runner/agent.rs](crates/broker/tests/common/fake_runner/agent.rs))
that speaks the real protocol through `hostside-proto` (`crates/proto`, the frame
codec and bodies the agent itself speaks). `SBX_LOG=debug` shows the
broker's log in a test.

[contract/broker/](contract/broker/) is client <-> broker, recorded by the same
tests driving the real broker: a top-level array of `{request, response}`,
with `client` and `listener` (always `unix`) on each request, and no
headers. Broker-made times and a command's measured `duration_ms` are
pinned. The scenarios run
with deploy/config.toml's caps and the sample clients' profiles, except
the refusals scenario, which uses 4 KiB upload and stream caps so
`broker_too_large` and `broker_stream_cap` fit in a fixture, one long call
a client so the refusal past `long_calls_max` does, and a small CPU budget,
so every `cap` word a client can meet is in it. Between them the files hold
every refusal code but `broker_internal` and `broker_client_gone` (which no
client ever receives: it is logged when a client hangs up on a read or while
a create or resume waits for room), `broker_held`, `broker_protected` and
`broker_conflict` (which the broker does send, and which no contract file
shows yet), and `broker_resume_policy`, reserved and never sent. The files are golden: a run that differs fails, and leaves what it
got in `target/contract-broker-<name>.json`. After an intended change:

```sh
UPDATE_CONTRACT=1 cargo test -p hostsided --test contract
git diff contract/broker/
```

`contract/runner/` is planned, not done: the proof has run, but the runner's
exchanges are not recorded there, and the fake runner is not yet checked
against real ones.

`scripts/scrub.sh` is a lint for host names, addresses, email addresses and
the shape of keys and tokens in the tree; CI runs it, and
[CONTRIBUTING.md](CONTRIBUTING.md) says how.

## Try it

[scripts/kvm_proof.sh](scripts/kvm_proof.sh) is the live proof: real
Firecracker, the jailer, cgroups v2, the runner, the proxy, the capability
front, the broker and the gateway, inside a docker container that holds the
runner unit's capabilities and `/dev/kvm`, with docker's seccomp and
AppArmor profiles off for the container (it is not `--privileged`), with a stand-in
code host in GitHub's place. It runs `scripts/cap_smoke.py` across its
phases. A default run leaves out the last one, which runs Anthropic's CLI in
a guest against the stand-in model API: it needs that CLI's executable, named
in `HOSTSIDE_CLAUDE_BIN`. Its header lists every environment variable. Build what
it needs first; it runs no cargo and builds no image:

```sh
image/fetch-kernel.sh   # the kernel and Firecracker, into the cache directory
image/build.sh          # the guest agent, docker build, export, mke2fs -d
cargo build --release --locked
scripts/kvm_proof.sh
```

The proof wants the whole-workspace build, the one of *Build and test*. A
build of named packages (`-p`) turns one shared crate's features on
differently, so cargo compiles the broker and the gateway again, and the
binaries are not the ones the tests were built with.

A pass prints `Summary: N/N checks passed`, the two numbers the same, and
exits 0. That line is not the last one: the stack's logs follow it, so search
the output for `Summary:`. A run takes about a minute once everything is
built (48 s on a desktop machine, 2026-12-06).

Before the stack starts, the run prints the files it proves, as sha256sum lines
under `kvm_proof: files under proof` (every file of the release directory as
`release/<name>`, and `image/sandbox-base.ext4`, sorted as `LC_ALL=C sort
SHA256SUMS` sorts a release's) and `kvm_proof: also used`
(the firecracker, jailer and kernel by absolute path). The copies the proof
runs must match those hashes, and after the last check every listed file is
hashed again: a change fails the run and names the file, and a clean run prints
`kvm_proof: files unchanged after the proof` before the logs.

You need a user who can run docker. That user need not be able to open
`/dev/kvm` (need not be in group `kvm`): docker's daemon, as root, gives the
container the device. No credential outlives the run: the stand-in App's key
is made inside the container and goes with it.

To develop a consumer against a real stack, `HOSTSIDE_HOLD=1` sets the same stack
up and, in place of the smoke test, stays up:

```sh
HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_DIR=/path/to/a/directory/of/yours scripts/kvm_proof.sh
```

It defines one client, `dev`, whose API socket is `$HOSTSIDE_HOLD_DIR/dev/api.sock`
and whose caller is your uid, prints a block saying so, and stops when
`$HOSTSIDE_HOLD_DIR/stop` exists, on SIGTERM, or after `HOSTSIDE_HOLD_MAX_SECS` (12 hours
by default). [docs/cap.md](docs/cap.md), [*A local stack to develop a consumer
against*](docs/cap.md#a-local-stack-to-develop-a-consumer-against), has the details. The image is described in
[image/README.md](image/README.md).

Once it has printed `=== HELD-OPEN STACK: up ===`, the usual flow, from
another shell, with `HOSTSIDE_HOLD_DIR` the same directory:

```sh
HOSTSIDE_HOLD_DIR=/path/to/a/directory/of/yours
c() { curl -s --unix-socket "$HOSTSIDE_HOLD_DIR/dev/api.sock" "$@"; echo; }
c http://broker/v1/status
c -X POST http://broker/v1/sandboxes -d '{"task":"smoke","persistent":true}'
c -X POST http://broker/v1/sandboxes/dev-1/commands -d '{"command":"echo","args":["hi"]}'
c -X POST http://broker/v1/sandboxes/dev-1/commands -d '{"command":"sleep","args":["30"],"detach":true}'
c http://broker/v1/sandboxes/dev-1/commands
c 'http://broker/v1/sandboxes/dev-1/commands/c-2?wait=5'
c -X POST http://broker/v1/sandboxes/dev-1/stop
c -X POST http://broker/v1/sandboxes/dev-1/resume -d '{"disk_mib":4096}'
c -X DELETE http://broker/v1/sandboxes/dev-1
```

Read the sandbox name from the create response. Here the first is `dev-1`.
With an environment the default is its name plus a number, as in `my-project-1`.
Numbers start at 1 per client and base and skip used names. Choose an exact
name with `"name":"review"` or `--name review` on `hostside new` or
`hostside up`. Names stay reserved for that client after deletion.
The default shell prompt shows the name, for example `sandbox@review:/work/sandbox$`.

A create that names no `timeout_ms`
gets five minutes. This sandbox holds no capability and has no network: `dev`
has no default grant set and, without more, the one profile, `deny-all`.
`"grant_set":"work"` in the create gives it the stack's Git and pull-request
capabilities. A stack started with `HOSTSIDE_HOLD_PROFILES=deps-npm` as well has a
profile of that name, which allows the real `registry.npmjs.org`:
`"profile":"deps-npm"` in the create puts the sandbox on it, and
`c -X PUT http://broker/v1/sandboxes/dev-1/profile -d '{"profile":"deny-all"}'`
cuts it off again.

`scripts/broker_smoke.py SOCKET` runs a sample flow against a running broker
that has a runner. It needs a client with a profile `deps-npm` and the
default profile rule (`tighten-only`), and its guest asks the real
`registry.npmjs.org` for one package's version. On a held stack started with
`HOSTSIDE_HOLD_PROFILES=deps-npm` (the socket is `"$HOSTSIDE_HOLD_DIR/dev/api.sock"`)
every check passes but `widen refused`, and it exits 1: `dev`'s rule is
`own-profiles`, which lets a sandbox back onto a profile of its own.

### The broker alone

Without a runner, `--check-config` and `/v1/status` still work. Nothing that
needs a guest does: a create answers 502 `broker_upstream`, "the runner did
not answer a create".

**Warning:** the sweep runs at start. It deletes any guest on its runners
whose id has this database's tag (`v-<tag>-<n>`) and that isn't in its own
table; every other guest is only logged. A fresh database makes a fresh tag,
so it never deletes another broker's guests.

```sh
mkdir -p /tmp/sb
cat > /tmp/sb/config.toml <<EOF
db_path = "/tmp/sb/broker.db"
metrics_listen = "127.0.0.1:9474"
[runners.local]
socket = "/tmp/sb/runner.sock"
[sweep]
interval_secs = 0
[budgets.mybot]
[profiles.deps-npm]
allow = ["registry.npmjs.org"]

[clients.mybot]
budget = "mybot"
listen = { kind = "unix", path = "/tmp/sb/mybot/api.sock", uid = $(id -u) }
persistent_allowed = true
max_persistent = 2
timeout_max_ms = 600000
extend_max_ms = 60000
profiles = ["deps-npm"]
EOF
target/release/hostsided --check-config /tmp/sb/config.toml
target/release/hostsided --config /tmp/sb/config.toml &
broker=$!
for i in $(seq 30); do curl -sf --unix-socket /tmp/sb/mybot/api.sock http://broker/v1/status && break; sleep 1; done; echo
kill $broker
```

The loop asks until the socket answers, for at most 30 s: the broker, started
in the background, is not listening yet when the next line runs. `kill
$broker` stops it. Keep socket paths short: unix socket paths are capped at
108 bytes.

For one person on one machine, `sudo scripts/install.sh --starter` from a
built checkout installs, writes a small config for your user and starts the
services ([docs/quickstart.md](docs/quickstart.md), *The short way*).

[deploy/](deploy/) has example configs, the systemd units and the tmpfiles.d
snippets: `scripts/install.sh` installs the units and the snippets
([docs/install.md](docs/install.md)); copy and edit the configs, and see
[docs/config-map.md](docs/config-map.md) for which values must agree across
them. `--check-config` checks a config against the host's users, so it passes only once the users exist. It does not look at the
socket directories: make them with the client lines in
`/etc/tmpfiles.d/hostside-clients.conf` before the first start. Once the three
files are in place, `sudo hostside-check` runs each program's own check and
then the three against each other; `sudo scripts/install.sh --check` runs the
four.

## Identity is the listener

Each client has exactly one listener, fixed in config: a Unix socket of its
own, `listen = { kind = "unix", path, uid }`. Only the configured uid may
connect (`SO_PEERCRED`); no `Authorization` header is needed or read.
Nothing in a request can move it to another client's sandboxes or caps.

- Each socket's directory comes from tmpfiles.d with the client's group,
  setgid: a line of the operator's `/etc/tmpfiles.d/hostside-clients.conf`
  ([docs/install.md](docs/install.md)).
- Clients that share a uid are told apart by the socket alone: each client
  unit sees only its own directory (a drop-in on the client's units).
- There is no TCP listener. An earlier version had one, with a bearer token
  each; a config with `kind = "tcp"` is refused by `--check-config`. The
  secret-shape check still knows those tokens' shape (`sbk_` and 43
  base64url characters): it is refused in args and env, and in an upload
  from a client whose `uploads_secret_check` is on.

## Capabilities

By default a guest holds no credential and has no network of its own. What it may do
beyond its disk is on a menu: named operations with ceilings, each carried
out by a tool on the host. `hostside-gateway`, the capability gateway
([docs/cap.md](docs/cap.md)), judges every call (who, by the kernel's word
for the connection; what, by the menu and the grant; how much) and then
carries it out: by passing it to a tool with the caller's identity stamped
on, or, for an upstream on the internet, by making the request itself with a
credential that only the gateway holds.

```sh
# in a guest that holds grants
curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://cap/_grants                  # what it holds, and how to call it
curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://cap/call/notes.read/notes/today
git clone cap::github/example-org/example-repo                         # no token in the guest
git push origin HEAD:bot/my-change                                     # each ref judged before it leaves the host
```

A tool is an HTTP server on a Unix socket, in any language, in any
repository: `scripts/cap_tool.py` is one in a page. Adding one is a menu
entry in the gateway's config and a grant in the broker's
(`[clients.<name>.grants]`); nothing here changes.

For a code host the gateway is a GitHub App: it mints a token for the one
repository a call names, with the permissions the menu's entry lists, and
the grant says which repositories a sandbox reaches. A push may write only
the branches its policy allows. What it cannot judge is what the pushed
commits contain: [docs/cap.md](docs/cap.md), *Known weaknesses*, says where
the walls are not.

## Oversight

The broker keeps a private audit of what its clients ask of it
([ADR-0009](docs/decisions/0009-a-private-audit.md); [SPEC.md](SPEC.md), [*The audit*](SPEC.md#the-audit)):
every command's full argv, cwd, root or not and env **names**, with its
outcome; every file transfer's direction, path and size; every profile
change (widen); the lifecycle (create, stop, resume, delete, extend); and per
session, the hostnames its proxy granted and refused, with counts. Never
output, file contents, env values, addresses or tunnel content; a refused call by
its code alone. It lives in `broker.db` (0600), is never logged and never
served over `/v1`, and is pruned after `[audit] retention_days` (30). A
sandbox's own client can read that sandbox's console and its session's
counts of names and capability calls (`hostside console`, `hostside
network`), which come from the runner, not from the audit
([ADR-0010](docs/decisions/0010-a-sandboxs-own-console-and-network-counts.md)).

HS-111's `audit_connections = true` on `[clients.<name>]` (off by
default; easy to rename) adds private per-egress-connection start time,
hostname, port, outcome, byte counts and duration, including failed attempts,
bounded per session. It records no IP addresses or content. Individual rows
appear in `hostsided audit --kind connection`; the session row reports whether
collection was on and flags loss or capping. Rows expire with the audit and
are never logged, metrics or served to clients. They can be lost on a failure
or restart; see [SPEC.md](SPEC.md#connection-audit-hs-111) for bounds,
rollout and loss semantics. Deploy the broker, runner and proxy of this
version together before turning it on: an older part is never sent what it
would refuse, and a session an older proxy ran is recorded off and lost.

Two admin commands read it on the host, from the database opened
read-only, beside the running broker:

```sh
sudo /opt/hostside/hostsided audit             # audit rows, newest last; connection details require --kind connection
sudo /opt/hostside/hostsided audit --client mybot --kind command --since 2h
sudo /opt/hostside/hostsided audit --client mybot --sandbox mybot-3 --json   # JSON lines, for jq
sudo -u hostside /opt/hostside/hostsided ps   # sandboxes, running commands, the runner's own list
sudo -u hostside /opt/hostside/hostsided ps --json | jq '.sandboxes[].name'
```

`--since` takes `30m`, `2h`, `2d`, `1w` or a UTC time (`2026-11-29`,
`2026-11-29T14:00`); `--config PATH` as the service's. `ps` lists the table
as root too, but the runner admits the broker's uid alone, so its column is
`?` unless run as that user. Clients' and guests' strings are printed with
their control characters escaped.

Beside it, in the metrics: `hostside_commands_total{client,outcome}`,
`hostside_proxy_refusals_total{client,word}` and the
`hostside_create_seconds{client}` histogram ([SPEC.md](SPEC.md), [*Metrics*](SPEC.md#metrics)).

## API

SPEC.md has the full table, the sandbox object, the command object, the
status keys and the refusal codes. In short:

| | |
|---|---|
| sandboxes | `POST/GET /v1/sandboxes`, `GET/DELETE /v1/sandboxes/{name}`, `POST …/{name}/stop`, `…/resume` (optional `{"disk_mib"}`, old name `disk_mb` still taken), `…/extend` (`{"ms"}`), `PUT …/{name}/profile` (`{"profile"}`), `PUT …/{name}/grants` (`{"grants"}` or `{"grant_set"}`) |
| files and stream | `PUT …/{name}/files?cwd=` (a tar.gz body), `GET …/{name}/files?path=&cwd=` (the bytes), `POST …/{name}/stream` (`Upgrade: hostside-stream`, `?port=` or `?unix=`) |
| commands | `POST …/{name}/commands`, `GET …/commands` (the list, newest first), `GET …/commands/{id}` (`?wait=true`, `?wait=<s>`), `…/commands/{id}/logs` (`?tail_bytes=N`), `POST …/commands/{id}/kill` |
| broker | `GET /v1/notices?wait=<s>` (long-poll, at most 120 s), `POST /v1/notices/{id}/ack` (204), `GET /v1/status` |

- Every answer carries `Broker-Request-Id` and `Server-Timing` (`runner`,
  `boot`, `clone`, `exec`, `files`).
- Create takes `task`, `profile`, `persistent`, `vcpus`, `mem_mib`,
  `disk_mib`, `timeout_ms`, `snapshot_expiry_ms`, `env`, `source`,
  `grants` and `grant_set`
  (`{"git": {url, depth, revision}}`, cloned into `/work/sandbox` before the
  201, or `{"from": "<own stopped persistent sandbox>"}`, a copy of its
  workspace); any other field is refused. The old names `mem_mb`, `disk_mb`
  are still taken. A git URL's host must be one the
  create profile allows (so `deny-all` takes no git source), named plainly,
  with no port. Durations and `vcpus` are clamped to the caps, and the
  sandbox object shows the effective values; sizes (`mem_mib`, `disk_mib`,
  uploads) and budgets are refused. Create answers 201 only once the guest
  runs and its workspace is ready.
- `cwd` is `/work/sandbox`; a client's `/vercel/sandbox` and `/vercel`
  paths (the layout of the hosted service this API followed) are taken as
  `/work/sandbox` and `/work`.
- Extend is clamped to `extend_max_ms` and to what is left of the session's
  lifetime: with every extend, a session runs at most `timeout_max_ms`.
  Past that, `broker_quota` (`cap: "lifetime"`); a stop and resume starts a
  new session. The runner's `max_lifetime_secs` is a backstop on one session,
  counted from each start: it never limits how late a kept workspace is
  resumed.
- Stop returns the sandbox object plus `usage` (`active_cpu_ms`, `cpu_wait_ms`,
  `duration_ms`, `ingress_bytes`, `egress_bytes`) for the session it
  stopped. A persistent sandbox keeps its workspace (its `snapshot`) until
  you delete it (deploy/config.toml drops it after 7 days unused) or until
  the expiry its create asked for; a non-persistent one is the broker's to delete once its session has ended, usually within seconds of a stop, with no time promised (*Resume* in SPEC.md); it is still listed until then.
- Every command is the agent's to keep: it runs on when its client hangs up,
  and can be listed, waited on, read and killed by id (`c-<n>`). Attached,
  it streams ND-JSON `{"stream","data"}` lines (one per output frame, never
  a character split), ending in `{"exit_code","duration_ms","timed_out"}` or
  `{"error"}`. A command that still ran when its `timeout_ms` passed says
  `"timed_out": true` there and on its object, whatever then wrote its end
  (one whose main process had exited, its output held open by a child, has
  that process's own exit code). At `stream_byte_cap` output stops being forwarded; the
  command continues and its exit line says `"capped": true`. With `detach: true` the answer is
  `{"id","status":"running"}` and a `done` notice (`cmd_finished`) follows.
  A file read past the cap is aborted. The guest keeps the logs of its 64
  most recent commands (256 MiB at most); older logs are `broker_logs_gone`.
- A call that needs the guest, on a stopped sandbox, is 409
  `broker_not_running` (a command's logs and the files included); its GET,
  its commands and their list are read from the table. Resume explicitly.
- The runner's errors become `broker_upstream` (always 502) with
  `upstream_status` and `upstream_code`, never its message; its `limit` is
  `broker_quota` with `cap: "capacity"`, while `too_big` is
  `broker_bad_request` naming the host maximum. A grant of a create that the host
  refused (the gateway's menu lacks it, or the runner has no capability
  setup) is `broker_grant_refused` (409) with the `grant` and a closed
  `word`: the client learns which of its own grants to ask the operator
  about. That word is a create's alone: any other call refused for a grant
  is answered as before, `boot_failed`.
- Caps are checked at create, resume and command, and `broker_quota` says
  which (`cap`, and `scope` for the group's and the client's own); there are
  no mid-run stops.
- A call runs to its end once an attempt is under way, even if the client
  hangs up. A create or resume still waiting for room is dropped at once and
  logged as `broker_client_gone`. Calls that change one sandbox take turns
  (the sweep too). A guest the runner runs that the table doesn't count as
  running is stopped by the sweep and ledgered. A create whose client hung up
  before the answer is deleted again.
- Only guests of this database's tag are ever deleted as orphans; anything
  else on a runner is logged and counted, never touched.

## Security

This project is **unaudited**. Nobody outside it has reviewed its design or
its code, and the live proof's checks are the author's own. It is alpha
software that guards credentials: use it where a failure is affordable, and
read what it does not defend first.

- [site/security.html](site/security.html) says what a sandbox cannot do, the
  boundary, who trusts whom, and the known gaps, in plain terms.
- [docs/cap.md](docs/cap.md), *Known weaknesses*, lists where the capability
  gateway's walls are not.
- [docs/runner.md](docs/runner.md), *Known gaps*, lists the same for the
  runner and its proxy.
- [SECURITY.md](SECURITY.md) says how to report a vulnerability.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT licence ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you say otherwise, anything you contribute is licensed
the same way, with no further terms.

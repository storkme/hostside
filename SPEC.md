# hostside: spec

*This is the broker's design specification: what `/v1` offers a client, and
what the broker does about the runner, the sweep, the audit and the metrics,
kept as written. It is for engineers writing a client against the API or
working on the broker. The client-facing summary of the API is the
[Ways out](site/docs/src/channels.md) page's *The control API*;
[docs/quickstart.md](docs/quickstart.md) walks through a first session.*

## What it is

A small Rust service on the host that lets the assistant and the bot use sandbox
guests (Firecracker microVMs, one per sandbox, each with a disk of its own)
through narrow, logged operations. It has **no model in it** and **never
reads command output** it is not streaming to the client that asked. What
its clients ask of it is kept in a **private audit**, in its own database and
never in a log (*The audit*; ADR-0009). A sandbox's console and its
session's network counts go back to that sandbox's own client alone, on
request (*The console*, *The network counts*; ADR-0010).

It owns: which settings sandboxes are created with, which way the network
may move, budgets, cleanup, and telling clients about their sandboxes.

A **client** is one identity the broker is configured with: a Unix socket of
its own, and the caps, profiles and grants that go with it
(`[clients.<name>]`). *Agent* means the
program in the guest (`hostside-agent`, PID 1 of every guest) and, in a few
sentences, the AI agent that a client's tooling runs.

Each agent owns: what runs, what goes in, how output is wrapped before its
model sees it, and where results land.

Why one service rather than the same code in each agent:

- **The budget is shared.** Caps belong to budgets (`[budgets.<name>]`,
  `cap_groups` before 2026-12-06), and "what's left this
  month" only exists as a ledger someone keeps.
- **Cleanup happens in one place.** One sweep finds orphans; two clients
  would each need their own.
- **Safe settings are forced in one place,** rather than in each client.
- **The runner stays out of both clients.** It admits one uid, the broker's
  (docs/runner.md, H-5), and holds no credential; the clients reach a guest
  only through `/v1`.

## Sandbox, workspace, session

The word "sandbox" covers three things with different lifetimes. The API
reaches all three by the sandbox's name. This section says which one each
property belongs to, so that a new property lands on the right one: what
outlives a boot belongs to the sandbox or its workspace, and what ends with
the boot belongs to the session.

- **The sandbox** is a name (never reused within its client) and its client,
  and what is stored for it:
  - whether it is persistent, and its `task` (the create's, or the last resume's
    that gave one);
  - its vcpus and memory, its `timeout_ms` (the create's, or the last resume's that
    gave one), and the create's `env`
    (only a sandbox that isn't persistent has one);
  - its current profiles: one, or a list of several whose network is every
    name any of them allows (*Network*, *Profiles that compose*);
  - its stored grants with their narrowed scopes (*Narrowing a grant's
    scope*) and limits (*Limits for one sandbox*);
  - `last_used`, an operator's hold, and an operator's revoke.

  It lasts until it is deleted: by its client, by the sweep, or, for a sandbox
  that isn't persistent, by the broker once its session has ended (*Resume*).
- **The workspace** is the sandbox's disk (`disk_mib`, `disk_used_bytes`).
  It holds what was uploaded or installed, the overlay of the root's changes,
  the guest's caches (*Inside the guest*), and the logs of its commands and
  its daemon (*Log retention*, *The daemon's log*).
  - A persistent sandbox keeps its workspace between sessions: `snapshot`,
    and *Sweep* for what deletes a kept one.
  - `source.from` copies it into a new sandbox, and a resume's `disk_mib`
    grows it.
  - `protected` keeps a kept one from a resume, a delete or an expiry while
    still letting `source.from` copy it (*Protected sandboxes*).
  - It has no name or id of its own in the API. It is reached through its
    sandbox, one workspace each, and it is deleted with its sandbox, or
    becomes an environment's disk (*Environments*).
  - A sandbox made from an environment records which, and which build
    (`environment`), for its life.
- **A session** is one boot of the guest on the workspace, from a create or
  a resume to its end: a stop, a delete, the sweep's, its deadline, a crash
  or the runner's restart. Its id (`s-<n>`) is kept with its commands and in
  the audit, and is sent to the gateway as `principal.session` when
  capabilities are on. These belong to it:
  - its deadline (`expires_at`) and `extend`, within the session's longest
    lifetime;
  - the grants it booted with (the stored ones, or a resume's selection of
    them), and whether it booted with capabilities on;
  - the time it has been off `deny-all`, which *Sweep* cuts at its limit (the
    cut also sets the stored profile to `deny-all`, so the next session
    starts shut), and the idle stop;
  - the usage its end gives the ledger, and a stop answers;
  - its network counts (`live` for the running session, else the last
    one's);
  - the commands run in it.

Where the API names a sandbox for something that is its workspace's
(`source.from`) or a session's (`/network`, a stop's `usage`), the text there
says which.

**An environment** is a fourth thing, and not a sandbox: a client's named
starting point. It is a name, unique within its client, a disk the broker
never starts, defaults for the sandboxes made from it, and a record of what
it was built on and what its sandbox was allowed. A client makes one from a
stopped kept sandbox, whose workspace becomes the environment's disk and
whose row is marked deleted and kept, as any deleted sandbox's row is, and a
create names it as its source. It has no session,
does not expire and is sent no reminder; it lasts until its client, the
operator or the sweep deletes it (*Environments*).

## Reference deployment

| | |
|---|---|
| host | the machine the broker runs on |
| user | `hostside`, unprivileged, its own group |
| binary | `/opt/hostside/hostsided` (dynamic glibc) |
| config | `/etc/hostside/config.toml` ([deploy/config.toml](deploy/config.toml) is the example) |
| state | `/var/lib/hostside/broker.db` (SQLite, WAL; mode 0600, in a 0700 directory: the audit is in it) |
| sockets | `/run/hostside/<client>/api.sock`, one per client |
| metrics | `127.0.0.1:<port>/metrics`, Prometheus text |
| runner | each `[runners.<name>]`'s Unix socket (`/run/hostside-runner/api.sock`): the runner's API, which admits the broker's uid alone |
| egress | none: the broker dials nothing on the network. See *The runner*. |
| unit | systemd, `Restart=always`, the usual hardening (`ProtectSystem=strict`, `NoNewPrivileges`, etc.) |

**Identity is the listener.** Every listener belongs to exactly one client,
and every listener is a Unix socket (`listen = { path, uid }`; a client's
`path` may be left out (below); `kind` is
optional since 2026-12-06, and `"unix"`, the only kind, is its default),

- systemd-tmpfiles creates `/run/hostside/<client>/`, owned by
  `hostside` with the client's configured group and mode `2750`
  (setgid). A client's `listen` with no `path` (`listen = { uid = "…" }`)
  listens on `/run/hostside/<client>/api.sock`, the client's name being the
  one its table has (a name is `A-Za-z0-9_-` alone, so the path has no other
  separator); a written `path` is used as it is. Every reader of the config
  sees the path the listener has, and two listeners on one path are refused
  at load as before, a derived path and a written one included. The
  `[control]` listener's `path` is not derived: it is required.
  `hostside-check --tmpfiles` prints the tmpfiles lines for the config's
  directories (*Control socket*, and docs/config-map.md). The sockets are `/run/hostside/assistant/api.sock`,
  `…/chatbot-a/api.sock` and `…/chatbot-b/api.sock`. No client sends an
  `Authorization` header, and a listener must not require one. The socket
  inherits the client's group, so the broker needs no `CAP_CHOWN`, and the
  socket is mode 0660. The broker reads `SO_PEERCRED` and refuses a peer
  whose uid isn't the configured one.
  - At its start the broker opens every client's socket, the control socket
    and the metrics port before it serves any of them. If one cannot be
    opened it exits with an error that names it, and has taken no call.
  - This uid check is what keeps out **other uids in the client's group**.
  - The uid check does **not** guard against processes that run as the
    client's own uid, such as its children. Against those, the only guard is
    a mount mask on `/run/hostside` in the client's own sandboxing,
    added only when the directory exists.
  - **Two clients may share a uid** (`chatbot-a` and `chatbot-b` do), so the uid
    check cannot tell them apart; the socket does. Each of their processes
    sees only its own socket directory: an empty tmpfs over
    `/run/hostside`, and its own directory bound back (a drop-in over
    each client's own unit, kept with the client's deployment; proven live
    on 2026-11-29).
  - A listener maps to exactly one client in config. Nothing a request says
    can move it to another client's sandboxes or allowance.
- **There is no TCP listener** (removed 2026-11-29), and no bearer tokens:
  every client uses a unix socket, and a config with
  `kind = "tcp"` (or its `token_sha256` and `allow_from`) is refused at
  load, `--check-config` first. Network identity was never trusted, and
  nothing of the broker's listens beyond loopback (`metrics_listen` must be a
  loopback address).

## The runner

The broker's one peer is the runner (docs/runner.md): HTTP/1.1 over its Unix
socket, JSON bodies, one connection per call. A guest's agent is reached by
the runner's `open` (`POST /v1/vms/{id}/open`, `Upgrade: hostside-agent`), after
which the connection carries the agent's frames (docs/engine.md, *The
protocol*; the codec, type numbers, refusal words and bodies are the
`hostside-proto` crate, `crates/proto`). One operation, one connection.

- **Config**: `[runners.<name>] socket = "…"`; a client names its runner
  with `runner = "<name>"` (G-10: the client's setting, never the request's),
  optional while one runner is configured. A key the broker no longer knows
  (the Vercel days' `vercel_api`, `token_file`, `project_id`, `region`,
  `egress_proxy`) is refused, so an old config fails loudly, at
  `hostsided --check-config` first. The renames of 2026-12-06 are the
  exception (`[cap_groups.<name>]` for `[budgets.<name>]`, a client's
  `cap_group` for `budget` and `switch` for `widen`, and the `_mb` size keys
  for `_mib`): an old name is still taken, and `--check-config` says and the
  start logs one line per old name (`<file>: `old` is now `new`; the old
  name is accepted for now`) — `--check-config`'s on stderr, a warning
  behind the program's name (`hostsided: WARNING: <file>: …`), as
  `hostside-gateway`'s, so stdout stays the report — and a key given under both names
  is refused, naming both. `[agents.<name>]` and `[control] share_agent_uid`
  are not read: a config that has one is refused, with the file, that name and
  the new one (`[clients.<name>]`, `share_client_uid`).
- **Nothing a response names is ever dialled.** The broker builds every path
  from its own table (`v-<tag>-<n>`, the runner's name); every answer is
  parsed, never forwarded; a git source travels to the guest as an argv,
  and the guest's proxy judges it by name.
- **Ids** (the table is the broker's):

  | thing | id | where |
  |---|---|---|
  | a sandbox | its client's chosen name or `<base>-<n>` (*Create*) | `/v1` |
  | its guest | `v-<tag>-<n>`: `<tag>` is 6 hex made once per database (the `meta` table), `<n>` a counter there that never goes back | the runner |
  | a session (one boot) | `s-<n>`, from the same counter | the table |
  | a command | `c-<n>`, from one counter for the whole broker (not per sandbox) that never goes back, so a fresh sandbox's first command need not be `c-1`; also the agent's id of the command | `/v1` and the agent |

  Capability registration carries the client, sandbox and session together.
  The CLI supplies the current sandbox name for the default interactive
  Bash prompt in the shell command's environment (a nested shell too; the
  user's own `PS1` or `PROMPT_COMMAND` wins). It leaves the guest's
  `HOSTNAME` at `sandbox` and writes no prompt setting in the workspace. For
  `share_base_image` it gets a key, the SHA-256 of the client's name (*A
  shared base image*). Runner ids,
  sessions and the runner's name never reach a client.
- **A value that cannot work is refused at load**, `--check-config` first: a
  number below or above what its key can mean, a socket's path that is
  relative, has a `.`, `..` or empty part or is too long for a socket, a
  listener on a runner's socket, and a pattern of `secret_patterns_extra`
  that does not compile or matches the empty string. The line names the key
  and, for a client's, the client. The bounds, and what 0 means for each key,
  are in docs/config-map.md, *Values a config may not have*. A value that is
  odd and works is taken, with a warning from `--check-config`.
- **Every call has a limit** (180 s for one runner call, from its
  connection to the last byte of its answer; a console's stream, which
  has no last byte to wait for, has it between one frame and the next; a
  create boots and
  waits for the agent's `ready`, a stop waits for the halt's grace). One call
  may take the runner longer than that: a create from `source.from` or
  `source.environment`, whose copy of the source's disk has 600 s on the
  runner. A copy and boot not done
  in 180 s is a create the broker gives up on: `broker_upstream` (502), its
  row failed; whatever guest the runner goes on to make has no live row, and
  the sweep's orphan rule deletes it.
- **A call made for a `/v1` request carries that request's id**, in
  `Broker-Request-Id` (the 16 hex the client's answer has): every runner
  call and `open` made while the request is served, so the runner's log
  lines for it can be joined to the broker's (docs/runner.md, *The API*).
  It is the broker's own value, never a client's word. A call the broker
  makes for itself (the sweep, a command's watcher, a timeout) carries
  none.

## Long calls (`long_calls_max`)

Each client may hold at most `long_calls_max` (default 24, at most 64) calls
open at once that last as long as a command runs or its reader reads. The cap was once
a proxy's tunnel lane (2026-11-14); since step 3 it bounds what a client can
hold open. Counted, one slot each:

- an attached command's stream;
- `GET …/commands/{id}` with `?wait=true` or `?wait=<s>`, while it waits;
- a logs stream;
- a file read;
- a console read (*The console*);
- a network read the runner answers (*The network counts*);
- a create or resume once it has to wait for room (*Waiting for room*).

**Not counted**: the broker's own calls (a command's watcher, a timeout's
kill, the sweep), so nothing a client holds can make its network cut or an
idle stop wait. (Nor can what it holds elsewhere: a sandbox's lock is never
held across a wait whose length a guest or a client decides, *Calls that
change one sandbox take turns*; a sandbox has at most eight watchers; and a
socket is served at most 256 connections at once, *What a client can hold
open*.) Each slot is taken before the runner or the agent is asked, except
that a create or resume carrying `wait_ms` takes no slot if it never waits
and takes one only when it first has to wait for room; each is given back
when the call ends, however it ends. One past the cap is
refused at once with `broker_quota` (`cap: "long_calls"`), never queued: it
clears as the client's own long calls end. `hostside_long_calls{client}` shows the slots in use;
`hostsided --check-config` prints every client's cap and their sum.

**When the client hangs up** (2026-11-14; step 3):

- **A call that only reads is dropped**: a wait, or a logs stream, a file
  read, a console read or a network read whose answer has not started yet.
  Its connection to the agent closes and the slot is back at once. The broker
  logs `broker_client_gone`. A wait changes nothing: the command runs on, and
  its watcher still records its end (and sends the `done` notice of a detached
  one).
- **A create or resume waiting for room with no attempt under way is dropped
  at once** when its client hangs up. Its place in the queue and its
  long-call slot are freed, the broker logs `broker_client_gone`, and it
  wakes the next head.
- **A stream already under way ends with its connection**, and its slot is
  back at once. A `/stream` toward a guest that has stopped reading is
  waited for while its client is there (a reader may pause): the broker
  goes on reading the client, holding up to 1 MiB of its bytes for the
  guest (the frame the guest has not taken and what was read after it),
  which is how it sees the client go. A client that hangs up
  ends the stream at once; one that closes its side leaves the guest 30 s
  to take each frame still owed. One case has a limit whoever is there: a
  client with more than that 1 MiB waiting is read no more, so its going
  would not be seen, and from then a frame the guest does not take within
  30 s ends the stream. **An attached command runs on**
  (every command is the agent's to keep), and its watcher records its end.
- **A call that changes something is not dropped once an attempt is under
  way**: an attached command being started, a create or resume attempt. It
  runs to its end and is recorded. A create that succeeds after its client
  has gone is deleted as today (*Other request rules*).

So a caller that times out and retries cannot fill its own cap with
orphans.

## API

### The broker's own API, `/v1`

**The broker owns its API.** Clients never see the runner's paths, ids,
sessions or field names, nor the agent's frames. This was decided on
2026-11-08, when the provider was Vercel: a passthrough would tie both
clients to one provider. Step 3 changed the provider and kept the API.

**What a client can hold open** has bounds of the broker's own, since its
descriptors and memory are every client's (and the sweep's: it reaches the
runner over a connection of its own each time). Each listener (a client's
socket, the control's, the metrics port) is served at most 256 connections
at once; one more waits unaccepted until one of that listener's ends, and
another client's socket is not affected. A connection that sends no request's head for 120 s, at its
start or between two requests, is closed (a client keeping a connection
alive opens another). A request's body has 60 s to arrive whole, else the
call is `broker_bad_request`. An upload's body (up to `upload_max_bytes`) is
in memory until the guest has it, and the guest sets that pace, so a body
is read only when its upload's turn at its sandbox has come: one body a
sandbox, and an upload waits, unread, on nothing but another upload to the
same sandbox. What a client's uploads hold is so at most `upload_max_bytes`
times the sandboxes it may have (`workspaces_max`, or for a trusted client
with none its places, *Trusted clients*; which is also a hard
ceiling on its bodies: it matters only for a client that sends bodies for
sandboxes it has since stopped or deleted, whose next body then waits).
The three numbers above are constants today, not config keys. The unit sets `LimitNOFILE=65536`.

**Sandboxes are addressed by name within the calling client.** The
broker maps the pair to its guest and current session internally. One version
prefix, `/v1`, for everything. JSON in, JSON out, except the file and stream
bodies noted.

| method | path | body / query | returns |
|---|---|---|---|
| POST | `/v1/sandboxes` | see *Create* | the sandbox object, 201, with `left_out` when a `wants` was read (*Needed and wanted names*) |
| GET | `/v1/sandboxes` | | `{"sandboxes": [sandbox…]}`, the caller's only |
| GET | `/v1/sandboxes/{name}` | | the sandbox object |
| DELETE | `/v1/sandboxes/{name}` | | 204; stops it first if it's running (its usage ledgered), and removes its workspace; `broker_held` (409) while an operator holds it (*Control socket*); `broker_protected` (409) while it is protected (*Protected sandboxes*) |
| POST | `/v1/sandboxes/{name}/stop` | | the sandbox object plus `usage` for the session just stopped: `{"active_cpu_ms", "cpu_wait_ms", "mem_peak_bytes", "duration_ms", "ingress_bytes", "egress_bytes"}` (null fields if nothing ran; `active_cpu_ms` alone null if the runner never read the session's CPU; `cpu_wait_ms` null if it is not known, below; `mem_peak_bytes` null if it is not known, below); a persistent one keeps its workspace. `broker_upstream` (502, `upstream_code` `internal`) with the sandbox `stopped` when the host could not write its disk to the drive: the end is recorded as any, and a second stop answers 200 |
| POST | `/v1/sandboxes/{name}/resume` | optional `{"disk_mib": n}` (`disk_mb`, the old name, kept for now), `timeout_ms` (the new session's length, judged as a create's; a sandbox already running refuses it: see *Resume*), `task` (the sandbox's new label, judged as a create's: see *Resume*), and `{"grants": ["<name>"…]}` or `{"grant_set": "<name>"}` (a selection of the stored grants; see *Resume*; a trusted client with no `widen` excepted: *Trusted clients*), `wait_ms` (see *Waiting for room*), `narrow` (see *Narrowing a grant's scope*), `limits` (see *Limits for one sandbox*), `for_ms` or `until` beside `grants` (see *A grant with a time limit*) and `own` (a trusted client's own capabilities for the session a resume boots; see *A client's own capabilities*) | the sandbox object, booted on its kept workspace (see *Resume*); `broker_held` (409) while an operator holds it (*Control socket*); `broker_protected` (409) while it is protected (*Protected sandboxes*) |
| POST | `/v1/sandboxes/{name}/extend` | `{"ms": n}` | the sandbox object; clamped, and refused once the session has reached its maximum lifetime (see *Limits*) |
| PUT | `/v1/sandboxes/{name}/profile` | `{"profile": "<name>"}` or `{"profiles": ["<name>"…]}`, and for a client that may name its own, `"allow": ["<host>"…]` beside or in place of them (the body states the whole network: it sets `default` and removes every named grant) | the sandbox object; see *Network*, *Profiles that compose*, *A client's own hosts*, *Network grants* |
| PUT | `/v1/sandboxes/{name}/network/grants/{grant}` | `profile` or `profiles`, `allow`, and `for_ms` or `until` (a time or `"withdrawn"`) | the sandbox object; gives or replaces one named grant: see *Network grants* |
| DELETE | `/v1/sandboxes/{name}/network/grants/{grant}` | | the sandbox object; withdraws it, `broker_not_found` (404) when it is not there: see *Network grants* |
| PUT | `/v1/sandboxes/{name}/grants` | `{"grants": ["<name>"…]}` or `{"grant_set": "<name>"}`, and optionally `narrow` (see *Narrowing a grant's scope*), `limits` (see *Limits for one sandbox*) and, beside `grants`, `for_ms` or `until` (see *A grant with a time limit*) | the sandbox object; see *Capabilities* |
| PUT | `/v1/sandboxes/{name}/own/keys` | the sandbox's own part as its client has it now: `{"upstreams": {…}, "capabilities": {…}, "keys": {"<upstream>": "<key>"}}` | 204; replaces all keys of the running session's own part when its definitions are the ones the sandbox holds; see *A client's own capabilities* |
| PUT | `/v1/sandboxes/{name}/protected` | `{"protected": true}` or `{"protected": false}` | the sandbox object; see *Protected sandboxes* |
| PUT | `/v1/sandboxes/{name}/files?cwd=<dir>` | tar.gz body, ≤ 32 MiB (`upload_max_bytes`); no `Content-Type` is required or read, the body is taken as a tar.gz whatever it says; unpacked into `cwd`, or into the sandbox's own working directory (`/work/sandbox`) when `cwd` is left out: directories, regular files and symlinks that stay inside (`git archive`'s own tar is taken; docs/engine.md, *files_put*) | 204; refused while the profile is allow-all |
| GET | `/v1/sandboxes/{name}/files?path=<p>&cwd=<dir>` | `path` is relative to `cwd`, or to the sandbox's own working directory (`/work/sandbox`) when `cwd` is left out; an absolute `path` stands alone (`rules::resolve_path`) | the file's bytes (`application/octet-stream`). A file over 64 MiB is refused before a byte with `broker_too_large` (413). A file over `stream_byte_cap` (16 MiB by default) is refused before its bytes with `broker_too_large` (413) (*Byte caps on streams*) |
| POST | `/v1/sandboxes/{name}/commands` | see *Commands* | an ND-JSON stream, or `{"id", "status"}` when `detach` |
| POST | `/v1/sandboxes/{name}/stream` | `Upgrade: hostside-stream`; `?unix=<path>` or `?port=<n>` | 101 and a raw bidirectional byte stream; see *Stream* |
| GET | `/v1/sandboxes/{name}/commands` | | `{"commands": [command…]}`, newest first |
| GET | `/v1/sandboxes/{name}/commands/{id}` | `?wait=true` or `?wait=<s>` | the command object |
| GET | `/v1/sandboxes/{name}/commands/{id}/logs` | `?tail_bytes=N`, `?follow=false` (see *Commands*) | an ND-JSON stream |
| GET | `/v1/sandboxes/{name}/commands/daemon/logs` | `?tail_bytes=N`, `?follow=false` | the boot daemon's output, as a command's logs are (see *Commands*) |
| GET | `/v1/sandboxes/{name}/console` | `?tail_bytes=N` | an ND-JSON stream of the sandbox's serial console, a snapshot; also of a deleted sandbox until its `logs_until` (see *The console*) |
| GET | `/v1/sandboxes/{name}/network` | | `{"live", "names", "caps"}`: the names its session's proxy granted and refused and its capability calls, counted; also of a deleted sandbox until its `logs_until` (see *The network counts*) |
| POST | `/v1/sandboxes/{name}/commands/{id}/kill` | optional `{"signal": n}` (15) | 204 |
| PUT | `/v1/environments/{name}` | `{"source": {"sandbox": "<name>"}, "recipe": "<64 hex>", "sandbox": {defaults}}`; see *Environments* | the environment object, 201 when made, 200 when replaced |
| GET | `/v1/environments` | | `{"environments": [environment…]}`, the caller's only |
| GET | `/v1/environments/{name}` | | the environment object |
| DELETE | `/v1/environments/{name}` | | 204; see *Environments* |
| GET | `/v1/notices` | `?wait=<s>` | `{"notices": [notice…]}`, unacked ones for this listener (long-poll, at most 120 s) |
| POST | `/v1/notices/{id}/ack` | | 204; ack once the notice is **durably recorded on the client's side** (see *Notices*) |
| GET | `/v1/status` | | see below |

**A call that needs the guest, on a sandbox that isn't running**, is
refused with `broker_not_running` (409): a command, an extend, a profile
or grants change, files, and (step 3) **a command's logs**, which live in the guest.
The sandbox's GET, its commands' GET and their list are served from the
table whatever its state; `resume`, `delete` and `stop` take any state. The
console and the network counts are served in any state, and after the
delete (*The console*, *The network counts*). The client resumes
explicitly; nothing resumes implicitly.

**Every answer carries** `Broker-Request-Id: <16 hex>` (also in the broker's
log line for the call) and `Server-Timing` with the steps it spent
(`runner`, `boot`, `clone`, `exec`, `files`; `dur` in ms).
Every successful `POST /v1/sandboxes/{name}/commands`
answer also carries `Broker-Command-Id: <id>` (the `c-<n>` id `GET …/commands`,
`GET …/commands/{id}`, `kill` and `logs` use), on attached streams and detached
responses alike. Headers are not in the goldens' bodies. The same request id
goes to the runner with every call made for that request (*The runner*),
and the steps' times are kept as histograms (*Metrics*).

**The sandbox object:**

```json
{"name": "assistant-17", "task": "suite", "status": "running",
 "profile": "deny-all", "profiles": ["deny-all"],
 "persistent": false, "vcpus": 2, "cwd": "/work/sandbox",
 "mem_mib": 512, "disk_mib": 2048, "mem_mb": 512, "disk_mb": 2048, "disk_used_bytes": 183500800,
 "timeout_ms": 600000, "base": "<64 hex>", "work_free_bytes": 1963982848, "mem_available_bytes": 390000000,
 "mem_peak_bytes": 402000000,
 "created_at": "…", "last_used_at": "…", "expires_at": "…",
 "snapshot": null, "snapshot_expiry_ms": null, "stopped_reason": null}
```

A sandbox with a grant that has a time limit also has `"until": {"<name>":
"<RFC 3339>"}`, the time each such grant ends, UTC to the millisecond
(`2026-12-19T13:07:00.250Z`; *A grant with a time limit*); the field is
left out when none has one.
A sandbox an operator holds (*Control socket*) also has `"held": true`; the
field is left out otherwise. A sandbox its client protected (*Protected
sandboxes*) also has `"protected": true`, left out otherwise in the same way.
A sandbox made from an environment also has `"environment": {"name":
"<environment>", "build": n}` for its life: the environment its create
named and the build it copied, which stay as they were when that
environment is built again or deleted (*Environments*). It is left out for
any other sandbox, and is in the object wherever one appears: a create's
answer, the list, a show and `/v1/status`.

- `status` is `starting`, `running`, `stopped` or `gone`: the runner's
  `starting` is `starting`, its `running` and `stopping` are `running`, its
  `stopped` is `stopped`; a row whose guest the runner no longer has is
  `gone`. **Create returns 201 only once the guest runs** and its workspace
  is ready (the runner answers once the agent said `ready`), so `starting`
  shows only in list and status while a create is in flight.
- `stopped_reason` (from 0.7.0) says why a `stopped` sandbox is stopped, and is `null` in
  every other status (a `gone` sandbox's included). It is in every object: a
  create's, a get, the list, `/v1/status` and a stop's answer. Its words are
  those of the `stopped` notice's `reason` (*Notices*): `timeout`, `idle`,
  `sweep`, `crash`, `out_of_memory`, `host_restart` and `control`, and `stop`
  for the client's own `POST …/stop`, which sends no notice. One function
  decides the notice's reason and this word, so they are never two. A stop
  that finds the guest had ended on its own has the guest's own end, as the
  `hostside_guest_ends_total` metric has it (`crash`, not `stop`), whichever
  of the sweep and the client's call sees it first; one that finds a halt no
  answered stop explains says `sweep`, as the sweep would. A stop that ended
  the guest itself keeps its own word though the grace ran out and the guest
  was killed (the metric counts that as `crash`). When the runner's answer to
  such a stop was lost, the sweep finds a killed guest, cannot say who asked,
  and row and notice say `crash`, as the notice always did: a client that
  asked for a stop itself should not take a `crash` after it for one. A guest the runner has
  stopped that the row still says runs (the sweep has not yet recorded the
  end) is `stopped` with that end's word, and `null` when the runner's end is
  a halt or a kill at the end of a stop's grace: whose stop it was is the
  broker's to say, and it may be under way. It is kept in the database
  with the row, so a restart of the broker keeps it, and a resume clears it. It is
  `null` for a sandbox stopped by a broker from before the field, for an end
  whose reason the broker does not know (a runner from after it), and for a
  sandbox that a delete stops, which is then deleted. A
  `gone` sandbox that comes back `stopped` (*A sandbox that comes back*) has
  the word of the last session's end, as the sweep recorded it. An older
  runner beside this broker is handled: it says `crash` for an out-of-memory
  end, and `crash` is then the word. A client that is sent a word it does not
  know should read it as "stopped, cause unknown". The control socket's fleet list has
  it too (*Control socket*), with the same words.
- `timeout_ms` is the length a session of this sandbox gets, in milliseconds,
  from its boot: the create's (clamped as a create clamps it), or the last
  resume's that gave one (*Resume*). It is the length a boot gives a session
  before the client's `timeout_max_ms` is applied, so it is not this session's
  length: `expires_at` is when this session ends (an operator's lower
  `timeout_max_ms` or an `extend` makes them differ). It is `null` only for a
  sandbox from before the broker kept it, and `"none"` for a session with no
  end (*Trusted clients*, *A session with no end*).
- `base` (HS-257) is the hash of the image its last boot ran on, as the runner's
  guest object names it (docs/runner.md, *The image*), kept when it stops. A
  resume that boots replaces it. It is `null` when the runner named none for
  that boot, and for a sandbox last booted before the broker kept it. The
  host's image now is `/v1/status`'s `base`.
- `profiles` is the list of profiles the sandbox is on, sorted by name, in
  every object; `profile` is its one name, there only when the list has one
  (*Profiles that compose*, *The key rule*). So a sandbox on one profile
  shows both, as `"profile": "deny-all", "profiles": ["deny-all"]`, and one
  on two shows `"profiles": ["deps-rust", "github"]` alone.
- `allow` is the sandbox's own host names, sorted, when it has any (*A
  client's own hosts*), and left out when it has none: `"profiles":
  ["github"], "profile": "github", "allow": ["api.example.com"]` reaches
  both, and `"profiles": ["deny-all"], "profile": "deny-all", "allow":
  ["api.example.com"]` reaches that host alone.
- `cwd` is **`/work/sandbox`** (it was `/vercel/sandbox`, and `/vercel` has
  been seen). Clients read it from every answer. A path a client sends that
  starts with `/vercel/sandbox` or `/vercel` (`cwd=` on files, `path=`, a
  command's `cwd`) is taken as `/work/sandbox` or `/work`, so a client that
  sends the old paths literally works unchanged.
- `expires_at` is when the running session times out (null when it is not
  running, or not known). `"none"` when its runner said the running session has
  no end (*Trusted clients*, *A session with no end*): never read from a
  deadline that is missing, so an older runner's answer is never "no end".
- `vcpus`, `mem_mib` and `disk_mib` (the workspace's size, MiB) are the
  effective values. `mem_mb` and `disk_mb` are the old names (2026-12-06),
  kept for now in every object and list with the same value. `disk_used_bytes` is what the workspace's sparse file
  holds on the runner. While it runs, `work_free_bytes` and
  `mem_available_bytes` are the agent's (its `pong`), absent when it does
  not answer within 2 s, or within 250 ms in a list and `GET /v1/status`
  (which ask all their running guests at once, so silent ones cost the call
  250 ms together, not each).
- `mem_peak_bytes` (from 0.6.0) is the most memory the sandbox needed at once in this
  session, in bytes: the guest's total less what it had available, so files
  it had cached and could have dropped do not count. The agent looks once a
  second, so a shorter need can be missed. If the guest's kernel killed a
  process for want of memory, it is all the memory the guest has. It is on a
  running sandbox's object while the agent answers, and in the `usage` of
  the stop. It is `null` there, and absent on a running one, when it is not
  known: the session crashed or was killed (a guest that ran out of memory
  as a whole is one such end), or the image is from before it. It is the
  guest's word, and code with root in the sandbox can change it: use it to
  choose `mem_mib`, not to charge or to limit by.
- `cpu_wait_ms`, in the `usage` of a stop, is how long the sandbox waited for
  a core of the host: time in which it had a thread ready to run and other
  work, or its own other threads, had the cores. Beside `active_cpu_ms`
  it tells a busy host (a long wait) from slow work (little or none). It
  is the host kernel's figure for the sandbox's whole VM (`some` in its cgroup's
  `cpu.pressure`), averaged over the cores the VM was using: with one vCPU it is
  the wait itself, and with two busy ones, one of which waited 3 s, about 1.5 s.
  So it is not a sum over threads, and not the time a job lost. It does not
  count waiting for the disk, the network or memory, and says nothing of what
  the host ran instead. It is `null` when it is not known: a host kernel without
  pressure figures (PSI), a Mac, a runner from before it. Nothing is charged,
  refused or limited by it, and a `null` does not make a session's usage lost.
- `snapshot_expiry_ms` is the effective kept-workspace duration from the create,
  stored after the broker clamps it (`0` means no expiry; `null` when the
  sandbox is not kept). `snapshot` is
  `{"size_bytes", "expires_at"}` for a stopped persistent
  sandbox: **its kept workspace**, with no id (no id of the runner's reaches
  a client). `size_bytes` is the runner's `disk_used_bytes`; `expires_at` is
  the stop's time plus `snapshot_expiry_ms`, moved at every stop. The sweep
  deletes the sandbox then (see *Sweep*).

`grants` is present in the sandbox object when this client has configured
grants, or when this sandbox is granted a name. It is an array of the names
granted, sorted, including `[]`; otherwise the key is omitted. The client's
own capabilities that are granted are among them, running or stopped;
`own` beside it says which they are, so a name's supplier (`host`, the
menu's, or `client`) follows from whether `own` has it (proposal 0016,
`R-104`). The same rule applies to sandbox objects nested in `/v1/status`
and in the sandbox list.

`own` is the names of the client's own capabilities the sandbox holds (*A
client's own capabilities*), sorted, `"own": ["search.items", "weather.now"]`:
those its last boot carried, granted or held, kept when the session ends
(proposal 0016, `R-111`), and present only when it has some: a sandbox
booted without the field, and one an operator revoked, have no key, in every
object (a create's answer, a resume's, the list, a show and `/v1/status`)
and in the control socket's fleet list alike. It is the names alone: no
definition and no key is kept anywhere (`H-56`).

`describe` is the lines of the environment a sandbox was made from, for the
names it was made with, granted or held (*Environments*, proposal 0016,
`R-108`), `"describe": {"tracker.write": "files the issues it finds"}`:
an object of names and lines, kept with the row for the sandbox's life, and
present only when it has some.

**Create** body (every field optional):

```json
{"name": "suite-check", "task": "suite", "profile": "deps-npm", "persistent": false, "vcpus": 1,
 "mem_mib": 1024, "disk_mib": 2048,
 "timeout_ms": 600000, "snapshot_expiry_ms": 604800000, "wait_ms": 600000,
 "grants": ["docs.search"], "wants": ["notes.read"],
 "env": {"CI": "1"},
 "source": {"git": {"url": "https://github.com/o/r", "depth": 1, "revision": "main"}}}
```

`name` chooses the sandbox's exact name. It must be a string matching
`^[a-z0-9][a-z0-9-]{0,39}$` (otherwise 400 `broker_bad_request`). A name
already used by this client is 409 `broker_conflict`, even after deletion.
Different clients can each use the same name.

Without `name`, the broker uses `<environment>-<n>` for a create with
`source.environment`, and `<client>-<n>` otherwise, including copies and
Git sources. Each client and base has its own counter starting at 1.
The broker skips used names. Choosing `app-9` leaves `app-1` available.
The 40-character limit applies only to a chosen name. The name is spent
when the broker writes the starting row, even if boot later fails. The one
exception is a create with `wait_ms` that the runner refuses for room: no
guest was made, so that attempt's row is removed and its name is free again,
for the call's next attempt or a later create. A read during the attempt
may show the name as `starting`.

`mem_mib` and `disk_mib` are the names since 2026-12-06; `mem_mb` and
`disk_mb` are the old ones, kept for now (a resume's `disk_mib` likewise).
They are one field each, however named: both names of one in a body is
`broker_bad_request` (400).

When the body leaves them out, `vcpus` is 1 (`rules::plan_create`), `mem_mib`
and `disk_mib` are the client's `mem_mib_default` and `disk_mib_default`, and
`timeout_ms` is its `timeout_default_ms`, or else the smaller of its
`timeout_max_ms` and 5 minutes (`Config::timeout_default`); *Budgets and
caps* has the defaults of each key. `"timeout_ms": "none"` asks for a session
with no end, which only a client with `timeout_max_ms = "none"` may (*Trusted
clients*, *A session with no end*). A create from an environment takes the
environment's values for what the body leaves out, before these
(*A create from an environment*).

`profile` names the sandbox's network profile, one of the client's;
`profiles` names a list of one to eight of them, whose network is every name
any of them allows (*Network*, *Profiles that compose*, which gives the
list's rules and their refusals in order). `"profile": "x"` is the list
`["x"]`. Both in one body is `broker_bad_request`. With neither, the sandbox
is on `deny-all`. The create judges them where it judged its profile: after
`task` and before `persistent`. A trusted client may also give `allow`, host
hosts of its own beside them or in place of them, judged with them there
(*A client's own hosts*); from any other client `allow` is `broker_refused`.

`source` is one of three: `{"git": {…}}` for a public repo, no credentials,
on a host one of the create's profiles allows, cloned into `/work/sandbox` before the
201 (its `revision`: a branch or a tag by its name, or a commit by its full id,
*What the broker asks of the runner on create*). A git `url` names its host
plainly (no port, IP literal, percent-encoding or trailing dot) and is checked for
secret shapes on its raw and its percent-decoded form, the `revision` on its own,
a trusted client's as any other's (`broker_secret`, 403). Valid percent-escapes in
the path and query are taken as they are given (`%20` for a repo or a project
name with a space); percent-encoding in the host, a malformed `%` escape, and a
decoded control or non-space whitespace character are `broker_refused` (403).
`{"from": "<one of the
caller's own sandbox names>"}`, which starts from
a copy of that sandbox's kept workspace; or `{"environment": "<one of the
caller's environments>"}`, which starts from a copy of that environment's
disk and takes its defaults (*Environments*, *A create from an
environment*). Anything else is refused as a shape (`broker_refused`), never
as a malformed body: a `source` that is not an object (`"source": 42`), two
of them in one `source`, a `from` whose value is not a sandbox's name
(`^[A-Za-z0-9_-]+$`, 128 at most), an `environment` whose value is not an
environment's name (*Environments*). A clone into a copy is a command after
the create.

`grants` and `grant_set` are optional and mutually exclusive. They select
configured grants for the client; inline scopes and limits are not accepted
(`narrow` and `limits`, below, lower a configured grant's for one sandbox).
A name in `grants` that the create's `own` has is that capability of the
client's, granted (*A client's own capabilities*); a grant set selects the
host's alone.
A `grants` or `wants` list may carry `for_ms` or `until`, a time limit by name (*A
grant with a time limit*).
An omitted selection uses `default_grant_set`, if configured, otherwise no
grants. An explicit `"grants": []` is a selection of none, and does not
fall back to the default. An unknown grant or set is `broker_widen` (403). Stored grants are
used on resume, with removed config grants dropped; a resume body may select
only a subset (a trusted client with no `widen` excepted: *Trusted clients*).

`narrow` is optional (HS-64): see *Narrowing a grant's scope*. `limits` is
optional (HS-159): see *Limits for one sandbox*.

`wants` is optional (HS-216): an array of at most 256 names, each by the
rule for a capability's name, beside `grants`, and never beside `grant_set`
or with a name `grants` has (each `broker_bad_request`). Each wanted name is
granted where the create's own part has it or the client's menu has it. A
name neither has, and one the create's limit refuses, is left out, with its
reason in the 201 answer's `left_out`; the create is 201 all the same. A
create that states `wants` states its list: it takes none of an
environment's defaults, and no default grant set is added.
*Needed and wanted names* has the rules.

`own` is optional, and a trusted client's alone (proposal 0013): the
client's own capabilities for this sandbox, an object of `upstreams`,
`capabilities` and `keys` as [docs/cap.md](docs/cap.md) gives them (*A
trusted client's own capabilities*). Who may send it, what the broker checks
of it and what becomes of it through a sandbox's life are under
*Capabilities*, *A client's own capabilities*.

`wait_ms` is optional: a whole number from 1 to 3600000. See *Waiting
for room*.

**Commands** body:

```json
{"command": "npm", "args": ["test"], "cwd": "/work/sandbox",
 "env": {}, "sudo": false, "timeout_ms": 600000, "detach": false}
```

- **Every command is a detached agent command** (`exec` with `id: c-<n>`
  and `detach: true`), so one whose client hangs up runs on, and any command
  can be listed, waited on, read and killed by id.
- `sudo: true` runs it as uid 0, otherwise as the sandbox user (uid 1000).
  `cwd` defaults to the sandbox's. The create's `env` is under the
  command's.
- `timeout_ms` (clamped to `timeout_max_ms`) is kept with the command and
  armed by the broker: at it, the command is killed (`SIGKILL`), and its end
  says `"timed_out": true` (the command object, below). It is armed again at
  every broker start. A command ends when its output closes, so one whose
  main process has exited but whose output is still held open by a child
  (`sleep 300 &`) runs to its timeout and is then marked `timed_out`, with
  the main process's own exit code.
- A guest whose workspace is not `rw` (the agent found it damaged, or has
  none) runs a command as a plain exec, whose connection is its life:
  attached only; `detach` there is `broker_workspace_unavailable`.

Every successful `POST …/commands` answer — attached or detached — carries
`Broker-Command-Id: <id>` in its response headers, naming the command in
`GET …/commands`, `GET …/commands/{id}`, `kill` and `logs` from the response
head before any output arrives.

Without `detach`, the response is an ND-JSON stream in the broker's own line
shapes:

```
{"stream": "stdout", "data": "…"}
{"stream": "stderr", "data": "…"}
{"exit_code": 0, "duration_ms": 1234, "timed_out": false}
```

The last line is always either `{"exit_code", "duration_ms", "timed_out"}` or
`{"error": {…}}`, or, in a `logs` read with `follow=false` of a command that is
still running, `{"running": true}` (below). A stream that ends
without one of them broke. The exit line of a command that reached its
`timeout_ms` has `"timed_out": true`, and every other exit line has
`"timed_out": false` (the key is always there; its meaning is the command
object's, below). The exit line has `"capped": true` when this stream's output was cut by either the broker stream cap or the agent log cap. On a command object, `capped` instead means its agent log was cut; a broker stream cap alone does not set it. With `detach: true`, the response is
`{"id", "status": "running"}`, and the broker sends a `done` notice
(action `cmd_finished`) when it ends. `GET …/commands/{id}/logs` uses the
same line shapes: from the first byte, or the last `tail_bytes`; while the
command runs the stream follows it, and it ends with the exit line. With
`?follow=false` it is a snapshot instead: the output there is when it is read,
and then the stream ends. A command that has ended ends it with its exit line,
as it does without the key. One that still runs ends it with one last line,
`{"running": true}`, and the stream does not wait for the command; the command
is not touched. `follow=true` and no `follow` are the follow; any other value
is `broker_bad_request`. The same goes for `…/commands/daemon/logs`, whose
daemon is the command that runs.

**A read of a command's output is bounded but a follow of the daemon's.** A
read that has nothing left to wait for but the guest's next frame is held to
an idle deadline of `KILL_END_WAIT` (the same wait a SIGKILL's end is given),
reset only by a non-empty output frame: a logs read of a command that has
finished, an attached stream's draining once the command's end has been read,
and a snapshot read (`follow=false`) of one that still runs — a read of
`…/commands/daemon/logs` included — are all held to it, whatever the guest's
`attached` answer said of `running` (that word is the guest's), so a guest
that announces bytes it never sends, goes quiet, sends only empty frames, or
claims its running command has ended, ends the read with
`{"error": {"code": "broker_upstream", …}}`
in that wait's time — never an exit line — and the command itself is not
touched. A quiet command that still runs on an attached stream is its own
`timeout_ms`'s to end, as before. A follow of the daemon's log has no such
bound: the daemon is the client's own long-lived service and may sit quiet
for hours, so only the client ends that read.

**The daemon's log.** A client with a `daemon_entrypoint` has a daemon
started at boot (*Create*); its stdout and stderr are kept, and
`GET …/commands/daemon/logs` serves them as a pretend command's: the same
`?tail_bytes=N`, the same lines, and the same last line, `{"exit_code",
"duration_ms", "timed_out"}` once the daemon has ended (`duration_ms` is null and `timed_out` false: the daemon is
no command of the table, and `…/commands/daemon` itself, its kill and its list
entry are not there). `daemon` is never a command's id (the broker's are
`c-<n>`). The log is the guest's: its disk's, 16 MiB at most, **fresh at each
boot**, with no copy out and no retention beyond the workspace's own; at the
cap or with no room the logging stops and the daemon runs on. The log ends
when the daemon does, even if a process it started still holds its output;
what such a process writes afterwards is not kept, and while one holds the output the
last of the daemon's own may be cut if it is not logged within half a second of its exit. The sandbox must
be running, as for a command's logs. A sandbox with no daemon log (none
configured, none started yet, or a guest image from before this) answers 404
`broker_not_found`, "this sandbox has no daemon log". The daemon's end is
also one line on the sandbox's console (*The console*): `daemon exited:
status 3` or `daemon exited: killed by signal 9`. Its bytes are the guest's,
passed on as a command's are, and never logged or put in a notice.

**Stream lines.** One line for each frame of output the agent sends. Its
bytes are decoded as UTF-8 with an incomplete sequence at a frame's end
**carried to that stream's next frame**, so a line never splits a
character; invalid bytes become U+FFFD. A line may still split a text line
or an escape sequence: a client joins lines before it strips.

**A command object** (its GET and the list):
`{"id", "status", "exit_code", "signal", "capped", "log_full", "oom",
"started_at", "ended_at"}`. `status` is a closed list: `running`,
`finished`, `lost` (the guest ended under it, or its record could not be
had). `exit_code` is null while it runs, when it is lost, and when the
agent could not spawn it; a signal's exit is 128 + n, with `signal` its
name. `capped`: its log reached the agent's 16 MiB cap and later output was not kept; the command continues and its exit is its own;
`log_full`: the workspace had no room for more of its log; `oom`: the
guest's OOM killer killed while it ran. An ended command's object has
`"timed_out"` besides, always `true` or `false` (a running command's object
has no `timed_out`, as its `exit_code` is null). It is `true` when the command was still running,
as far as the broker knew, when its `timeout_ms` passed, and the broker
then sent its kill. It says the timeout was reached; it does not say what
wrote the end. The end is reported as always: `exit_code` 137 and `signal`
`SIGKILL`, the main process's own `exit_code` when only its output was held
open, or `lost` if the guest never said. A command whose end the broker had
before its timeout is never marked, however it ended (by itself, by its
owner's kill, by an OOM, by a stop of its sandbox). One the timeout reached
is marked even if something else then wrote its end (its owner's kill, a
stop of the sandbox, the guest dying), so a marked object may be `lost`
with `exit_code` null; and it is marked whether or not the broker's kill
reached the guest, with whatever end comes later. A broker that was down
across the deadline of a command of a running sandbox marks it when it
starts, since the table still had it running: a plain exec's row among
them, which is then `lost` (its connection went with the broker that held
it). `?wait=true` answers at the end;
`?wait=<s>` (1 to 20, clamped) answers the status at the end of the wait.
The command runs on whatever a wait does. The table keeps every command's
object for the life of its sandbox, so a stopped sandbox's commands are
read as they ended.

**Files.** A `GET …/files` whose `path`, or a `PUT` of files whose destination,
is `/work/.sb` — the agent's own directory — or anything beneath it is refused
by the broker before the guest is asked: `broker_bad_request` (400), "the
agent refused the request (not_under_work)" — the same refusal the agent
itself gives (docs/engine.md, *files_get*, *files_put*). Beneath it means the
path that normalizes there: empty segments and `.` dropped and `..` resolved,
so `/work/./.sb`, `/work//.sb/cmd` and `/work/x/../.sb` are refused as the
plain form is. A
read of a file over `stream_byte_cap` is refused before any file bytes with
`broker_too_large` (413) (*Byte caps on streams*). A read whose guest goes wrong
aborts its body: a connection that closes
without the file's `end` frame, one that sends fewer or more bytes than the
agent announced, and one that sends no data past the read's idle deadline
(above) all break the body, so a client never takes a short transfer for the
whole file. The read's `files_get` audit row is written when the body ends,
whatever way it ends (*The audit*).

### The console

*Since HS-57 (2026-12-09).* `GET /v1/sandboxes/{name}/console` is the
sandbox's serial console as the host keeps it: what the guest's kernel and
init wrote to it, the boot's lines and a crash's last words. The kernel
writes its warnings and errors there, not its boot's information lines (it
boots at `loglevel=5`; those lines are in the guest's own `dmesg` while it
runs). The runner
keeps the most recent `console_keep_bytes` of it (1 MiB; docs/runner.md),
and that is all a read can have. It is the guest's content: served to the
sandbox's own client alone, never logged (by the broker or the runner),
never in a notice, never in the audit. The guest's agent writes the end of the
boot daemon to it as one line (`daemon exited: status 3`, or `killed by signal 9`),
never a byte of its output.

```
{"stream": "console", "data": "hostside-agent: [+44 ms] listening on vsock port 2500; ready\n"}
{"stream": "console", "data": "Kernel panic - not syncing: sysrq triggered crash\n"}
{"cut": true}
```

- **A snapshot, not a follow.** The stream is what the host kept when it
  was read, and ends.
- **Its lines** are `{"stream": "console", "data"}`, decoded as a
  command's stream lines are (*Stream lines*): UTF-8, an incomplete
  sequence at a piece's end carried to the next, invalid bytes U+FFFD (an
  incomplete sequence at the very end too).
- **The last line is `{"cut": true|false}`**: whether the console's start
  is left out, because the runner kept only its most recent part or
  `?tail_bytes=N` (at most the last N bytes) asked for less than it had. A
  stream without that line broke.
- **When it answers:** while the sandbox runs, while it is stopped, and
  after it is deleted, until its **`logs_until`**: `[logs] retention_secs`
  (a day) after the sandbox ended for good, by a delete (the client's own,
  the sweep's) or the stop of a non-persistent sandbox. The `stopped`
  notice of a non-persistent sandbox and a `done` notice of a delete carry
  it (*Notices*); a client's own delete sends no notice, and its console is
  kept all the same. Past it, `broker_not_found`. A deleted sandbox is
  otherwise gone: not in the list, its GET and its commands
  `broker_not_found`.
- **The host's room is bounded.** The runner keeps the consoles of deleted
  guests in a pool of `consoles_kept_max_bytes` (256 MiB) altogether, and
  drops the oldest past it. One dropped before its `logs_until` is
  `broker_logs_gone` (410), as is, until its `logs_until`, one the host never
  had to keep (a non-persistent guest the runner lost, which is `gone`); past
  its `logs_until`, `broker_not_found`. A persistent sandbox that is `gone`
  is `broker_not_found`, as it has no `logs_until`, unless a delete of it
  set one and then failed (the broker sets it before it asks the runner):
  until that time, `broker_logs_gone`.
- **A read changes nothing.** It never marks a sandbox gone or ends it,
  whatever the runner answers. When the runner has no console for it: until
  its `logs_until`, `broker_logs_gone`; else a sandbox `gone` or deleted is
  `broker_not_found`, and one running or stopped `broker_upstream` (502,
  with the runner's 404). So a runner from before this call (until it
  restarts) is `broker_upstream` for a live sandbox, and the sandbox goes on
  as it was.
- **A persistent sandbox's console** lives as long as its guest does: its
  `stopped` notice has no `logs_until`. It runs across the guest's boots: a
  resume goes on after what the earlier boots wrote (a crash's last words
  included), within the same most recent `console_keep_bytes`, and a part
  dropped stays dropped (`cut`). A create starts a console empty; so does,
  in one case, a resume: of a sandbox whose delete the host failed after it
  had moved the console aside to keep it (the earlier console is then not
  served).
- **Each boot begins with the runner's line** `hostside-runner: boot at
  <RFC 3339 UTC>` (the boot's time, to the second), on a line of its own
  (after a newline, when the guest's last byte was not one), before
  anything of the guest's. It holds nothing the guest chose; a guest can
  write the same text to its serial port, so it marks a boot for a reader
  and proves none.
- A create that failed (its clone, or one undone when its client hung up)
  keeps nothing for its client, which never had the name. When its boot
  failed, the host keeps the console a day for the operator alone
  (docs/runner.md, *What a failed boot keeps*).
- Another client's sandbox looks like none: `broker_not_found`. A console
  read is a long call (*Long calls*) and counts in `hostside_requests_total`
  as `op="console"`.

### The network counts

*Since HS-59 (2026-12-09; [ADR-0010](docs/decisions/0010-a-sandboxs-own-console-and-network-counts.md)).*
`GET /v1/sandboxes/{name}/network` is what the sandbox's session asked of
the network, as the host counted it: each name its proxy granted or refused,
its refusals by word, and each capability's calls, granted or refused. They
are the counts the audit's `session` row keeps (*The audit*), in its shapes
and bounds, but read from the runner, never from the audit:

```
{"live": true,
 "names": {"registry.npmjs.org": {"granted": 41, "refused": {}},
           "pastebin.com": {"granted": 0, "refused": {"not_allowed": 3}},
           "files.pythonhosted.org": {"granted": 7, "refused": {}, "warned": {"tls_name": 1}},
           "(others)": {"granted": 0, "refused": {"not_allowed": 12}}},
 "caps": {"github.pr": {"granted": 2, "refused": {"too_large": 1}, "supplier": "host"}}}
```

- **`live: true`** is the running session's, read now: the proxy's counters
  and the gateway's counts of the session's slot. **`live: false`** is the
  last session's, as its end gave them: a stopped sandbox's from the
  runner, a gone or deleted one's from its row, where the broker keeps a
  copy at every session's end whose counts it could read. Before the first
  session ends, none. A read
  while a session is ending waits for the end and answers that session: up
  to the end's own worst case (its halt's ack and grace, and every step of
  the end past them at its limit: about two minutes at the defaults). One
  that outlasts it, or the broker's 180 s limit on a call to the runner, is
  `broker_upstream` (502), and the sandbox goes on with its end.
- **`names`** are hostnames as the proxy counts them, its first 256, the
  rest together as `(others)`; their `refused` words are the proxy's
  (`not_allowed`, …). A name has a **`warned`** map beside `refused` only
  when it has a warning: the proxy's `tls_name`, `tls_no_name`, `tls_ech`
  or `not_tls` counted under the runner's `tls_name_check = "log"`, a
  connection that `enforce` would have refused and that went through
  (docs/runner.md, *One connection*, step 8). Each is a grant too. The same
  closed words, whole counts, bounds and `(others)` as `refused`; with no
  warning anywhere the answer is as it was. **`caps`** are capability names, by the gateway's
  words (`too_large`, `rate_limit`, …); `{}` for a sandbox without
  capabilities. Each has **`supplier`**, `host` (the operator's menu) or
  `client` (the sandbox's own capabilities), as the gateway says it
  (proposal 0016, `R-104`); `(others)` has none, nor a count from a gateway
  or a session from before it was said. Both are the guest's choosing: kept as the audit keeps them
  (name-shaped keys, closed words, whole counts; `names` within 20 KiB of
  JSON and `caps` within 8 KiB, the rest folded into `(others)`), never
  logged, never in a notice.
- **When it answers:** as the console. While the sandbox runs, while it is
  stopped, and once it is gone or deleted until its `logs_until`; past it,
  `broker_not_found`. A sandbox whose end kept no counts (a guest the
  runner lost while it ran, which is `gone`: an earlier session's counts
  are not taken for that one's; an end before HS-59) is
  `broker_logs_gone` (410) until its `logs_until`. A persistent sandbox
  lost while stopped keeps its last session's, served once a delete sets
  its `logs_until` (a `gone` one has none of its own, as for the console),
  if the delete comes within `[logs] retention_secs` of its last use: the
  sweep drops them after. A sandbox whose last session's counts the host
  lost (a runner that restarted while the session ran; a proxy that never
  gave its counters, killed or ended before it answered for them; an end
  that stopped half-way after taking the proxy's last counters, which the
  end that takes it up cannot read again; for one with capabilities, a
  gateway that never answered the end's clear, which carries its caps, and a
  session whose capability registration connection was lost or replaced at
  any point in it — even one the runner reconnected on and registered its
  slots again before the end, since the gateway drops a connection's counters
  with the connection, so a count across one may not be whole) is
  `broker_logs_gone` whatever its state, until its `logs_until` once it
  has one: counts that were lost are never answered as none.
  Another client's sandbox looks like none.
- **A read changes nothing.** It never marks a sandbox gone or ends it. A
  runner from before this call (until it restarts) is `broker_upstream`
  (502, with the runner's 404) for a sandbox it has, as is one that cannot
  read a running session's counts (its gateway from before HS-59, or not
  answering, for a sandbox with capabilities: a session's caps are never
  answered as none when they were not read). The sandbox goes on as it was.
- No setting turns it off for a client. A read the runner answers is a
  long call (*Long calls*), as a console read is, so a client cannot stack
  reads that wait for an end; one answered from the row (a sandbox gone or
  deleted) is not. It counts in `hostside_requests_total` as
  `op="network"`, and like every read it is not audited. A read of a
  sandbox the runner has is a use of it (`last_used`, as every call by
  name); one of a sandbox gone or deleted is not, nor is a console read of
  one. The broker reads them for itself too: the sweep, before an idle stop,
  counts a running session's `names` and `caps` (*Idle*), which is why a
  sandbox's network use keeps it from that stop.

**The runner and the agent stay inside.** Every identifier is validated
before use. Paths are rebuilt from the broker's own table, never from
client strings. Every answer of the runner's and frame of the agent's is
parsed, never trusted, and translated, never forwarded raw.
`contract/broker/` pins what clients get from the broker (and, once step 2's
proof records them, a `contract/runner/` would pin what the broker expects of
the runner: planned, not done). When the provider changes, only the inside changes.

### `/v1/status` (stable keys)

Clients depend on these keys, so they don't change without a note to both
clients. Caps that don't apply are `null`, never a magic number. A trusted
client's answer (*Trusted clients*) adds `"trusted": true`,
`own_hosts` (whether it may name hosts of its own, *A client's
own hosts*) and `host_cpu_wait_percent` (how busy the host is), and leaves out
`profile_rule` and each cap it has no limit of its own for; a client without
the key has none of the three and every key below, as before.

```json
{
  "version": "0.8.0",
  "commit": "7d36640",
  "arch": "x86_64",
  "base": "<64 hex>",
  "base_without": [],
  "client": "assistant",
  "cap_group": "assistant",
  "budget": "assistant",
  "profile_rule": "tighten-only",
  "profiles": ["deny-all", "deps-e2e", "deps-npm"],
  "allow_all_profiles": [],
  "profile_networks": {
    "deny-all": {"mode": "deny-all"},
    "deps-e2e": {"allow": ["files.pythonhosted.org", "pypi.org"], "open_secs": 900},
    "deps-npm": {"allow": ["registry.npmjs.org"], "open_secs": 3600}
  },
  "grants": ["gh.read", "local.kv"],
  "grant_sets": {"readonly": ["gh.read", "local.kv"]},
  "default_grant_set": "readonly",
  "usage": {
    "cpu_ms": 120000,
    "group_cpu_ms": 120000,
    "group_cpu_ms_today": 30000,
    "pool_cpu_ms": 400000,
    "disk_bytes": 4294967296,
    "workspaces": 3,
    "protected": 1,
    "environments": 1
  },
  "caps": {
    "cpu_ms_month": null,
    "cpu_ms_day": null,
    "cpu_ms_month_pool": null,
    "running": 2,
    "vcpus_per_sandbox": 2,
    "timeout_max_ms": 2700000,
    "extend_max_ms": 900000,
    "upload_max_bytes": 33554432,
    "stream_byte_cap": 16777216,
    "persistent_allowed": true,
    "max_persistent": 3,
    "protected_max": 4,
    "environments_max": 2,
    "mem_mb_max": 1024,
    "disk_mb_max": 4096,
    "mem_mib_max": 1024,
    "disk_mib_max": 4096,
    "workspaces_max": 17
  },
  "draining": null,
  "waiting": [
    {"kind": "create", "waits_for": "running",
     "arrived_at": "2026-12-14T12:00:00Z",
     "wait_until": "2026-12-14T12:10:00Z", "ahead": 1},
    {"kind": "resume", "sandbox": "assistant-12", "waits_for": "capacity",
     "arrived_at": "2026-12-14T12:00:00Z",
     "wait_until": "2026-12-14T12:10:00Z", "ahead": 0}
  ],
  "sandboxes": [
    {"name": "assistant-17", "task": "suite", "status": "running",
     "profile": "deny-all", "profiles": ["deny-all"], "persistent": false,
     "…": "the sandbox object"},
    {"name": "assistant-18", "task": "suite", "status": "running",
     "profile": "deny-all", "profiles": ["deny-all"], "persistent": false,
     "…": "the sandbox object"},
    {"name": "assistant-12", "task": "suite", "status": "stopped",
     "profile": "deny-all", "profiles": ["deny-all"], "persistent": true,
     "…": "the sandbox object"}
  ]
}
```

- `version` and `commit` are the broker's own, what the host runs, and are in every
  client's answer. `version` is the broker's version, always a string. `commit` is the
  short git commit the broker was built from, 7 to 40 lowercase hex digits, when the build was
  stamped with it (`HOSTSIDE_BUILD_COMMIT`, docs/install.md); it is `null` for a build that was
  not. A broker from before these keys sends neither, and a client then has no host version
  to show. They are the broker's, not the client program's: `hostside --version` says that.
- `arch` and `base` (HS-257) are what this client's sandboxes run on: its runner's
  architecture, `x86_64` or `aarch64` (the words `uname -m` uses), and the hash of the image the
  runner boots now, which an environment's `stale` is judged by. Both are the sweep's last
  reading of the runner's health (*Stale*) and always there, `null` when the broker has none (the
  sweep is off, or has not read it yet), and `arch` is also `null` for a runner from before it, or
  one that names another word. A broker from before these keys sends neither.
- `base_without` is what that image was built without: `["rust"]` for one built with
  `image/build.sh --without rust`, which has no Rust toolchain, and `[]` for one that has
  everything. It is read as `base` is and always there, `null` when the broker has no reading, and
  for a runner that is older than the key or cannot tell (docs/runner.md, *The image*).
- `profile_networks` has one entry for each name in `profiles` (always, for every client:
  `deny-all` is always there, so it is never empty), saying what the operator's config says of
  that profile: `{"allow": [hosts]}` for a profile with an allow list (the hosts, lowercased and
  sorted, `*.` entries as written), or `{"mode": "deny-all"}` or `{"mode": "allow-all"}` for a
  profile that stands alone. An entry has `"open_secs": N` only where a limit is in force for a
  sandbox on that profile, never for an entry whose `mode` is `deny-all` (whatever the profile is
  named: it has no network to close), and never when the sweep does not run (`[sweep]
  interval_secs = 0`: nothing then cuts a network). It is how long a sandbox on the profile may
  keep the network open before the sweep cuts it (*The network clock and profile limits*):
  the profile's own `open_secs`, else `[sweep] network_open_secs`. A sandbox on a list of
  profiles is held to the smallest of its members' limits. The key is the client's configured profiles alone:
  nothing of a trusted client's own hosts. A broker from before it sends no key.
- `usage.cpu_ms` is this client's usage this UTC month, as the ledger holds
  it: its ended sessions, and its running ones up to the sweep's last charge
  (*Budgets and caps*); `group_cpu_ms_today` is the group's this UTC day. `group_*` is its
  budget's (`cap_group` names it: the client's `budget`, or `null` when it
  has none, since 2026-12-06, and it then shares no cap with any other
  client; `budget` is beside `cap_group` since the same date, the same
  value). `pool_cpu_ms` is every client's, together.
- `usage.disk_bytes` is the client's workspaces' `disk_mb`, summed, in bytes,
  and `usage.workspaces` their count: its sandboxes that hold a disk on a
  runner, running or kept, and its environments, each of which holds one.
  `usage.protected` is the count of its protected sandboxes (*Protected
  sandboxes*), and `caps.protected_max` the most it may protect: `null` for
  a client that may not keep sandboxes, as `caps.max_persistent` is.
  `usage.environments` is the count of its environments (*Environments*),
  and `caps.environments_max` the most it may hold: 0 when its config sets
  none, `null` for a client that may not keep sandboxes. A disk awaiting
  deletion counts in none of them.
- `profiles` is the client's own: `deny-all` first, then its listed profile
  names sorted by name, which a sandbox's list may name (*Profiles that
  compose*). It is not a sandbox's list: each object in `sandboxes` carries
  its own `profiles`, as every sandbox object does.
- `caps.cpu_ms_month` and `caps.cpu_ms_day` apply to the group.
- `caps.cpu_ms_month_pool` was Vercel Hobby's team-wide pool. A runner has
  none, so it is always `null` (the key stays, reserved).
- `grants`, `grant_sets` and `default_grant_set` are this client's configured
  grant names, by name only: no scope, no limits, nothing of another client's,
  and nothing of the gateway's menu, which the broker does not know. `grants`
  is sorted; `grant_sets` maps each set's name to its sorted grant names;
  `default_grant_set` is a set's name or `null`. A client with none
  configured has `[]`, `{}` and `null`. A consumer can check a name against
  them before a create that would otherwise be refused `broker_widen`.
- `allow_all_profiles` (*since HS-89*; proposal 0011, `R-52`) lists, sorted,
  those of the client's profiles that allow every host (`{mode =
  "allow-all"}`), and is `[]` when none does. An upload is refused under such
  a profile (*Network*), so a client reads this key to refuse a build whose
  profile is one before it boots a guest, as `hostside environment build`
  does (docs/cli.md); a broker without the key is one from before it. It
  shows nothing a single upload would not, and nothing of a profile's
  hosts.
- `waiting` is this client's calls waiting for room. Each has `kind`
  (`"create"` or `"resume"`); `sandbox` on a resume only; `waits_for`
  (`"running"`, `"capacity"`, `"disk"` — the last when the room it lacks
  is the host's total disk, HS-232: the runner refused the call for the disks
  it holds, stopped sandboxes and environments included, and only deleting a
  sandbox or an environment frees that — or `"draining"`, when the operator's
  drain switch is what it waits for, *Draining a host*); `arrived_at`, when the broker accepted the
  call and therefore the time that orders the queue; `wait_until`,
  `arrived_at` plus `wait_ms`; and `ahead`, the number already before it in
  that queue, including other clients but naming none of them. `arrived_at`
  and `wait_until` are strings in the format `created_at` and `expires_at`
  use: absolute times in this API are `*_at`/`*_until` strings, and `*_ms`
  are durations. They are not Unix-millisecond numbers. It is `[]` when the
  client has none.
- `draining` is the operator's drain switch (*Draining a host*), shown to every
  client, and always there: `null` when it is off, else `{"since", "until",
  "reason"}`, times as strings in the format `arrived_at` uses and `reason`
  `null` when the operator gave none. While it is on, a create and a resume
  that boots are refused with `cap: "draining"`.
- `trusted` (*since HS-152*) is `true` for a client with `trusted = true`,
  and absent for any other. With it, `profile_rule` is absent unless the
  client's `widen` is written (with none, no change of that client's is
  judged), and so is each of `caps`'
  `vcpus_per_sandbox`, `timeout_max_ms`, `extend_max_ms`, `max_persistent`,
  `protected_max`, `environments_max`, `mem_mb_max`, `disk_mb_max`,
  `mem_mib_max`, `disk_mib_max` and `workspaces_max` that the client's config
  (or, for `vcpus_per_sandbox`, its budget) does not write. An absent cap is
  the host's limit or none (*Trusted clients* has which), never a magic
  number; `null` keeps its meaning, a cap that does not apply. A consumer
  that reads a missing cap as a refusal, as `hostside environment build`'s
  check did for `environments_max`, reads `trusted` first.
- **These spellings are the contract.** The code uses exactly these names,
  not synonyms like `group_cpu_ms_day`, `switch` or `max_vcpus`. (The config
  keys they mirror are `mem_mib_max` and `disk_mib_max` since 2026-12-06;
  `caps` carries each under both names, `mem_mb_max` and `mem_mib_max`,
  `disk_mb_max` and `disk_mib_max`, the same value, as `budget` stands
  beside `cap_group`.)

### Refusals

Every refusal is `{"error": {"code", "message"}}`, with these additions:
`broker_quota` carries `cap` and, where it has one, `scope`;
`broker_upstream` carries `upstream_status` and `upstream_code`;
`broker_refused` of an upload and `broker_not_a_file` carry `reason`;
`broker_clone_failed` carries `exit_code` and `stderr_tail`;
`broker_grant_refused` carries `grant` and `word`;
`broker_own_refused` carries `where` and `word`. The runner's
and the agent's own errors never reach a client raw: their closed codes are
mapped (below), and the message is the broker's own (the runner's message,
which may name a path of its host's, stays in the broker's log).

| code | HTTP | when |
|---|---|---|
| `broker_bad_request` | 400 | malformed JSON, a bad ID, a bad field type; a keys renewal body without one of `upstreams`, `capabilities` and `keys`, with `keys` not an object of strings, or that breaks a create's rules for `own` (*A client's own capabilities*); a create or resume `wait_ms` that is not a whole number from 1 to 3600000; a body the agent judged malformed (a path not under `/work`); a trusted client's `vcpus`, `mem_mib`, `disk_mib`, `timeout_ms` or extend `ms` past any runner's ceiling (*Trusted clients*: the message names the ceiling); a request's body that did not arrive within 60 s; a session or an extend longer than the host allows one session (the runner's `too_long`; the message names the host's most, so the client asks for less); a guest over a host maximum (the runner's `too_big`; its message names that maximum); a create's or a resume's body over the runner's 64 KiB once its names, grants and own capabilities are written out, refused by the broker before that body is sent (one fixed sentence: `this request is too big for the host's runner once its names, grants and own capabilities are written out`; a resume's disk growth, if it asked for one, has been made by then and stays made; *A client's own capabilities*); an environment's name off its rule in a path (in a create's `source` it is `broker_refused`), both keys of one pair in its defaults, an environment `PUT` whose sandbox was made from that environment, a create's `disk_mib` below its environment's (*Environments*); `profile` with `profiles`, a `profiles` that is not one to eight names with none twice, a profile that stands alone named with another, a list whose union holds more than 100 names (*Profiles that compose*); an `allow` that is not an array of one or more strings, an entry of it that is not a host name or a `*.` entry (the message names the rule's word), a profile that allows every host named with `allow`, a union of profiles and names of more than 100 (*A client's own hosts*) |
| `broker_unknown_profile` | 400 | a profile it names, alone or in a list, isn't one of this client's; the message names the first that is not and lists the client's own, as `/v1/status` gives them in `profiles`: `no profile "nosuch" for this client (has: deny-all, deps-npm)` |
| `broker_refused` | 403 | a keys renewal by a client that may not send `own`, or on a running sandbox without an own part; a forbidden field or value (env on persistent, an unknown create field, a `source` that isn't one of git, from and environment, `42` included, a `source.from` or `source.environment` that is not a name, an unknown key in an environment's defaults, …); an upload the agent refused whole (`reason`: `escape`, `unsupported_entry`); an environment `PUT` whose sandbox is not stopped, in the table or on the runner, or was revoked; a create from an environment whose disk is on another runner than its client's now; a resume of a sandbox whose guest an unfinished environment `PUT` sealed (*Environments*); a resume of a sandbox that is not persistent (`a non-persistent sandbox has nothing to resume`); `allow` from a client that may not name its own hosts (one without the key, or a trusted one whose config writes `profiles`), in a create, a profile change or an environment's defaults (*A client's own hosts*); an `own` from a client that may not send it (one without `trusted`, or a trusted one whose config writes `profiles` or `widen`), on a create or a resume, whatever the part holds; a `narrow` or a `limits` that names a capability the sandbox's own part has, and a grant set (or a resume's stored grants) that selects one, each in one fixed sentence; a resume with no `grants` of a sandbox granted a capability from its client that the resume's own part does not have, naming it (*A client's own capabilities*) |
| `broker_widen` | 403 | (for a trusted client with no `widen`, only a grant not configured, a `narrow` past the configured scope, and any widening of a sandbox the operator revoked: *Trusted clients*) a profile change the client's `widen` rule doesn't allow, a list's judged by its union (*Profiles that compose*); a create from an environment, or an environment's defaults, wider than its sandbox allows (*Environments*); an `own` on a resume or a create's `source.from` of a sandbox an operator revoked, in one fixed sentence each (*A client's own capabilities*) |
| `broker_quota` | 403 | a cap is reached; `cap` says which (below). Always 403, never 429. A create or resume without `wait_ms` is refused at once when its room is unavailable; one with it may wait only for `running` or `capacity` room, as below |
| `broker_secret` | 403 | a secret shape in env or args, or in an upload from a client whose `uploads_secret_check` is on; never the first two for a trusted client, whose shapes are recorded (*Trusted clients*) |
| `broker_not_owner` | 403 | a `source.from`, or an environment `PUT`'s `source.sandbox`, that isn't the caller's persistent sandbox with a guest (none, another client's, one not kept, one deleted, `gone` or failed, one from before the runner) |
| `broker_not_allowed` | 404 | an unknown endpoint |
| `broker_no_such_file` | 404 | a file read of a path that doesn't exist in the sandbox |
| `broker_not_found` | 404 | not the caller's sandbox or command (another client's looks the same as none); a sandbox with no daemon log, asked for `…/commands/daemon/logs`; a sandbox whose guest the runner no longer has (the row is then `gone`); a deleted sandbox's console or network counts past its `logs_until` (*The console*, *The network counts*); not the caller's environment, at any call and as a create's `source.environment` (another client's looks the same as none); a create from an environment whose disk its runner no longer has (the environment is then removed) |
| `broker_not_running` | 409 | a keys renewal on a sandbox that is not running (a resume carries `own`); a call that needs the guest, on a sandbox that isn't running: its row is `stopped`, `starting` or `gone`, or the guest has ended (or is ending) while the row still says `running`, before the sweep has recorded it; the stopped, starting and gone ones are named in the message, and a kept stopped sandbox is told to resume, one that was not kept that it cannot be; a session that has ended is said to have ended and nothing more; a sandbox with no guest to reach (a row from before the runner: one with no runner, or with no guest id) is said to be `gone`, whatever its status; a resume with `timeout_ms` of a running sandbox, whose session length is given only when a resume boots it; a resume with a bigger disk of a sandbox that is not stopped, whose disk grows only at a resume from stopped (a running one is told to stop it first); an `own` on a resume of a running sandbox, which boots nothing (*A client's own capabilities*) |
| `broker_grant_refused` | 409 | a grant the host refused at a create, at a live change of grants, or at a resume of a sandbox already running: `grant` is one of the grants that call sent (never a name it did not ask for), `word` the gateway's closed reason (`unknown_capability`, `bad_grant`, `bad_scope`, `scope_too_large`, `bad_limits`, `over_ceiling`), the broker's own `over_ceiling` for a sandbox's `limits` over its client's grant, before anything is asked of the runner, at any of the three calls (a stopped sandbox's resume included: *Limits for one sandbox*), or `unavailable` (the runner has no capability setup: an operator's fix). The message carries a short gloss (*Capabilities*) |
| `broker_held` | 409 | the client's resume or delete of a sandbox an operator's stop holds, a create whose `source.from` is one, or an environment `PUT` from one; it clears when the operator releases it (*Control socket*) |
| `broker_protected` | 409 | the client's resume or delete of a sandbox it protected, or an environment `PUT` from one; it clears when the client unprotects it (*Protected sandboxes*). The message names the call and the CLI command that does |
| `broker_conflict` | 409 | a chosen sandbox name already used by this client, an ambiguous control target, a running session was not booted with capabilities but a grant was added, or a control call races a starting sandbox; a `PUT …/profile` that would make the network `allow-all` while an upload is in flight on that sandbox (`files are being written to this sandbox; its network cannot be allow-all until that ends` — the upload read the profile under the sandbox's turn and writes to the guest outside it, and the change is sent again once the upload ends); a create whose `starting` row another hand transitioned (failed, or deleted) while the runner made its guest (`the sandbox's create did not complete; retry`) |
| `broker_not_a_file` | 409 | a file read of a directory, a device or a symlink (`reason`: `not_a_file`, `symlink`); a symlink is never followed |
| `broker_workspace_unavailable` | 409 | the guest's workspace is `ro` or `none`: no upload, no detached command |
| `broker_logs_gone` | 410 | the logs of a command the agent no longer keeps (see *Limits*); its object stays. The console of a sandbox that ended, which the host dropped before its `logs_until` (*The console*); the network counts of one whose end kept none, or whose counts the host lost (a runner's restart, a proxy or a gateway that never gave them) (*The network counts*) |
| `broker_too_large` | 413 | a JSON body over 1 MiB, an upload over 32 MiB, one that unpacks past its cap, a file over the broker's `stream_byte_cap` or the agent's 64 MiB; and a request whose call would make a frame over the protocol's 1 MiB frame limit (a command whose arguments and environment do not fit in one frame to the guest; the broker sends none of it) (*Commands*); an `own`, or a keys renewal's part, over 48 KiB written compactly, as the broker sends it to the runner (*A client's own capabilities*) |
| `broker_clone_failed` | 422 | a create's `git clone` failed or ran out of `clone_secs` (for a `revision` that is a commit id, one of the four git steps in its place, under the one `clone_secs`: *What the broker asks of the runner on create*): git's `exit_code` (128 + the signal's number if a signal ended it, as every command's) and `stderr_tail` (its last 2 KiB of stderr, the caller's own content returned to the caller, never logged); the sandbox is stopped and deleted, its usage ledgered. When git's exit is 128 and the `revision` is shaped like an abbreviated commit id (4 to 63 hex digits), which git cannot fetch and was taken as a branch or a tag's name, the message says so and that a commit is given by its full id |
| `broker_own_refused` | 422 | the gateway refused a client's own capabilities when the runner registered the sandbox, at a create, a resume that boots, or a keys renewal: `where` is the part, an upstream, a key or a capability (in the gateway's own forms, a capability's name included), and `word` one of its closed words, which quote nothing of a definition (docs/cap.md lists them; `per_day` for a daily ceiling, which stage 1 refuses in an own definition). At a create or resume nothing boots; a refused renewal leaves the previous keys in force. A refusal off those forms is `broker_upstream` (*A client's own capabilities*) |
| `broker_upstream` | 502 | the runner failed or did not answer, or the guest closed a connection mid-call (mid-frame included: a frame cut in two is the guest going mid-write), or the guest's side failed a call (`io_error`, `bad_frame`, the agent-mapping table below): `upstream_status` and `upstream_code` are the runner's (null when it did not answer), save one case in the runner-mapping table below: a grant refused at a resume that boots reads `502`, `boot_failed`, as before HS-9. Nothing is mirrored any more: always 502 |
| `broker_disk_full` | 507 | the workspace had no room for an upload |
| `broker_internal` | 500 | a broker bug (or a call the runner refused as badly built) |
| `broker_client_gone` | 499 (nobody receives it) | the client hung up while a call that only reads, or a create or resume waiting for room, was still waiting, so the call was dropped (*Long calls*, *Waiting for room*). It exists for the broker's log and `hostside_refusals_total`. |
| `broker_stream_cap` | (none; a stream line) | the last line of a logs read that hit `stream_byte_cap`. The read ends and leaves the command running. See *Byte caps on streams*. |
| `broker_resume_policy` | 409 | **reserved, never sent** since step 3: a resume's network needs no readback, as the proxy's list is the policy |

`broker_quota`'s **`cap`** is a closed word: `running`, `persistent`,
`workspaces`, `disk`, `mem`, `cpu_day`, `cpu_month`, `lifetime`,
`long_calls`, `detached`, `capacity`, `draining`, `protected`, `environments`;
`running`, `persistent`, `protected`, `environments`, `workspaces`,
`cpu_day` and `cpu_month` carry **`scope`**, `client` or `group`.
`environments`: the client holds `environments_max` environments already,
and the `PUT` names a new one (*Environments*). `capacity`: the host has no room now (the runner's `limit`): wait; where the runner's answer names the host's total disk as the room it lacks, the message is `this host's disks are full (stopped sandboxes and environments count); delete a sandbox or an environment to make room`, since a sandbox ending frees no disk (*Refusals*, the runner's `limit`).
`draining`: the operator's drain switch is on and nothing new boots until `until`, a time (RFC 3339) in the refusal beside `cap`; its message shows the operator's reason (*Draining a host*). `detached`: the guest already runs eight detached commands (a `/v1`
detach is refused; an attached command at the limit runs as a plain exec
instead, whose connection is its life). `disk` and `mem`: the size asked for is over
the agent's cap.

How the runner's and the agent's words map:

| from | code | → `/v1` |
|---|---|---|
| runner | `bad_request`, `exists`, `conflict` | `broker_internal` (the broker built a bad call), logged; a boot's `bad_request` whose reason is `deadline_in_the_past` — a create's, or a resume that boots, whose deadline, the request's own `timeout_ms`, had run out when the runner read the call or while a resume waited for the guest's turn, so nothing was made — is the `deadline_passed` case one step earlier and is `broker_upstream` (502) as that one is; `conflict` on `open`, on an extend's deadline or on a profile change's names (the guest is not running) is `broker_not_running`, and so is one on a grants change whose `reason` is `stopped`; `conflict` on a resume's start or growth is `broker_refused` when its `reason` is `sealed` (*Environments*). At either call, a `conflict` with any other `reason` or none (docs/runner.md) is settled by a `GET` of the guest that follows: a guest it shows `stopped`, or `"sealed": true`, is answered the same, and any other end of that `GET` (no answer, `not_found`, another state) leaves the `conflict` as this row maps it |
| runner | `slot_kept` (a slot is kept for a process of a last session that survived SIGKILL: at a resume's start or growth of its disk, a create's copy of its source, a create of the id, a delete of the guest, or an environment's seal of it) | `broker_refused` (403), one sentence of the broker's: what the call was about cannot happen until the host's runner restarts, which is the operator's to do (at a copy the sentence names the source sandbox when the client named one, else "the source"; at a delete it says the delete can be asked again after the restart); the runner's words stay in the log |
| runner | `disk_too_big` (a resume's start of a sandbox whose disk, as it lies on the runner, is over `disk_mib_max`) | `broker_refused` (403), "NAME's disk is X MiB, over this host's limit of N MiB a disk: it cannot be started here; delete it (hostside rm NAME)"; X and N are the refusal's `actual` and `max`, and one without them (an older runner's) keeps the answer without the numbers |
| runner | `not_found` | the row `gone` (with the sweep's notice), then `broker_not_found`. At a console read the row is left as it is: `broker_logs_gone` while its `logs_until` is to come, `broker_not_found` for a sandbox gone or deleted, else `broker_upstream` with the runner's 404 and `not_found` (a runner from before the console call answers every guest so; the sweep finds a guest that is really gone). At a network read likewise, except that within its `logs_until` the row's own copy answers, and a sandbox still `starting` has no counts yet. At a create from an environment (the copy's source is the environment's disk) the environment is removed, as the sweep removes one whose disk is gone (*Environments*), and the answer is `broker_not_found`. At a keys renewal, the router's 404 ("no such call", a runner from before key renewals) is `broker_upstream` (502) with `upstream_status` 404 and `upstream_code` `not_found` and leaves the row as it is; any other `not_found` (the guest is gone) marks the row `gone` and answers `broker_not_found` as above |
| runner | an answer to a seal that is not a success, and no answer (an environment `PUT`'s step 3, *Environments*; a 200 goes on to the commit), and the settle of the sandbox's lost boot that comes just before it: a settle that cannot finish yet is refused as this `conflict` is, and a settle whose call to the runner failed is `broker_upstream` as this row maps it | a mapping of its own, and no other row applies: `conflict` (the guest runs, or is about to) is `broker_refused` — "the runner has NAME's guest running or about to run; stop it and send the PUT again" — with nothing sealed; `slot_kept` (a process survived its kill and holds the slot) is `broker_refused` saying nothing can be saved from the sandbox until the host's runner restarts; anything else, `not_found` and no answer included, is `broker_upstream` (`upstream_status` and `upstream_code` the runner's, null when it did not answer), with the row left as it is and never marked `gone` (a runner from before the seal answers `not_found` for the path whatever guest it holds), and the guest may be sealed |
| runner | `limit` | `broker_quota`, `cap: "capacity"`; it means the guest could fit on an empty host, but does not fit now. Where the runner's answer carries `reason: "disks_full"` (HS-232), the host's total disk is what has no room — stopped sandboxes and environments count — and the message is `this host's disks are full (stopped sandboxes and environments count); delete a sandbox or an environment to make room`: only deleting a sandbox or an environment frees that, so the message does not say to wait. The other `limit` answers keep `the host has no room for {the call} now (the runner's limit); wait for a sandbox to end`. No number of the host's disks is in any of them |
| runner | `too_big` (any call reaching the runner: create, copy, resume or disk growth) | `broker_bad_request`; the broker builds its own message naming the host maximum the request exceeds, from the refusal's `limit` and `max` (without them, an older runner's, or on a call that carries `own`, it names no maximum), and does not pass on the runner's message. An older runner still sends `limit` for these cases, which maps to `broker_quota`, `cap: "capacity"` |
| runner | `too_long` (a deadline past the host's `max_lifetime_secs` after the session's start: a create's or a resume's, extends included) | `broker_bad_request`, "this host allows at most N min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less"; at a create, a copy or a resume that asked for no end, "this host allows no session without an end (the runner's max_lifetime_secs is N min, not \"none\"); ask a --timeout in ms"; N is from the refusal's `max`; without it (an older runner's), or on a call that carries `own`, the message names no number |
| runner | `deadline_passed` (a create's deadline passed while its disk was made: nothing made, the row failed) | `broker_upstream` (502), "the host could not make the sandbox in the time given; ask a longer --timeout", as a create the broker gives up on is (*Every call has a limit*). The time was the request's `timeout_ms` to give |
| runner | `grant_refused` (with `grant` and `word`), at a create, a live change of grants or a resume of a running sandbox, whose grants hold that name | `broker_grant_refused`, with the `grant` and the `word` |
| runner | `no_capabilities`, at a create with grants | `broker_grant_refused`, the create's first grant and `word: "unavailable"` |
| runner | `grant_refused` at one of those calls that did not send that grant, or with a word that is not one of the closed ones | `broker_upstream`, with the runner's status and code |
| runner | `grant_refused` at any other call (a resume that boots) | `broker_upstream` as the runner answered before HS-9: `upstream_status` 502, `upstream_code` `boot_failed`. The word is for the three calls above alone; the runner's own words are in the broker's log |
| runner | `no_capabilities`, at a create with no grants | `broker_upstream`, with the runner's status and code (the broker's log names the runner and its missing `cap_*` keys) |
| runner | `no_capabilities`, at any other call | `broker_internal`, as before (the broker's log names the cause) |
| runner | `own_refused` (with `where` and `word`), at a create or a resume that boots whose call carried an `own` part | `broker_own_refused`, with the `where` and the `word`, when both are the gateway's own forms |
| runner | `own_refused` at one of those calls that carried no part, or with a `where` or a `word` off the forms | `broker_upstream`, with the runner's status and code; the word alone, and only a closed one, is in the broker's log |
| runner | `bad_request` whose message is serde's ``unknown field `own` ``, at a call that carried a part | `broker_upstream` with `upstream_status` 400 and `upstream_code` `bad_request`, in a sentence of the broker's own: the host's runner is from before the field (an operator's fix). Any other `bad_request` is `broker_internal`, as before |
| runner | `boot_failed`, `internal`, any other, unreachable | `broker_upstream` |
| agent | `too_many` | `broker_quota`, `cap: "detached"` |
| agent | `disk_full` | `broker_disk_full` |
| agent | `escape`, `unsupported_entry` | `broker_refused`, with `reason` |
| agent | `not_under_work`, `bad_request` | `broker_bad_request` |
| agent | `no_such_file` | `broker_no_such_file` |
| agent | `symlink`, `not_a_file` | `broker_not_a_file`, with `reason` |
| agent | `too_large` | `broker_too_large` |
| agent | `work_unavailable` | `broker_workspace_unavailable` |
| agent | `no_such_command` | `broker_logs_gone` for logs; `lost` for a status |
| agent | `spawn` | the command's exit (`exit_code` null, `status: finished`), not a refusal |
| agent | `io_error` | `broker_upstream` (502), "the sandbox's guest failed {the call} (io_error: {the agent's own reason})", the reason cut and blanked as every agent text is: a failure inside the guest's file system (an upload that could not be unpacked or moved into place, a command's directory), which is neither `disk_full` (no room, answered by the agent itself) nor `workspace_unavailable` (a workspace ro or none, answered by the agent itself), so it is what any failure of the guest's side is |
| agent | `bad_frame` | two ends, which this table says apart. A frame the broker itself reads from the guest and finds wrong — a length the protocol does not have, or one where another was looked for (a frame other than `exit` on a wait) — is the guest speaking, and misbehaving, not a broker bug: `broker_upstream` (502), "the sandbox's guest sent a frame the protocol does not have ({the call})", as `io_error` and a mid-frame close are. An agent `error` frame whose code is `bad_frame` — the agent saying a frame it was SENT does not read, which only the broker (or its runner) could have sent — stays `broker_internal` (500), as `unknown_frame` is. A frame the broker builds FOR the guest that is itself over the limit is never sent at all: that is the request's size, and `broker_too_large` answers it (above) |
| agent | `unknown_frame` | `broker_internal`, its message saying the image's agent refused a frame the broker sent (with the type's number, if the agent's message names one; nothing else the agent says is repeated): most often the two are not of one build (rebuild the image, deploy both from one commit). An agent whose `ready` is of another protocol version is refused the same way before a frame is sent |

### Waiting for room

`POST /v1/sandboxes` and `POST /v1/sandboxes/{name}/resume` may carry
`wait_ms`, a whole number from 1 to 3600000. Anything else, including
zero, a negative number, a number over that limit, a string or a fraction,
is `broker_bad_request`: `wait_ms must be a whole number from 1 to
3600000`. Without `wait_ms`, a call never waits; when no call is waiting
ahead of it, its admission is unchanged.

Only a create or resume that would be refused with `broker_quota`,
`cap: "running"`, `cap: "capacity"` or `cap: "draining"`, waits. Every other refusal answers at
once. There is one `running` queue for each budget (the refusal's
`scope: "group"`) and one `capacity` queue for each runner. A client with no
budget has no running cap and therefore never waits for one. A call refused
by the operator's drain switch waits in the runner's `capacity` queue too, and
its `/v1/status` waiting row says `draining` (*Draining a host*). A call whose
runner refusal named the host's total disk (`reason: "disks_full"`) waits in
that runner's capacity queue too, and its `/v1/status` waiting row says
`disk`: the same order and cap, and the same wake when room on the runner
changes, though only a delete of a sandbox or an environment frees the disks.

The broker assigns each accepted call an arrival number. A queue is strictly
in that order, and only its head tries for room. While anyone waits, a later
call that needs that room does not pass them: with `wait_ms` it joins the
queue; without it it is refused at once with the same `broker_quota` and the message
`other calls are waiting for one of this budget's running places; send wait_ms
to wait with them` for `running`, or `other calls are waiting for room on this
host; send wait_ms to wait with them` for `capacity`. A head that does not fit
remains the head. Time is measured on a monotonic clock.

Before it waits, and again when it gets room, the call is judged from its
first step with the current config, environment, source sandbox and resume
sandbox. It holds no environment shared lock, source-sandbox turn,
resume-sandbox turn or `resuming` claim while it waits. It can therefore
receive any refusal a new call would receive after it gets room. A create
attempt carrying `wait_ms` that the runner refuses for room leaves nothing a
client can see (no sandbox in `/v1/status` or `GET /v1/sandboxes`),
whether it goes on waiting or its time is up; a call without `wait_ms` leaves
what it leaves today. A resume refused for room remains stopped and resumable.
Disk growth already made by an earlier attempt of that resume stays made;
later attempts skip the growth and still re-check the rest of the resume.

A create or resume takes a long-call slot only when it first has to wait; one
that never waits takes none. The slot is given back when the call ends,
however it ends. With no slot free, it is refused at once with
`broker_quota`, `cap: "long_calls"` (*Long calls*).

When `wait_ms` ends, the call answers with the last `broker_quota` it was
waiting on, with the same `cap` and `scope` as a call that did not wait, and
the message `waited N s and this budget still has no running place free` for
`running`, or `waited N s and this host still has no room` for `capacity`,
where N is the whole seconds waited, rounded to the nearest whole second. An
attempt already under way at that deadline finishes and supplies the call's
answer. Closing the client's connection while it waits (no attempt under way)
drops it at once, frees its place in the queue and its long-call slot, logs
`broker_client_gone`, and wakes the next head. During an attempt already
under way nothing changes from a call without `wait_ms`: it is not dropped,
and a create that succeeds after the client has gone is deleted (*Other
request rules*).

A stop, delete, guest found gone or halted by the sweep, failed create,
failed or finished resume (its `resuming` claim), or stale `starting` row
changed to `failed` wakes the head of the queue whose room it could free. A
waiter leaving for any reason wakes the next head. The broker also re-checks
each waiter slowly, no faster than every five seconds: a waiter that has become first tries, and one that is not first waits again without an attempt, so it takes no client lock, no row and no runner call. A call arms its wake-up
before checking for room (and a head is already in the queue before its
check), so a wake-up between finding no room and waiting is not lost. A broker restart drops
waiting connections; a client that still wants room asks again and joins the
back.

### Limits: clamped or refused

- **A trusted client with a limit left out** is not clamped on it by the
  broker. Where the host has a maximum (vCPUs, memory, disk, a session's
  length) its ask goes to the runner, whose maximum refuses it (`broker_bad_request`, naming that maximum; *Trusted
  clients*, which also has the broker's own bounds past any runner's);
  `extend_max_ms` and the counts have no maximum. What follows is for a
  limit the client has.
- **Durations and counts are clamped** to the client's caps: `timeout_ms`,
  `extend`'s `ms`, `snapshot_expiry_ms` and `vcpus`. A `timeout_ms` of
  `"none"` is never clamped: it is taken whole or refused (*A session with no
  end*). The response shows the
  effective value in `expires_at`, `vcpus`, `snapshot` and `snapshot_expiry_ms`.
  `snapshot_expiry_ms` is null for a sandbox not kept. Clamping only
  ever narrows, so it can't widen anything. Both clients asked for it.
  `?wait=<s>` is clamped to 1..20. `snapshot_expiry_ms` is clamped to
  `snapshot_expiration_max_ms` (7 days at most in the example config) — and
  an omitted expiry takes that maximum, which is 0 (no expiry) only when the
  configured maximum is 0. Then a persistent create without
  an explicit `snapshot_expiry_ms` gets that maximum, and one that asks is
  clamped to it. A kept
  workspace is then deleted only when disk pressure reclaims it (*Sweep*)
  — or at the expiry its create asked for, if any.
- **Sizes and budgets are refused:** `mem_mib` over `mem_mib_max` and
  `disk_mib` over `disk_mib_max` (`cap: "mem"`, `"disk"`; `mem_mb` and
  `disk_mb` are the old names of the body's fields, kept for now), an upload over its
  cap (`broker_too_large`) and a reached budget (`broker_quota`). A resume's
  `disk_mib` only grows a workspace (`broker_bad_request` otherwise), and so
  does a create's from an environment: at least the environment's
  `disk_mib` (*A create from an environment*). A size a create states is
  judged against `disk_mib_max`; a copy's size that it takes from its
  source is not: a `source.from` copy is its source's size, and a create
  from an environment that states no `disk_mib` is the environment's, so a
  cap lowered since refuses nothing already held.
- **A session's lifetime is capped as a whole.** From its start to its
  expiry, across every extend, a session never runs longer than the client's
  `timeout_max_ms`. So `extend`'s `ms` is clamped to `extend_max_ms` and to
  the room left. With no room left, the extend is refused with
  `broker_quota` (`cap: "lifetime"`). An extend whose expiry the broker's
  database does not take is `broker_internal` (500), and the broker sets the
  runner's deadline back to the expiry the row has; where the runner refuses
  that (the old expiry has passed meanwhile, say) the sandbox is stopped, with
  the `stopped` notice (reason `sweep`). A resume starts a new session, and
  with it a new lifetime; a non-persistent sandbox can't be resumed, so it
  needs a new sandbox. The runner enforces the deadline whatever the broker
  does (H-7). The runner has a backstop of its own, `max_lifetime_secs` from
  each session's start (a resume's as much as a create's, so a kept
  workspace is resumed however old its create is): a deadline past it is its
  `too_long`, answered `broker_bad_request`. With `max_lifetime_secs` no
  smaller than the largest `timeout_max_ms`, no session the broker starts
  meets it: the broker takes a session's start before it calls the runner,
  whose count starts later, at its own start, and bounds every extend by its
  own count. A minute or more to spare (docs/config-map.md) also covers a
  backward step of the host's wall clock between the two readings, and a
  sandbox from before the broker kept a session's start, whose extends it
  counts from the boot's end.
- **Long calls past `long_calls_max` are refused** with `broker_quota`, at
  once when a slot would be taken (see *Long calls*).
- **Log retention** (step 3): the agent keeps the logs of the **64** most
  recent commands and at most **256 MiB** of finished commands' logs, on the
  workspace (so they count against its disk), and prunes the oldest
  finished ones past either. A command's log holds at most 16 MiB of
  output; at the cap logging stops (`capped`) and the command continues. The table keeps every
  command's object for the life of its sandbox; the logs of a pruned
  command are `broker_logs_gone` (410).
- **Console retention** (HS-57): a sandbox's console is served for `[logs]
  retention_secs` (86400, a day; 0 serves none after the delete) after it
  ends for good, and the runner keeps the deleted guests' consoles in
  `consoles_kept_max_bytes` (256 MiB) altogether, the oldest dropped first
  (*The console*). `hostside-check` refuses a broker that serves them with a
  runner that keeps none. A sandbox's last network counts are served for the
  same time, from its row (*The network counts*).
- **At most eight detached commands run at once in a guest** (the agent's
  limit; every command starts as one). A ninth `/v1` detach is
  `broker_quota`, `cap: "detached"`; an attached command at the limit runs
  as a plain exec instead (its connection is its life: a client that hangs
  up on it ends it), so a quick `ls` is never refused while builds run.
  The broker holds the same limit from its own count of the commands it
  watches in a sandbox (each watcher is a task and a connection to the
  guest), and at eight does not ask the agent: what answers as the agent
  may be the guest's root, which would never say `too_many`. A command
  whose end the guest will not report keeps its place until its
  `timeout_ms` or the session's end.

### Byte caps on streams

- **Command output (ND-JSON):** when the next output line would exceed
  `stream_byte_cap`, the broker stops forwarding output and keeps reading until
  the command ends. The command is not signalled. Its final exit line has
  `"capped": true` when the stream cap or the agent's log cap was reached;
  its exit code is the command's own. The cap counts encoded ND-JSON output
  lines; the final exit line is sent beyond it.
- **Logs reads (ND-JSON):** at `stream_byte_cap`, the broker ends the read
  with `{"error":{"code":"broker_stream_cap","message":…}}` and leaves
  the command or daemon running. A read of a command whose agent log reached
  its cap ends with its exit line and `"capped": true`.
- **A console** is not held to `stream_byte_cap`: it is at most the
  runner's `console_keep_bytes`.
- **File reads:** when the guest announces a size over `stream_byte_cap`, the
  broker refuses with `broker_too_large` (413), naming the cap before sending
  file bytes. A guest that sends more bytes than announced breaks the body;
  the `files_get` audit records `aborted: true`.

### Other request rules

- `cwd` and `path` must be printable ASCII; `/vercel` paths are taken as
  `/work` ones (*The sandbox object*).
- JSON bodies are capped at 1 MiB.
- **A call runs to its end** even if the client hangs up, once its attempt is
  under way. A create or resume still waiting for room (with no attempt under
  way) is dropped at once and logs `broker_client_gone`; once an attempt is under way, it runs to its
  end. Each request runs in its own task, so a call that has changed
  something on the runner always goes on to record it in the table. (A
  hang-up still ends a stream; the command runs on.)
- **A create whose client hung up is undone.** If the client has gone by the
  time the sandbox is running, nobody heard its name, so the broker deletes
  it (stopping it first, as any delete does) rather than leave it to idle
  or, if persistent, be kept. Counted in
  `hostside_creates_undone_total` and recorded as a `create_undone`
  event. The broker can't see a client that goes after that check, so a
  client that gave up on a create still looks at its list.
- **Calls that change one sandbox take turns:** create, delete, stop,
  resume, extend, profile, grants and protected, and an environment `PUT`
  on its sandbox. Each holds the sandbox's lock for each attempt (from its
  first runner call to its last table write or that attempt's end), and reads
  the sandbox again once it has the lock, since the call before it may have
  changed it. A resume waiting for room releases the lock between attempts
  and holds no `resuming` claim (*Waiting for room*).
  A call that also takes its client's environments lock takes that one first
  (*Environments*, *The environments lock*).
  A request body is read and checked before the lock is taken, so a slow
  client can't hold it. Streams never hold it. The sweep and the control
  socket take the same lock (see *Sweep*, *Control socket*). (The runner's
  own calls on one guest take turns too.)
- **A command's start holds that lock only to see that the sandbox still runs
  the session its agent was opened in, and to write the command's row.** The
  guest sets the pace of the open before it and of the answer after it. A
  resumed guest has the id of the one before it, but the connection is to
  the guest that ran when it was opened: if a stop, or a stop and a resume,
  came meanwhile, nothing is sent, and the command is judged again on the
  sandbox as it is (`broker_not_running`, or run in the new session).
- **A file upload holds that lock only to judge the sandbox and record the
  taint** (running, not `allow-all`). The write itself is an exchange with
  the guest's agent, whose pace the guest sets (up to 10 minutes), so it is
  made outside the lock, in a turn that only uploads to the same sandbox
  take: they reach the agent one at a time, in order, and one waiting for
  its turn has its body unread (so a client that is slow with a body, up to
  the 60 s a body has, holds up its own other uploads to that sandbox and
  nothing else). Nothing that takes
  something away from a guest (a stop, a delete, a narrower profile or
  grants, the sweep's cut, the operator's revoke and stop) waits on an
  upload. One whose sandbox is stopped or deleted under it fails as any call
  on a guest that went (`broker_upstream`, `broker_not_running`); its taint
  stays recorded. So a stop or a delete does not wait for an upload to
  finish: the guest may end with the upload's tree half in place (the agent
  unpacks an upload aside and moves it into place at its end, entry by
  entry), the upload's caller is told it failed, and a kept workspace
  stopped that way is resumed, or copied by `source.from`, as it then is.
  A client that needs an upload whole before a stop waits for the upload's
  answer first. An upload under way counts as use for the idle rule, as a
  file read does. An upload goes to the session it was judged in, and a
  stream to the session it was asked of, or nowhere: if a stop and a resume
  came while its agent was being opened, nothing is written or connected,
  and the call is `broker_not_running` 409, `<name>'s session has ended`.
  A file read, a logs read and a kill whose agent opens after a resume are
  the resumed session's, as if asked then: they change nothing there (a
  kill names a command id, never given out twice). Nor does a runner's late
  word that it has no guest of the session the call was made in: the
  resumed sandbox stays as it is. What the lock is held across always has a limit of the
  broker's or the runner's own (a create's boot and clone, a resume's boot);
  never a wait whose length the guest alone decides.

## What the broker asks of the runner on create

Clients only ever send the `/v1` create body. Unknown fields are refused
(`broker_refused`). The broker writes the row first (its name
as in *Create*, its guest's id `v-<tag>-<n>`), then builds the runner's
request itself, and **always sets**:

- `POST /v1/vms` with the guest's `id`; `vcpus` (clamped, default 1);
  `mem_mib` (the create's `mem_mib`, `mem_mb` before 2026-12-06; default
  `mem_mib_default`, 512); `disk`: `{"new_mib":
  disk_mib}` (default `disk_mib_default`), or for `source.from`, `{"copy_of":
  <the source's guest>}` (its size is the source's), or for
  `source.environment`, `{"copy_of": <the environment's guest>}` (on the
  client's runner, which must be the environment's), with
  `"new_mib": disk_mib` beside it only when the create's `disk_mib` is
  larger than the environment's (the copy is grown to it before its first
  boot; docs/runner.md, *The API*); the `names` of the create's
  profiles, one list, their union (`allow-all` is `any_name`; *Profiles
  that compose*); `deadline_ms`, now plus the clamped
  `timeout_ms` (default `timeout_default_ms`, else the smaller of
  `timeout_max_ms` and 5 minutes).
- Then, over `open`, as the sandbox user: `mkdir -p /work/sandbox`, and for
  `source.git` the clone of `revision` into it, plain execs under the
  create's profiles (the guest reaches the git host through its proxy),
  bounded by `clone_secs` (120) in all, one `clone` step of `Server-Timing`:
  - `revision` none, or a branch or a tag's name (anything but a full commit
    id's shape, 40 or 64 hex digits: `55b4163` is a name, as a tag may be
    called so): `git clone --depth <depth, default 1> --no-recurse-submodules
    [--branch <revision>] -- <url> /work/sandbox`;
  - `revision` a full commit id (40 hex digits, or 64 for a sha256
    repository), which `clone --branch` never takes: four execs in order,
    `git -C /work/sandbox init` (with `--object-format=sha256` for 64
    digits), `git -C /work/sandbox remote add -- origin <url>` (`origin` as
    a clone sets it, with the fetch refspec of a clone of every branch),
    `git -C /work/sandbox fetch --depth <depth> --no-recurse-submodules --
    origin <id>` and `git -C /work/sandbox switch --detach -- <id>`. What
    is in `/work/sandbox` is what a shallow clone of that commit gives:
    `HEAD` on it, detached (no branch is made), `<depth>` commits of history
    (`.git/shallow`), the working tree the commit's, no tag, no submodule.
    A branch or a tag whose *name* has a full id's shape is taken as the id,
    and the create fails as for a commit the server does not have. The first
    step that fails is the clone's failure (`broker_clone_failed`, git's
    exit code and words: `not our ref <id>` for a commit the server does not
    give, `mismatched algorithms` for a 40-digit id of a sha256 repository
    or a 64-digit one of a sha1 repository); the steps after it do not run.
    `hostside git fetch` reads such a sandbox by its `HEAD` and `hostside
    git push` puts branches into it as into any sandbox, its `HEAD` staying
    detached; a sha256 one both refuse by name (docs/cli.md, *git fetch*,
    *git push*).
  These are the broker's own steps: no
  command id, nothing in the command list. The agent's environment gives git
  no terminal prompt and no LFS smudge (docs/engine.md).
- 201 once all that is done. A failure of any of it stops and deletes the
  guest (its usage ledgered).

When capabilities are enabled, the create/start options also contain
`principal: {"client", "sandbox", "session"}` (with `"trusted": true` for a
trusted client: *Capabilities*), the resolved `grants`, and
`cap_enabled: true`. The configured `daemon_entrypoint` and `bundle` are
included when present. The session id is stored before the runner start call.
A create that carries a client's own capabilities sends them as `own`, as
they came, with `cap_enabled: true` (*A client's own capabilities*); the
runner takes 64 KiB for a whole body and judges it before it reads a field,
so the broker refuses a body over that itself, before this call.

**The broker never asks for** anything else: `/v1` has no way to ask for
ports, mounts, another image or another runner.

A create body may also carry `wait_ms` (*Waiting for room*). It is broker
admission control only: it is not sent to the runner.

**Refused in the body:** `env` on a persistent sandbox (it would sit in the
kept workspace's record), a `source` that isn't one of `git`, `from` and
`environment`, git URLs with credentials, and git URLs on a host none of the
create's profiles allows.

**Secret-shape check** on `env`, the command string and command `args`,
and, for a client that has it on, uploaded tar contents. It refuses; it
never strips. For a trusted client it refuses none of the first three, and
records what it finds in the audit instead (*Trusted clients*). It is there to stop a token being put in a sandbox by mistake,
and an operator sets it per client in two places, each by its own setting:
one command's `env` can be exempted by name (*Naming an env variable
exempt*), and a client's uploads are refused only when that is switched on
(*The check on uploads*), both below.

- **Full shapes, not prefixes.** Each pattern is anchored with its real
  length and alphabet. A bare prefix like `sk-` would refuse
  `grep -r "sk-"`. The broker's list (`crates/broker/src/rules.rs`) mirrors
  a client's tested list, and adds the shape of the broker tokens of the TCP days (`sbk_` and 43 base64url characters):
  none is made or accepted any more, but a host may still hold old ones,
  and no ordinary text has the shape.
- **Uploads:** every upload is scanned, whichever way its client's
  `uploads_secret_check` is set. To scan one, the broker gunzips it with a
  cap on the **decompressed** size as well as the 32 MiB upload size, so a
  gzip bomb is refused rather than expanded. The scan reads the unpacked
  tar as bytes: each file's contents and the names in the tar's headers. It
  does not open a file that is itself compressed or encoded (a zip, a
  `tar.gz` inside the upload, base64 text), so a shape inside one is not
  seen. It reads the unpacked bytes a window at a time, each overlapping the
  last by 4096 bytes, so a shape longer than that which crosses a window's
  end may be missed (a variable's value and a command's arguments are
  checked whole).
- **What a refusal says:** the kind of secret by a plain name ("a GitHub
  token", "a private key", "credentials in a URL", an operator's own pattern
  as "a pattern from secret_patterns_extra"), and for an upload the path of
  the first file it is in, as the tar has it, when the tar's headers place it
  in one (an upload that is not a tar names none). Never a byte of the
  value: `upload contains a known secret shape (a GitHub token) in
  src/config.json; refused (nothing was stripped)`.
- **Test fixtures** build fake credentials from pieces at runtime, so no
  literal secret shape sits in the repository.

**Naming an env variable exempt.** `[clients.<name>] secret_env_allow =
["ANTHROPIC_API_KEY"]` lists env names whose **values** skip the check, in a
**command's** `env` alone. The use is one spend-limited, revocable key in one
command's environment, for example to run a coding-agent CLI in a sandbox
for a long review loop, on a profile that reaches only the key's own API.
On a sandbox whose list holds several profiles, the value can reach every
name of every one of them (*Profiles that compose*): keep such a key to a
sandbox on the one profile it is for.

- **What is exempt:** the value of a listed name in a command's `env`.
  Names are exact and case-sensitive. A value under a name that is not listed
  is checked as before.
- **What is not:** every other env name; the command string; its `args`;
  uploads (their own setting is *The check on uploads*, below); and a
  create's `env` (which is still refused on a persistent sandbox). Another
  client's list does not count: the list is the calling
  client's own.
- **What the broker keeps:** the broker does not store or echo a value from
  the **request**: it is passed to the guest and nowhere else. No database
  column, audit row, notice, error, log line, or GET of the command (its
  object or the list) holds it. A command's **output** is the guest's: it
  is carried and kept like any output, so a command that prints the value
  puts it in the attached stream and in its logs (see *Log retention*: the
  agent keeps them on the sandbox's workspace, counted against its disk, for
  the last 64 commands and 256 MiB of finished logs, and the workspace
  itself lasts as long as the sandbox does). A command that writes the value
  to a file leaves it in the workspace. Output is not scanned. The audit
  keeps the names (`env_names`); a command that needed the exemption (a
  listed name whose value had a secret shape) also has
  `secret_env_allowed: [<names>]`, names alone. A command that did not need
  it has no such field.
- **Validated at load** (`--check-config`): each name matches
  `^[A-Za-z_][A-Za-z0-9_]{0,63}$`, at most 16 names, no duplicates. An empty
  list is the same as none. Absent (the default) is the check as it was.
- **What the operator takes on.** The value is in the guest's environment, so
  everything in that sandbox can read it, and it can leave by any open
  profile and by anything else the sandbox may reach. The protection is the
  key's own: its spend limit, its scope and its revocation. A command that
  echoes the value, or writes it down, keeps it in its output and logs. Keep the profile
  the command runs under as narrow as the work allows, and give it an
  `open_secs` only as long as the work needs.

**The check on uploads.** Every upload (`PUT …/files`) is scanned for
secret shapes. Whether one that holds a shape is refused is its client's
`[clients.<name>] uploads_secret_check`, and by default it is not: what a
client puts in its own workspace is the client's. A whole repository often
holds a made-up credential in a test fixture or a page of documentation (a
URL with a password on `example.com`, `Bearer your-token-here`), the check
cannot tell it from a real one, and one such line would refuse the whole
upload.
The scan reads each file's bytes as uploaded; it does not unpack compressed or packed content within a file.

- **Off (`false`, the default):** an upload is not refused for a secret
  shape. Nothing is stripped either: the files go in as they were sent, and
  the upload's audit row names what the scan found (*What the broker keeps*,
  below).
- **On (`true`):** an upload that holds a secret shape is refused with
  `broker_secret` before the guest is asked, so none of it is written
  (*What a refusal says*, above). The use is a client whose uploads should
  never hold a credential, where a refusal catches a mistake before it is in
  a workspace.
- **Either way:** the upload's size cap, the refusal of a body that is not a
  gzip stream, the cap on what it unpacks to, and the refusal while the
  sandbox's network is allow-all are the same. The check on a command
  string, its `args`, its `env` and a create's `env` does not read this
  setting: those are refused for every client. Another client's setting
  does not count: it is the calling client's own.
- **What the broker keeps:** when an upload that holds a secret shape is
  taken (204), its audit row (`files_put`) has
  `secret_shape`, the kind by the plain name a refusal would have given it,
  and `secret_shape_file`, the path of the file it is in as the tar has it,
  when the tar's headers place it in one and a refusal would have shown the
  name (not one that is not text, holds a control or an invisible
  character, is over 1024 bytes, or has a secret shape in it: that name
  would be the value). They name the first shape found, not every one, and
  never a byte of the value. An upload with no secret shape has neither
  key. `hostsided audit` prints both on the upload's line (`put
  /work/sandbox (2048 bytes), holding a GitHub token in src/config.json`).
  A refused upload has the row every refused call has, its code alone. So
  has an upload that fails after the scan (the guest refuses the tar, or
  goes away), though the guest may have written part of it.
- **Validated at load** (`--check-config`): `true` or `false`. Absent (the
  default) is `false`.
- **What off means for a credential.** hostside's protection of a credential
  is that the broker places none in a sandbox. It does not stop a client
  sending one. A real credential in an upload is in the sandbox's workspace.
  Everything in that sandbox can read it, and it can leave by any open
  profile and by anything else the sandbox may reach. It stays for as long
  as the workspace is kept, and it is in every sandbox and environment made
  from that workspace. Switch the check on for a client that should be
  stopped, and keep a client's profiles as narrow as its work allows.

**Created from another sandbox:** `source: {"from": "<name>"}` is allowed
only when `<name>` is one of the **caller's own** persistent sandboxes, with
its workspace kept. Otherwise it is refused with `broker_not_owner`; a
source that is running is `broker_refused` (stop it first: its workspace is
in use); one an operator holds (*Control socket*) is `broker_held`. A protected
source (*Protected sandboxes*) is copied as any is, and the copy is not
protected. The runner copies the stopped workspace. The new sandbox's profiles
are checked against the source sandbox's last ones under the client's
switch rule, as if the source had switched to them (the client's `widen`
setting; a list by its union, *Profiles that compose*). Taint travels with the
copy. A sandbox whose session ended by itself may still say `running`, until the
sweep records the end. A copy asks its runner first: where the guest has
ended, the broker records that end as the sweep would, and the copy is of a
stopped sandbox. Where the runner does not answer, the copy goes by the row.
A copy starts **without its source's `limits`**: a sandbox's own limits
(*Limits for one sandbox*) do not travel, so a copy of a sandbox held to two
calls a minute has the client's numbers unless its own request states
`limits` again. The network is the create's own: a copy of a sandbox with hosts of
its own has none unless its request states them (`allow`), and those it states
are judged against the source's profiles and names together (*A client's own
hosts*).

**Created from an environment:** `source: {"environment": "<name>"}` copies
the environment's disk and takes the environment's defaults, and is judged
as a `source.from` of the sandbox the environment was saved from would be
(*Environments*, *A create from an environment*).

**A git source's host must be one the create's profiles allow.** The guest
clones through its proxy under those profiles, so the proxy would refuse
another host anyway; the rule refuses it before a guest is booted, and says
why.

- The host must match an entry of the profile's domain list exactly,
  ignoring case; on a list of profiles, an entry of any of them (their
  union, *Profiles that compose*), and a sandbox's own hosts among them
  (*A client's own hosts*). An entry `*.example.org` is read as a suffix: it matches
  any host ending in `.example.org`, but not `example.org` itself.
- `deny-all` allows no host, so it allows no git source. `allow-all` allows
  any host.
- The URL is `https://<host>/…` with a plain DNS name for the host. A port,
  an IP-literal in brackets, percent-encoding, a backslash, an empty label or
  a trailing dot is refused under any profile, since each could make "the
  host" mean different things to the broker, git and the proxy.
- Refused with `broker_refused`.

### A shared base image

`[clients.<name>] share_base_image`, a boolean that defaults to `false`.
With it, every guest booted for that client (a create, a create from an
environment, a resume) has its root disk as one read-only virtio-pmem device
with DAX, in place of a disk of its own: the guest maps the host's cached
copy of the image instead of reading it into its own memory. It is not
always less memory. The guest's kernel needs about 64 MiB of the guest's own
memory to describe the 4 GiB device, so an idle guest with the setting holds
about 55 MiB more of the host's memory than one without, and has 64 MiB less
for its work. It pays for guests that read a lot of the image, such as a
compiler's toolchain: measured on a KVM host, about 217 MiB less host memory
in a build. The memory each guest is admitted with does not change.

The cost, in the operator's words: a copy of the base image on the runner's
disk for each client with the setting on (about 1.6 GB, counted against the
runner's `state_reserve_bytes`), and a known gap: **guests of that one client
can tell which parts of the base image another of its guests is using**
(which tools it runs, and when; never its workspace, uploads or memory).
Guests that map one file can time each other's use of it (Flush+Reload).
So each client gets its **own copy**, a separate file: no guest of another
client, and none without the setting, ever opens it.

The broker sends the runner the client's key, the SHA-256 of its name
(`"share_base_image": "<64 hex>"`), at every create and start of that
client's, and only to a runner whose health says `share_base_image: true`.
A runner whose health does not say so (one from before the setting, a
Mac's), or one that refuses the field, is not booted without it: the create
or the resume is refused, `broker_upstream` (502), "this client's sandboxes
boot from a shared base image (share_base_image), and this host's runner
cannot do that, so the sandbox was not started. An operator's fix: a newer
runner on Linux, or the setting off". The runner's health is read by the sweep, so a create
before the broker's first read of it is refused too. The setting is read at
each boot: turning it on or off applies to the next create or resume. The
runner makes the client's copy at its first boot that needs it, checked
against the image's hash (on a KVM host it took 16 to 27 s on a busy
machine, and later creates 2.4 s); no room for it is the runner's `limit`, a
refusal for room as any other (*Waiting for room*). The runner removes every
copy when it starts (docs/runner.md, *A shared root*).

### A kept file cache

`[clients.<name>] guest_cache_keep_mib`, a number of MiB, at least 64. Off
when it is absent, the default. With it, every guest booted for that client
(a create, a create from an environment, a resume) hands memory it frees
back to the host, and keeps its cache of files near that amount:

- The guest gets Firecracker's balloon device with free page reporting, in
  4 KiB blocks: memory the guest's kernel frees goes back to the host. Only
  that: the balloon is never inflated, and the guest is never made smaller.
- The guest's agent asks its kernel to drop the cached files it used least
  lately when they are well over the amount (docs/engine.md, *A kept file
  cache*). Without that, a build fills the guest's memory with cached files,
  and nothing is freed.

What it means, in the operator's words:

- A file read again after it was dropped is **read from the disk again**. A
  job that reads more files again and again than the amount holds is slower.
  Choose the amount above what the job reads again and again.
  Measured on Rust builds in 4 GiB guests that kept 1.5 GiB, beside a guest
  without the setting: 4 to 6% longer in two runs, and 11 and 29% longer in
  two later ones on a busy desktop, where a rebuild after a change took 9
  and 24% longer.
  After the build the guest held about 2 GiB of the host's memory, and the
  one without the setting 4 GiB.
- It is **no limit** on the guest. The guest can use all of its memory, and
  a guest's root can ignore the setting. The memory each guest is admitted
  with does not change, and neither does the runner's limit on it.
- The guest has **one more virtio device a hostile guest can talk to**: the
  balloon. Firecracker checks every page the guest reports to be in that
  guest's memory; no memory passes between guests.

The broker sends the runner the amount (`"guest_cache_keep_mib": N`), at
every create and start of that client's, and only to a runner whose health
says `guest_cache_keep: true`. A runner whose health does not say so (one
from before the setting, a Mac's), or one that refuses the field, is not
booted without it: the create or the resume is refused, `broker_upstream`
(502), "this client's sandboxes boot with a kept file cache
(guest_cache_keep_mib), and this host's runner cannot do that, so the
sandbox was not started. An operator's fix: a newer runner on Linux, or the
setting off". A create before the broker's first read of the health is
refused too. A broker from before the setting sends nothing, and a newer
runner boots as before. The setting is read at each boot: a change applies
to the next create or resume. It works with `share_base_image`.

The guest's image must have an agent of the same version or later. An older
agent refuses the word it does not know and the guest does not boot: the
create or resume fails as a failed boot. The runner cannot tell beforehand
(the agent's `ready` says no list of what it can do). `scripts/install.sh`
builds the image with the runner.

## Capabilities

Grants are opaque names configured per client. The broker resolves a selected
name to its configured `scope` and `limits` and sends that object to the
runner, which registers it with the capability gateway
([docs/cap.md](docs/cap.md)): what a grant's name means, and what its scope
may be, are the gateway's menu's to say, and the broker reads neither. A
grant's `limits` the broker reads for its keys and value types alone, as the
gateway takes them (since 2026-12-15): any other key, or a value that is not a
whole number (a TOML `nan` or `inf` among them), is refused by `hostsided --check-config` and at the start,
naming the client, the grant and the key, and a `limits` that is not a table
(an array, whose items the gateway's reading would take as the keys in order)
as well (*Client configuration*). What a
value is the broker does not judge, as it does not read the menu: a limit
under 1, or over its capability's ceiling, is the gateway's refusal when the
grant is registered, and `hostside-check`'s before that. A grant's `scope` is
written as a table, or as the name of one of
the client's `[clients.<name>.scopes.<scope>]` tables (a named scope, since
2026-12-06): the broker puts the table in the name's place when the config
is loaded, so the runner and the gateway see what they would had it been
written on the grant. `PUT …/grants`
changes a running session through the runner. It requires capabilities to
have been enabled at boot; otherwise adding a non-empty set is
`broker_conflict` (409). A resume of a running sandbox that names a non-empty
set (`grants` or `grant_set`), the set it has included, is refused the same
way, and changes nothing; one that names none answers as ever. A runner failure is fail-closed by stopping the
guest. A successful change is audited (a `grants` row).

A grant the host refuses at a **create**, a live change of grants or a resume of a running sandbox is the client's to know (HS-9):
`broker_grant_refused` (409) with the `grant` and a closed `word`. The word
is the gateway's own for a grant it judged (`unknown_capability`, the name
is not on this host's menu; `bad_grant`, not a `{scope, limits}` object as
the gateway takes one; `bad_scope`, its scope is not a table;
`scope_too_large`, larger than the gateway takes; `bad_limits`, a limit that
is not a positive number the gateway knows; `over_ceiling`, a limit over the
menu's ceiling for it), or `unavailable`, for a runner with no capability
setup (its `cap_*` keys: an operator's fix). The grant is passed on only
when it is one of that create's own grants and the word is one of these:
any other refusal of the registration (a name the create never asked for, a
timeout, the gateway down) is `broker_upstream` as before, and the runner's
words stay in the broker's log. The broker's log has one error line with the
client, the sandbox, the runner and the word; no capability name goes to the
shared logs (G-9), so the grant's name is in the client's answer alone.
A create that asks for no grant is still made with capabilities on when the
client has grants configured (so that grants can be added while it runs): on
a runner with no capability setup it fails too, `broker_upstream` (502) with
`upstream_code: "no_capabilities"`, as any other runner failure; the broker's
log names the runner and its missing `cap_*` keys. The word is a create's
alone: a resume whose grant the gateway refused is answered as before,
`broker_upstream` with `upstream_status` 502 and `upstream_code`
`boot_failed` (a change of grants the gateway refuses for a grant it sent is `broker_grant_refused` (409) and the guest keeps running and its grants, as the gateway judges every grant before it changes any; any other failure of a change of grants is `internal`, and fails closed by stopping the guest, as it always did; a refusal of one of the client's own capabilities is such a failure, since the change names only those the row says the session's part has, and a refusal says the two disagree), and the
runner's words stay in the broker's log. The broker writes what a create or
a resume that boots records of the new session (its status, its session,
its grants and its client's names) in one transaction (HS-206): a row is
never left saying one session's grants beside another's names. A write the
database does not take stops the guest: a create's is then undone as any
create that failed after its guest was made, and a resume's leaves the row
as it was. So does the grants write of a `PUT …/grants`, one statement.

### First to go when memory runs out (killed_first)

Two levels only. A guest boots at today's, the default and the most
protected, or as **first to go** (`killed_first`): when the host's OOM
killer must end a process, it ends such a guest before any other.

- `[clients.<name>] killed_first = true` marks every sandbox of that client.
  A boolean, false when absent. Live: a reload takes it, and it applies
  from each sandbox's next boot (a create or a resume). A guest already
  running keeps the level it booted with.
- A create may ask for itself, `"killed_first": true`, but only to be easier
  to kill. Left out, the client's setting is the sandbox's. `false` is
  accepted while the client's setting is off, and changes nothing. `false`
  while the client's setting is on is refused, `broker_bad_request` (400):
  "killed_first: false cannot be had: this client's sandboxes are the
  first to go when the host runs out of memory (the operator's
  killed_first), and a create may only make itself easier to kill, not
  harder. Leave the field out". It is judged after `source` and before
  the grants. A value that is not a boolean is `broker_bad_request`.
- The sandbox's row keeps the create's own ask (a migration adds the column,
  0 for every sandbox made before it). A boot is first to go when the
  client's setting says so at that boot, or the row does. So a client's
  setting turned off spares its sandboxes from their next boot, except those
  whose create asked.
- A copy (`source.from`) and a create from an environment inherit nothing:
  each is first to go only by its own create's ask or its client's setting.
  An environment's defaults cannot hold it (`sandbox.killed_first` is
  `broker_refused`, as any key not listed there).
- It is shown neither in the sandbox's object, nor in `GET /v1/status`,
  nor in the `stopped` notice. A guest it ended ends as any guest the host's
  OOM killer ended: `out_of_memory`.
- **Going back to a broker from before** this: it refuses a config that has
  `killed_first`, so take the key out first. It ignores what a create asked.

The broker sends the runner `"killed_first": true` at the create and at each
start of such a sandbox (never `false`), and only to a runner whose health
says `killed_first: true`. A runner whose health does not say so (one from
before the field, a Mac's), or one that refuses the field, is not booted
without it: the create or the resume is refused, `broker_upstream` (502),
with the words of whichever asked. The client's setting: "this client's
sandboxes are the first to go when the host runs out of memory
(killed_first), and this host's runner cannot do that, so the sandbox was
not started. An operator's fix: a newer runner on Linux, or the setting
off". A create's own ask alone: "this sandbox's create asked that it be the
first to go when the host runs out of memory (killed_first), and this
host's runner cannot do that, so the sandbox was not started. A create
without killed_first is not refused for it; an operator's fix: a newer
runner on Linux". A create before the broker's first read of the health is
refused too; one that asks nothing is never refused for it.

On Linux the runner starts such a guest's Firecracker at `oom_score_adj`
1000, the most; every other process it starts stays at 0, and the runner
itself below (docs/runner.md, *First to go*). Where two guests are both first to
go, the kernel ends the one that holds more.

What it does not do:

- It orders guests against each other when the host's memory, or the
  memory the runner's guests share (the unit's `MemoryMax`), runs out. It
  makes no guest safe: a guest at the default is ended if nothing marked is
  left to end.
- A guest past its own memory limit (its size and the runner's overhead:
  docs/runner.md) is ended whatever its level, and so is a guest whose
  kernel ends its own processes inside the VM (a command's `oom`).
- What a killed guest had not saved is lost, as at any `out_of_memory` end:
  a persistent sandbox's disk is as the guest last wrote it.

### Narrowing a grant's scope

A grant's scope (which repositories, which branch prefix, which values a
placeholder may take) comes from the client's config alone. A create, a
`PUT …/grants` and a resume may carry **`narrow`**, which narrows it for
that sandbox: an object keyed by grant name, each value a scope object in
the vocabulary the config's `scope` uses for that grant.

```json
{"grant_set": "push", "narrow": {"git.push": {"repos": ["org/the-fork"], "branch_prefix": "bot/job-42/"}}}
```

- The grants it names must be among those the request selects (on a
  resume with no selection, the stored ones); otherwise, or when it or a
  value of it is malformed, `broker_bad_request` (400), the message naming
  the grant and the key.
- Each key must be within the client's configured scope for the grant,
  else `broker_widen` (403), e.g. `narrow."git.push".repos: "other/x" is not
  within this client's scope for git.push`. The broker does not hold the
  gateway's menu, so it judges by the key's name: `repos` entries
  (`owner/repo` or `owner/*`, compared lowercased, `.git` off) each covered by a configured
  entry (`owner/*` is covered only by `owner/*`); `branch_prefix` and
  `tag_prefix` must begin with the configured one; `allow_tags`, `allow_delete`
  and `allow_update_existing` may be `false`, and `true` only where the
  config does not say `false`; `protected_refs` must hold every configured
  entry; any other key is a placeholder's list of values, a subset of the
  configured list. Where the config has no value for a key, any
  well-formed one passes the broker, and the gateway judges it against its
  menu at registration (`broker_grant_refused`, 409, as for any scope),
  which also refuses a key it does not know.
- A key a narrow omits keeps the value the grant has now: its stored scope
  if it holds one, else the configured. For a grant the sandbox does not
  hold yet the base is the configured scope. So a resume or a change can
  narrow one key without restating the others, and widening a key back
  (under `own-profiles`) means stating it, within the configured scope.
  The effective scope is that base with the narrowed keys replaced; the broker stores it
  with the sandbox's grants and sends it to the runner in place of the
  configured one. A grant not narrowed has the configured scope.
- A stored scope is kept by a resume with no `narrow`, and by a `PUT
  …/grants` that keeps the grant and says no `narrow` for it. A resume's
  `narrow` may not come out wider than what is stored, for either `widen`
  rule (`broker_widen`) (a trusted client with no `widen` excepted: *Trusted clients*). A grants change whose effective scope for a grant
  it keeps is not within the current one counts as a widen: `tighten-only`
  refuses it, and `own-profiles` allows it as it allows the grants (an empty
  set, a subset or a configured named `grant_set`), the narrow having been
  held to the configured scope. A change that only narrows is allowed
  under both. Dropping a grant drops its stored scope; a revoke clears them.
- Keys neither configured nor stored are judged by the gateway at
  registration (409, not 403), and a `protected_refs` entry's ref format is
  the gateway's to check. Stored scopes that cannot be read fail closed:
  `broker_internal` (500) on a resume, a grants change or a `source.from`
  copy, never the configured scope.
- A stored scope is checked against the client's current configured scope
  whenever it is kept (a resume, or a grants change that keeps the grant):
  if the operator has tightened the config past it, the call is `broker_widen`
  (403) naming the grant and key. A `narrow` for that grant replaces the
  stored scope: only the stored keys past the configured scope take the
  configured value, and the other stored keys stand as the base for the keys
  the narrow omits. A key a scope leaves out is the menu's value, so a
  narrow naming one the configured and stored scopes both lack adds a
  constraint (or restates the menu's) and widens nothing.
- `source.from` takes the new sandbox's scopes from its own request, and a
  scope past the source's counts as a widen as above (a trusted client with no `widen` excepted: *Trusted clients*).

`tighten-only` permits only a subset of the current grant names. `own-profiles`
permits an empty set, a subset, or a configured named `grant_set`; it does not
permit an arbitrary widening. A grant set is only a selection of configured
names. These checks return `broker_widen` (403). A revoked sandbox is
tighten-only under either rule, including `PUT /profile`, `PUT /grants`,
`resume`, and `source.from`. Revoke sets the sticky `revoked` mark; nothing in
the broker clears it and there is no unrevoke operation. A new sandbox is the
way to obtain grants again. Neither rule covers a sandbox's own `limits`:
raising or removing one, within the numbers in force without it, is allowed
under `tighten-only` and `own-profiles` alike (*Limits for one sandbox*; the
owner's decision of 2026-12-16).

The broker sends the runner `principal: {"client", "sandbox", "session"}`,
with `"trusted": true` added for a trusted client (*Trusted clients*; the key
is never sent `false`), the resolved `grants`, `cap_enabled: true`, and, when
configured, `daemon_entrypoint` and `bundle`. These options are sent on
create and on a new-session resume. A create or a resume that carries a
client's own capabilities sends them too, as `own` (*A client's own
capabilities*), and has `cap_enabled: true` even for a client with no
grants, as the runner takes the field only with it. The session id is written to SQLite
before the runner is asked to start or resume the guest, so a timed-out boot
has the same principal. A change of grants, and a resume of a sandbox already
running, register under the principal of the session's start: a change of a
client's `trusted` reaches a sandbox at its next create or resume from
stopped.

### Limits for one sandbox

*Since HS-159 (proposal 0014, `R-77`).* A grant's counts (how many of its
calls a minute, how many at once) come from the capability's ceiling on the
gateway's menu and the client's grant `limits`. A create, a `PUT …/grants`
and a resume may carry **`limits`**, which lowers them for that sandbox: an
object keyed by grant name, each value an object with `per_minute`,
`concurrent`, or both, each a whole number from 1 (`concurrent` at most
4294967295), or `null` to drop that key of the sandbox's own (below). Any
client may send it, trusted or not: lowering is free.

```json
{"grant_set": "work", "limits": {"git.push": {"per_minute": 2, "concurrent": 1}}}
```

- The grants it names must be among those the request selects (on a resume
  with no selection, the stored ones); otherwise `broker_bad_request` (400),
  `limits."git.push": "git.push" is not among the grants selected`. The
  shape's refusals are `broker_bad_request` (400) too, each message as
  given:
  - `limits` not an object: `limits must be an object keyed by grant name,
    each {"per_minute": n, "concurrent": n}`;
  - a grant's value not an object, or an empty one: `limits."git.push" must
    be an object with per_minute, concurrent or both`;
  - `per_day`: `limits."git.push".per_day: a sandbox's limits are per_minute
    and concurrent; a day's count is the client's, shared by its sandboxes`;
  - any other key (`body_max_bytes`, `response_max_bytes` among them):
    `limits."git.push".body_max_bytes: a sandbox's limits are per_minute and
    concurrent`;
  - a `per_minute` that is not `null` or a whole number from 1 (up to
    18446744073709551615): `limits."git.push".per_minute: a whole number
    from 1, or null`; a `concurrent` that is not `null` or a whole number
    from 1 to 4294967295: `limits."git.push".concurrent: a whole number from
    1 to 4294967295, or null`.
- **The one in force.** For each of the two keys a sandbox's grant has one
  number in force: the lowest of the capability's ceiling (as the menu
  writes it, or its kind's default; a ceiling written whole as before
  2026-12-06 without `per_minute` has none for that key), the client's grant
  `limits` where it writes the key, and the sandbox's `limits` where it
  gives the key. Where none gives a number there is no limit (only
  `per_minute`, under that one old ceiling).
- **Lower than or equal to the one in force, or refused.** A sandbox's
  limit above the number in force without it is refused as a grant over its
  ceiling is: `broker_grant_refused` (409), `word: "over_ceiling"`, the
  `grant` named. Where the client's grant writes the key, the broker refuses
  it itself before anything is booted or changed: `the grant "git.push" was
  refused: over_ceiling (limits.per_minute 20 is over this client's grant's
  10)`. Where only the capability's ceiling is over it, the broker, which
  does not hold the menu, sends it, and the gateway refuses the grant at
  registration: the answer is the one that call gives today for a grant the
  gateway refuses (*Capabilities*), 409 at a create (nothing is kept), at a
  `PUT …/grants` and at a resume of a sandbox already running (the guest
  keeps its grants), and `broker_upstream` (502), `upstream_code:
  "boot_failed"`, at a resume of a stopped sandbox, which stays stopped. A
  limit equal to the one in force is taken.
- **Counted for that sandbox alone.** Both keys are counted for each sandbox
  by its name (docs/cap.md, *Limits*), so a sandbox's `limits` holds that
  sandbox and no other sandbox of its client. A day's count is the client's
  and no sandbox sets it.
- **Kept with the sandbox, as a narrowed scope is.** The broker stores a
  sandbox's limits with its grants and sends each grant to the runner with
  them in place of the client's numbers for those keys:
  `{"scope": …, "limits": {<the client's grant limits, per_minute and
  concurrent replaced>}}`. A key a request's `limits` omits keeps the value
  the grant has now (its stored one, or none); a key given `null` drops the
  sandbox's own value, so the client's grant and the ceiling decide it again
  (a grant left with neither key has no limits of its own). **That is how a
  limit is removed**: `{"limits": {"git.push": {"per_minute": null}}}` on a
  `PUT …/grants` (or a resume) that keeps the grant. Afterwards `GET /_grants`
  in the guest shows the number in force without it (the client's grant's
  where written, else the ceiling's), and the sandbox's `GET` shows what it
  always shows, no limits (below). Leaving the key out of a later request
  does not remove it; dropping the grant does, with its limits. A resume, and a `PUT
  …/grants` that keeps a grant and says no `limits` for it, keep its stored
  limits. A grant newly selected starts with none. Dropping a grant drops its
  limits; a revoke clears them with the grants.
- **Judged again whenever kept.** Stored limits are judged at every
  registration as a request's are: where the operator has since lowered the
  client's grant (or the ceiling) below one, the call that keeps it is
  refused as above, naming the grant, its message naming the value as the
  sandbox's stored one (`the grant "git.push" was refused: over_ceiling (the
  sandbox's stored limits.per_minute 20 is over this client's grant's 10)`),
  and a `limits` for that grant in the same request replaces the stored
  value (`null` drops it). Stored limits that cannot be read
  fail closed: `broker_internal` (500), never the client's numbers.
- **Raising one is not a widen** (the owner's decision, 2026-12-16). A
  request may raise or remove a sandbox's stored limit, up to the number in
  force without it, under either `widen` rule:
  the operator's numbers (the ceiling and the client's grant) hold whatever
  a sandbox's limits say, and a sandbox's own are its caller's guard. Here
  it differs from a narrowed scope, which `tighten-only` keeps from widening
  back: a scope is what a sandbox may reach, a limit how fast. It is
  not recorded as `widened`. A sandbox the operator revoked holds no grants,
  so it has nothing to raise.
- **A copy, and a create from an environment, take their own.** A
  `source.from` copy and a create from an environment have the limits their
  own request gives, none of the source's. An environment keeps no limits,
  and its defaults (`PUT /v1/environments/{name}`, `sandbox`) take none: a
  `limits` there is `broker_refused`, as an unknown key.
- **Shown.** In the guest, `GET /_grants` shows each capability's limits in
  force for that sandbox and leaves out a key with no limit (docs/cap.md,
  *Grants*); its `per_day` and `used_today` are the client's, shared by all
  its sandboxes. The sandbox object (its `GET`, the list) shows nothing of
  its limits, set, changed or removed, as it shows nothing of narrowed
  scopes: only grant names; a client keeps its own record of what it sent,
  and the guest's `/_grants` is where the numbers in force are read. The audit's `create`, `grants` and `resume` rows carry
  `limits`, the sandbox's stored limits by grant, when it has any and (for
  `grants` and `resume`) when they changed (*The audit*).
- **Where it does not reach.** `limits` lowers a guest's grants alone: a
  host caller's are the gateway's config. The CLI has no option for it;
  `limits` is sent by the API, as `narrow` is.

### A grant with a time limit

A grant may end by itself (proposal 0016, `R-92`). `PUT …/grants`, a create
and a resume take, beside a `grants` list and for names of that list (at a
create, beside `wants` and for its names too),
**`for_ms`**, `{"for_ms": {"<name>": <ms>}}`, whole milliseconds from when
the request is carried out (a create or resume that waits for room: from
the attempt that starts the session, as its `timeout_ms` is), or
**`until`**, `{"until": {"<name>": "<RFC 3339>"}}`, the time it ends, as the
sandbox object shows it. A name has one or the other. `until` is how a
client writes a list out again and keeps the limits the sandbox has: it
sends each kept name's `until` back as it read it, and the end stays to
the millisecond.

- **Refused**, each `broker_bad_request` (400) in one fixed sentence:
  `for_ms` or `until` beside a `grant_set`, or in a request with no `grants`
  list (nor, at a create, `wants`; an environment's stored lists are not
  the request's) (`for_ms limits names of a grants list, and this request has none`,
  or `until …`); a `for_ms` that is not an object of whole numbers above 0
  (`for_ms must map each name to whole milliseconds above 0`); an `until`
  whose value is not a time in the form the object shows (UTC, `Z`, the
  seconds whole or with one to three digits of fraction: `until must map
  each name to a time as the sandbox object shows it`); a name not in the
  request's `grants` (nor, at a create, its `wants`: `for_ms names a capability that grants does not`, or
  `until …`); a name in both (`for_ms and until both limit one name`); an
  `until` already passed when the request is carried out (`until names a
  time already passed`: the grant is not given, and the request changes
  nothing, so no client is left believing it holds it); and a limit more
  than a year (31536000000 ms, the broker's ceiling) away (`for_ms N is over
  31536000000, the most any host allows`, `until is over 31536000000 ms from
  now, the most any host allows`). Nothing is sent to the runner for a
  refused request. A limit may end after the session does: it keeps its
  time while the sandbox is stopped, and the session's end ends every grant
  first in any case.
- **Stored** as the time it ends, with the grant, in the same statement as
  the grants. **A later list replaces the limits with it**: a `PUT …/grants`,
  create or resume that writes `grants` out keeps exactly its own `for_ms`
  and `until`, so a name written again with neither has none; a `grant_set` keeps none; a
  resume that sends no `grants` keeps the stored ones. A revoke clears them.
- **Shown** on the sandbox object as `"until": {"<name>": "<RFC 3339>"}`
  beside `grants`, the time each ends, left out when no name has one. The
  audit's `create`, `resume` and `grants` rows carry `until` by name, in unix
  milliseconds, when the request set any (*The audit*).
- **When the time passes** the broker removes that one grant itself, as a
  `PUT …/grants` that leaves it out would: a menu grant goes, with its scope
  and limits; a client's own capability goes back to held (`own` keeps it).
  A call in flight under it ends, and calls under the other capabilities go
  on (*Capabilities*). It writes the `grants` audit row itself, with `"by":
  "time_limit"`. The time holds while the sandbox is stopped: a stopped
  sandbox's stored grant is removed from its row at that time (nothing is
  sent to a runner, unless a resume's answer was lost: the guest that boot may
  have left running is stopped first), and a resume never boots a grant whose time had passed
  when it began. A create from the sandbox (`source.from`) is judged without
  such a grant, and an environment never keeps a grant that has a limit
  (*Environments*). The removal waits for any other change to the sandbox under
  way (a resume, a create, a stop, a grants change), which waits only on the
  broker's and the runner's own bounded steps, never on the guest: a time
  that passes during such a change is applied as soon as it ends, and that
  change's answer may show an `until` already passed.
- **Across a restart** the broker reads the times it stored. One that passed
  while no broker ran is applied at its start, before it serves a request.
- **When the removal cannot be made** (the runner refuses or does not
  answer), the guest is stopped, as for a failed `PUT …/grants`. If that stop
  fails too, the row keeps the grant with its passed `until` (the object
  shows it), the broker logs an error and tries again at least 5 s later,
  and the runner's own deadline ends the session at the latest: the grant is
  never live past the session's end, whatever its stored `until`.

### A client's own capabilities

For the CLI's own capabilities file, how a name is looked up and the approval of a list, see [your own capabilities](docs/capabilities-file.md).

*Since 2026-12-18 (proposal 0013, stage 1: the broker's first half, and its
second half, which keeps the capabilities' names with the running session,
shows them and takes them back at a revoke; the design is the proposal's,
and [docs/cap.md](docs/cap.md), *A trusted client's own capabilities*, gives
the part and the gateway's rules). Proposal 0016, stage 1 (2026-12-18): a
name is a name, with no prefix, and in one sandbox a name is one
capability; the supplier (`host` or `client`), never the spelling, says
whose it is.*
A **trusted** client may send capabilities **of its own** for one sandbox:
HTTP routes and APIs it holds the keys of, Git capabilities over its GitHub App,
and socket tools, reached through the gateway. Own definitions support `http`,
`github_app` and `unix` upstreams and `http_route`, `http_api`, `git_fetch`,
`git_push` and `backend` capabilities. A `unix` upstream names a socket in the
client's directory under the operator's `[own] sockets`; the gateway checks the
peer's uid against the directory owner before writing (see [docs/cap.md](docs/cap.md),
*Socket tools*). They are
the client's, not the operator's: the operator names none and judges none
of them, and each is held for one sandbox's session alone (`H-55`). An own
capability is not one of the menu's grants (`NG-70`): each is **held** by
its sandbox, **granted** only where the start's `grants` names it — a name
the broker sends the runner in `own_grants`, the gateway taking a client's
granted names from that field alone and refusing a key of `grants` the part
has (proposal 0016, `R-90`; HS-206) — and nothing of the menu attaches to it. The field is `own`, on a create and on
a resume that boots, and its shape is docs/cap.md's: `upstreams` (at most 8),
`capabilities` (at most 8, each named by the rule a grant's name keeps, with
no prefix: `own.x` and `search` alike) and `keys` (one for each
authenticated HTTP upstream or GitHub App, and for no other). The CLI sends it from the caller's own capabilities file, with the capabilities a start's names look up there.

**Who may send it:** a client with `trusted = true` whose config writes
neither `profiles` nor `widen` for it, which is a trusted client as it is
first set up (the owner's decision, `Q-172`: an operator who wrote either
has said what that client's sandboxes may reach, and a definition the host
does not keep cannot be judged against such a rule). From any other client
the field is `broker_refused` (403) on a create and on a resume alike,
whatever the part holds and before its shape is judged (`H-62`), and on a
resume before the sandbox is looked up, so another client's sandbox is not
told of by a different answer.

**Renewing keys** (proposal 0016, `R-112`). The same clients may call
`PUT /v1/sandboxes/{name}/own/keys` with the sandbox's own part as the
client has it now: `upstreams`, `capabilities` and `keys`, everything the
sandbox holds from its client, held and granted alike, with fresh keys. A
body that leaves out one of the three (HS-197's `{"keys": …}` alone among
them) is `broker_bad_request`, naming what it lacks: `a renewal's body is the
sandbox's own part with fresh keys: upstreams, capabilities and keys; it has
no upstreams and no capabilities`. `keys` must be an object of strings. The
body is then judged as a create's `own` is (*What the broker checks*, below),
by the same rules and the same 48 KiB limit (`broker_too_large`, 413). The gateway takes the keys only if the part's `upstreams`
and `capabilities` are exactly the ones the sandbox holds; a difference is
`broker_own_refused` (422) with the word `changed` and `where` naming the
first upstream, or else the first capability, that differs, is gone or is
new. Every upstream needing a key must be named: missing keys are `no_key`,
and a key for an upstream that takes none is `key`. Every refusal changes
nothing: the sandbox keeps the keys it had. A sandbox that is not running (or whose guest has stopped or is ending on the
runner, `conflict`) is `broker_not_running` and is told a resume carries `own`,
leaving the row as it is. A running sandbox whose guest the runner no longer
has (`not_found` other than the router's) marks the row `gone` (with the
sweep's notice) and answers `broker_not_found` (404), as other calls on a guest
found gone do. Against a runner from before key renewals (the runner's router
404 `not_found`, "no such call"), the answer is `broker_upstream` (502) with
`upstream_status` 404 and `upstream_code` `not_found`, saying the host's runner
is from before key renewals and has no such call ("An operator's fix: the
runner's version"), leaving the sandbox running. A running sandbox
without an own part is `broker_refused`: `this sandbox has no own
capabilities to renew`; a revoked one, whatever its guest still holds, is
`broker_refused` too: `this sandbox was revoked by an operator: its client's
keys are not renewed`. A runner failure or no answer is `broker_upstream`;
the broker does not stop the guest. The runner keeps the new part after the
gateway accepts it. In-flight calls finish with the keys they started with,
new calls use the new keys, and limits continue across the change. Keys stay
out of logs, errors and the audit. The audit row `own_keys` records only
upstream names. The CLI command is `hostside renew BOX`; it looks up every
name the sandbox holds from the client in the caller's own capabilities
file, refuses one the file no longer has before any key source runs,
resolves the key sources again and sends the part. On `changed` it says
which, and that the way on is `hostside stop` then `hostside resume`; it
asks nothing. Hostside does not refresh keys on a timer.

**What the broker checks**, in this order, each refusal one fixed sentence
that quotes nothing of the field:

1. Who may, as above (403, `broker_refused`).
2. The shape (400, `broker_bad_request`): a JSON object holding
   `upstreams`, `capabilities` and `keys` alone, each an object or absent;
   at most 8 upstreams and 8 capabilities; each capability named as a
   grant is (`^[a-z0-9][a-z0-9._-]{0,63}$`), with no prefix required:
   `each capability in own must be named as a grant is
   (^[a-z0-9][a-z0-9._-]{0,63}$)`; each key naming an upstream of the part.
   The definitions themselves are the gateway's to judge, at the boot.
3. The size (413, `broker_too_large`): at most 48 KiB (49,152 bytes) for
   the part, **written compactly**: the bytes the broker sends the runner
   (the client's value as compact JSON), not the bytes as the request sent
   them (a part under the limit may come in a request of up to the
   broker's 1 MiB for a JSON body, *Refusals*).
   And as the runner judges a whole body against its 64 KiB before it
   reads a field, the broker writes a create's and a start's body once,
   measures those very bytes where it sends them, and over the limit fails
   the call before that body is sent: `broker_bad_request` (400) in one
   fixed sentence (*Refusals*), unwound as any runner refusal is. Nothing
   else of the call is sent for a create; a resume's growth of the disk,
   if it asked for one, has been made by then and stays made, as after
   any refusal at the start (*Resume*, step 1). This is
   for every create and start, with a part or without. A 48 KiB part
   leaves about 16 KiB for everything else, which the longest list of
   names (100 of up to 253 bytes, about 25 KiB) can exceed: the part is
   then the client's to shorten.

**What happens to own capabilities** (the proposal's 5.2):

| | what happens to own capabilities |
|---|---|
| create | the sandbox holds those the create sends, and is granted those of them its `grants` names, and no other (proposal 0016, `R-90`). A create with no `grants` (the default grant set, or none) holds them all and grants none. The runner is sent the part whole, every held capability, and its granted client names in `own_grants`; the gateway refuses a name absent from the part (`own: capability <name>: not_allowed`), and answers a call to one held and not granted `not_granted`, as for any name not granted |
| resume of a stopped sandbox | it holds those the resume sends, and no others: the part replaces the stored names whole, and the host kept no definition to restore (which differs from a sandbox's network, which a resume keeps). With no `grants`, the stored grants are selected by supplier (`R-111`): the menu's as ever; each stored name of the client's that was granted, again, only where the resume's part has it, and one the part lacks is 403 `broker_refused`, `this sandbox was granted <name> from its client, and this resume sends no capability of that name: send it in own, or write grants out` (nothing boots); one that was only held is dropped. A resume that writes `grants` out says everything itself: each name is the client's where the resume's part has it, and the menu's where not. A resume with a `grant_set` grants that set's names, the menu's alone |
| resume of a running sandbox | the field is refused, `broker_not_running` (409): a resume does not change the running session's own capabilities. With no `grants` it changes no name; a `grants` it writes out is read against the part the session has, as `PUT …/grants` reads one |
| a copy of a stopped sandbox | it has those its own create sends; nothing comes from the source |
| a name in `grants` (a create's, a resume's, `PUT …/grants`) | **one name, one capability** (proposal 0016, `R-88`): a name the sandbox's own part has (the part the create or the resume sends; for `PUT …/grants`, or a resume of a running sandbox, the session's) is the client's capability, granted. The row stores it among its granted names, and the runner is sent it in `own_grants`, never as a menu grant: nothing the config says of a menu capability of that name (its ceiling, its scope, its daily count, its limits) attaches to it. A name the part does not have is the menu's, judged as ever: one the client is not configured with is `broker_widen` (403), "not configured for this client", whatever its spelling (`R-102`). `PUT …/grants` grants and ungrants the client's as it does the menu's (`R-91`): a call in flight under one ungranted ends, and a call under any other capability goes on (the gateway ends what the change touches, and the guest's capability front is not reset: proposal 0016 stage 4), and the session keeps its part and the row its names; the runner gets a grants call without `revoke` |
| a `narrow` or a `limits` naming one | 403 `broker_refused`, in one fixed sentence: `narrow and limits are of grants from the host's menu; a capability the sandbox's own part has is the client's, and takes neither`. The test is the part, never the name's spelling: a `narrow` of a menu grant named `own.x` is judged as any |
| a grant set naming one | a grant set (a create's `grant_set`, the client's default one when a create has no `grants`, an environment's `grants` default that a create takes, a resume's or a `PUT …/grants` `grant_set`) selects capabilities of the host's menu only: one that has a name the sandbox's own part has is 403 `broker_refused`, `a grant set, or a resume's stored grants, selects capabilities of the host's menu only, and this sandbox's own part has a capability of a name it has: write grants out`. A resume's stored grants of the menu's, when it writes no `grants`, are the host's too: one the resume's own part has a name of is 403 `broker_refused`, naming it, `this sandbox was granted X from the host's menu, and this resume's own part has a capability of that name: write grants out (with X for the client's, without it for neither)` |
| a grant or a grant set in the config named `own.…` | taken, as any name (`R-102`) |
| a stop, a deadline, a crash the sweep sees, a guest the runner no longer lists, a delete | the names stay with the row (proposal 0016, `R-111`), and the object and the fleet list say them, so a stored granted name is the client's exactly when `own` has it. Nothing else is kept: a resume that boots holds those the resume sends, in their place |
| a revoke | they are removed with the sandbox's grants, by the runner: the grants call of a revoke of a *running* session is `PUT /v1/vms/{id}/grants` with `{"grants": {}, "own_grants": [], "revoke": true}`, when capabilities are enabled, grants are present, or own names are present, and the runner takes the session's own capabilities back with its grants. A sandbox made without capabilities has no registration and is sent no grants call (its proxy list is still swapped to `deny-all`). A runner that does not confirm the call (any error; a runner from before the field, which refuses `revoke` as an unknown field with `bad_request`, among them) is the revoke's fail-closed path, as a refused swap is: the guest is stopped (*Control socket*). The revoked mark, the deny-all profile and the empty grants are written in one statement before the runner is asked (HS-206), so no failure or crash part-way leaves a running, unrevoked row. The row's names are cleared only when the call is confirmed or the guest stops; if stopping fails they remain visible, and grant nothing: the row's grants are empty, and a revoked sandbox is granted none of its client's it was not granted already. A revoke of a stopped sandbox clears them with its grants, and its grants row names them as `own_revoked`. The revoke's answer names what it removed as `own_removed` (sorted; absent when there was none), as its audit row and `hostsided audit`'s line do. From then on the field is refused for a resume of that sandbox and for a create from it: `broker_widen` (403), as every other way to add to a sandbox the operator revoked is, in one fixed sentence each (*Refusals*) |
| an environment's `[sandbox]` defaults | cannot hold them: `sandbox.own` there is refused at the `PUT`, as every key off the defaults' closed list is (*Environments*); `hostside up` will send them with the create |

**Where it goes, and where it does not.** The part is carried to the runner
as it came, in the body of the create or the start, on every attempt of the
call (a create that waits for room, or is tried again after the runner's
`limit`, included), and is dropped when the call ends (freed with its
buffers; nothing zeroes it). The broker writes no definition and no key
anywhere (`H-56`): not in
the sandbox's row, not in a log line, not in an error. The audit's `create`
and `resume` rows carry the capabilities' names, sorted, as `details.own`
(*The audit*), and `hostsided audit` ends its create and resume lines
with `own capabilities notes,search`; a revoke's `grants` row and the row of
its fallback stop carry the names it removed as `own_revoked` (a row's
`own` is the names held after, and after a revoke none is), and their lines end with
`own capabilities notes,search removed`. Every list of granted names on a
row (a create's and a resume's `grants`, a grants row's `from` and `to`)
has the client's names among the menu's, and `own` beside it is every name
held from the client: on a create's row, a resume's (whether it boots or
not) and a grants row (proposal 0016, `R-104`); `hostsided audit` ends a
grants change's line with `own capabilities notes,search`. A session's
row keeps each capability's `supplier` in its `caps`, and `hostsided
audit` prints the supplier after each name (`capabilities: notes client 2;
a.read host 1`).

**The names are kept with the sandbox** (the second half). From the
moment a create or a resume that boots *succeeds*, the sandbox's row keeps
the capabilities' names, sorted, in a column of its own (the names alone,
`H-56`: a definition and a key are nowhere), and the granted ones among its
granted names, until the next boot writes its own or a revoke removes them;
the sandbox object and the control socket's fleet list say them as `own`
(*The sandbox object*, *Control socket*). A call the runner refused for the
part writes none, and its row stores the menu's grants alone; a resume
without the field boots with none; a resume of a running sandbox changes
nothing. The names stay when the session ends (the table above, proposal
0016, `R-111`), and a database from before the column reads as no names for
every row; a row from before stage 2 of proposal 0016 has no stopped names.

**The gateway's refusal.** The gateway judges each definition when the
runner registers the sandbox, as it judges its own menu's. A refusal ends
the call: `broker_own_refused` (422, *Refusals*) with `where` (the part, an
upstream, a key or a capability: `capability search.query` names the
one refused) and `word`, one of the closed list docs/cap.md gives
(`untrusted`, `not_a_part`, `too_many`, `bad_definition`, `kind`,
`not_allowed`, `address`, `no_key`, `no_upstream`, `upstream`, `key`,
`per_day`, `over_per_minute`, `over_concurrent`, `over_body_max_bytes`,
`over_response_max_bytes`, `over_max_secs`, `socket`, and `changed` for a renewal alone), which quotes
nothing of a definition. Both reach the client
only in the gateway's own forms; anything else the runner says of a part is
`broker_upstream`, as any other runner failure. Nothing boots: a create
that fails is deleted, and a resume leaves its sandbox stopped and kept,
as after any refusal at the start. The broker's log has one error line
with the client, the sandbox, the runner and the word alone (G-9).

**What the broker keeps of a failed call that carried a part.** For such
a call the runner's words are not the broker's to keep beyond its closed
code: whatever the runner answers (a message that names a host or holds a
key, a `where` off the forms, a grant the call never asked for, a body
that is not JSON), the error is closed in the runner client before the
call is mapped, and keeps the status and the code alone, with the message
replaced by one fixed sentence of the broker's. A `code` is kept only
when it is one of the runner API's (docs/runner.md, *The API*): any
other, a key included, becomes `other`, which is what the log, the answer
and the error then say. So the log, the client's
answer and any `Debug` line of the error hold nothing the runner said
beyond that (a `where`/`word` pair is kept only when both are the
gateway's forms, which is all a client may be told; the log has the word
alone, and only a closed one; a refused grant is kept only when it is
one of the grants the call sent, by name, with one of the gateway's
closed words, and is then the client's as it is without the field: 409
on a create, and on a resume the answer a resume always gave). A call
that carried no part is as it ever
was: its runner's words stay in the broker's log.

**An older runner.** A runner from before the field refuses the body unread
(`bad_request`, in serde's words). The call fails closed: `broker_upstream`
(502) with `upstream_status` 400 and `upstream_code` `bad_request`, and a
sentence of the broker's own that says what the host lacks (the runner's
version).

**One release.** The broker, the runner and the gateway are one release and
are installed together; a mixed install is not supported. What one does is
refuse to register capabilities rather than serve them (it fails closed).
The pairs a test pins: a runner refuses a create, a start or a change of
grants that names no `own_grants` (`crates/runner/tests/api.rs`); a runner
that refuses `own_grants` is answered `broker_upstream` (502), and on a
change of grants its guest is stopped (`crates/broker/tests/own_held.rs`);
the gateway refuses a runner's `set` without `own_grants`
(`crates/cap-gateway/tests/own.rs`).

## Stream

`POST /v1/sandboxes/{name}/stream` requires an HTTP/1.1 upgrade with
`Upgrade: hostside-stream`, no request body, and exactly one query target:
`unix=/run/...` or `/work/...`, or `port=1..65535`. The broker refuses `/run/hostside`,
`/work/.sb`, port 1080, port 2500 and port 18787 (the guest's capability relay), and the agent refuses invalid or reserved
targets. It routes through the guest agent to the target; it does not reach
the runner's or capability service's control sockets. A malformed target or upgrade
is `broker_bad_request` (400), a reserved target (or a Unix path outside `/run/` and
`/work/`) is `broker_refused` (403), and a guest or runner failure is mapped as the
other guest calls are, except the agent's `io_error` in answer to the connect (the
target would not connect), which is `broker_upstream` (502).

The stream takes one `long_calls_max` slot, is not a sandbox busy call, and is
not subject to `stream_byte_cap`. Its bytes touch `last_used`, at most once
every 30 seconds whichever way they went (since HS-140, 2026-12-14: the
broker does not see what crosses a stream, and a stream that moves is use;
before, only the client's bytes did). When the client ends its half, the
broker sends a
stream finish and waits up to 30 seconds for the guest half to finish; it then
sends a reset and closes both halves. The stream's target and byte counts are
kept in its audit/event record, not its contents.

The guest-side tunnel uses these frames; the broker translates the HTTP byte
stream to them and exposes none of them to `/v1` clients:

| frame | direction | meaning |
|---|---|---|
| `TUNNEL_DATA` | both | stream bytes |
| `TUNNEL_FIN` | both | one half has ended |
| `TUNNEL_RST` | broker to guest | abort the tunnel |

## Network

Profiles are defined once at the top of config as `[profiles.<name>]`, and
selected by name per client. Each is `deny-all`, `allow-all`, or
a domain allowlist. A sandbox is on one of them, or on a list of several
whose names the proxy takes together (*Profiles that compose*, below).
**The proxy's list is the policy**: a guest has no
network device, and every connection it makes goes by name through its
proxy (docs/runner.md, *The proxy*), which takes the profiles' names as
they are (`*.suffix` entries included) and judges every address a name
resolves to (global unicast alone; never the host's own networks).
`allow-all` is the proxy's `any_name`; the address rule still holds. A
profile change is `PUT /v1/vms/{id}/names`, and the proxy closes every open
tunnel the new list no longer allows, and, at a change from `allow-all` to a
list, every tunnel opened under `allow-all` (HS-211: such a tunnel was never
held to its name). A change the runner fails (its own
error, or no whole answer; not its refusal of a change it will not make) may
have reached the proxy all the same, so it **fails closed, as a grants change
does**: the guest is stopped (a `stopped` notice, reason `sweep`), the call
is `broker_upstream`, and the row's profiles are unchanged, so a proxy never
runs on with a list its row does not record. The runner fails closed on its
side too: a swap its proxy does not confirm (no `ok` in time: 5 s from the
later of its asking and the proxy's last answer, so a slow proxy's answers
ahead of it each start the 5 s again, and 30 s from its asking at most;
another answer; the proxy gone) has the proxy killed and the guest with it,
normally an end as `crash` (docs/runner.md, *The proxy's process*), so the
sandbox ends even when the broker's stop does not reach it. (Not covered: a broker that
dies between the runner's answer and its own write of the row; nothing
compares a running proxy's list with the row afterwards.) Plain HTTP is not served (the guest's
bridge answers it 405); every allowed connection is a TLS or other stream to
port 443.

Which changes are allowed is a per-client setting, `widen` (`switch` before
2026-12-06; its values are as they were). The same setting governs
profiles and grants, with the grant-specific rules above:

| setting | allows | clients |
|---|---|---|
| `tighten-only` (default) | the new profile's allowed set must be a subset of the current one (a list's set is its union); `deny-all` is always allowed | the assistant. Its VM holds its private repo from the first write, so widening would reopen the route its plan closes. If it needs network after its tree is in, the answer is a new sandbox, not a widen. |
| `own-profiles` | switching to any of the client's own named profiles, or any list of them, in either direction, but **never to `allow-all`** | the bot (the owner, 2026-11-08: "add a dependency" after the network is cut needs a way back) |

A sandbox's own `limits` on its grants are outside this setting: neither
rule judges them (*Limits for one sandbox*).

Anything else is refused with `broker_widen`. Widening beyond a client's own
named profiles is out of scope for the MVP (later it is an approval). Under
`own-profiles`, a sandbox can reach `github.com` or a package registry again
after running untrusted code. Those hosts themselves are poor exfiltration
channels (nothing reads anonymous requests back to an attacker), but not
zero. That holds for a name served from its own addresses. A name served
from an edge it shares with other sites (most package registries are behind
a CDN) admits every site on that edge, an attacker's own among them, if the
proxy judges only the name asked for and its addresses, as it did until
HS-71. Tested on 2026-12-11: `registry.npmjs.org` resolves to a Cloudflare
address, and a TLS connection to that address with the server name
the name of an unrelated site on that edge was answered by that site, with a valid certificate.
So the proxy now also reads the first record of each tunnel and holds
the guest's TLS server name to the name the connection was granted for,
exactly (the runner's `tls_name_check`, docs/runner.md, *One connection*,
step 8): it must be one ClientHello with that `server_name`, with no
`encrypted_client_hello`. Under `enforce`, the shipped default, a tunnel
that fails is refused before a byte reaches the outside; under `log` it is
let through and counted as `warned`; under `off` it is not looked at. That closes a shared edge that, like that one, refuses a
request whose `Host` is another site's when the server name is the allowed
one (tested: the allowed server name with another site's `Host` is a
403). It does not close what the check cannot see: the first record is
the only one read, a connection under an `allow-all` profile is not
checked, and a host that routes by anything the guest's first record does
not carry is not helped.

File uploads (`PUT …/files`) are refused while a sandbox is `allow-all`. They
are allowed under an allowlist, because an `npm ci` under an npm-registry allowlist needs `package.json` and the lockfile
present. An allowlist with its
tree present is **mitigated, not closed**: anything that can reach an
allowed host could carry its tree out to it.

Profiles agreed so far:

| profile | allows | used by |
|---|---|---|
| `deny-all` | nothing, including DNS | everyone |
| `github` | `github.com` only (a traced `git clone --depth 1` touched no other host) | the bot |
| `deps-npm` | `registry.npmjs.org` | the assistant; the bot |
| `deps-e2e` | `archive.ubuntu.com`, `security.ubuntu.com`, `ports.ubuntu.com` (where Ubuntu keeps its arm64 packages), `registry.npmjs.org` | a client that installs system and npm packages before its tree goes in. The image's apt sources are `https://` already, and apt goes through the bridge (docs/engine.md, *The image*). |
| `deps-rust` | `index.crates.io`, `static.crates.io` | the bot |
| `deps-py` | `pypi.org`, `files.pythonhosted.org` | the bot |

The pattern is: fetch under an allowlist, tighten to `deny-all`, then run.

### Profiles that compose

*Since HS-87 (proposal 0011, Stage 4, `R-50`).* A sandbox is on a list of
its client's profiles: one, as before, or up to eight. Its network is every
name any of them allows, their **union**, which the broker hands the runner
as one list of names; the runner and its proxy take it as they take one
profile's (docs/runner.md, *The proxy*), and do not know there were several.
A client is trusted with all of its own profiles at once; what that costs is
below (*What a list lets out*).

**Naming a list.** A create body, `PUT /v1/sandboxes/{name}/profile` and an
environment's defaults (*Environments*) take `"profile": "<name>"` or
`"profiles": ["<name>", …]`, and `"profile": "x"` is the list `["x"]`. A
profile **stands alone** when it is `deny-all`, when it is configured with a
`mode` (`"deny-all"` or `"allow-all"`) whatever its name, or when its name
is `allow-all`: it is judged by what it is, so a profile that allows every
host cannot join a list under a name of its own. A trusted client may also
state hosts of its own beside the profiles, under `allow`; the checks
below take them in as *A client's own hosts* says. The checks, in order; the
first that fails is the answer:

1. Both `profile` and `profiles`: `broker_bad_request`, as both names of one
   size field are.
2. The shape: a `profile` that is not a string, or a `profiles` that is not
   an array of strings, is empty, holds more than eight, or holds a name
   twice: `broker_bad_request`. A name twice is refused, never merged.
3. Each name, in the list's order, one of the client's (`deny-all` is every
   client's): else `broker_unknown_profile`, naming the first that is not.
4. A profile that stands alone, in a list with another:
   `broker_bad_request`.
5. A list of two or more whose union holds more than 100 names:
   `broker_bad_request`. The names are counted as configured, so
   `*.example.org` is one, and a name two of the profiles both hold is one.
   A name is at most 253 bytes, 258 in the runner's JSON with a `*.`, its
   quotes and a comma, so 100 take at most 25,800 bytes, under half of the
   runner's 64 KiB body (docs/runner.md, *The API*); what else a create
   sends is bounded as before. A list of one is not counted, as before.
6. The switch rule (below), where the call has a list to judge against: a
   profile change against the sandbox's current list, a `source.from`
   against its source's last, a `source.environment` against the list its
   environment keeps, an environment's `PUT` (its defaults) against its
   sandbox's last (`broker_widen`). A `source.git` needs its host allowed
   by the union instead (*A git source's host*, `broker_refused`).

Where each call makes them: a create makes 1 to 5 where it judged its
profile, after `task` and before `persistent` (*Create*; for a create from
an environment, on the body with its defaults, *A create from an
environment*, check 5), the git host at its `source`, and 6 where it judged
a copy's profile (*Created from another sandbox*; check 7 for an
environment). A profile change is a call that needs the guest, as an extend
and a grants change are, and takes the same order: a sandbox not running
when the call comes is `broker_not_running`, before its body is read; then
1 and 2 on its body, before the sandbox's turn (the body is one of the two
keys and nothing else, else `broker_bad_request`; with `allow`, one of the
two, `allow`, or both: *A client's own hosts*); then, under the turn,
the row read again, and a sandbox that stopped meanwhile is
`broker_not_running`; then 3 to 6. An environment's `PUT` makes 1 and 2 at
its check 1, and at its check 3 makes 3 to 5 first (its unknown-profile
check, then 4 and 5) and 6 after the other defaults (*Making one*: so a `mem_mib` over the
cap is `broker_quota` before a profile is `broker_widen`).

**Stored and shown sorted.** A list's order means nothing, since its network
is the union, so the broker stores it and shows it sorted by name.

**The key rule.** Every record that says which profiles a sandbox is on
carries the list under a key of its own, always, and the one name, a string
under the key it had before lists, only when the list has one name. The two
never disagree. So a client that never names two sees every key it saw
before, with the value it had, and the list beside it. The pairs:

| record | the list, always | the one name, when the list has one | the sandbox's own hosts, when it has any (*A client's own hosts*) |
|---|---|---|---|
| the sandbox object, wherever it appears (*The sandbox object*) | `profiles` | `profile` | `allow` |
| a notice that names one: `warning` and `done` of `cut_network`, `done` of `cut_grants`, `reminder` (*Notices*) | `profiles` | `profile` | `allow` (a `done` names `deny-all` and never has it) |
| the audit's `create` and `resume` rows (*The audit*) | `profiles` | `profile` | `allow` |
| the audit's `profile` row, a change: the list before it, and after it | `from_profiles`, `to_profiles` | `from`, `to` | `from_allow`, `to_allow`, each for a side that has names |
| the control socket's fleet list, and a revoke's answer (*Control socket*) | `profiles` | `profile` | `allow` (a revoke's answer names `deny-all` and never has it) |

So a change from `github` to `github` and `deps-rust` is audited `{"from":
"github", "from_profiles": ["github"], "to_profiles": ["deps-rust",
"github"]}`, and the change back `{"from_profiles": ["deps-rust", "github"],
"to": "github", "to_profiles": ["github"]}`. Two things that name profiles
are not such records: `/v1/status`'s own `profiles`, the client's listed
names (*`/v1/status`*), and an environment's defaults, which are part of a
create's body and keep the one key their `PUT` named (*Environments*). The
admin commands and the CLI print a list as its names joined by `+`
(`deps-rust+github`), where they printed the one name.

**The switch rule over lists.** *Which changes are allowed* (above) reads
over unions. Under `tighten-only` every name of the new list's union must be
a name of the current list's union, compared as written (so `*.example.org`
covers itself alone, as between two profiles), and `deny-all` alone is
always allowed (and so is a profile configured `mode = "deny-all"`, whose
union is empty too). Under `own-profiles` any list of the client's own
profiles is allowed, in either direction, but never a profile configured
`mode = "allow-all"`, nor one named `allow-all` unless it is configured
`mode = "deny-all"`; `deny-all`, and any profile of that mode, is always
allowed. (A list of two or more holds none of these: they stand alone.) A
revoked sandbox is `tighten-only` under either, and for every client. A
trusted client with no `widen` has no rule here, save on a revoked sandbox:
any list of its profiles is allowed, an allow-all one among them if its config lists one (*Trusted
clients*). So under
`tighten-only` a sandbox on `github` and `deps-rust` may move to either one,
and not back to both; under `own-profiles` it may.

**A stored list, under the config as it is now.** A list is judged when it
is named and again each time it is read from the table (a sandbox's, a
`source.from`'s, the one an environment keeps), by the config as it stands
then. One rule covers what an operator's change can do to it: a stored list
that would now fail check 3, 4 or 5 counts as `deny-all`, the whole list.
That is a list that names a profile the config no longer has; a list of two
or more of which a profile now stands alone (reconfigured with a `mode`);
and a list of two or more whose union now holds more than 100 names. (A
list of one fails only by its profile's removal, as before lists.) Such a
list is `deny-all` wherever it is judged:

- a resume boots the sandbox on `deny-all`, or swaps a running one's proxy
  to it, and its list becomes `["deny-all"]` (*Resume*);
- the switch rule takes `deny-all` as the current union, so under
  `tighten-only` only `deny-all`, or a profile configured `mode =
  "deny-all"`, is allowed;
- a copy (`source.from`, a create from an environment that keeps such a
  list) and an environment's `PUT` (its defaults against its sandbox's
  last) are judged against `deny-all`;
- an upload is not refused as under `allow-all`;
- the sweep holds a running sandbox on it to its list's limit (*The
  limit*, below), counted from when it left `deny-all`, and cuts it then,
  as it does a sandbox on a removed profile.

So every list of two or more that is judged passes the list's rules as the
config stands: its union is an allowlist, never `allow-all` and never empty.
Records show the stored list as it is until a call writes another: a running
sandbox's proxy keeps the names it was given until its next change, resume,
cut, revoke or stop (nothing hands a running proxy a changed config), and
`hostside_tainted_open` counts it as off `deny-all` until then, as it counts
a sandbox on a removed profile (*Metrics*).

**The limit.** A sandbox off `deny-all` on a list is held to the smallest of
its profiles' limits, one rule whether its stored list still passes or now
counts as `deny-all` (above): a profile gives its `open_secs` when the client
still lists it and its top-level definition sets `open_secs`; otherwise (it
sets none, the client no longer lists it, or it is gone from the config), it
uses `[sweep].network_open_secs`. A profile that now stands alone by its
`mode` uses `network_open_secs` too, since a profile with a `mode` carries no
`open_secs` (the config refuses one). So
with `[sweep].network_open_secs = 900`, a list of `p` (`open_secs = 120`)
and `q` (`open_secs = 1800`) is held to 120, and still to 120 once `q` is
removed or given a `mode`. Composing never lengthens a limit, and nor does a
list's falling back: only removing or editing the profile that set the
limit can lengthen it, as for one profile. The clock and the warning are as for one profile
(*Sweep*, *The network clock and profile limits*): a move from one open list
to another keeps the clock, and a warning given under another limit is given
again under the new one.

**What a list lets out.** A sandbox on a list reaches the names of all its
profiles at once, where a sandbox moved between them reaches them one after
another. Hostile code in its guest reaches all of them together, and a
credential let into a command's `env` by `secret_env_allow` can be sent to
any of those names (*Naming an env variable exempt*). Composing adds no name
the operator did not write for that client, and what an allowed name lets
through is as before (`tls_name_check`, above). Uploads are refused under
`allow-all` as before; a list of two or more never holds it, since one that
would is `deny-all` (above).

### A client's own hosts

*Since HS-157 (proposal 0014, `R-76`).* A trusted client (*Trusted clients*)
may give a sandbox host names that no profile lists, under `"allow": ["<name>",
…]` beside `profile` or `profiles`, in a create body, a profile change (`PUT
/v1/sandboxes/{name}/profile`) and an environment's defaults
(*Environments*). One rule covers the rest: **a sandbox's own hosts are one
more list in its union, kept by value with the sandbox.** The broker hands the
runner the union of its profiles and its hosts as one list, and the proxy
does not know which name came from where.

**Who may.** A client may name its own when it is trusted and its config does
not write `profiles`: a written list is the operator's bound on it (proposal
0014). `/v1/status` says which as `own_hosts` (*Trusted clients*,
*What it shows*). From any other client a body that has the key `allow`,
whatever its value, is `broker_refused`, before its shape is judged and before
anything is made:

- a client without the key: `only a trusted client may name its own hosts
  (allow); a profile from the operator that allows them would do`;
- a trusted client whose config writes `profiles`: `this client's profiles
  are written in its config, so it may not name its own hosts (allow); a
  profile from the operator that allows them would do`.

**The hosts.** `allow` is an array of one or more strings. Each is lowercased
and must then be an entry as a profile's `allow` takes one (*Budgets and caps*,
*Profile configuration*): a host name in labels of 1 to 63 ASCII
letters, digits and hyphens with no hyphen at either end of a label, with at
least one dot, no trailing dot and a last label that does not begin with a
digit; or `*.` and such a name; the whole entry, `*.` included, at most 253
bytes. This is the rule the runner holds every entry of a proxy's list to
(docs/runner.md, *The proxy*), and it is one function, which the runner, the
broker and hostside all call, so a name the broker takes is one the proxy
takes. A name given twice is one, as in a profile. An `allow` that is not an
array of strings, or is empty, is `broker_bad_request` (`allow must be an
array of one or more host names`), and so is an entry off the rule, with the
rule's closed word for why: `allow: "<entry>" is not a host name or a *.
entry (<word>)`, the word one of `length_or_ascii`, `wildcard`,
`trailing_dot`, `address_literal` (an address, or a last label that begins
with a digit), `no_dot`, `label` or `case_or_character`. Never a 500.

**The checks.** The checks of *Profiles that compose* take the hosts in, in
the same places and order:

1. both `profile` and `profiles`, as before;
2. the shape of the profile keys, as before; then `allow`: from a client that
   may not name its own, `broker_refused` (above); then its shape and its
   entries, `broker_bad_request`;
3. each profile one of the client's, as before;
4. a profile that stands alone, named with another profile, as before; or
   one that allows every host (one configured `mode = "allow-all"`, or one
   named `allow-all` that is not configured `mode = "deny-all"`: the
   predicate the switch rule uses) named with `allow`: `broker_bad_request`, `<name> allows
   every host: it cannot be named with hosts of the client's own`.
   `deny-all`, and a profile configured `mode = "deny-all"`, stand alone
   among profiles but may be named with `allow`: their union is empty, so with
   names the network is the hosts alone. A body that names `allow` and
   neither profile key has `deny-all` as its profiles, as a create that names
   no profile has. So `allow-all`, and any profile configured `mode =
   "allow-all"`, are never beside hosts, and no request can state "every
   host" by hosts: `*` alone, or `*.` and a name with no dot, is off the rule;
5. the union: with `allow`, the union of its profiles and its hosts is counted
   whatever the number of profiles, a list of one included, and over 100 names
   is `broker_bad_request` (`these profiles and hosts allow N names together,
   over 100`). A name a profile also holds is counted once;
6. the switch rule, over the union (below).

**Stored and shown.** The hosts are stored with the sandbox, lowercased,
sorted, each once. The sandbox object has `"allow": […]` when the sandbox has
hosts of its own, and no key `allow` when it has none, so a sandbox without
hosts shows what it showed before, and a client without the key, which can
give none, sees no new key anywhere. Every record of *The key rule*'s table that carries a
sandbox's profiles carries its names the same way, under `allow`, when it has
any: the sandbox object, a `warning` of `cut_network`, a `reminder`, the
audit's `create` and `resume` rows, the control socket's fleet list. The
audit's `profile` row has `from_allow` and `to_allow`, each when that side has
hosts. A `done` of `cut_network` and a revoke's answer name `deny-all` and no
hosts, the network after them (below).

Where a network is printed for people (`hostsided ps`'s `PROFILE` column,
`hostsided control ls`'s table, `hostsided audit`'s lines, the CLI's `ls`,
`show`'s `profile` line and the one line a change prints), it is its profiles
joined by `+`, then its hosts, each after a `+`: `github+api.example.com`,
`deny-all+api.example.com`. A profile's name holds no dot and a host name
holds one, so the two cannot be confused. It is never cut: a sandbox with
many hosts has a wide cell, and every name is in it. The control socket's fleet list has `net_since`, `null` on a
network of `deny-all` alone: a network of hosts is off `deny-all`, so it has a
time there.

**A change states the whole network.** `PUT …/profile` takes one profile key,
`allow`, or both, and nothing else (`broker_bad_request` otherwise, before the
sandbox's turn, as before). What the body states replaces the sandbox's
profiles and its hosts together, as a create states both, and removes every
named grant (*Network grants*):

- `{"profile": "deps-rust", "allow": ["api.example.com"]}` is that profile
  and that name;
- `{"allow": ["api.example.com"]}` is `deny-all` and that name;
- a body with no `allow` leaves the sandbox no hosts of its own: `{"profile":
  "deny-all"}` closes everything, hosts included, and `{"profile":
  "github"}` from a sandbox on `github` and two hosts drops the hosts.

So a client that may not name its own (one that lost the key, or whose
config now writes `profiles`) can still drop hosts a sandbox holds, with a
change that has no `allow`.

**The switch rule over hosts.** Where a call has a network to judge against
(a change, a `source.from`, a create from an environment, an environment's
defaults: check 6 of *Profiles that compose*), the rule reads over the union,
hosts included. Its refusal is `broker_widen` as before, and its message names
both networks, each as its profiles joined by `+` and then its hosts
(`this client may not move from deps-rust+api.example.com to
deps-rust+api.example.com+cdn.example.com`):

- under `tighten-only`, and on any sandbox the operator revoked, every name of
  the new union must be a name of the current union, compared as written (a
  name the current list holds by a profile may be kept as a name, and the
  reverse);
- under `own-profiles`, the new profiles are judged as before, and each new
  name must be a name of the current union: a name the client writes is not
  one of the operator's profiles, so `own-profiles` never adds one;
- a trusted client with no `widen` is not judged, save on a revoked sandbox,
  and its row has `widened: true` when `tighten-only` would have refused
  (*Trusted clients*).

**A stored network, under the config as it is now.** The rule of *A stored
list* reads over the profiles and the hosts together: a sandbox's (or a
`source.from`'s, or an environment's kept) profiles and hosts count as
`deny-all`, the whole network, hosts included, when the profiles would now
fail check 3 or 4, when profiles and hosts together now hold more than 100
names, or when there are hosts and the client may no longer name its own (its
key taken off, or `profiles` written since). Everything that section says of
a list that counts as `deny-all` then holds: a resume boots on `deny-all`, and
the sandbox's profiles become `["deny-all"]` and its hosts none; the switch
rule takes `deny-all` as the current network. A name cannot be removed from
the config as a profile can, so a network falls back for its hosts only when
its client may no longer name its own (above).

**The window.** A sandbox's own hosts take the host's window,
`[sweep].network_open_secs`, and its warning, as a profile with no `open_secs`
does: a sandbox with hosts is held to the smallest of its profiles' limits
and `network_open_secs` (*The limit*), on the clock that runs from when its
network last left `deny-all`. A profile whose `open_secs` is longer, named
beside hosts, is held to `network_open_secs`; named alone it keeps its own
(proposal 0014, `K-134`). A network of hosts alone is off `deny-all`: it
starts the clock, counts in `hostside_tainted_open`, and a tainted sandbox
moved to it is logged, as for any allowlist.

**What clears them.** The sweep's cut at the end of the window and an
operator's revoke set a sandbox's profiles to `deny-all` and clear its hosts,
in the same write. A stop does not. A resume keeps them, and boots on its
profiles and its hosts, unless its network now counts as `deny-all` (above).
**A copy** (`source.from`, *Created from another sandbox*) has the network
its own create states, profiles and hosts, as for profiles before: nothing of
the source's network is taken without being stated, so **a copy of a sandbox
with hosts of its own has none unless its request states them**. What the
copy takes of its source's is its judging: it is judged against the source's
union with the source's hosts, by the switch rule above, so a copy under
`tighten-only` may state the source's hosts and no other. The source's hosts
are judged as stored, unless its client may no longer name its own, when its
whole network counts as `deny-all` (above). (Proposal 0014's `R-76` says "a
copy takes its source's"; this is the reading the lead settled on
2026-12-16: a copy states its network, and is judged against its source's.)

**A create from an environment** is not a copy in this: it takes the
environment's network defaults, profiles and hosts, whole, when it states
none of `profile`, `profiles` and `allow`, and none of them when it states
any (*A create from an environment*, *Defaults, by group*). Either way it is
then judged against the network the environment keeps, its sandbox's last
profiles and hosts, as above.

**A git source** (*A git source's host*) may be on one of the hosts: its host
must be allowed by the union, hosts included, and the refusal
(`broker_refused`) names the network as the switch rule's message does (`a git
source must come from a host the create's network allows; deny-all+api.example.com
doesn't allow github.com`).

**What a name reaches.** What any allowlist entry reaches, and no more: the
proxy's address rule, which has no switch, refuses a name whose addresses are
not public (a name that resolves to a private address is refused at the
connect, with the proxy's word for it), and `tls_name_check` holds a
connection to the name it was granted for, as for a profile's entry. An
upload is not refused under hosts, as under any allowlist; `allow-all` cannot
be stated by hosts (check 4). A name a caller opens is open to everything in
that sandbox, and to any credential the caller let into a command's `env`
(proposal 0014, `K-127`).

### Network grants

*Proposal 0019, stage 1 (HS-354).* A sandbox holds any number of **network
grants**. Each has a name, its hosts (profiles, hosts of the client's own, or
both) and an end. **A host is open while any grant covers it.** Each grant
ends, or is withdrawn, alone: connections to a host another grant still
covers are not touched. A grant is never merged into another.

```
PUT    /v1/sandboxes/my-app-1/network/grants/lookup
       {"allow": ["x.example.com"], "for_ms": 900000}
PUT    /v1/sandboxes/my-app-1/network/grants/reports
       {"allow": ["x.example.com", "z.example.com"], "until": "withdrawn"}
DELETE /v1/sandboxes/my-app-1/network/grants/reports
```

- **The grant `default`** is what `profile`, `profiles` and `allow` give, on a
  create or with `PUT …/profile`, with its limit and clock as before (*The
  limit*). It is shown, and `DELETE …/network/grants/default` closes it as the
  sweep does. The new calls can't write it.
- **`PUT …/profile` states the whole network:** it sets `default` and removes
  every other grant.
- **The body** of a `PUT` is `profile` or `profiles`, and `allow`, judged as a
  profile change's (*Profiles that compose*, *A client's own hosts*), and its
  end: `for_ms` (whole ms above 0, at most a year), or `until` with a time as
  the sandbox object shows one (not passed, at most a year away) or
  `"withdrawn"`. Exactly one of the two; a body without an end is refused. A
  profile that is `deny-all` or allows every host can't be in a named grant.
- **The name** is 1 to 32 of `a-z`, `0-9` and `-`, starting with a letter or a
  digit, and not `default`. Sending a name again replaces that grant; this is
  also how one is extended. Both calls answer the sandbox object; a `DELETE`
  of a name the sandbox does not hold is `broker_not_found` (404).
- **At most** 32 named grants, and 100 different hosts in all with `default`.
- **Who:** a client that may open its network on a running sandbox: a trusted
  one with no `widen` written (*Trusted clients*), and one whose `widen` is
  `own-profiles`, for the profiles its config gives it and never for hosts of
  its own. A client on `tighten-only` is `broker_refused` (403), and so is a
  call on a sandbox an operator revoked. A grant's end is the client's to say:
  a profile's `open_secs` is the limit of `default` alone. (An `own-profiles`
  client could already start that clock again, by `deny-all` and back.) A grant the config no
  longer allows (its client's `widen`, trust or profile changed) is over when
  the broker starts on that config, whatever its end. A running sandbox with
  named grants is sent its hosts again then, so one taken out of a profile
  closes too.
- **A create** takes the same as `"network": {"<name>": {...}}`. A copy has only
  the grants its own create states; an environment keeps `default` alone.
- **A stop** keeps the grants, and the calls work on a stopped sandbox (only its
  row is written). Their times run on while it is stopped; a resume never boots
  one that has ended. An extend changes no grant. An operator's revoke removes
  every grant.
- **Ends:** a named grant ends on time by the timer that ends a capability's
  (*A grant with a time limit*), and at a broker's start before a request is
  served. `default` ends at the sweep: the network is then what the named
  grants leave, never nothing while they stand.
- **Fail closed:** every change of a running network is made under the
  sandbox's turn, through the proxy's names swap. A runner's 5xx or no answer
  stops the guest. So does any failure of an end by time or of the sweep's cut,
  and a change the runner made whose row is not written (but the sweep's cut
  of a sandbox with no named grant, which the next pass makes again). A
  stopped sandbox whose last boot has no known answer is stopped at the runner
  before its row is changed.
- **The warning** comes `network_warn_secs` before a host really closes and
  names the hosts: `{"type": "warning", "action": "end_grant", "grants":
  ["lookup"], "hosts": [...], "in_min": 4}`, and at the end `done` with the same
  action. A grant that ends while others cover its hosts gives no warning and
  no notice; one given for less than the warning time gives no warning. With
  named grants standing, `default`'s `cut_network` notices carry `hosts`, the
  hosts that close (left out when `default` allowed every host), and none is
  sent while the named grants cover them all.
- **Shown:** `profiles` and `allow` on the sandbox object say the whole network,
  every grant's. `network` holds each grant by name, in the shape a create
  takes, with `until`: a time, or `"withdrawn"`; `default`'s is the end of its
  clock, or null while the sandbox is stopped. `network` is shown to a trusted
  client with no `widen` written, and on any sandbox that holds a named grant. The audit has a
  `network_grant` row for each grant a call gives, withdrawn or ended
  (`action`); the grants a create gives are in its own row, under `network`.

## Resume

Resume is explicit: `POST /v1/sandboxes/{name}/resume`. Only a persistent
sandbox has anything to resume. A sandbox that is not persistent is the broker's to delete once its session
has ended, with nothing for the client to do. No time is promised. After a stop
its client asked for, it is usually gone within seconds. One whose session ended
by itself (its deadline, a crash) is the sweep's to delete when it next finds it. An attempt
that fails may be made again by a later sweep, and the
operator may have the sweep off (`[sweep] interval_secs = 0`). Until it is
deleted it is still listed and can be read (*The sandbox object* has its
`status`).

A sandbox whose session ended by itself may still say `running`, until the
sweep records the end. A resume asks its runner first: where the guest has
ended, the broker records that end as the sweep would, and the resume is of a
stopped sandbox (one that was not persistent is deleted, and refused). Where
the runner does not answer, the resume goes by the row. The broker:

1. with a body `{"disk_mib": n, "grants": […]}` or `{"grant_set": "…"}`, first grows the stopped workspace
   (`POST /v1/vms/{id}/disk`: grow only, within `disk_mib_max`; the agent
   grows the filesystem at the next boot). A growth the broker's database
   does not take is `broker_internal` (500) and stays made: the sweep writes
   the runner's size to a row that has a smaller one. A resume whose `own` the
   gateway refuses at the boot that follows fails whole as to the session
   (`broker_own_refused`, 422; the sandbox is left stopped and kept), and
   the disk growth it asked for stays made (*A client's own capabilities*);
2. boots the guest on its kept workspace (`POST …/start`) with the row's
   vcpus and memory, its **current profiles** and its own hosts (*A
   client's own hosts*), their union, as the proxy's
   names (a profile since removed from config falls back to `deny-all`, the
   names with it, and
   so does a stored list that would now fail the list's rules, the whole
   list: the sandbox's list is `deny-all` from then, *Profiles that
   compose*), the stored grants
   narrowed by any body selection (a trusted client with no `widen` excepted: *Trusted clients*), and a new lifetime:
   now plus the sandbox's `timeout_ms`, capped at `timeout_max_ms` (a
   trusted client with none: the runner's `max_lifetime_secs` refuses past
   it). The sandbox's `timeout_ms` is the create's, or the body's `timeout_ms`
   of a resume that gave one: that is judged as a create's is (a whole number
   over 0, `broker_bad_request` otherwise; clamped to the client's
   `timeout_max_ms`; for a trusted client with none, refused past the
   broker's ceiling, and by the runner's `too_long` past its `max_lifetime_secs`),
   and it is stored once the boot has succeeded, so every later resume that
   names none uses it, and the sandbox object shows it. A `"none"`, given or
   stored, is a session with no end; a stored one is judged again against the
   config in force, and refused in words when the client no longer has
   `timeout_max_ms = "none"` (*A session with no end*). A resume of a
   sandbox that is already running refuses a `timeout_ms`
   (`broker_not_running`): it boots nothing, so there is no session to give a
   length to (a running session's length is `extend`'s);
3. answers once the guest runs.

The body may independently include `"wait_ms": n` (*Waiting for room*).

*From 0.5.0 (HS-275).* The body may give a `task`, the
sandbox's label from then on. It is judged as a create's is (a string matching
`^[a-z0-9-]{1,64}$`; another type is `broker_bad_request`, a string that does
not match `broker_refused`). Without one the label stays. It is stored in the
write that says the sandbox runs, so a resume that is refused or fails leaves
the old label. A resume of a sandbox that is already running sets it too. No
other call changes a label.

The body may also carry `own`, a trusted client's own capabilities for the
session a resume boots (*A client's own capabilities*): a resume from
stopped holds those the body sends and no others (the host kept their
names, not their definitions; a resume with no `grants` grants again the
stored ones of the client's that were granted, each only where the body
has it), a resume of a running sandbox with the field is
refused (`broker_not_running`, 409: nothing boots, so the session's own
capabilities do not change), and a sandbox an operator revoked, or a copy
of one, is given none (`broker_refused`, 403). Who may send it is judged
before the sandbox is looked up, as on a create.

There is no readback of the network: the proxy's list is the policy (0003,
section 3), so `broker_resume_policy` has no cause left. The runner's stored
capability grants are updated when the running session is narrowed. A resume
of a running sandbox sets its names again and boots nothing; it keeps its
session, and its network clock unless its profiles fall back to `deny-all`
(a profile since removed, or a stored list that now counts as `deny-all`,
*Profiles that compose*): then its proxy is swapped to `deny-all`, its list
becomes `["deny-all"]`, and its network clock is cleared.

A resume of a sandbox whose guest an environment `PUT` sealed and did not
commit (*Environments*) is `broker_refused`: the runner answers its growth or
its start `conflict` with the reason `sealed`. At a `conflict` with another
reason or none, the broker reads the guest (`GET /v1/vms/{id}`): only an
answer with `"sealed": true` makes the resume `broker_refused`, and any other
end of that read (no answer, `not_found`, not sealed) leaves the `conflict` as
*Refusals* maps it. The sandbox stays
stopped and kept, and its row is as after any resume the runner refused:
the call counted as a use (`last_used`), and, when the refusal came at the
start, the new session id and `cap_enabled`, which a resume writes before
it asks for the start, stay; nothing is restored.

A resume attempt in flight counts against the budget's `running` cap until its
row says running: the cap is checked and the place claimed in one step, so
resumes at once cannot pass it together. It holds its sandbox turn and
`resuming` claim for that attempt only, never while waiting for room; its
place and claim are released between attempts and when the resume ends.

`wait_ms` is as for create (*Waiting for room*). It is not part of a
sandbox's stored state.

## Protected sandboxes

*Since 2026-12-11.* A kept sandbox's workspace keeps what was installed into
it: the root's overlay and the cargo, npm and pip caches. A client can
protect a stopped kept sandbox so that it stays as a template, and create
new sandboxes from it with `source.from` (*Create*).

`PUT /v1/sandboxes/{name}/protected` with `{"protected": true}` or
`{"protected": false}`, by the sandbox's own client; the answer is the sandbox
object, which has `"protected": true` while it is protected and no such
field otherwise. The call takes the sandbox's turn (*Calls that change one
sandbox take turns*) and judges the row once it has it.

- Protecting needs a persistent sandbox that is stopped: any other is
  `broker_refused` (403), as a `source.from` that is running is. Unprotecting
  works on a protected sandbox. Setting the value a sandbox already has
  changes nothing and answers 200.
- While it is protected, the client's `resume` and `DELETE` are
  `broker_protected` (409); its message says so and names the call and the
  CLI command that unprotect it. A create with `source.from` it works, and the
  copy is not protected. A status read and the other reads work as on any
  stopped sandbox.
- **What an operator can do with a protected sandbox.** The operator can see
  it (the control fleet list and `hostsided ps` show `protected`), stop it
  (which holds it), revoke it, release it, and **unprotect** it
  (`POST /control/v1/sandboxes/{name}/unprotect`, *Control socket*). Once
  unprotected the normal rules apply to it: its client may resume and delete
  it, the time limits and disk pressure reach it, and no expiry is restored.
  The control socket still has no delete of a sandbox. Lowering the client's
  `protected_max` or turning persistence off frees nothing: the protected
  sandboxes stay until unprotected. The client's own unprotect is held to its
  `max_persistent`, so with `max_persistent = 0` or `persistent_allowed =
  false` it is refused (`cap: persistent`) however few it keeps, and the
  operator's `unprotect` is the way out; the client's other calls on it are
  `broker_protected`.
- Protecting clears the time expiry: the create's `snapshot_expiry_ms` and
  the workspace expiry it set. Unprotecting restores none. The days-unused
  rule (`persistent_unused_secs`) never deletes a protected sandbox, and the
  sweep sends it no deletion `warning`.
- Disk pressure (*Sweep*) reclaims protected sandboxes last: only once every
  other candidate has gone, and least recently used first among the
  protected. Its other exemptions apply to them as to any: `disk_reclaim_min_age_secs`,
  `evictable = false` and an operator's hold.
- **The limit** is the client's `protected_max` (`[clients.<name>]`, 4 when
  absent; 0 lets the client protect none, and a client with `persistent_allowed
  = false` has none too: `caps.protected_max` is `null` in `/v1/status` then,
  and a protect is refused `cap: protected`). A protected sandbox counts against
  it and **not** against `max_persistent`, so templates take no place among
  the kept sandboxes: protecting needs a free place among `protected_max`
  (`broker_quota`, `cap: protected`, scope `client`), and unprotecting needs a
  free place among `max_persistent` (`broker_quota`, `cap: persistent`), since
  the sandbox is then one of the kept. A protected sandbox still holds a disk,
  so it counts against `workspaces_max` and the client's disk figures.
  `workspaces_max`, when it is derived, is `max_persistent` plus
  `protected_max` plus `environments_max` plus the budget's running cap, for
  a client that may keep sandboxes (`persistent_allowed`): the bound stays
  one that everything the client can hold fits under. An explicit `workspaces_max` is as it says.
- Each call is in the audit (`protect`, *The audit*).

## Environments

*Since HS-88 (2026-12-12; proposal 0011, Stage 1).* An environment is a
client's named starting point (*Sandbox, workspace, session*): a disk the
broker never starts, defaults for the sandboxes made from it, and a record of
what it was built on and of what its sandbox was allowed. A client makes one
from one of its stopped kept sandboxes; nothing is copied, the sandbox's
workspace becomes the environment's disk. A create names it with
`source.environment`. A create that names no environment works as before.

An environment belongs to one client. Its name matches
`^[a-z0-9][a-z0-9-]{0,39}$` and is unique within the client: a name off that
rule in a path is `broker_bad_request`, and in a create's
`source.environment` it is `broker_refused`, as a `source.from` that is not
a sandbox's name is (*Create*). Another client may hold the same name, and
another client's environment answers as one that does not exist
(`broker_not_found`) at every call. On the runner its disk is a sealed
guest: the runner refuses its start for good, so nothing boots on it
(docs/runner.md, *Sealed guests*). The broker's one use of it is as the
source of a copy. Its disk is on one runner, the one its sandbox's guest was
on, which the `PUT` records; a disk is never copied from one runner to
another.

The disk is the workspace whole, as the sandbox left it, and so it holds the
logs the agent kept of that sandbox's commands (*Log retention*: they are on
the workspace, root's). Every sandbox made from the environment starts with
them on its disk: they count against its disk and against the agent's
retention there, pruned as its own are, and a process running as root in
that sandbox can read them. The broker serves none of them: a command's log
is served to the sandbox whose command it is, and a command's id is the
whole broker's, never used twice. What a build printed is therefore in every
sandbox made from it; a build keeps secrets out of its output.

**Building one is the client's** (*since HS-89*; proposal 0011, `R-52`,
`H-36`). `hostside environment build` (docs/cli.md) makes a kept sandbox,
uploads a recipe directory to it (with the files of the recipe's `include`, from a
source directory, as entries under `deps/`: docs/recipes.md), runs the recipe's script, stops the
sandbox and sends the `PUT` below with the directory's digest as `recipe`
(docs/recipes.md). Each step is an ordinary call, which any
client can make itself: the broker reads no recipe, a recipe's files pass as
any upload's do (the secret-shape scan included, and the refusal where the
client's `uploads_secret_check` is on), and following the
script's log is the client's read of its own command. The recipe's parser,
the digest and the build's steps are a library in `crates/cli` that the
`hostside` binary calls (`R-52`), so a second front calls it rather than
writing them again.

**The environment object:**

```json
{"name": "rust-web", "build": 3, "built_ms": 1797066720000,
 "made_from": "chatbot-a-12",
 "from": {"name": "rust-base", "build": 2},
 "base": "<64 hex>", "arch": "x86_64", "recipe": "<64 hex>", "disk_mib": 8192,
 "disk_used_bytes": 3649999872, "stale": false,
 "sandbox": {"profile": "deps-rust", "mem_mib": 1536,
             "persistent": true, "snapshot_expiry_ms": 604800000}}
```

- `build` is the number of the `PUT` that made it as it now is. Each
  successful `PUT` gives the environment a new one, from a counter of the
  broker's that never goes back (as command ids are), so a number is never
  used twice, by any environment of any client, and a name deleted and made
  again starts from a higher one.
- `built_ms` is the wall clock at that `PUT`'s commit, in ms since the
  epoch. Nothing decides an environment's identity or its staleness by it:
  the clock can step back, and `build` is what tells two builds apart. The
  sweep reads it for two things under disk pressure (*Sweep*): the order
  among environments never created from, and, for every environment, the
  minimum age (`disk_reclaim_min_age_secs`, counted from the later of its
  last create and `built_ms`).
- `made_from` is the name of the sandbox that `PUT` took. A sandbox's name is
  never used again, so while this build is the current one, a client's own
  sandbox's name here says that its `PUT` landed.
- `from` is `{"name", "build"}` when the sandbox that `PUT` took was itself
  made from an environment (the sandbox's `environment`, *The sandbox
  object*): the broker's own record, never the client's word. It is left out
  otherwise.
- `base` is the hash of the image the sandbox's last boot ran on: the
  `image` of the guest object the runner answers the seal with (docs/runner.md,
  *The API*), or `null` when that boot came before the runner recorded one.
  It is what the build ran on, not what the runner says later, and it
  changes only with a new build.
- `arch` (HS-257) is the architecture of the runner that holds its disk, as
  `/v1/status` gives a client its runner's, and `null` as there. It is read, not
  recorded: a disk never leaves its runner. Nothing is refused by it, and
  `stale` does not read it.
- `recipe` is the 64 lowercase hex the client gave, or `null`. The broker
  stores and returns it and never checks it. `hostside environment build`
  sends the SHA-256 of its recipe directory (the files of an `include` as
  entries `deps/...` of it), framed as
  docs/recipes.md says (*The digest*), so a client can tell
  whether an environment was built from a directory as it is now;
  `hostside environment save` sends none. It is the client's word, not the
  broker's (proposal 0011, `K-82`).
- `disk_mib` is the disk's size, the `disk_size_bytes` of the guest object
  the runner answers the seal with, in MiB (a new object, so it has no
  `disk_mb` beside it). `disk_used_bytes` is that answer's: what its sparse
  file held on the runner when the runner sealed it; a sealed disk does not
  change. Both are the runner's record and not the sandbox's row, which a
  resume the broker gave up on may have left behind the disk.
- `stale` is `true`, `false` or `null` (*Stale*, below).
- `sandbox` is its defaults as stored: the keys the `PUT` named, after the
  `PUT` clamped them (`{}` when it named none).

`GET /v1/environments` answers `{"environments": [environment…]}`, the
caller's only, by name; `GET /v1/environments/{name}` answers one. Reads take
no lock and make no runner call.

### Making one: `PUT /v1/environments/{name}`

```json
{"source": {"sandbox": "chatbot-a-12"},
 "recipe": "<64 hex: the client's digest of what built it>",
 "sandbox": {"profile": "deps-rust", "mem_mib": 1536,
             "persistent": true, "snapshot_expiry_ms": 604800000}}
```

`source` is required and is an object of the one key `sandbox`, whose value
is a sandbox's name (`^[A-Za-z0-9_-]+$`, 128 at most). Anything else
(`"source": 42`, `{}`, `{"from": …}`, a name off that rule) is
`broker_refused`, as a create's `source` of another shape is: a shape, never
a malformed body. `recipe` is optional: 64 lowercase hex
(`broker_bad_request` otherwise); `null` is the same as none. `sandbox` is
optional (absent is `{}`). Any other field is refused as an unknown create
field is (`broker_refused`).

**Its defaults (`sandbox`).** The keys are `profile` or `profiles`;
`allow` (below); `grants` or `grant_set`; `wants` and `describe` (below);
`vcpus`; `mem_mib`; `persistent`;
`snapshot_expiry_ms`; `timeout_ms`; each of the type a create's field of
that name has (`broker_bad_request` otherwise). No other: not `disk_mib` (the
disk's size is the default), not `env`, `task`, `source`, `narrow` or `limits`, and
not the old `_mb` names. Any other key is `broker_refused`, as an unknown
create field is; `profile` with `profiles`, and `grants` with `grant_set`,
are `broker_bad_request`, as in a create. A `profiles` default is a list as
a create's is (*Profiles that compose*): one to eight of the client's, none
twice, no profile that stands alone beside another, a union of at most 100
names. The
defaults keep the one key their `PUT` named, with its value (a list sorted
by name), and give it back so: they are a fragment of a create's body, not
a record of a sandbox, so the key rule of *Profiles that compose* does not
add the other. `profiles` arrived with profiles that compose (proposal 0011,
Stage 4); before it, the key was refused as unknown.

`allow` (*since HS-158*, proposal 0014, `R-78`) is a default too: host names
of the client's own, as a create's `allow` (*A client's own hosts*), beside
`profile` or `profiles` or in place of them. It is taken from a client that
may name its own and refused, `broker_refused` with the words of *Who may*,
from any other, whatever the sandbox. That holds for this call whoever makes
it: `hostside environment build`, `hostside environment save`, or any client
by hand. Defaults with `allow` and no profile key have `deny-all` as their
profiles, as a create with them has. The defaults keep it as the names
judged, lowercased, sorted and each once, and give it back so; the
environment's `GET` shows it in `sandbox`. There
is no `env` default because a create's `env` is refused on a persistent
sandbox (*Create*), and an environment's record is kept longer than any
sandbox's.

The `PUT` judges of the defaults what cannot change from one create to the
next without a change of config, so a default every create would be refused
is refused here:

- the names: a profile the client does not have is `broker_unknown_profile`,
  a grant or a set it does not have is `broker_widen`, as at a create
  (but for a client that may send its own capabilities, below); a
  list's other rules (a profile that stands alone with another, a union of
  more than 100 names) as at a create, `allow` with them (a profile that
  stands alone beside names, a union with the names of more than 100: *A
  client's own hosts*);
- the rule a create from it will be judged by (*A create from an
  environment*): the default profiles and names against the sandbox's last
  network, its profiles and names (a list by its union; defaults that name
  none are `deny-all`, as a create that names none is), and the
  default grants and their scopes against the menu's grants the sandbox
  held and their scopes (the limit the record keeps), under the client's
  `widen`, as a `source.from` of that sandbox is (`broker_widen`). Defaults
  that name neither `grants` nor `grant_set` have no grants to judge here
  (proposal 0016, `R-106`): a create from the environment that names none
  gets the needed and supplied wanted names when the defaults have `wants`
  (*A create from an environment*), and otherwise the client's
  `default_grant_set`; either is that create's, judged at it against the
  same limit, where the create may name another (`"grants": []` among
  them). A `wants` default is never judged here: what its names get is
  decided at each create, where the supplies are read (*A create from an
  environment*).
- sizes against the client's caps: `mem_mib` over `mem_mib_max` is
  `broker_quota` (`cap: "mem"`); `persistent: true` for a client without
  `persistent_allowed`, and `snapshot_expiry_ms` without `persistent: true`,
  are `broker_refused`, as at a create;
- durations and counts, clamped as a create's are (`vcpus`, `timeout_ms`,
  `snapshot_expiry_ms`), and stored clamped.

Admission is judged at each create and not here: kept and running places,
budgets and the host's capacity.

**Names, needed and wanted** (proposal 0016, `R-106`). An environment's
lists (`grants`, `grant_set`, `wants` and `describe`) are what its `PUT`
wrote in `sandbox` and nothing else: when the body writes none, the
environment has none, and nothing is granted because of it. Nothing of the
sandbox it is made from is taken into them: not the menu's grants it held,
not the names of its client's own capabilities, not its grant set. A create
from an environment with no lists, that names none either, gets the
client's `default_grant_set`, as any create that names none does (`R-107`),
judged under the client's `widen` against the menu's grants the record
keeps (*What it keeps*, below). `hostside environment build` writes its
recipe's `[sandbox]` lists in its `PUT`; `hostside environment save`
writes none (docs/cli.md). `grants` are the
names a sandbox made from the environment needs; `wants`, an array of
names by the rule for a capability's name, are those it is given where
someone supplies them. `describe` is an object of a name of `grants` or
`wants` and one line, 1 to 120 characters, none a control character, an
invisible one the broker refuses in a name (the soft hyphen, the
bidirectional marks and overrides, the zero-width characters, the word
joiner and invisible operators, the byte-order mark, the interlinear
annotation characters: U+00AD, U+061C, U+180E, U+200B to U+200F, U+202A to
U+202E, U+2060 to U+2064, U+2066 to U+206F, U+FEFF, U+FFF9 to U+FFFB), or
U+2028 or U+2029 (`R-94`). `grants`, `wants` and `describe` hold at most
256 entries each. Each is `broker_bad_request` when it breaks its rule, and so are
`wants` beside `grant_set` (a set selects the menu's names, and the two do
not make one list), a name in both `grants` and `wants`, and a `describe`
key in neither. `wants` is never judged against the menu here. Defaults
with `wants` and neither `grants` nor `grant_set` have no grants of their
own, not the client's `default_grant_set` (`R-107`). For a client that may
send its own capabilities (*A client's own capabilities*), a name of
`grants` the menu does not have is not judged here, only held to the rule
for a name: it may be the client's, and each create judges it; the menu's
names among them are judged as ever.

**Which sandbox.** `source.sandbox` must be one of the caller's kept
sandboxes, as a `source.from` must:

- none of that name, another client's, one not persistent, one deleted,
  failed or `gone`, and one with no guest (a row from before the runner) are
  all `broker_not_owner`, so no name leaks;
- one an operator holds is `broker_held`, and one protected is
  `broker_protected`;
- one not stopped (`starting` or `running` in the table) is `broker_refused`,
  and so is one the runner will not seal because its guest runs (the seal,
  below); one an operator revoked is `broker_refused` too: the `revoked`
  mark is sticky, and a new sandbox is the way to have grants again
  (*Narrowing a grant's scope*);
- one with a grant whose time limit is still to come (*A grant with a time
  limit*) that the defaults name, in `grants` or by a `grant_set`, is
  `broker_refused`, naming the grant and its end: an environment keeps no
  time limit, so the grant would outlive its own. Where the defaults do not
  name it the call goes on, and the environment does not record that the
  sandbox had it: a later create that names it is judged, under the
  client's `widen`, as if the sandbox never had (so one that may switch to a
  grant set of its own still may). A limit already passed is applied first;
- one made from the environment `{name}` itself (its `environment.name`) is
  `broker_bad_request`: an environment is not built on itself;
- making a new name past `environments_max` is `broker_quota` with
  `cap: "environments"`, scope `client`. A replacement adds none. Neither
  is checked against `workspaces_max`: the sandbox's disk becomes the
  environment's, so the count does not grow.

A sandbox whose session ended by itself may still say `running`, until the
sweep records the end. An environment PUT asks its runner first: where the
guest has ended, the broker records that end as the sweep would, and the PUT
is of a stopped sandbox. Where the runner does not answer, the PUT goes by the
row. A stopped sandbox needs no runner read here.

**The checks, in order.** The first that fails is the answer:

1. The request alone, before any lock: the path's `{name}` off its rule
   (`broker_bad_request`); a body that is not a JSON object
   (`broker_bad_request`); a field that is not one of the three
   (`broker_refused`); `source` (`broker_refused`, above); `recipe`
   (`broker_bad_request`); `sandbox` not an object (`broker_bad_request`),
   then a key in it that is not one of the defaults (`broker_refused`), then
   a key whose value a create's field of that name would refuse as
   malformed (a wrong type, a `vcpus` of 0, a `profiles` that is not one to
   eight names with none twice), or `profile` with `profiles`, or `grants`
   with `grant_set` (`broker_bad_request`). An `allow` is judged here at the
   profile keys' place, after them: from a client that may not name its own,
   `broker_refused`; then its shape and each entry, `broker_bad_request` (*A
   client's own hosts*). Profile names are not judged here.
2. The sandbox, under the lock and the sandbox's turn, its row read again:
   not one of the caller's kept sandboxes with a guest (`broker_not_owner`);
   held (`broker_held`); protected (`broker_protected`); record an ended
   session as above; `starting` or `running` (`broker_refused`); revoked (`broker_refused`); made from the
   environment `{name}` (`broker_bad_request`); with a time limit still to
   come on a grant the defaults name (`broker_refused`).
3. The defaults: a profile the client does not have, alone or in a list
   (`broker_unknown_profile`); a profile that stands alone in a list with
   another, or one that allows every host beside `allow`, then a union,
   names included, of more than 100
   names (`broker_bad_request`); `persistent: true` without
   `persistent_allowed` (`broker_refused`); `mem_mib` over `mem_mib_max`
   (`broker_quota`, `cap: "mem"`); `snapshot_expiry_ms` without `persistent:
   true` (`broker_refused`); a grant or a set the client does not have
   (`broker_widen`); then the profiles and names against the sandbox's last,
   then the grants and their scopes against the menu's grants the sandbox
   held and their scopes (`broker_widen`).
4. The quota: a new name when the client holds `environments_max`
   (`broker_quota`, `cap: "environments"`).

Then the runner's two steps below, which can fail too: a disk awaiting
deletion that will not go (step 2), and the seal (step 3).

**Its steps.** Nothing is copied.

1. The broker makes check 1, then takes the client's environments lock whole
   (*The environments lock*), then the sandbox's turn (*Calls that change
   one sandbox take turns*), reads the row again, and makes checks 2 to 4:
   the lock is held whole, so the count cannot change before the commit,
   and a refusal comes before anything is sealed.
2. If a disk of the client's awaits deletion, whatever environment it was, it
   asks the runner to delete each (docs/runner.md: a delete waits for the
   guest's turn), with its console kept as the row awaiting deletion says
   (*Consoles*, below); one on a runner the config no longer has is passed
   over and stays awaiting deletion (*Sweep*). A runner that cannot, other
   than because the disk is already gone (`not_found`), makes the `PUT`
   `broker_upstream`, with the sandbox and the environment as they were; a
   disk this step did delete stays deleted. So a `PUT` starts with none on a
   runner the config has, and those do not pile up, with the sweep on or
   off; one on a runner that has left the config waits for the sweep or the
   operator.
3. It settles the sandbox's lost boot first (`boot_asked_ms`, *Sweep*), with
   the row's lock still held: the same settle a resume and a delete make —
   the boot's end recorded with the mark cleared, whether or not the runner
   has an end for the guest, and a guest that still runs stopped and
   recorded as a stray's. A settle that cannot finish yet (the guest
   stopping or starting still) is refused exactly as the seal's `conflict`
   below: `broker_refused`, "the runner has NAME's guest running or about to
   run; stop it and send the PUT again"; a runner that fails the settle's
   call is `broker_upstream`, as one that fails the seal is. Without it the
   commit would take the sandbox out of the sweep's reach with its session
   unrecorded.

   Then it seals the sandbox's guest (`POST /v1/vms/{id}/seal`, with no body).
   The runner takes the guest's turn, so the seal waits behind a start, copy
   or delete already queued, and seals only a stopped guest whose process is
   gone. Its answer is the guest object, with `"sealed": true`, the disk's
   size (`disk_size_bytes`), what it holds (`disk_used_bytes`) and the
   `image` of its last boot. A sandbox whose own runner the config no
   longer has cannot be sealed: the `PUT` is `broker_upstream`, as a call on
   any such sandbox is, with nothing sealed (step 2 has by then run). The
   seal's answers have a mapping of their
   own, three ways, and the rows of *Refusals* for a runner's other answers
   do not apply to it:
   1. success (a `200` whose guest says `"sealed": true`, and no other
      answer): on to step 4;
   2. `conflict` (the guest runs, or its process survived its kill):
      `broker_refused`, and nothing is sealed;
   3. anything else, `not_found` and no answer included: `broker_upstream`,
      and the guest **may be sealed** (*A failure*, below). The row is not
      marked `gone`: a runner from before the seal answers `not_found` for a
      path it does not have, whatever guest it holds, and the sweep, or the
      sandbox's next call, finds a guest that is really gone.

   Neither failure changes the sandbox's row or the environment.
4. In one transaction, the commit: the environment's row, with a new
   `build`, the sandbox's guest as its disk, its size and `base` from the
   seal's answer, and what it keeps (below); the sandbox's row marked
   deleted, its `logs_until` set as a delete sets it, and kept as any
   deleted sandbox's row is (its console and its network counts until its
   `logs_until`, *The console*); and a replaced environment's disk recorded
   as awaiting deletion.
5. After it, the runner deletes a replaced disk, its console kept as the
   replaced environment's row says (*Consoles*, below). A delete that fails,
   that cannot be sent (the disk's runner is no longer in the config), or
   that outlasts the broker's call (it waits for the turn of a copy from that
   disk the broker gave up on) leaves the disk awaiting deletion, for the
   sweep or the client's next `PUT` (one on a runner that has left the
   config waits for the sweep or the operator); the answer is the same.

The `PUT` holds the environments lock whole from step 1 until step 5's
delete has been answered or given up on (the broker's limit on one runner
call) and what follows from it is written, and the sandbox's turn from step
1 until the commit. So a second `PUT` or a `DELETE` of the client's waits
for the whole of the first.

The answer is the environment object, 201 when the `PUT` made it and 200
when it replaced one.

**What it keeps.** The environment records, from the sandbox as it stood at
the commit: its last profiles' names (not the hosts they held then; one
name, or a list, *Profiles that compose*), its own hosts (`allow`, *A
client's own hosts*: the hosts themselves, since they are their own
record), the names of the host's menu it was granted with no time limit,
with their scopes (narrowed ones included; never a name of its client's own capabilities,
*A client's own capabilities*), its taint, `from` (its
`environment`), `made_from`, and its `logs_until`; and from the seal's
answer, `base`, `disk_mib` and `disk_used_bytes`. The profiles, the names,
the menu's grants, the scopes and the taint are what a create from it is
judged against, under the client's `widen`: the menu's grants and their
scopes are that limit and nothing else. They are not defaults, not a list
of the environment's, never granted because of it, and not shown: the
environment object's `sandbox` is its defaults alone (proposal 0016,
`R-106`). The kept profiles and names are not shown (as before for the
profiles); the defaults are.

**Consoles.** The sandbox's console stays readable until its `logs_until`,
as any deleted sandbox's (*The console*): its guest is the environment's
disk, so the runner still has it. Every delete of an environment's disk (a
replaced one at step 5, a client's or the operator's `DELETE`, the sweep's,
and each retry of a disk awaiting deletion) is sent with `keep_until_ms`
set to the `logs_until` of the sandbox that disk was made from, when that is
still to come, as a delete of a sandbox is (docs/runner.md, *What a delete
keeps*). The environment's row keeps that time, and so does a disk's row
awaiting deletion.

**A failure.** No failed `PUT` changes the environment, and a disk awaiting
deletion that step 2 deleted stays deleted. What it leaves of the sandbox
the answer says:

- A refusal by a check (1 to 4), and the seal's `broker_refused`: the
  attempt seals nothing and leaves the sandbox as it was (a held or
  protected sandbox did not resume before it either, and one an earlier
  uncertain seal left sealed stays sealed).
- `broker_upstream` leaves the sandbox's row as it was, and the sandbox may
  be sealed: the seal may have been made and its answer lost. (A
  `not_found`, and step 2's failure, seal nothing, but a client cannot tell
  them apart and need not.) A commit that fails after the seal succeeded
  is `broker_internal`, as any failure of the broker's database is, and
  leaves the sandbox sealed; so does a broker that stops between the seal
  and the commit.

A kept sandbox whose guest is sealed and whose `PUT` did not commit
(`K-97`) is still the client's: a resume of it is `broker_refused`, since
the runner refuses a sealed guest's start (*Resume*), and the message says
to send the `PUT` again or delete the sandbox; a copy of it (`source.from`)
works, and so does its delete. The `PUT` sent again finishes it, since
sealing a sealed guest succeeds. A failure after the commit leaves at most a
disk awaiting deletion.

**Sent again.** The `PUT` is not idempotent, and it runs to its end when its
client hangs up (*Other request rules*). A client that lost the answer sends
it again: the second call waits for the lock behind the first, so it is
answered once the first is done. If the first landed, the sandbox is deleted
and the second is `broker_not_owner`; the environment's `made_from` then
names the sandbox. If it did not, the second does the work, and sealing a
sealed guest succeeds. A read alone settles nothing while the first call may
still run.

### Deleting one: `DELETE /v1/environments/{name}`

A `{name}` off its rule is `broker_bad_request`, before any lock. The call
then takes the client's environments lock whole, so it waits until the runner
has answered the creates from it in flight, or the broker has given up on
them, and until a `PUT` or `DELETE` before it has ended. Whether the
environment is there is read under the lock: one the caller does not have, or
one a call before it removed, is `broker_not_found`, after the wait. One whose
disk is on a runner the config no longer has is `broker_upstream`, with the
environment as it was, as a sandbox's delete on such a runner is (its guest
cannot be reached from this broker). It then removes the row and records its
disk as awaiting deletion (with the environment's `logs_until`), in one
transaction, asks the runner to delete the disk with its console kept
(*Consoles*, above), and answers 204. A delete that the runner refuses, or
that outlasts the broker's call, leaves the disk awaiting deletion, as a
`PUT`'s step 5 does; the answer is the same. It holds the lock until the
runner's delete has been answered or given up on and what follows from it is
written. Reads see the environment until the delete commits, and
`broker_not_found` after. Sandboxes made from it, and environments built on
it, hold their own disks and are not touched; those built on it are stale from
then.

### The environments lock

Each client has one environments lock, which a call takes before any
sandbox's turn. A create from an environment takes it shared, before its
policy check and its row, and holds it for each attempt until the runner has
answered its create (the runner's one answer, after the copy and the boot) or
the broker has given up on that attempt, never while waiting for room, so a
replacement lands wholly before it or wholly after it, and the disk it copies
is the one whose record judged it. A `PUT` and a
`DELETE` (the client's, the operator's, the sweep's), and the sweep's
removal of an environment whose disk is gone, take it whole, and one
waiting holds back the creates that come after it. A `PUT` or a `DELETE`
holds it until its last runner call (a `PUT`'s step 5, a `DELETE`'s delete)
has been answered or given up on and what follows from it is written, so a
second waits for the whole of the first. Each holder is bounded (each of its
runner calls by the broker's limit on one), so a wait is bounded by those in
front of it, as a wait for a sandbox's turn is; neither has a limit or a
word of its own. The sweep waits at most 30 s for it, as for a
sandbox's lock, and leaves the environment to its next pass. Reads take no
lock.

### A create from an environment

`source: {"environment": "<name>"}` in a create body (*Create*). A create
whose `source` is an object with the key `environment` is a create from an
environment.

**The checks, in order.** The first that fails is the answer:

1. The body, as any create's: not a JSON object is `broker_bad_request`.
2. Its `source`, read before the rest of the body: an object of the one key
   `environment` whose value is an environment's name, else
   `broker_refused` (*Create*).
3. Under the client's environments lock, shared: the environment. One the
   caller does not have (none of that name, or another client's) is
   `broker_not_found`. This differs on purpose from `source.from`'s
   `broker_not_owner`: another client's environment looks the same as none.
4. Its runner: the disk is on the runner its `PUT` recorded, and the create
   is made on the client's runner. When the two differ (the operator changed
   the client's `runner` since), the create is `broker_refused`, whether or
   not the environment's runner is still in the config: a disk is not
   copied from one runner to another. The message says the environment's
   disk is on another host than the one this client's sandboxes now run on,
   and names neither (runner names never reach a client).
5. The defaults are taken (by group, below), and the body with them is
   judged as any create's body is (*Create*, *Limits*): an unknown field
   first (`broker_refused`), then field by field.
6. A `disk_mib` the create states that is below the environment's:
   `broker_bad_request`.
7. Against the environment's record, as a `source.from` against its source:
   the profiles, then each kept wanted name alone (*Needed and wanted
   names*), then the grants and their scopes against the menu's grants
   it keeps as its limit (`broker_widen`).
8. The caps a create is held to, as for any create (`broker_quota`).

Then its row is written, and the runner's create; a `not_found` for the copy
means the environment's disk is gone, and is answered as *A disk gone*
says (below).

- **Defaults, by group.** `{profile, profiles, allow}` (the network: since
  HS-158 `allow` is one of it), `{grants, grant_set, wants}` (since HS-216
  `wants` is one of them) and
  `{persistent, snapshot_expiry_ms}` are each taken whole or not at all: a
  create that states any key of a group takes nothing of that group from the
  defaults. So a create that states `profile` over defaults that name
  `profiles` has the one profile it states, and is not refused for having
  both: the body as judged has only the create's key. `vcpus`, `mem_mib` and `timeout_ms` are each taken or not by
  itself. A create's old size names count as the new ones (`mem_mb` states
  `mem_mib`). `env` has no default. So a create that states `"persistent":
  false` takes neither `persistent` nor `snapshot_expiry_ms`, and one that
  states `"grants": []` has no grant whatever the defaults name, and one
  that states `"wants": []` takes none of the defaults' lists and has none. A create
  that states any of `profile`, `profiles` and `allow` states its whole
  network and takes none of the environment's: `"profile": "deny-all"`
  reaches nothing, whatever names the defaults hold, and `"allow": [...]`
  alone is `deny-all` and those names, without the default profiles. A
  create that states none of the three takes the defaults' network whole,
  names included, and is then judged as if it had stated them: from a client
  that may no longer name its own, defaults with `allow` make every such
  create `broker_refused` (*A client's own hosts*, *Who may*); a create that
  states its network goes through.
- **Needed and wanted names** (proposal 0016, `R-106`; HS-216). A create
  that states neither `grants` nor `grant_set` nor `wants` reads the
  environment's names as a list of `grants` written out: the `grants`
  default, and each name of `wants` that someone supplies, the create's own
  part (*A client's own capabilities*) or the menu. A create that states
  `wants` states its list the same way, alone or with `grants`, and takes
  nothing of the defaults: no `grants`, no `grant_set`, no `wants`. Each
  wanted name is granted where the create's own part has it or the menu has
  it; one neither has is left out at once, with the reason `neither this
  sandbox's own capabilities nor the host's menu has it`. A kept wanted
  name the menu has is then judged alone, against the same limit and at the
  same place the create's list of grants is judged (step 7 above; for a
  `source.from` copy, under the source's turn): the same functions, one
  name at a time. Where that refuses a name `broker_widen`, it is left out
  too, with the refusal's message for its reason (`not allowed on this
  sandbox: …`); any other refusal of the judging is the create's, as ever.
  What the judging leaves is judged whole, as today: a needed name not
  allowed still refuses the create with `broker_widen`, a wanted one beside
  it or not. Defaults with `wants` give no default grant set, even when
  every wanted name is left out (`R-107`). A name left out takes its
  `narrow`, `limits` and `until`/`for_ms` entries with it (a malformed one
  still refuses the create, as for any name): nothing of it is
  stored, nothing is sent to the runner, and it is not counted as a
  widening. The create is 201, and its answer carries `left_out` whenever a
  `wants` was read, the create's own or the environment's stored one: an
  array of `{"name", "reason"}`, in name order, `[]` when nothing was left
  out, and no key at all when no `wants` was read. The key is the create's
  answer's alone: it is not stored, and no other sandbox object has it.
  A create that states `grants` or `grant_set` takes none of the defaults'
  `wants`.
  `describe` is not a create's field: the sandbox keeps the lines of the
  names it is made with, granted or held, as its object's `describe`
  (`R-108`).
- **The disk.** The workspace is a copy of the environment's disk (the
  runner's `copy_of`), at the environment's `disk_mib`, or at the create's
  `disk_mib` when that is larger: the runner admits the copy at that size,
  grows it before its first boot, and the agent grows the filesystem at that
  boot (docs/engine.md, *The boot*). A `disk_mib` below the environment's is
  `broker_bad_request`, as a resume's shrink is, and one over the client's
  `disk_mib_max` is `broker_quota` (`cap: "disk"`), as for any create. A
  create that states none takes the environment's, which is not judged
  against `disk_mib_max`, as a `source.from` copy's size is not (*Limits*).
- **Judged.** The create is then judged as if it had stated every field but
  the disk's size, which is judged only when the create states one (above):
  clamped or refused as for any create, and against the environment by the
  rules a `source.from` is judged by under the client's `widen`, as if the
  sandbox the environment keeps were its source (*Created from another
  sandbox*, *Narrowing a grant's scope*): its profiles against that
  sandbox's last (a list by its union), its grants and scopes against that
  sandbox's, and taint travelling
  with the copy. Under `own-profiles` those rules allow a configured
  `grant_set` and scopes within the configured ones; where they refuse, the
  word is `broker_widen`. It is judged with the client's config as it stands
  at the create: the environment keeps profile names, so an operator who
  widens a profile widens it for every copy judged against it, and a kept
  profile since removed from the config counts as `deny-all`, as at a resume
  (*Resume*), and so does a kept list that would now fail the list's rules,
  the whole list (*Profiles that compose*, *A stored list, under the config
  as it is now*).
- **Its turn.** For each attempt, never while waiting for room, the create
  takes its client's environments lock shared (*The environments lock*),
  reads the environment, judges the create, writes its row and the
  environment's last create, and holds the lock until the runner has answered
  (*What the broker asks of the runner on create*) and, when the answer is
  `not_found`, the environment is removed (*A disk gone*).
- **Its origin.** The sandbox records the environment's name and the build
  it copied, and its object carries them as `environment` for its life
  (*The sandbox object*). The audit's `create` row carries them too.

### Stale

`stale` is computed when it is read, in this order:

1. `true` when the environment it was built on (`from`) is gone, has another
   `build` than `from` records, or is itself `true`, whatever the image; so
   staleness carries down a chain.
2. Else `null` when its `base` is `null`, or the broker has no reading of its
   runner's image (the sweep is off, it has not read the runner's health
   since the broker started, or the runner is older and reports none), or the
   one beneath it is `null`.
3. Else `true` when its `base` differs from the runner's current `image`,
   and `false` when not.

The broker's reading of the runner's image is the `image` of the runner's
health at the sweep's last read of it (*Sweep*), kept in memory. A stale
environment still serves creates; the broker reports it and does nothing
more. Builds come from a counter that never goes back, so a chain of `from`
cannot loop back on itself with every build current, and reading it ends.

### Caps and accounting

- `environments_max` for each client (`[clients.<name>]`); absent, 0: the
  client may hold none. Above 0 for a client without `persistent_allowed` is
  refused at load (`--check-config` first), since making one needs a kept
  sandbox.
- An environment counts in `workspaces_max` and in nothing else: not in
  `max_persistent`, not in `protected_max`. A derived `workspaces_max` adds
  `environments_max` (*Budgets and caps*). On the runner its disk counts in
  `disks_max_bytes`, as every guest's does. A disk awaiting deletion counts
  against no cap of the client's.
- `/v1/status` counts environments in `usage.environments`,
  `usage.workspaces` and `usage.disk_bytes`, and gives `caps.environments_max`
  (*`/v1/status`*).
- Lowering `environments_max` below what a client holds, or turning
  `persistent_allowed` off (with `environments_max` then 0), frees nothing,
  as for protected sandboxes: what exists stays, serves creates and can be
  deleted, and `usage.environments` shows the real count beside the cap. A
  new name is then `broker_quota`; a replacement adds none and is made.
- A sandbox being made into an environment holds one of the client's
  `max_persistent` places until the `PUT` takes it.

### The sweep and the operator

An environment is not a sandbox: it does not expire, is sent no `reminder`,
and is never idle. Under disk pressure, where the operator has turned
reclaiming on, environments go after every unprotected kept workspace and
before protected ones (*Sweep*), and the client gets a notice of the type
`environment_deleted` (*Notices*). The sweep's orphan rule takes neither an
environment's disk nor one awaiting deletion, and the sweep deletes disks
awaiting deletion at each pass.

**A disk gone.** An environment whose disk its runner no longer has is
removed, as a sandbox whose guest its runner no longer has is marked `gone`;
an environment has no `gone` state. Absence is decided under the lock, by
the runner's answer for that one disk, never from the list a sweep's pass
began with: a `PUT` that commits after the list was read makes an
environment of a guest the list may not hold. So a disk that a runner which
answered the list does not list is only a candidate. The sweep takes the
client's environments lock whole (30 s at most, else the next pass), reads
the environment again (nothing unless its `build` is the one it chose it
by), and asks the runner for that guest by id (`GET /v1/vms/{id}`): only a
`not_found` removes the environment, and any other answer, or none, leaves
it. A create from it finds it so when the runner answers its copy `not_found`:
the create removes it under its own shared hold, and is `broker_not_found`.
Either removes the row by its `build`, and notes in the same transaction that
the disk was lost and not given up: should the runner list it again, the sweep
keeps it (*A guest the broker left*). The
environment's place in `environments_max` and `workspaces_max` goes with the row,
and whichever removes it sends the client `environment_deleted` with the
reason `sweep`, the reason of the `stopped` notice for a sandbox found gone.
Nothing awaits deletion: there is no disk. Neither writes an
`environment_delete` row (the create's own row is a refused create's).

The operator names an environment `<client>/<name>`, since a name is unique
only within a client. The control socket lists environments, and deletes one
as its client's `DELETE` does (*Control socket*); `hostsided ps` lists them
under their client (*The audit*, *The admin commands*).

## Persistence and reminders

Each recorded session end emits one structured broker `stopped` log line with
the runner's original `reason` and `cause`, where `cause` is the closed
vocabulary used by `hostside_guest_ends_total` (the same value as
`App::end_reason`). This covers broker-initiated and runner-initiated ends.

Persistence is the requester's choice per sandbox, within its socket's
allowance:

| client | persistent allowed | max persistent sandboxes |
|---|---|---|
| assistant | **yes** (the owner, 2026-11-08) | config |
| bot (`chatbot-a`, `chatbot-b`) | **yes** (the owner, 2026-11-08) | 3 each |

The bot's use case is "check out this repo, explain how X works, add a test
and run it", with the owner working on someone's code across many turns and
several sessions. So sandboxes persist and client sessions don't. A
persistent sandbox's **workspace is kept** on its runner's disk when it
stops (on the drive before the stop answers, so a power cut after it loses
nothing; a running sandbox can lose its last writes to one, even those its
programs synced), and kept until it is reclaimed: by default (**no time expiry**) only
disk pressure reclaims it (*Sweep*); `[sweep]`'s `persistent_unused_secs`
or the client's own `persistent_unused_secs` (0, the default, disables it
outright) opt back into deleting after so many days unused; and a create's
explicit `snapshot_expiry_ms` deletes the kept workspace then, whatever the
defaults. A sandbox its client protected (*Protected sandboxes*) has neither.

**On upgrade** (2026-11-29): a database of the seven-day-default binary
keeps its workspaces — the broker's first open clears the implicit
`snapshot_expiry_ms` of 604800000 and any stored `snapshot_expires` from
its persistent rows, once, marked in `meta`
(`legacy_snapshot_expiry_zeroed`). The fingerprint is exact: an explicit
ask shorter than 7 days kept its value and stays; an explicit ask of
exactly 7 days (or more, clamped) is indistinguishable from the default
and loses its ask to the new default. Creates of the new binary write the
new contract — `0` under the default config — from the first.

For every persistent sandbox, the broker sends a `reminder` **at least
daily** while it exists (the owner asked for reminders, at least daily, that a
sandbox is still on). Every workspace, running or kept, counts against the
client's `workspaces_max`, and so does every environment's disk
(*Environments*); an environment is sent no reminder.

## Budgets and caps

Caps belong to a **budget**, `[budgets.<name>]` (`[cap_groups.<name>]` before
2026-12-06), and one or more clients share one through `budget = "<name>"`
(`cap_group` before 2026-12-06). The key is optional: a client without one
has a budget that sets nothing, so it shares no cap with any other client
(its running count and CPU ledger are its own alone, and `/v1/status`'s
`cap_group`, with `budget` beside it, is `null`). Clients `chatbot-a` and `chatbot-b`
are separate clients, so
each has its own listener, notices and attribution, and `chatbot-b`'s sandboxes
stay separately sweepable. They share the `bot` budget.

| budget | running | vCPUs per sandbox | active CPU per month | per day |
|---|---|---|---|---|
| `assistant` | config (not capped by default) | ≤ 2 | not capped | not capped |
| `bot` | 2 | ≤ 2 | **150 min** | **30 min** |

A budget's `max_vcpus` is 1 to 16, and 2 when absent (the runner's
`vcpus_max` when absent, for a trusted client: *Trusted clients*). What a host allows is
the runner's `limits.vcpus_max` (2 as installed, 16 at most): a create above
it is the runner's refusal (below), and `hostside-check` reports a budget
set above it.

Per client: `mem_mib_max` and `mem_mib_default` (1024, 512; `mem_mb_*` before
2026-12-06), `disk_mib_max`
and `disk_mib_default` (4096, 2048; `disk_mb_*` before), `timeout_max_ms`
(1800000 when absent, 30 min: a session's whole lifetime), `extend_max_ms`
(600000 when absent, 10 min), `workspaces_max` (its sandboxes holding
a disk, running or kept, and its environments; default `max_persistent` plus
`protected_max` and `environments_max` (for a client with
`persistent_allowed`) plus the budget's running cap, or 8 when the budget has
none), `max_persistent` (how many persistent sandboxes the client holds at once: every one that is starting, running or stopped counts, so a stopped kept sandbox keeps its place until it is deleted; a protected one does not, and a `gone` one does not; `Db::persistent_count`, `crates/broker/src/db.rs`), `protected_max` (4 when absent; how many of its kept
sandboxes the client may protect, *Protected sandboxes*; 0 or more),
`environments_max` (0 when absent; how many environments the client may hold,
*Environments*; 0 or more, and above 0 only with `persistent_allowed`,
else `--check-config` and the start refuse the config),
`long_calls_max`. For a trusted client, one of the limits in *Trusted
clients*' table left out means the host's limit or none; the other keys keep
these defaults.
All sizes are MiB, named `_mib` as the runner's are; `/v1` takes `mem_mib`
and `disk_mib` (`mem_mb` and `disk_mb` kept for now).

**Profile configuration.** The top-level `[profiles]` table is optional; if
absent, it is empty. A profile is defined once at the top of the broker's
config as `[profiles.<name>]`. TOML's equivalent root spellings, such as
`[profiles]` with `y = {...}`, `profiles.y = {...}`, and
`profiles = { y = {...} }`, define the same table. TOML refuses a repeated
top-level profile definition as a duplicate key before profile validation.

Every top-level profile, whether or not any client lists it, is validated
once here. Its name must match `^[A-Za-z0-9_-]{1,128}$` and must not be
`deny-all`. Its body is either `mode = "deny-all"` or
`mode = "allow-all"`, with no `allow` or `open_secs`, or a non-empty `allow`
array of entries, with optional `open_secs`. Each entry is lowercased and must
then be a host name in labels of 1 to 63 ASCII letters, digits and hyphens
with no hyphen at either end of a label, with at least one dot, no trailing
dot and a last label that does not begin with a digit; or `*.` and such a
name; the whole entry, `*.` included, at most 253 bytes. That is the rule the runner holds every entry of a proxy's list
to (docs/runner.md, *The proxy*), and the one a client's own hosts are judged
by (*A client's own hosts*). Before HS-157 the broker took any entry of ASCII
letters, digits, `.`, `-` and `*`, and an entry the runner refuses (such as
`localhost` or `192.0.2.7`) loaded and made every create on its profile
`broker_internal`; it is now refused at load, naming the profile, the entry
and the rule's word (*A client's own hosts*), and `hostsided --check-config`
says so first. `mode` and `allow`
cannot be combined, and no other body keys are accepted. A profile named
`deny-all` is forbidden; `mode = "deny-all"` under another valid name remains
allowed. `open_secs`, when set on an allow-list profile, must be 60 through
86400 seconds and more than `[sweep].network_warn_secs`; a mode profile
cannot have `open_secs`. `open_secs` says how long a sandbox on that profile
may stay off `deny-all` before the sweep's cut, in place of
`[sweep].network_open_secs`; a profile without it, `allow-all`, and
`deny-all` use the sweep's value. A sandbox on a list uses the smallest of
its profiles' limits (*Profiles that compose*, *The limit*).

Errors from `Config::validate`-style checks on a top-level profile—the name
rule, `deny-all`, and `open_secs` not above `[sweep].network_warn_secs`—name
the profile and no client. A bad body (an unknown key, wrong type, `mode`
with `allow`, a bad `open_secs` range, or a bad domain) is refused as today,
with the loader's existing message for it: a TOML error pointing at the
offending line.

A client names the profiles it may use with `profiles = ["<name>", ...]`;
this is an array of names, not a table. No `profiles` key, or an empty list,
gives the client built-in `deny-all` alone. For each entry of a non-empty list
in order, `deny-all` gives one `deny-all` error naming the client and `deny-all`, and
nothing more for that entry; otherwise, a name already seen in this list gives one duplicate error
naming the client and that name and nothing more for that entry; otherwise, a
name absent from the top-level table gives one unknown-name error naming the
client and name. A name repeated more than twice gives one duplicate error, said once. Thus `["nope", "nope"]` gives one unknown-name and one
duplicate error, while `["deny-all", "deny-all"]` gives two `deny-all`
errors. A client that lists a top-level profile whose own definition is
invalid gets no extra error for it; that definition is reported once at the
top level. The array order does not affect status:
`/v1/status` lists `deny-all` first, then the client's listed names sorted.

The former per-client profile forms are refused at load: a
`[clients.x.profiles.y]` table, `profiles.y = {...}` under a client, and
`profiles = { y = {...} }`. Before typed config parsing, the loader checks the
parsed TOML table, as it does for `old_names_in`; it reports this refusal once
per offending client even when several profile entries are present, and
other client keys do not mask it. Any table value at
`clients.<name>.profiles`, including `{}` and `[clients.<name>.profiles]`,
gets the refusal. A value that is neither a table nor an array (for example,
a string) gets the normal TOML type error. The exact error is `client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name). There is no alias or fallback for the old forms.

No unused top-level profile is an error; it produces no `--check-config`
warning and no startup log. The `/v1` API, CLI, `allow_all_profiles`,
environments, recipes, and audit rows are unchanged. `tighten-only` and
`own-profiles` keep their existing meanings over the client's listed names
and `deny-all`.

**Client configuration.** `[clients.<name>]` may set `idle_secs` (non-negative;
0 disables that client's idle stop) and `timeout_default_ms` (1 through
`timeout_max_ms`). `daemon_entrypoint` must be an absolute, printable
non-whitespace ASCII path of at most 256 bytes with no `..` and no double
quote. `bundle` must
match `^[a-z0-9][a-z0-9-]{0,39}$`. `grants` is a table of names matching
`^[a-z0-9][a-z0-9._-]{0,63}$`, `own.…` among them (proposal 0016, `R-102`:
no prefix says whose a capability is; *A client's own capabilities*); each grant's `limits` must be a TOML table of
the keys the gateway takes (`per_day`, `per_minute`, `concurrent`,
`body_max_bytes`, `response_max_bytes`; docs/cap.md, *Grants*), each a whole
number, and no other key: `--check-config` refuses any other, one line per
key at fault, and the start stops on the same lines (`client <name>: grant
"<cap>" limits: unknown key "per_week": the gateway takes per_day,
per_minute, concurrent, body_max_bytes, response_max_bytes alone`; `client
<name>: grant "<cap>" limits: per_day = "5": a limit is a whole number`). A
float is not a whole number, `nan` and `inf` included, nor is a datetime
(`per_day = nan: a limit is a whole number`): the limits are read as TOML
wrote them, since JSON has no number for those, and the gateway would read
the `null` they become as a limit left out, with the capability's ceiling in
its place. A `limits` that is not a table is refused
as such (`client <name>: grant "<cap>" limits must be a table/object`),
before any key is looked for: the gateway's reading of a grant takes an
array's items as the keys in order (`limits = [nan, 1, 1, 1, 1]` was
`per_day` left out, the ceiling's in its place), and hostside-gateway.toml's
host-caller grants are refused for the same, by the gateway's own check. What
the gateway makes of a registration from the runner is not changed by this
work (a limit given as `null` is read as left out, as before).
Whether a value is under 1, or over the capability's ceiling, the broker
does not judge, as it does not read the menu: the gateway refuses the grant
when it is registered (`bad_limits`, `over_ceiling`), which `hostside-check`
reports before anything starts. `egress` defaults to true. A grant's `scope`
is a TOML table, or a string naming one of the client's `scopes`
(`[clients.<name>.scopes.<scope>]`,
since 2026-12-06): a scope that several grants take is written once there,
as a table of the shape an inline scope takes (the broker reads no key of
it), and each grant names it. A scope's name is under the grant's rule, and
is resolved when the config is loaded, so everything past the config (the
stored grants, the runner, the gateway, `/v1`) sees the table as though it
were written on the grant. `grant_sets` names must be ordinary
client ids and may contain only configured grants.
`default_grant_set` must
name one of those sets. `secret_env_allow` and `uploads_secret_check` are
described under *Secret-shape check*. The `audit_connections` boolean
is described under *The audit* (HS-111); it defaults to false. The
`share_base_image` boolean is described under *A shared base image*; it
defaults to false. `guest_cache_keep_mib` is described under *A kept file
cache*; it is off when absent. `killed_first` is described under *First to
go when memory runs out*; it defaults to false. Invalid values, unknown grant references, a
scope name that is not one of the client's and unknown keys are refused by
`--check-config`, which also prints, for each client with grants, one line
naming them (a grant that takes a named scope says so:
`git.fetch (scope repo)`) and that none reaches a sandbox unless a create
names it or the client's `default_grant_set` gives it (the
set and its grants, when there is one). A named scope no grant uses is a
warning on stderr, behind the program's name (`hostsided: WARNING:
<file>: client <name>: scope <scope> is not used by any grant`), not an
error.

- **Kept as is for now** (the owner, 2026-11-09: "leave the cpu budgets in place for now i think. let's see how it pans out"). Revisit with real usage from `/v1/status` and `hostside_cpu_ms_month`.
  A single Rust build can take several CPU minutes.
- The broker knows clients, not a client's users or channels: a limit per
  user or per channel is the client's to keep.
- The runner's own limits apply on top. Room that can clear (slots, current
  memory budget, aggregate disk bytes, or the state filesystem's reserve) is
  `broker_quota`, `cap: "capacity"`; a request that could not fit on an
  otherwise empty host (`vcpus_max`, `mem_mib_max`, `disk_mib_max`, one
  guest over the whole memory budget, or one disk over `disks_max_bytes`) is
  `broker_bad_request` (*Refusals*).
- The ledger holds each session's active CPU on the UTC day it was used,
  in two parts (since 2026-12-30; before, all of it on the day it ended):
  - **While it runs**, each sweep charges a running session's CPU since its
    last charge to its client's row for the day of the pass: the guest's
    `last_cpu_usec / 1000` in the sweep's own `GET /v1/vms` (the runner
    samples it every 5 s, docs/runner.md, *The guest object*), less what
    the session was charged already. No call is made for it. A session that
    runs past midnight is charged on both days. A guest without the figure
    (none read yet, or a runner from before it) is not charged by the sweep.
  - **At its end**, the rest: the runner's `last_end.usage.cpu_usec / 1000`,
    read from the stop's answer (or the sweep's list, for a session that
    ended on its own), less what the sweep charged, on the day of the end.
    With no sweep (`[sweep] interval_secs = 0`), or a runner that gives no
    figure while a guest runs, that is all of it, as before.

  What a session was charged is kept on its row with the session it is of,
  written in the same transaction as the ledger's entry, so each session is
  charged its whole CPU once, whatever happens between: a broker that
  restarts or dies at any point, a sweep beside an end, an end recorded twice,
  a lost boot settled later, a stray's end. A new session is charged from 0
  (a copy or an import is a new sandbox, and starts from 0 too). A figure no
  higher than what was charged charges nothing and takes nothing back. The
  sweep charges only a session its row still runs, judged with the charge, and
  only the session the row ran before the pass read its lists, so a figure
  that arrives late is never charged after the end or to the next session.
  The audit's `session` row and a stop's answer still give the session's
  whole CPU.
- A session whose end came with no usage, or with a `cpu_usec` of null (the
  runner never read its CPU, HS-253), is charged nothing more than the sweep
  charged while it ran, and no estimate stands in for the rest (HS-230):
  what it used after the last charge (all of it, when nothing was charged) is
  free against the caps below. Its audit row says `usage_lost: true`, and
  `hostside_usage_lost_total` counts it, as it counts a running sandbox whose
  guest its runner no longer has — charged nothing more either, its end
  recorded by no ledger entry at all (*Metrics*; how an operator sees it). Both
  mean the same: the session's end gave no CPU figure, so the ledger lacks what
  it used after the sweep's last charge of it. A session whose end names a figure is charged
  up to that figure, even where its network counts were lost with it (a
  `runner_restart` end of a runner that was killed names the last figure it sampled,
  if there was one).
- **Going back to a broker from before 2026-12-30** keeps the ledger as it is,
  and that broker charges a session's whole CPU at its end. A session that was
  running when the broker went back is charged twice for what the newer broker's
  sweeps had charged of it (at most its CPU up to the last pass before the
  switch); every other session once. A newer broker that comes back reads a
  figure kept for another session as none, so a session started under the older
  one is charged from 0.
- **Caps are checked at create, resume and cmd** against the ledger. When a
  cap is reached, those calls are refused with `broker_quota`.
  - The ledger holds ended sessions and running ones up to the sweep's last
    charge, so up to one sweep behind (none of a running session's, with no
    sweep). A running sandbox's own CPU counts once charged: a long session
    may find its next command refused for a cap its own work reached.
  - There are no mid-run quota stops. A running session's overrun is bounded
    by `timeout_max_ms`, which caps a session's whole lifetime, extends
    included (see *Limits*). For a trusted client with no `timeout_max_ms`,
    the runner's `max_lifetime_secs` bounds it (*Trusted clients*). A session
    with no end has no such bound: its CPU is charged as it runs, and its
    client's caps judge its next command as any other's.

### Trusted clients

*Since HS-152 and HS-153 (proposal 0014, `R-75`).* `[clients.<name>]
trusted = true` marks a client its operator trusts with everything it
holds: the host's load limits, the rules below that hold for every client,
and whatever the operator writes still bind it; the rest is the caller's own,
in each request. The key is `true` or `false`, and absent is `false`: a
client without it behaves exactly as before, and nothing below applies to
it. A broker from before this change refuses a config that has the key (an
unknown key), so it goes in with the new broker, and comes out before a
rollback to an older one.

**A limit left out.** For a trusted client, a limit of its own that is left
out is the host's limit where the host has one, and no limit where it has
none. A limit that is written holds as it does for any client.

| left out | for a trusted client | for a client without the key (unchanged) |
|---|---|---|
| `mem_mib_max`, `disk_mib_max` | the runner's `limits.mem_mib_max` and `limits.disk_mib_max` | 1024, 4096 |
| `max_vcpus`, on its budget or with no budget | the runner's `limits.vcpus_max` | 2 |
| `timeout_max_ms` | the runner's `limits.max_lifetime_secs`, from each session's start, or a year where that is longer (below) | 1800000 (30 min) |
| `extend_max_ms` | no limit on one extend; the session's whole length still holds | 600000 (10 min) |
| `max_persistent`, `protected_max`, `environments_max`, `workspaces_max` | no count: the runner's `disks_max_bytes` and `state_reserve_bytes` bound its disks | 0, 4, 0, derived (above) |
| `persistent_allowed` | `true` (written `false`, it keeps nothing: `max_persistent`, `protected_max` and `environments_max` are `null` as for any client that keeps nothing, and `workspaces_max` is shown when written and left out when not) | `false` |
| `profiles` | every profile the config defines except one with `mode = "allow-all"` (such a profile is still the client's when listed by name), and hosts of its own beside them (`allow`, *A client's own hosts*); with `profiles` written, the list written and no hosts of its own | `deny-all` alone, and no hosts of its own |
| `widen` | no rule: its changes are not judged (below) | `tighten-only` |

- **The host's limit is the runner's, and the runner judges it.** The broker
  does not read the runner's config. A trusted client's ask with no limit of
  its own goes to the runner as asked, and nothing of it is clamped: a
  `vcpus`, `mem_mib` or `disk_mib` over the runner's maximum is the runner's
  `too_big`, a deadline past `max_lifetime_secs` after the session's start
  (a create's or a resume's `timeout_ms`, an extend's `ms`) its `too_long`.
  Each is `broker_bad_request` (400), naming the host's maximum (*Refusals*),
  at the call that reaches the runner: the create, the copy, the resume, the
  growth or the extend. Past the most any runner can be set to allow, the
  broker refuses it itself, `broker_bad_request`, before the runner is
  asked: `vcpus` over 16 (the runner's own ceiling on `vcpus_max`),
  `mem_mib` over 1048576 and `disk_mib` over 16777216 (its ceilings on
  `mem_mib_max` and `disk_mib_max`), and a create's, a resume's, a
  command's or an environment default's `timeout_ms`, or an extend's `ms`,
  over 31536000000 (a year: the runner has no ceiling on
  `max_lifetime_secs`, and a deadline must fit the call that carries it).
  The message names the ceiling: `vcpus 20 is over 16, the most any host
  allows`, and likewise `mem_mib`, `disk_mib`, `timeout_ms` and `ms`. A refusal, not a clamp, because the broker has no
  number of the host's to clamp to; a client without the key is clamped to
  its own as before (*Limits: clamped or refused*). As installed the
  runner's limits are 2 vCPUs, 1536 MiB of memory and 16384 MiB of disk a
  guest, and eight days a session (deploy/runner.toml): for a trusted client
  they are the only caps on a size, and an operator sizes them to the
  machine. The broker does not show them: an operator reads them in the
  runner's config, `/etc/hostside/runner.toml`'s `[limits]`
  (`vcpus_max`, `mem_mib_max`, `disk_mib_max`, `max_lifetime_secs`; a key
  left out there has the default docs/runner.md, *Config*, gives), and a
  client from the refusal that names one.
- **What a create gets when it asks for nothing is unchanged:**
  `mem_mib_default` (512), `disk_mib_default` (2048), `timeout_default_ms`
  (or 300000, 5 min, when absent), and 1 vCPU. A trusted client's written
  `_default` with its `_max` left out must be from 1 to the ceiling above
  (1048576 for memory, 16777216 for disk, 31536000000 for the timeout), or
  the config is refused at load; there is nothing else in the broker's file
  to hold it under, and hostside-check holds it to the runner's maximum.
- **A command's `timeout_ms`** is not clamped for a trusted client with no
  `timeout_max_ms`: the session's end bounds every command.
- **A session with no end.** `timeout_max_ms = "none"`, on a trusted client
  alone, lets its sessions have no end. On any other client the config is
  refused at load (`client <name>: timeout_max_ms = "none" (sessions with no
  end) is for a trusted client alone: write trusted = true, or a number of
  ms`). Nobody has it by default: a trusted client that leaves the key out
  keeps the meaning above (the runner's maximum, or a year) and may not ask
  for no end. For a session with an end, the client has the limits of one
  that left the key out.
  - **Asking:** `"timeout_ms": "none"` on a create, a copy (a create with
    `source.from`) and a resume. A client without the key is refused,
    `broker_bad_request`, "timeout_ms \"none\" (a session with no end) needs
    timeout_max_ms = \"none\" for this client in the broker's config, which
    only a trusted client may have; ask a number of ms", and never clamped.
    Left out, a create gets the default length as ever: `timeout_default_ms`
    stays a number, and so does an environment's default `timeout_ms` and a
    command's. The sandbox's stored length is `"none"` then (`timeout_ms` in
    its object), and a resume that names none reuses it, judged again against
    the config in force: a client that no longer has the key is refused,
    "NAME's stored session length is \"none\" (no end), which needs
    timeout_max_ms = \"none\" for this client, and it no longer has it;
    resume it with a timeout_ms", and nothing boots.
  - **The host agrees too:** the broker asks the runner for
    `"deadline_ms": "none"`, which only a runner with `[limits]
    max_lifetime_secs = "none"` takes (docs/runner.md, *No deadline*). Any
    other refuses it (`too_long`), answered `broker_bad_request` in words
    (*Refusals*); a runner from before it refuses the word as a body it cannot
    read, which the broker answers as it answers any `bad_request` of the
    runner's. hostside-check reports a client with `"none"` whose runner has a
    number.
  - **Shown:** the running sandbox's `expires_at` is `"none"`, wherever that
    field is (the create's and resume's answers, a list, a sandbox's own
    object), and `hostsided ps` says `"deadline": "none"` (`--json`) and `no
    end`. It is `"none"` only where the runner said so: `null` keeps its
    meaning.
  - **An extend** of such a session is refused, `broker_bad_request`, "NAME's
    session has no end: there is none to move; a stop ends it", and the runner
    is not asked. A stop, the guest's own end, an operator's stop or revoke,
    the idle stop (`idle_secs`), a budget's caps at the next create, resume
    and command, and every other rule work as before. A broker restarted on a
    config that takes `"none"` away ends no session that runs: it goes on
    with no end, and the next ask is refused. (A runner's reload that takes
    its own `"none"` away does the same: docs/runner.md.)
  - **Going back to a broker from before** this: it does not know `"none"`, and
    finds no stored length on such a sandbox. Give a `timeout_ms` with its
    next resume there: one that leaves it out gets a session that ends at
    once. A length that broker stores is the newer one, and holds after coming
    forward again: a stored number is never read as `"none"`.
  - **Its network:** a named network grant with `"until": "withdrawn"` (*Network
    grants*) gives such a session a network that stays until it is withdrawn;
    `default` keeps its clock (`open_secs`), as on any sandbox.
- **Every other key keeps its meaning and its default** on a trusted client:
  `budget` (its running cap and CPU caps are how clients share a host),
  `long_calls_max`, `idle_secs`, `persistent_unused_secs`, `evictable`,
  `uploads_taint`, `uploads_secret_check` (`true` still refuses an upload),
  `runner`, `bundle`, `daemon_entrypoint`, the grants and their scopes, sets
  and limits (but a ceiling's default `per_day` does not apply to it: *No
  default daily count*, below). Which capabilities a client may use stays written, as
  `grants`: a grant spends someone's key.
- **Refused on a trusted client at load** (`--check-config` and the start):
  `secret_env_allow`, which would do nothing there (`client <name>:
  secret_env_allow does nothing on a trusted client: its secret-shape check
  records and does not refuse; leave it out`).

**The rules that judge a caller.** A trusted client with `widen` left out
has no such rule, and the changes below are not judged. One with `widen`
written (`tighten-only` or `own-profiles`) is judged by it exactly as any
client is, and the lift below does not apply to it: that is how an
operator, or a harness that wants the broker to keep its sandboxes narrow,
keeps the rule (proposal 0014, `K-132`).

For a trusted client with no `widen`, none of these is judged, and none
answers `broker_widen`:
- a change of a running sandbox's profiles (*Profiles that compose*);
- a change of its grants beyond a subset or a configured set, and a scope
  wider than its current one (`PUT …/grants`);
- a resume whose grants or scopes are wider than the stored ones;
- a copy (`source.from`) or a create from an environment wider than its
  source, and an environment's defaults wider than its sandbox
  (*Environments*).

Each such change is recorded: its row in the audit (`profile`, `grants`,
`resume`, `create`, `environment_put`) has `widened: true` when the change is
one the default rule, `tighten-only`, would have refused (*The audit*).

**The rules kept for every client**, trusted or not:
- A sandbox the operator revoked stays tighten-only for good, whoever its
  client is: a change of its profiles or grants, a resume with more, and a
  copy of it with more are refused `broker_widen` as before. The revoke is
  the operator's act.
- A `narrow` stays within the scope the client's config gives a grant, and a
  stored scope is checked against the config as it stands (*Narrowing a
  grant's scope*). These answer `broker_widen` too, and are not lifted.
- A grant or a grant set named in a request is one the client's config has
  (`broker_widen`, as before).
- An operator's hold, a protected sandbox, taint (it travels with every
  copy), `env` on a persistent sandbox, a git URL with credentials, and an
  upload while the network allows every host are refused as before.

**The secret-shape check records and does not refuse.** For a trusted client
a secret shape in a command's string, its `args` or its `env`, or in a
create's `env`, is not refused: the call goes ahead with the value as sent,
nothing stripped. Its audit row names what was found (*The audit*), never a
byte of the value, and the `argv` the row keeps has each span that matches a
shape written `[secret]` (for a private key, the whole block from its
`BEGIN` line to its `END` line, across the arguments that follow when the
block is split over several, or to the last argument without one), so
the audit holds no secret's shape still. This
covers the operator's own `secret_patterns_extra`: an operator who marks a
client trusted takes the patterns' refusals off it. A trusted client's
uploads are taken as any client's are, by its `uploads_secret_check`. The one
shape the check still refuses for a trusted client is a create's `source.git`:
its `url`, on the raw and the percent-decoded forms, and its `revision`, are
`broker_secret` (403) for every client (*Create*).
A create's `env`, a token in it included, is kept in the broker's database
(`db_path`, the broker's user's alone, mode 0600) while the sandbox lives,
because every command it runs gets that `env` under its own; it is cleared
from the sandbox's row when the sandbox is deleted or `gone`, or its create
fails, for every client, and the write-ahead log is truncated after it, as the audit's prune does (*The audit*), so neither `broker.db` nor `broker.db-wal` keeps the value (a reader holding the log at that moment delays the truncate: the broker waits for it 100 ms, not its 5 s, and the sweep tries again each pass, as does the broker's start). Nothing the broker answers or writes shows the value: not the sandbox
object, the control socket's fleet list, `hostsided ps`, the broker's log
lines, its metrics, or the audit, which keeps the names alone.

**No default daily count** (since HS-159, proposal 0014 `R-77`). For a
trusted client's sandboxes a capability's `per_day` is the number the menu's
ceiling writes for it, or the client's grant `limits`, the lower where both
do; where neither writes one there is none: the kind's default (200 a day
for a `backend`, 50 for an `http_route` or an `http_api`, 100 for a `git_push`, 200 for a
`git_fetch`; docs/cap.md, *Each kind's default ceiling*) does not apply to
it. That key alone: every other key of a **menu** capability's ceiling keeps
the kind's default for every client, `per_minute` among them (it bounds one
guest, and the GitHub ownership rule needs it to be a number). A client
without the key has the kind's default as before. A capability a client
supplies — one in a sandbox's own part (HS-203) — is a table of its own:
no `per_day`, and the host's `[own] ceiling` for the keys its definition
leaves out (the built-in maxima when the operator wrote none; docs/cap.md,
*Each kind's default ceiling*, the own row).
- The day's calls are still counted, by client and capability, as for any
  client: `GET /_grants` shows `used_today`, and leaves `per_day` out of
  that capability's `limits`. A call whose count the gateway's store cannot
  take just then is refused `quota`, as for any client (docs/cap.md,
  *Limits*).
- A trusted client's grant may write a `per_day` over the kind's default on
  a capability whose ceiling writes none: there is no ceiling for it to be
  over. For a client without the key it is `over_ceiling`, as before.
  `hostside-check` judges each client's grants by its own key.
- A ceiling the operator wrote holds. An operator who holds a key in the
  menu and wants a daily bound on a trusted client writes `per_day` on the
  capability's ceiling or on the client's grant. Nothing else in hostside
  bounds what a trusted client's sandboxes spend of a key together
  (proposal 0014, `K-129`; docs/cap.md, *Known weaknesses*).
- The gateway learns the client's trust from the runner's registration, as
  it learns the client's name: the broker's principal carries
  `"trusted": true` (*Capabilities*). So it is as of the sandbox's create or
  its last resume from stopped. The binaries are one release, installed
  together (*A client's own capabilities*, *One release*).

**What it shows.**
- `GET /v1/status` has `"trusted": true` for a trusted client, and no
  `trusted` key for one without it. A trusted client's answer also has
  `own_hosts` (*since HS-157*): `true` when it may name hosts of
  its own (`allow`, *A client's own hosts*), `false` when its config writes
  `profiles`; a client without the key has no `own_hosts` key, and
  may name none. And it has `host_cpu_wait_percent`, how busy its runner's host
  is: how much of a recent minute the host's threads waited for a core, in percent
  (`some avg60` of the host's `/proc/pressure/cpu`, averaged by the kernel over the
  cores in use). 0 is no waiting, and a host can use every core and still say 0:
  it is not how much of the CPU is used. It is one number for the whole
  machine, everything outside hostside included, as the sweep last read it (up to one
  sweep, two minutes, old), and `null` when the last pass had none: the sweep is off
  or has not run, the runner did not answer, is from before it or on a Mac, or its
  kernel has no pressure figures. Other clients' work and the operator's own show
  in it, so a client without the key has no such key. It leaves out `profile_rule` unless
  `widen` is written, and leaves out of `caps` each cap the client has none of its own: `vcpus_per_sandbox`
  (unless its budget states `max_vcpus`), `mem_mib_max` and `mem_mb_max`,
  `disk_mib_max` and `disk_mb_max`, `timeout_max_ms`, `extend_max_ms`,
  `max_persistent`, `protected_max`, `environments_max` and
  `workspaces_max`, each unless written. A cap it has is shown as for any
  client. `persistent_allowed` is shown, `true` unless written `false`.
  A `null` keeps its meaning, a cap that does not apply; a key left out
  means the client has no limit of its own there. The budget's `running`,
  `cpu_ms_month` and `cpu_ms_day` are not the client's own: they stay
  `null` when the budget sets none, as before. The runner's numbers are
  not shown, as the broker does not read them: a client learns the host's
  maximum from the refusal that names it, and an operator reads it in
  runner.toml (above).
- `hostsided --check-config` says each trusted client's limits and where each
  comes from (*Config*, below).

**Config, as `--check-config` prints it.** In the `clients:` line a trusted
client is `<name> <long_calls_max> (trusted, runner <runner>)`. After the
grants lines, one line per trusted client names each limit of the table
above with its source, a written one with its number:

```
client foreman: trusted: vcpus the runner's vcpus_max, mem the runner's mem_mib_max, disk the runner's disk_mib_max, session the runner's max_lifetime_secs, extend no limit, kept sandboxes no count, protected no count, environments no count, workspaces no count, profiles every one but allow-all (deps-npm, deps-rust, github), own hosts yes, widen not judged, secret shapes recorded and not refused
client bot: trusted: vcpus 2 (budget shared), mem 2048 MiB (written), disk the runner's disk_mib_max, session 3600000 ms (written), extend no limit, kept sandboxes 3 (written), protected no count, environments no count, workspaces no count, profiles github, deps-npm (written), own hosts no (profiles written), widen tighten-only (written), secret shapes recorded and not refused
```

`own hosts` (*since HS-157*) says whether the client may name hosts of
its own (*A client's own hosts*): `yes`, or `no (profiles written)`.

A trusted client with `persistent_allowed = false` written says `kept
sandboxes none (persistent_allowed false, written)` and no protected or
environments count. The broker reads its own file alone, so the runner's numbers are named
there, not given; `hostside-check` reads both files and compares them.

**hostside-check** (*The config map*) compares a trusted client's written
limits with the runner's as any client's. A limit left out is the runner's,
so there is nothing to compare: the memory, disk, vCPU and session rules
skip it. A written `mem_mib_default`, `disk_mib_default` or
`timeout_default_ms` over the runner's maximum is still reported: every
create that asks for no size or time would be refused.

**The broker's own memory.** A trusted client with no `workspaces_max` has
no count of workspaces, but its uploads still have a bounded number of
places for a body held in memory at once until its guest takes it: its
budget's `max_running`, or 8 (the broker's built-in running cap for a
budget without one, as in `workspaces_max`'s default) when its budget sets
none. A body is held per sandbox with a running guest, so an upload past
that waits its turn and is never refused. A written `workspaces_max` sets the
places as for any client.

**What the operator takes on** (proposal 0014, *Known weaknesses*). A
trusted client can take a shared host from its other clients: with no counts
it can keep sandboxes and environments until the runner's disk reservation is
full, and every other client's create is then refused; with no
`timeout_max_ms` a session runs to the runner's backstop (eight days as
installed) against a monthly CPU budget; with no running cap on its budget
it can hold every slot. With no `widen` written, a sandbox born narrow no
longer stays narrow: the client may open its network again, or widen its
grants, after it closed them, and it may move any sandbox to an allow-all
profile its config lists. With no `profiles` written it may open a sandbox
to any public host by name (*A client's own hosts*), and a name it opens is
open to everything in that sandbox (proposal 0014, `K-127`). The trust rests
on someone reading the audit, whose rows carry the names.

## Sweep

Runs at start and every 2 minutes. Its list is `GET /v1/vms` on each runner;
a runner that does not answer has not lost its guests, so its rows are left
to the next pass. It reads each runner's `GET /v1/health` beside the list,
for the metrics (*Metrics*), and keeps its `image` in memory as the broker's
reading of that runner's current image, which an environment's `stale` is
read against (*Environments*, *Stale*). Each health that answers replaces
the reading, with none when it carries no `image`; one that does not answer
leaves the last reading as it was. A broker that starts has none until its
first pass. A pass that finds a runner's health unanswered, the start's too,
is followed by early reads of that runner's health alone, until the next pass:
2 s after, then 4 s after that one began, and so on, doubling, each given as
long to answer as the wait before it (and no longer than any call to the runner,
180 s). The first that answers replaces the
reading, all but `host_cpu_wait_percent`, which only a pass reads, and ends them.
So a runner that comes up soon after a pass, as at a host's boot, has its `arch`
and `base` in the status within seconds. They log nothing, do nothing else a
pass does, and the next pass, which comes at its time, ends one still waiting. Before an idle stop it reads the sandbox's `GET /v1/vms/{id}/network`
(*Idle*).

| condition | action | notice |
|---|---|---|
| on a runner with this database's own tag (`v-<tag>-<digits>`), named by no live row, no environment and no disk awaiting deletion, and its row says the broker or its client decided to end it: `deleted`, or `failed` (a create the broker gave up on) | delete it (a guest that still runs is stopped and ledgered first, and so is a session its row has still to settle, `boot_asked_ms`: its client deleted it while its runner did not have the guest); log at error level. The pass waits 30 s for the runner's answer to the delete, all orphans at once, and leaves a slower one to the next pass: the rows below, the cuts and the stops of other sandboxes are behind it | none; metric (`hostside_orphans_total`) |
| the same, and its row is `gone`: nothing says anybody decided to end it, held by an operator or not | never deleted. One that runs is stopped, and its end ledgered once. A kept sandbox's whose own runner lists it: the sandbox is `stopped` again, on `deny-all` and with no grants (*A sandbox that comes back*, below). Any other is left (the next row) | `reminder` for one that is back (none while it is held), and the `warning` of a deletion that is near; metric (the sweep action `returned`) |
| the same, and it is the guest of a `gone` sandbox that cannot come back, or the disk of an environment removed because its runner no longer had it, or the table has no record of it | keep it: never deleted (*A guest the broker left*, below). One that runs is stopped | none; metric (`hostside_left_guests`), and an error in the log once per start of the broker |
| on a runner, not in the table, and NOT of this database's tag (another broker's, a fresh database's, a hand-run guest) | log once; never delete | none; metric (`hostside_foreign_sandboxes`) |
| in the table but gone from its runner | mark gone | `stopped` (reason `sweep`) |
| an environment whose disk its runner, which answered, does not list | a candidate only (*Environments*, *A disk gone*): its client's environments lock whole, waiting at most 30 s, else the next pass; read again, nothing unless its `build` is the one chosen; then `GET /v1/vms/{id}` of its disk, and only a `not_found` removes the environment (any other answer, or none, leaves it) | `environment_deleted` (reason `sweep`) |
| running in the table, and the runner's list gives its guest's `last_cpu_usec` | charge its CPU since its last charge to today's row (*Budgets and caps*); never stopped for a cap | none |
| running in the table, but the runner has it stopped (its deadline, a crash, the host's OOM killer, the grace run out, the runner's restart) | ledger its `last_end.usage`, less what the sweep charged; mark stopped; its running commands lost | `stopped`, reason `timeout` (`deadline`), `crash` (`crash`, `killed`), `out_of_memory` (`out_of_memory`) or `host_restart` (`runner_restart`) |
| the broker's own row (stopped, or not live at all), but the runner runs its guest: a resume or create whose answer was never recorded | stop it and record its usage; a stopped row keeps it as its last session | none; metric |
| stopped with a boot the broker asked for and never heard back about (`boot_asked_ms`), whose guest its runner has stopped | record its end as a stray's (its usage ledgered, its `session` audit row), once — an end the runner has none of (a stopped guest never gains one it does not have) recorded as the lost usage `hostside_usage_lost_total` counts, so nothing waits for ever; a boot that never got as far as running records nothing, and only the mark is cleared. A resume of the row, a delete of it, and a `PUT /v1/environments/{name}` of it (settled just before its seal, *Environments*) settle the mark first, the same way, stopping the guest if it still runs; a resume or a `PUT` that cannot settle it yet is refused (the resume as its start would be, the `PUT` as its seal's `conflict`); the mark and the end it waits for are written together or not at all | none; metric |
| idle 10 min (*Idle*: no broker call open, no running command, and no network count risen since the sweep's last look) | stop (a persistent one keeps its workspace) | `stopped` (reason `idle`, with `persistent`) |
| stopped and not persistent (by any path: idle, timeout, the client's own stop) | delete it, if it is still there: the sweep deletes the stopped sandboxes that are not kept that it finds (*Resume*); a non-persistent sandbox has nothing to resume. Its console and its network counts are kept until its `logs_until` (*The console*, *The network counts*) | none |
| off `deny-all` for 15 min (`[sweep].network_open_secs`, or the profile's own `open_secs` in its place; on a list, the smallest of its profiles', a profile since removed from the config counting as one without `open_secs`, and a sandbox's own hosts as one without it: *A client's own hosts*) of **wall-clock** time since it last left `deny-all`, whatever the activity | switch to `deny-all`, or to what the sandbox's named grants leave (*Network grants*) (`PUT …/names`; no readback), its own hosts cleared; if the runner will not, stop it; stored grants are left alone. A cut the database does not take is made again by the next pass, and told by the one whose row says it | `warning` `network_warn_secs` (5 min) before, then `done` (action `cut_network`); `stopped` (reason `sweep`) for the stop |
| persistent and unused past its effective `persistent_unused_secs` (the client's own, else `[sweep]`'s; 0 — the default — disables idle expiry), and past the time its client was warned of (*The warning before a deletion*, below); or stopped past its kept workspace's expiry, warned or not; never one an operator holds (*Control socket*), nor one its client protected (*Protected sandboxes*) | delete it and its workspace; its console and its network counts are kept until its `logs_until` | `warning` `persistent_warn_secs` (a day) before, or, for one found past its time unwarned, at once, giving it that long; then `done` (action `delete`, with `logs_until`) |
| a disk awaiting deletion (an environment replaced or deleted whose runner did not delete its disk then) | delete it on its runner, its console kept until the row's `logs_until` when that is still to come (*Environments*, *Consoles*); the runner's `204` settles it, and its `not_found` (that code, not any 404) counts as deleted, while any other answer leaves the row for the next pass; one on a runner no longer in config is left, with an error in the log. The pass first takes the client's environments lock whole, waiting at most 30 s, else leaves it to the next pass | none |
| a runner under disk pressure (its `disk_reclaim_below_bytes` / `disks_reclaim_above_bytes`) | delete its stopped, evictable persistent sandboxes, least-recently-used first, then its clients' environments, least recently used first (*Environments under disk pressure*, below), then the client's protected sandboxes (*Protected sandboxes*), until the target (`disk_reclaim_target_bytes` / `disks_reclaim_target_bytes`, defaulting to the trigger) is reached, or the pass's `disk_reclaim_max_per_sweep` is hit; never one used more recently than `disk_reclaim_min_age_secs`, or of a client with `evictable = false`, or held by an operator (*Control socket*), or whose disk this pass's list does not show on its own runner (a runner that did not answer its list has none reclaimed): another runner would answer the delete as done, and the disk would be given up where it is; the runner's health is read again after each delete, so the space really freed is what stops it | `done` (action `delete`, reason `disk_pressure`) for a sandbox; `environment_deleted` (reason `disk_pressure`) for an environment |
| persistent, any age | none | `reminder`, at least daily (never for an environment) |

**The warning before a deletion.** Nothing kept is deleted for the
operator's time (`persistent_unused_secs`) without a warning first. The
`warning` (action `delete`) goes out at the first pass within
`persistent_warn_secs` of the end of a sandbox's unused time, and gives a
time: that end, or `persistent_warn_secs` from the warning when that is later.
Its `in_min` counts to that time, and the row keeps it (`delete_warned`, 0
while no warning stands). The sandbox is deleted for its unused time only once
it was warned, and not before the time the warning gave, whatever happened
since: a sandbox found already past its time with no warning, because
`persistent_unused_secs` was made shorter or turned on from 0 across a
restart, or the host was off across the whole warning period, is warned at
that pass and deleted `persistent_warn_secs` later if it is still unused. A
time made shorter after a warning does not bring the deletion forward of what
the warning said; a longer one puts it later, with no second warning. A
warning whose row the database does not take is not given, and the sandbox is
not deleted for its time until a later pass has written and given one. Any use
takes the warning back (the touch clears `delete_warned`), so the next comes a
full period before the new end. `persistent_warn_secs` 0 (or below) gives no
warning, and a sandbox is deleted at the end of its unused time, as the key
says. A stopped sandbox's kept workspace expiry (the create's
`snapshot_expiry_ms`) is the client's own choice and does not wait: it is
deleted then, with the warning before it sent as for the unused time when a
pass falls within the period, and none when no pass did. A warning from an
older broker, which stored 1, is a time long past: that sandbox is judged by
its time alone.

**A sandbox that comes back** (HS-320, 2026-12-25). A runner that lists a
guest no more has not always lost it: the broker's config may have named
another runner's socket, or the runner another state directory, until
somebody put it right. The sandbox is `gone` by then, and the guest comes
back to the list with its disk whole. A kept sandbox whose own runner (the
one its row names) lists its guest again is `stopped` again in that pass, once
its guest is stopped. If it ran when it was lost, that session's end is recorded
and charged then, once: its row kept the mark of a session not settled
(`boot_asked_ms`). It comes back with its files, and
with nothing that a resume would take up by itself: its network is
`deny-all`, with no hosts of its own, and it has no grants and no names of
its client's own capabilities. (Under `tighten-only` its client cannot widen
it again, so such a sandbox is for its files: resume it and copy them out.) A
revoke, a hold and a protection stay as they were. It takes a place among its
client's kept sandboxes (`max_persistent`, or `protected_max` for a protected
one, and `workspaces_max`); without one free it stays `gone`, and comes back
in the first pass that finds one. Its workspace's expiry counts from the
return, as from a stop. One past `persistent_unused_secs`, or within its
warning window, is given a warning period from then, as a release gives one
(*Control socket*). Neither a time limit nor disk pressure deletes it in the
pass that brings it back. The audit has what was taken, as a `profile` and a `grants` row with
`by: "sweep"`, each only where there was something.

**A guest the broker left** (HS-317, 2026-12-25). The sweep deletes only what
the table says somebody decided to end, so any other guest that comes back
stays on its runner: one of a sandbox that was not kept, one another runner
than its own lists, one whose client is at its limit or is not in the config,
an environment's disk (the environment was removed when its runner did not
have it), and one with no record at all. The broker has no call that gives an
environment's disk back yet; the files are on the runner. They count against
none of the client's caps, and their disks count in the runner's
`disks_max_bytes` until they are deleted. Disk pressure does not
delete them. To delete one: a `gone` sandbox is deleted by its client
(`DELETE /v1/sandboxes/{name}`, `hostside rm`; a protected one is unprotected
first, a held one released), which deletes its guest; a disk with no sandbox
is deleted at its runner ([docs/runner.md](docs/runner.md), *A guest the
broker left*). An environment removed by a broker from before this rule left no
note that its disk was lost: that disk, listed again, is deleted as its build
sandbox's.

There is no snapshot pass: a kept workspace is the sandbox's, and goes with
it.

**"Used"**, for the idle expiry and the reclaim's order, is `last_used`, and
every call its client makes on a sandbox by name moves it: a status read and
a call that is then refused included, not only a create, a resume, a
command or an upload. (Not a console read or a network read of a sandbox
gone or deleted: those read what it left.) So does a `/stream` that moves:
its bytes, whichever way they go, touch it at most once every 30 seconds
(*Stream*), and so does the sweep when it finds that a sandbox used the
network since it last looked (*Idle*). A client that reads its stopped workspaces' status
often enough therefore keeps them from ever being "unused" or the least
recently used; `evictable` and the reclaim's order are no defence against
a client that wants its workspaces kept.

**The network clock and profile limits.** The clock is `net_since`, the time
the network last left `deny-all`; a switch from one open profile to another
keeps it, and so does one from or to a list of them. The limit it is held
against is always the **current** profile's: its `open_secs`, else
`network_open_secs`; on a list, the smallest of its profiles', a profile
since removed from the config counting as one without `open_secs`, whether
or not the list now counts as `deny-all` (*Profiles that compose*, *The
limit*). A switch to a profile or a list with a
shorter limit can therefore cut at the next sweep. The broker keeps the limit
the last warning was given under (`net_warned`, 0 for none), and warns again
when the clock is inside the warning period of the limit in force and that
limit is not the stored one. So a warning already given under another limit
is given again under the new one, however the limit changed: by a switch, or
by a restart on a config whose profile's `open_secs` was edited, whose
`[sweep].network_open_secs` was changed, or whose profile was removed. A
switch between open profiles keeps the warning while the network stays open.
A resume of a running sandbox keeps the clock, unless its profiles fall back
to `deny-all` (*Resume*), and keeps the warning with it.

**Disk pressure** is judged on the runner's own health figures, the two
the sweep already reads beside its list (`state_free_bytes`, `disks_bytes`);
no scrape or extra call starts it. A workspace's disk is a sparse file, so
the space really freed is not its `disk_mb`: the pass re-reads the health
after every delete and stops once the target is met. A delete there fails
loudly (`broker` logs) and the next candidate goes on; a health read that
fails leaves the rest of the runner's candidates to the next pass. A
`state_free_bytes` of exactly 0 is treated as no measurement, never as the
deepest pressure — the runner's health answers 0 when its statfs fails —
so a broken measurement cannot turn into evictions; a disk driven to
genuinely 0 was crossed through any positive threshold on the way down,
and the `disks_bytes` trigger reads this figure not at all. The client's
notice is a `done` with `action: delete` and `reason:
"disk_pressure"` — the same shape as a time delete, with the reason added.
A row of a client no longer in config is judged by the defaults (the
sweep's `persistent_unused_secs`, `evictable` true) — a config edit must
never stop the sweep. A sandbox's row whose runner is no longer in config is
left as it is, with an error in the log at every pass: its guest cannot be
reached from this broker (a call on it by its client is `broker_upstream`),
and the runner's own deadline is what ends it. An environment, and a disk
awaiting deletion, on such a runner are left as they are too, with the same
error: a create from that environment is `broker_refused` (its runner is
not the client's), its `DELETE` is `broker_upstream`, and a `PUT`'s step 2
passes over such a disk, which waits for the sweep or the operator
(*Environments*). Each pass runs in a task of its own, so one that fails
costs that pass, and the next runs at its time.

**Environments under disk pressure** (*Environments*). They are candidates
after every unprotected kept sandbox of the runner and before any protected
one, and among themselves the least recently used goes first. An
environment's use is one time, the later of its `built_ms` and its last
create (kept on its row; a new build starts with none): so its last create,
or its `built_ms` for one never created from, and never a time before its
build where a clock stepped back between the two.
`disk_reclaim_min_age_secs` counts from the same time. A client's `evictable = false` exempts its
environments as it does its sandboxes; there is no hold on an environment.
The pass takes the client's environments lock whole (30 s at most, else the
next pass) and reads the environment again, and acts only if its `build` and
its last create are those it chose it by; then it deletes it as the client's
`DELETE` does, and sends `environment_deleted` (*Notices*). The health is
read again after the delete, as after any.

**A delete on a running sandbox** (the client's or the sweep's): the broker
stops it first, so the stop's usage reaches the ledger, then deletes it.
The disk-pressure pass never deletes a running sandbox: it has no kept
workspace to reclaim, and stopping a working one for disk would be a
quota stop, which the sweep does not do.

**The sweep takes a sandbox's lock before acting on it** (the stops, the
network cut, the deletes, marking it gone) and reads its row again, so a
call mid-way on that sandbox finishes first. It acts only if the row still
says what it acted on: a resume or create in flight is left alone. It waits
at most 30 s for the lock, then leaves that sandbox to the next pass. The
lock is never held across a wait whose length a guest decides (an upload's
exchange with the agent is outside it, *Calls that change one sandbox take
turns*), so a guest cannot make its own cut or stop wait.

Thresholds are config; the numbers above are the example config's
(`deploy/config.toml`). The code defaults differ where it matters: no time
expiry at all (`persistent_unused_secs` 0, `snapshot_expiration_max_ms` 0)
and no disk-pressure reclamation (the runner's `disk_reclaim_*` 0) — a
workspace is kept until its client deletes it, unless config opts
in. **Safety actions never
wait for an ack.**

**Idle means no broker call open on it AND no running command AND no
work the broker does not see** (since HS-140, 2026-12-14). A client's
async job (one may take 15–30 minutes) makes no broker calls while it
runs, so counting only calls would kill it mid-run. What the broker does not
see is:

- **Network use the host counts** (*The network counts*): the sweep,
  before it stops a sandbox for idle, reads the session's network counts
  from the runner (`GET /v1/vms/{id}/network`, as a client's
  `GET …/network` does) and adds up every count it keeps for the session:
  the proxy's names and the capability calls through the gateway
  (*Capabilities*), granted and refused alike. Any of them rising since
  the sweep's last look at that session is use: the row is touched
  (`last_used`) and the stop is left to its next idle time. The totals are
  kept in memory, per session, and go with the session (a resume starts
  from nothing); a broker that has just started has none, and a first
  look at a total above zero is a rise, so an agent that used the network
  across the broker's restart is never stopped by it, while a session that
  used none is stopped as before. The proxy's traffic counts since the
  owner's decision of 2026-12-14 (the capability calls alone until then):
  the accepted cost is that a process that keeps polling, for a registry,
  a remote or an API, holds its sandbox to its deadline. A boot daemon
  merely being alive is not counted (a wedged one would hold its guest to
  its deadline).
- **Bytes on a `/stream`, either way** (*Stream*): they touch `last_used`,
  at most once every 30 seconds.

A runner that does not answer the read, or whose counts were lost or are
not the running session's, says nothing: the sandbox is stopped as before,
and the log says so. A runner that did not answer its list is not asked.
The counts are read at the start of the pass, before the sweep takes any
row's lock: every running sandbox that is idle by its `last_used`, busy or
not, is read at once with the others (there is no limit in flight: the
candidates are bounded by the running sandboxes, so none waits behind
another for a place and none is stopped unread), and all the reads together
are given 10 seconds, no longer (not the runner call's limit: a stalled read
must not hold up every stop and cut behind it). A read that does not come in
time is given up on: no touch, and that sandbox is stopped as before; one
line in the log says how many did not finish. The other sandboxes on its
runner are unaffected, the runner's read being per guest. A rise touches its
row at once, busy or not (a rise seen while a command runs is kept the
same), by one statement on the row only while it still runs the session
that was read: an answer that comes after the row has stopped, or stopped
and resumed into a new session, touches neither the stopped row nor the new
session (its `last_used` and `delete_warned` stay). A touched row is no
longer idle when the sweep comes to it under its lock, as the stop that may
follow is: it is not stopped, and a row no longer running then is left
alone, its network's deadline included. A sandbox whose counts were flat at
its read and rise while other reads wait is stopped all the same, as any
idle rule may be: it takes a sandbox idle for its whole idle time to start
its network in those few seconds, and a kept sandbox resumes. A sandbox kept
for its network use is still held to its network's deadline in that pass
(*Sweep*).

The idle threshold is the client's `idle_secs` when set; otherwise
`[sweep].idle_secs`.

**How the broker learns a command finished.** Every command (all are the
agent's) is watched by the agent's `wait {id}`, which answers `exit` when
the command ends and carries no output, so the broker never reads output it
is not streaming to a client. The watcher records the end in the table and,
for a `detach: true` command, sends the `done` notice (`cmd_finished`, with
its `exit_code`; a `lost` command's too, with `exit_code` null). A wait that
breaks while the guest still runs is asked again, after 2 s the first time
and twice as long each time after, up to a minute; one the agent cannot answer
(its `ready` of another protocol version, or no knowledge of the `wait`
frame: an image and a host not of one build) is the command's loss, since
every asking would have the same answer. The wait is held only while the
command's row says `running`: an end written by another hand (the command's
own stream, a wait, a stop) releases the watcher at once, and any frame on
a wait but its `exit` ends that wait. **A command at its `timeout_ms`** is
sent a SIGKILL, its row marked `timed_out` first, if it is still `running`
(so no end the kill brings is recorded without the mark, and a broker that
starts between the kill and the end finds it; the mark is never taken
back, and a kill that does not reach the agent leaves the row `running`
with it), and **a SIGKILL sent to a command is an end that is due**,
the timeout's and the owner's own (`…/kill` with `signal` 9) alike: once
the kill has gone to the agent (answered or not), the broker asks the agent
for the command's end itself, on a connection of its own, whatever the
watcher is doing. An end the client says within 10 s of being asked is
recorded as it is; so is one another hand writes meanwhile. An agent that
was asked and did not say it, or that took the kill and would not be asked,
has the command `lost` and its watcher released, so a guest cannot keep a
killed command's row `running` and its watcher's place taken. Any other
signal a command may ignore, and nothing follows from it. **A plain exec** (a
workspace that is not `rw`, or an attached command started while eight
detached ones run) has no id at the agent: its kill goes on the connection its
stream holds, and its end is heard there alone, so a SIGKILL's end not heard
within 10 s (the guest says nothing, or the client does not read its stream)
is `lost`. A kill that could
not be sent (the guest would not open) leaves the row `running`: its true
end is still to come, by the watcher or the session's end. **A broker that
starts**
re-arms every `timeout_at` and starts a watcher for every command the table
has as running; one the agent no longer has is `lost`. A command a stop
ends is `lost` (the agent writes no exit at a halt); both ends are final.
Finishing counts as activity.

## Notices

The broker's way to push into an agent's context. How the agent surfaces a
notice is its own business.

```json
{"id": 412, "type": "warning", "sandbox": "assistant-17", "profile": "deps-npm",
 "profiles": ["deps-npm"], "open_min": 10, "action": "cut_network",
 "at": "2026-11-08T14:30:00Z"}
```

- Types:
  - `reminder`;
  - `warning` and `done`, each with an `action` of `cut_network`, `end_grant`
    (*Network grants*), `delete` or `cmd_finished`; a `done` with `action: delete` and `reason:
    "disk_pressure"` is a disk-pressure eviction (a plain time delete
    carries no `reason`); a `warning` of `delete` has `in_min`, the minutes
    to the time the sweep will delete the sandbox, which it does not do before
    that time unless the kept workspace's own expiry comes first (*The
    warning before a deletion*);
  - `stopped`, with a `reason` of `timeout`, `idle`, `sweep`, `crash` (the
    guest ended on its own, or a halt ran out of grace, outside a client's
    stop), `out_of_memory` (the host's OOM killer killed the guest's VMM: the
    guest's own memory limit, or the runner's; a client that matches `crash`
    must know this word too, and a runner from before it says `crash`),
    `host_restart` (the runner restarted) or `control` (an operator's
    stop, or a revoke's fallback stop: *Control socket*);
    a `control` stop of a held sandbox has `"held": true`, and the field is
    left out of every other `stopped` notice. The reason is the word the
    sandbox object's `stopped_reason` has (*The sandbox object*), decided by
    one function, so a client that missed the notice reads the same from the
    object; the client's own stop sends no notice, and its object says `stop`;
  - `environment_deleted` (*Environments*), with no `sandbox`:
    `environment` (its name), `build` (the build deleted) and a `reason` of
    `disk_pressure` (the sweep's delete), `sweep` (its disk was gone from its
    runner, found by the sweep or by a create from it: *A disk gone*) or
    `control` (the operator's delete). A client's own `DELETE` sends none
    (the client asked):

    ```json
    {"id": 418, "type": "environment_deleted", "environment": "rust-web",
     "build": 3, "reason": "disk_pressure", "at": "2026-11-08T14:30:00Z"}
    ```
- Async command completion is a `done` with `action: cmd_finished`, `cmd`
  and `exit_code` (null for a command that was lost or never spawned), and
  `timed_out`, `true` or `false`, as on the command's object (*Commands*).
- `logs_until` (RFC 3339, UTC, as `at`): until when the sandbox's console
  and its network counts are served (*The console*, *The network counts*). On the `stopped` notice of a non-persistent
  sandbox and on a `done` with `action: delete`; never on a persistent
  sandbox's `stopped`, whose console lives as long as it does. It is set
  once, by the first of the notice and the delete, so the two agree.
- A client's own stop sends no notice (the client asked), unless the guest
  had already ended on its own.
- `profile` and `profiles` are always the broker's profile names, never the
  runner's list of hosts. A notice that names the sandbox's profiles
  carries them by the key rule (*Profiles that compose*): `profiles`
  always, `profile` beside it when the list has one name. A `warning` of
  `cut_network` names the list the sandbox is on; a `done` of
  `cut_network` or `cut_grants` names the list it is on after: `deny-all`,
  or what its named grants leave (*Network grants*).
- **Fields are broker-made only:** IDs, times, counts, enums, exit codes,
  and sandbox and environment names, which the client may choose. They never carry
  command output, filenames, or anything else from inside a sandbox.
- Kept in SQLite until acked, redelivered on every poll until then. IDs are
  stable, so redelivery is idempotent.
- **A client acks once the notice is durably recorded on its side,** not when
  its model reads it. A model may not wake for 15 minutes, or may be
  mid-wander, so getting the notice to the model is the agent's job from
  there.
- Each listener polls its own notices. Two pollers on one listener would ack
  each other's notices, which is why a client that polls from two processes
  uses two clients.
- Unacked notices older than a day are logged and counted in a metric.

## State (SQLite)

- `meta`: this database's `tag` (6 hex, made once), and the three counters
  that never go back (`counter` for guests and sessions, `cmd_counter` for
  commands, `build_counter` for environments' builds).
- `sandbox_names` permanently records spent (client, name) pairs.
  `sandbox_counters` records the last generated number per client and base.
  Both survive retention. At upgrade the broker transactionally rebuilds
  `sandboxes` with uniqueness on (client, name) and reserves every existing
  name, including deleted ones (as every later open does, so names made by a
  release from before the table are reserved when it comes back). Row IDs,
  `sw-…` names, running sessions and command references stay intact. The
  previous broker can open the database but downgrade is unsafe. Its control
  calls assume global uniqueness and its creates do not maintain the
  reservations.
- `sandboxes`: rowid, name, client, `task` tag, `vm_id` (`v-<tag>-<n>`), its
  `runner`, `session_id` (`s-<n>`), `profile` (its profiles: the one name
  as text for a list of one, as before lists, and a JSON array of the names,
  sorted, for a list of two or more; a name never begins with `[`, so the
  two cannot be taken for each other, and a row from before lists needs no
  change), `names` (its own host names, *A client's own hosts*: a JSON array,
  sorted, or null for none, which every row from before HS-157 is),
  persistent, vcpus, `mem_mb`,
  `disk_mb`, created, last_used, status, `timeout_ms` (as `task`, the create's or the last resume's that gave one: a
  resume's lifetime) and `env` (JSON, under every command's), `work` (the
  workspace as the agent found it at the last boot), `base` (the image of the
  last boot, *The sandbox object*), `snapshot_*` (the kept
  workspace: its size, its expiry, the create's `snapshot_expiry_ms`), and
  when the running session started and times out (for extend's lifetime
  cap), active `grants` (JSON names), `grant_scopes` and `grant_limits`
  (JSON objects by grant: the narrowed scopes and the sandbox's own limits,
  null when none), `cap_enabled` and sticky `revoked` and `held` (an operator's stop holds it), `protected` (its client's protect),
  `logs_until` (unix s, set once when it ends for good: until when its
  console is served, *The console*), and `network` (its last session's
  names and caps counts as JSON, as the audit bounds them, written at every
  session's end; served once it is gone or deleted, until `logs_until`, and
  emptied by the sweep after; a `gone` row without a `logs_until` keeps it
  `[logs] retention_secs` after its `last_used`, as the row keeps no time of
  its going gone, *The network counts*), and `environment` and
  `environment_build` (the environment a create from one named, and the
  build it copied; null otherwise). A deleted sandbox's row
  stays (`deleted`); only its console and its network counts are served
  from it. One whose workspace an environment's `PUT` took is deleted too,
  and its `vm_id` is then the environment's disk.
  Columns added since the first version are added to an existing
  database when the broker opens it.
- `commands`: the broker's record of every command (`c-<n>`) of a sandbox,
  which outlives the agent's pruning: its session, `status`, `exit_code`,
  `signal`, `capped`, `log_full`, `oom`, its start and end, `timeout_at`,
  `kind` (`detached`, `attached`, or `plain`: attached, and run as a plain
  exec; `hostsided ps` says `attached` for both) and `timed_out` (it
  was still `running` when its `timeout_at` passed). A command from
  before step 3 is `lost`.
- `events`: time, client, op, sandbox, HTTP status, exit code, bytes in and
  out. **Never content.**
- `usage`: per client per UTC day, active CPU ms: running sessions' as the
  sweep charges it, and the rest at each end (*Budgets and caps*). Months
  are sums of days. A sandbox's row keeps `cpu_charged_sid` and
  `cpu_charged_ms`: the session last charged, and how much of its CPU is in
  the ledger.
- `notices`: id, client, created, acked, JSON body.
- `environments` (*Environments*): one row per environment, unique by
  `client` and `name`: its `runner` and `vm_id` (the sealed guest that is its
  disk), `build`, `built_ms`, `made_from`, `from_name` and `from_build`,
  `base`, `recipe`, `disk_mb` and `disk_used_bytes` (`base` and the two
  sizes from the seal's answer), `defaults` (JSON, as stored), what its
  sandbox had at the commit (`profile`, its profiles as the sandbox's column
  holds them, `names` as the sandbox's column holds them, `grants` and `grant_scopes` as JSON,
  as the sandbox's columns are (not its `grant_limits`: an environment keeps
  no limits, *Limits for one sandbox*), `tainted`, and `logs_until`, until when that
  sandbox's console is kept), and `last_create_ms` (null until a create
  names it). A delete, and a disk found gone, remove the row.
- `disks_to_delete`: a disk the broker owes a delete (an environment's,
  replaced or deleted, whose runner had not deleted it): `vm_id`, `client`,
  `runner`, `since_ms`, and `logs_until` (the environment's, sent as each
  try's `keep_until_ms` while it is still to come). Its row goes once the
  runner has deleted the disk, or answered `not_found` for it.
- `drain`: the operator's drain switch (*Draining a host*), at most one row: `since`, `until` (unix seconds) and `reason` (text or null). The switch is on while now is before `until`; a row past its time is as good as none, and is taken out at the next call that turns the switch off.
- `audit`: the private audit (*The audit*): id, `at` (unix ms), client,
  sandbox name, `kind`, `cmd` (a command's id, for its row) and JSON
  `details`. Pruned after `audit.retention_days`.

The database is the broker's user's alone: the broker sets the file (and its
WAL and shm files, which SQLite makes with its mode) to 0600 at every open,
and deletes with `secure_delete`, so a pruned row's bytes are overwritten
rather than left in a free page of the file. `secure_delete` does not reach
the write-ahead log, whose frames keep the rows' earlier pages: after a
prune that deleted something the broker runs `PRAGMA
wal_checkpoint(TRUNCATE)`, which empties the log (a reader holding it, the
`audit` command mid-read, can leave the truncate partial until the next
prune that deletes something).

A commit returns once it is on the disk (`PRAGMA synchronous = FULL`), but for
two kinds of write, which every call makes: a row of `events`, and a sandbox's
`last_used` when the one stored is under 60 s old. A use after a longer quiet
time is waited for, and so is one that takes back a warning of the sandbox's
deletion, or that finds the stored time in the future. One use a minute, of
whichever sandbox, is waited for as well, the first since the broker's start
among them: it puts every write before it on the disk. A host that loses power,
or whose kernel crashes, can lose the newest rows of `events`, normally about
the last half minute, and set a `last_used` back by two minutes at most; never
the answer to a warning, the audit or any other state. A broker that crashes or is
killed loses none of them. A broker that could not go back to waiting after such a
write stops (exit 1), rather than write its audit that way.

**Taint is recorded, not enforced.** A sandbox is *tainted* once it has had
an upload from its client, because an upload can carry the client's private
data. The `tainted` column on `sandboxes` is set when
the broker accepts a `PUT …/files` from a client whose `uploads_taint` is on
(the default). It is set before the write is sent, so a write that fails
part-way still counts, and it is never cleared: a cut to `deny-all`, a stop
or a resume leaves it set. A sandbox created with `source: {"from": …}`
from a tainted one is tainted too, since the copied workspace carries the
upload. A client may set `uploads_taint = false`; where every sandbox gets a
routine upload, the flag would otherwise mark all of them.
Nothing is refused on taint, and clients never see it. When a sandbox enters
the state the gauge below counts (an upload while off `deny-all`, a move off
`deny-all`, or a resume or a create from a tainted source onto another
profile), the broker logs one warning, with names and profiles only.

## The audit

*Since 2026-11-29 ([ADR-0009](docs/decisions/0009-a-private-audit.md),
which amends G-9).* Nothing of a sandbox's content goes to the host's shared
logs (journald, Loki): not from the broker, the runner or the proxy. The
broker keeps a **private audit** of what its clients ask of it, in its own
database (`audit`, *State*), readable by root and the broker's user alone.
It is never logged (a row that could not be stored is logged by its kind),
never served over `/v1` (no endpoint reads it; `contract/broker/` is as it
was), and pruned by the sweep, and at each start, after
`[audit] retention_days` (default 30; `0` is refused at load, `--check-config`
first). Since 2026-12-09
([ADR-0010](docs/decisions/0010-a-sandboxs-own-console-and-network-counts.md),
which amends ADR-0009), a sandbox's console and its session's names and caps
counts are served to that sandbox's own client (*The console*, *The network
counts*): read from the runner and the sandbox's row, not from the audit,
which no endpoint reads still.

### Connection audit (HS-111)

`[clients.<name>] audit_connections`, a boolean that defaults to `false`,
turns it on (implemented 2026-12-15; [ADR-0011](docs/decisions/0011-private-connection-audit.md),
amending [ADR-0009](docs/decisions/0009-a-private-audit.md)). It applies to all of that
client's sandboxes, fixed at session start (create or resume), not per
profile or sandbox. Changing it affects new sessions only. With it off, no
connection records are collected, allocated, carried on the wire, or
written; existing name and aggregate counters are unchanged. The session
setting and its summary are not connection records.

When on, each accepted proxy connection attempt gets one private audit row,
including refusals and failures, subject to the bound and loss cases below.
The row's kind is `connection`; its normal audit columns identify client and
sandbox, and `details` contains `session`, `host`, `port`, `outcome`,
`egress_bytes`, `ingress_bytes`, and `duration_ms`. The broker writes `session`
from the session it ends; the proxy's and runner's records carry no broker
session id. The audit `at` is the attempt's start time, Unix milliseconds;
duration is monotonic elapsed milliseconds from acceptance to end (or session
shutdown). Host is the proxy's normalized valid hostname, or null if no valid hostname was obtained;
port is null until a request supplies it; `command` and `address_type`
refusals have a null port because their requests are not parsed that far.
Never retain a raw invalid name or
an IP literal. Bytes are payload bytes successfully forwarded in each
direction, guest to outside (`egress_bytes`) and outside to guest
(`ingress_bytes`), excluding framing and handshake; zero when none were
forwarded. They are counts, never content. A connection in progress at
session end is finalized then with bytes so far and `shutdown`.

The closed `outcome` vocabulary is `both_fin`, `guest_rst`, `outside_rst`,
`guest_closed`, `outside_failed`, `shutdown`, `fault`, `closed` (guest left
before a reply), and the proxy's refusal words: `greeting`, `command`,
`address_type`, `bad_name`, `not_allowed`, `port`, `no_answer`,
`lookup_timeout`, `address_rule`, `refused`, `unreachable`,
`handshake_timeout`, `policy_changed`, `bad_frame`, `cap`, `tls_name`,
`tls_no_name`, `tls_ech`, `not_tls`. The terminal reason wins: a tunnel
later closed by a policy change or TLS refusal gets that word, not a separate
grant row. `fault` covers an internal failure without a more specific word.

At most 4096 individual rows per session are retained, plus one
`connection_total` row if attempts are omitted. At most 512 of the 4096
are refused-only attempts (ones that never became a granted tunnel). At the
bound, granted tunnels take precedence over refused attempts: an attempt
takes a place at its acceptance while one is free, and with every place
taken a place goes to an attempt only once it is *granted*, a retained
refused-only attempt giving way to it; a refused-only attempt that ends
while 512 are retained is the total's. Thus granted tunnels may occupy all
4096 places, and at most 512 refused-only attempts are kept. Which attempts
of a class are kept is not promised (not the first accepted, nor the first
ended): the total row counts the rest, each once. An attempt granted and
later refused is a granted tunnel for this bound. All omitted and displaced
attempts, including their final bytes and durations, contribute exactly
once to the total. Its `details` contains `session`, `count`, `egress_bytes`,
`ingress_bytes`, and `duration_ms` (sums over omitted attempts); it has no
host, port or outcome. Its `at` is the earliest acceptance time among those
attempts. The kind marks it as a total, not an individual connection.
Selection,
open attempts, pages and the total must have bounded memory: at most 4096
individual records plus one total, with no unbounded queue of attempts.
Use bounded integers and saturating sums. The 4096 include open attempts;
counts of omitted open attempts are finalized into the total at their end.

Rows never appear in `counters`, the runner's `meta.json`, any guest object,
any guest list, `/network`, or client stop usage. The proxy hands finished
records to the runner in pages, one answer per question, each complete line
under the runner's 256 KiB proxy line limit. The runner may fetch pages while
the session runs; after shutdown finalizes every open attempt, it fetches the
rest. Paging must also convey any later displacement and revised total so the
runner's bounded per-session copy has exactly the final selection, with no
duplicate count. Per-tunnel byte counts must remain available while each
direction is running and through shutdown; current link-future return values
alone cannot supply bytes so far when a tunnel is interrupted.

The runner stores the records in a private per-session file (mode 0600,
accessible to the runner alone), not its meta record, and removes it when the sandbox's next session starts or the sandbox
is deleted. The broker fetches that file's records through its own runner
route for one ended guest. Bound each answer below the broker's 16 MiB runner
answer limit, paging if needed. A successful fetch conveys completeness and
whether the cap was reached; an incomplete, unavailable or invalid record
set is lost, not a complete empty set. The broker writes the `session` row
and all surviving connection rows in **one transaction** with the once-only
running-to-stopped transition. A failed transaction leaves the transition
uncommitted for retry; a committed transition prevents duplicate rows. A
broker restart can recover an end and file still available at the runner.
Deletion or the next start removes the file, so they must not race ahead of
fetching and committing an end the broker intends to record.

Read connection rows as untyped values at each hop. The runner and broker
reapply the proxy's hostname normalization and validation rule
(`crates/proxy/src/name.rs`), including rejection of IP literals, to every
non-null host; the broker's looser name-shaped count rule is insufficient.
Validate all fields and closed outcomes independently. Drop an invalid row
without failing its page or answer and without logging its contents, and mark
the record set lost. Clamp numeric values to nonnegative signed 64-bit range
at the broker; use saturating sums. No raw invalid name, address, DNS answer,
content, or arbitrary runner-provided string is retained or logged.

The `session` row has `connections: "off"` or `"on"` for the actual session
setting. When true, `connections_lost: true` marks incomplete or unavailable
records (including whenever `counts_lost` is set, or the actual setting or
records cannot be established under version skew); `connections_capped: true`
marks attempts omitted by the cap. Omit each flag when false. A known off
session has no connection rows; at commit, an on session with neither flag
and no rows made no proxy attempts. Later, retention can prune connection
rows before their session row, so that inference does not hold indefinitely. If the actual setting cannot be established, use
`"off"` with `connections_lost: true`, not a claim of a complete empty record.

One loss carries no flag. A stray guest of a sandbox the table does not count as
running, stopped by the sweep, may never have its end written, when the write
fails or the broker stops between the guest's stop and the write: that session
then has neither its `session` row nor its connection rows, as it had no
`session` row before the connection audit. A failed write is logged; a broker
stop in that window is not.

At a client or control stop, delete, timeout, guest crash observed by the
runner, or a stop whose grace period ends in `killed`, the runner normally
shuts down the proxy, finalizes open attempts and collects its records. If the
proxy cannot supply them or an end is interrupted, some or all can be lost.
The runner's own stop or restart may kill the proxy before collection and
lose rows, including already finished attempts; no new runner shutdown
machinery is promised. A failed boot writes no connection or session rows;
a guest that has vanished writes no connection or session rows. A missing
row is not evidence that no attempt occurred, and loss must not invent rows.
Database errors can delay or prevent committing the transaction.

The broker sends the setting only when the runner's `/v1/health` advertises support
(`"connection_audit": true`; then `POST /v1/vms` and `POST /v1/vms/{id}/start`
carry `"audit_connections": true`, and only then); otherwise the session starts
off. The runner sends it to the proxy only after `ready` and only when `ready`
adverts support (`"ready": true, "connections": true`, by the policy line
after it, `"connections": true`); otherwise it
starts off. The records travel by the proxy's `connections` pages (`{"op":"connections"}`
answered `{"connections":[…],"more":<bool>}`, draining, each one line under the
runner's 256 KiB limit) and by the runner's `GET /v1/vms/{id}/connections` (one
answer: `{"session","connections":[…],"total","lost"}`); both are written out in
[docs/runner.md](docs/runner.md), *The proxy's process* and *A guest's connection
records*. No older part is sent a field it would refuse. The runner records
the actual setting for the session and reports it in the guest object; the
broker uses that value at end, not its current config. An older broker never
requests the setting. If a requested setting cannot be honored under skew,
the session is off and marked lost, rather than presented as a complete
record. A broker restart does not change a running session's setting; a runner
restart ends it and can lose its records. Deploy compatible parts before
enabling the setting.

The records are never logged or metrics, and no client endpoint serves them;
the dedicated runner route is private to the broker. `hostsided audit` shows
individual rows only with `--kind connection`; it shows the total normally
and under `--kind connection_total`. They share `[audit] retention_days`
(default 30 days), measured from the row's `at`, so a long-running session's
old rows can be eligible for pruning as soon as they are written. Capability
calls are outside this feature.

A session adds at most 4096 individual rows and one total row to `broker.db`,
in addition to its session row. Each connection row's JSON details are under
1024 bytes by construction (a host is at most 253 bytes as the proxy
normalises one, the outcome a word of the closed vocabulary, the counts at
most 19 digits), including the session identifier, and the existing session
details are bounded to 32 KiB: at most 4,228,096 bytes of details for these
4098 rows. This is a
logical data bound, not a physical SQLite file-size bound: columns, indexes,
page allocation, WAL and other audit rows add space. At 1000 capped sessions
per day, connection details alone can approach 126 GB over 30 days at this
conservative maximum; no per-day cap or sampling is promised.

A row per request that asks something of a sandbox, written once the call
has done it (a command's, once the broker's own checks have passed and the
client is open, as the exec is sent); reads (a sandbox's GET, the lists, a command's status, its
logs, a console, network counts), kills and notices are not kept:

| `kind` | `details` |
|---|---|
| `create` | `profiles` and `profile`, by the key rule (*Profiles that compose*), and `allow`, the sandbox's own hosts, when it has any (*A client's own hosts*), `persistent`, `vcpus`, `mem_mb`, `disk_mb` (a copy's is its source's, or the size it was grown to), `timeout_ms`, `task`, `env_names`, selected `grants`, `limits` (by grant, when the create gave any: *Limits for one sandbox*), `network`, its named network grants (*Network grants*), `git` (`url`, `revision`, `depth`) or `from` (the source's name) or `environment` (`{"name", "build"}`: the environment and the build copied); `undone` when its client hung up and the broker deleted it; for a trusted client, `widened: true` for a copy or a create from an environment wider than its source (with no `widen`), and `secret_shape`, `secret_shape_in: "env"` and `secret_shape_env` for a shape in its `env` (*Trusted clients*, below the table) |
| `command` | `cmd` (`c-<n>`), `argv` (the array bounded by its serialized JSON size, 4096 bytes, a last word cut on a character boundary; then `argv_bytes`, the words' raw byte count, and `argv_truncated: true`), `cwd`, `root` (`sudo`), `env_names`, `detach`, `timeout_ms`; for a trusted client's command with a secret shape, `secret_shape`, `secret_shape_in` and, for `env`, `secret_shape_env`, with each matching span of `argv` written `[secret]` (below the table); at its end, filled in by whoever records it (the stream, a wait, the watcher, a stop): `outcome` (`refused: <code>` for the agent's refusal, `unknown` when the exec was sent and its answer never came whole: it may have run), `ended_ms`, `duration_ms`, `exit_code`, `signal`, `oom`, `capped`, `log_full`, `lost` |
| `files_put` | `path` (the directory it unpacked into), `size` (the tar.gz's bytes); `secret_shape` and, when the file is known, `secret_shape_file`, for an upload taken with a secret shape in it (*The check on uploads*) |
| `files_get` | `path`, `size` (the bytes the broker actually forwarded, never the size the agent announced), and `aborted: true` when the transfer ended without the agent's `end` frame and its announced byte count — a read that was aborted mid-body or stalled, for example (*Files*) |
| `profile` | the profiles before and after, by the key rule: `from_profiles` and `to_profiles` always (but for a revoke that failed, below), `from` and `to` beside them for a side of one name (*Profiles that compose*), and `from_allow` and `to_allow`, the sandbox's own hosts before and after, each for a side that has any (*A client's own hosts*); a control revoke's row has the names before as `from_allow` and none after; a control revoke has `by: "control"`, and a sandbox that came back `by: "sweep"` (*A sandbox that comes back*); a revoke that failed has `reason: "revoke_failed"` and what the guest may still hold, with no `to` or `to_profiles`, and the later one that was applied has `reason: "revoke_applied"`, with no `from` or `from_profiles` (*Control socket*, *A revoke that fails*); a change of a trusted client with no `widen` that `tighten-only` would have refused has `widened: true` |
| `extend` | `asked_ms`, `ms` (as clamped), `expires_ms` |
| `stop` | `was` (its status), `session` (the one it stopped, if any); a control stop has `by: "control"`, and `held: true` when it held the sandbox; one that stopped a guest a lost resume had left running under a sandbox that was not has `left_running: true`, and one that could not has `failed: true`; one of a running row whose guest had already stopped on its own has `was: "running"`, `guest_already_stopped: true` and `end_reason`, the guest's own end word (`deadline`, `crash`, `out_of_memory`, `killed`, `runner_restart`, `halt`; *Control socket*); a revoke's fallback stop has `own_revoked` with the names it took from the session, when there were any |
| `protect` | `protected` (the value asked), `was` (the value it had), `by: "control"` for the operator's unprotect; a refused one has `refused` and the code, as any refusal's row |
| `release` | `by: "control"`: the operator cleared a hold (written only if it was held) |
| `resume` | `was`, `task` when the resume gave one, `profiles` and `profile` by the key rule (the ones it runs under: `deny-all` for a profile since removed or a stored list that now counts as `deny-all`), `allow`, the names it runs under, when it has any, `disk_mb` (a growth, if any); `grants` (the names) when the resume named grants; `limits` (the sandbox's stored limits by grant) when they changed (*Limits for one sandbox*); a resume of a trusted client with no `widen`, with grants or scopes wider than the stored ones, has `widened: true` |
| `delete` | `was` |
| `session` | one per session whose end is ledgered (any end: a stop, a delete, the sweep's, a deadline or a crash it saw): `session`, `end` (the word of `hostside_guest_ends_total`), `runner_reason`, `usage` (as the stop's answer has it), `names`: the hostnames its proxy granted and refused, and `caps`: per-grant `{"granted": n, "refused": {"<word>": n}}` counters from the runner, each bounded to 256 names plus `"(others)"` (docs/runner.md, *The library*), and to 20 KiB (`names`) and 8 KiB (`caps`) of JSON: a list over that keeps the entries something was granted under first, then the refused-only ones while they fit, and adds the counts of the rest to `"(others)"`, so a guest that makes its proxy refuse many long names shortens that list and nothing else of the row. A session whose counts the host lost (*The network counts*), or whose end came with no usage, has `counts_lost: true` in place of `names` and `caps`, never a session that asked for nothing; HS-230: an end that came with no usage, or whose CPU the runner never read (HS-253), also has `usage_lost: true` — its CPU is not known, so nothing was charged for it past what the sweep charged while it ran, and no estimate stands in (*Budgets and caps*) — while `counts_lost` keeps its own meaning, the session's network counts; each key is left out when false. A guest its runner no longer has gets no `session` row at all, and its lost usage is counted in `hostside_usage_lost_total` alone (*Metrics*). HS-111: `connections` is `"on"` or `"off"`, the setting the session ran with (as its guest object reports it, not the config at its end), with `connections_lost: true` when its records are not whole or could not be read, when `counts_lost` is set, or when the boot was asked the setting and ran without it, and `connections_capped: true` when attempts were omitted; each flag left out when false (*Connection audit*) |
| `connection` | one connection attempt of a session that kept its records (HS-111): `session`, `host` (normalised hostname or null), `port` (or null), `outcome` (a word of the closed vocabulary), `egress_bytes`, `ingress_bytes`, `duration_ms`; its `at` is the attempt's start; shown only with `--kind connection` |
| `connection_total` | a session's total of the connection attempts without a row of their own (HS-111), one row when any were omitted: `session`, `count`, `egress_bytes`, `ingress_bytes`, `duration_ms`; its `at` is the earliest start among them |
| `grants` | a change of active grant names: `from`, `to`; `limits` (the sandbox's stored limits by grant) when they changed (*Limits for one sandbox*); `until` (the end time by name, unix ms) when the change set a time limit, and a removal the broker made because a time limit passed has `by: "time_limit"` (*A grant with a time limit*); one it made as a sandbox came back has `by: "sweep"` (*A sandbox that comes back*), and `own_revoked` as a revoke's has; a control revoke has `by: "control"`, and `own_revoked` (the names of the client's own capabilities it took, sorted) when it took any, and no `own` (*A client's own capabilities*); a change of a trusted client with no `widen` that `tighten-only` would have refused (more names, or a wider scope) has `widened: true` |
| `own_keys` | a successful key renewal: `upstreams`, the renewed upstream names sorted; never keys (*A client's own capabilities*) |
| `stream` | the target `unix` path or `port`; never its bytes |
| `environment_put` | an environment `PUT` (*Environments*), its row's `sandbox` the sandbox it took: `environment` (the name), `build` (the new one), `replaced` (the build it replaced, absent when it made one), `from` (`{"name", "build"}`, when it has one), `recipe: true` when the body gave a digest (never the digest); `allow`, the defaults' names, when they have any (*since HS-158*); `widened: true` for defaults wider than its sandbox from a trusted client with no `widen`; a refused one is kept as any refusal is (below): `{"refused": "<code>"}`, its `sandbox` the one the body named only when a sandbox of that name is the caller's |
| `network_grant` | a named network grant given, withdrawn or ended (*Network grants*): `grant` (its name), `action` (`given`, `withdrawn` or `ended`), its hosts by the key rule, `until` (a time or `"withdrawn"`; none for `default` withdrawn), and `replaced: true` for a grant sent again |
| `drain` | the operator's drain switch turned on, replaced or off (*Draining a host*); its client is `(control)` and its `sandbox` null: `by: "control"`, `on` (true or false), `since`, `until` (RFC 3339), `reason` (text or null), and `for_secs` and `replaced: true` where they apply. A switch that ran out by itself writes no row |
| `config` | a config put in force (*Changing the config*); its client is `(config)` and its `sandbox` null: `by` (`reload` or `start`), `from` and `to` (the sha256 before, null when no row came before, and after), and `keys`, the names of the keys that changed, for a reload alone (across a restart they are not known). Each reload that applies writes one, a file with no key changed too; a start writes one when its bytes differ from the last row's `to`; a refused reload writes none |
| `environment_delete` | an environment's delete, its row's `sandbox` null: `environment`, `build`; `by: "control"` for the operator's. A refused one of the client's is kept as any refusal is: `{"refused": "<code>"}`; one of the operator's that is refused writes none, as no refused control call does. The sweep's deletes (under disk pressure, or of an environment whose disk is gone) write none, as its deletes of sandboxes write none: its notice records it |

- **Never kept**: command output, file contents, env values (their names
  alone), addresses, tunnel content. Per-connection byte counts are allowed
  only by the opt-in above (*Connection audit*). Of a session's names and caps, only
  name-shaped keys, closed refusal words and whole counts are kept (a runner
  that was taken could write anything there).
- **A refused call** is kept by its kind, client, sandbox (when the call
  named one of its own) and code alone: `{"refused": "broker_secret"}`. A
  command the broker's own checks refuse, or whose guest would not open (the
  exec never sent), is a refusal alone: its args are never written. One the
  agent refused after the exec was sent (eight run, the guest went) has its
  row, with `outcome: "refused: <code>"`; one whose answer never came whole
  has `outcome: "unknown"`.
- **Bounded.** What a client supplies is cut when kept: a command's argv bounded
  by its serialized JSON size at 4096 bytes (a last word cut on a character
  boundary), any other string (`cwd`, a path, a git URL, `task`, an
  env name) at 1024 bytes, with `<key>_bytes` and `<key>_truncated: true`
  beside a cut string. The `env_names` list keeps at most 64 names and 8 KiB
  of JSON, and may keep fewer to leave room for the row's other fields and a
  command's end; when names are omitted, `env_names_truncated: true` and
  `env_names_count` give the original count. A row over the bound of 32 KiB is
  brought back under it field by field, its largest bulky optional field first
  (`scopes`, `limits`, `from_allow`, `to_allow`, `allow`, `own`, `own_granted`,
  `network`, `until`, `from`, `to`, `from_profiles`, `to_profiles`, `secret_env_allowed`,
  `names`, `caps`, `env_names` — none of them a security decision's own
  record), each removed one leaving `<field>_truncated: true` and
  `<field>_bytes` (its whole size) and nothing else of the row touched, so the
  fields a refusal is read from stay whole; `env_names` is the one exception:
  when its `env_names_count` is already beside it, the count stays and no
  `env_names_bytes` is added. If a row were still over 32 KiB with every
  trimmable field gone — a fallback every remaining field's own bound keeps
  unreached today — the whole row gives way to `details_truncated: true` with
  `details_bytes`, its size as it stood. No row's details exceed 32 KiB.
  The 1 MiB body of a request is no longer the size of a row.
- **A trusted client's secret shapes and widenings** (*Trusted clients*).
  A command or create that held a secret shape, taken because its client is
  trusted, has `secret_shape` (the kind, by the plain name a refusal would
  have given it: the first found, in the order the check runs: the string,
  the `args`, the `env`), `secret_shape_in` (`"command"`, `"args"` or
  `"env"`) and, for `env`, `secret_shape_env` (that variable's name), as an
  upload's row names its shape and file. The value is never kept: env values
  are not stored at all, and in `argv` each span that matches a shape is
  written `[secret]` before the row is cut to its bound. `widened: true`
  marks a change of a trusted client with no `widen` that `tighten-only`,
  the default rule, refuses: a network or grants not within the sandbox's (or
  its source's) current ones, or a scope wider than the stored one. Neither
  key is on a row of a client without the key. `hostsided audit` prints
  them after the row's WHAT: `, holding a GitHub token in args`, `, holding
  a GitHub token in env GH_TOKEN`, `, widened`.
- **Limitations.** Only the top-level command is kept: `bash -lc "<string>"`
  keeps the string, not what it spawns. Anything secret-shaped in a
  command's `env`, its string or its `args`, or in a create's `env`, is
  refused before it is stored, for a client without the key; a trusted
  client's is kept as above, never its value. An upload's contents are never stored: its
  row keeps the kind of a secret shape found in it and, when it can be
  shown, its file, never the value (*The check on uploads*). The check does
  not read the
  other strings a row keeps (a git URL's path and query and its `revision`,
  a `cwd`, a file's or an upload's `path`, a stream's `unix` path): a secret
  put in one of those is stored as given, as anything subtler than a shape
  would be, which is why the audit stays on the host and expires. The names
  are the proxy's, per session (one boot), so a name asked for twice in a
  session is one entry; a name the guest reached by another way (there is
  none: H-6) would not be in it.

**The admin commands** read the database directly, opened read-only, so they
work beside a running broker (WAL); they make nothing and migrate nothing.
Run them as root or as the broker's user (`sudo -u hostside …`); the
runner's list in `ps` answers the broker's uid alone.

- `hostsided audit [--config PATH] [--client A] [--sandbox NAME] [--kind K]
  [--since 1h|2d|ISO] [--json]`: the rows that pass, oldest first (the newest
  last, by the prompt) in the order the broker wrote them (a row's time is
  the wall clock's, which can step back, so two times may not ascend), as a table (`TIME CLIENT SANDBOX KIND WHAT`, the
  WHAT a line per kind) or, with `--json`, a JSON object a line (`id`, `at`,
  `at_ms`, `client`, `sandbox`, `kind`, `details`). `--sandbox` matches every
  client with that name. Add `--client` to select one. `--since` takes an age
  (`<n>` and `s`, `m`, `h`, `d` or `w`) or a UTC time (`2026-11-29`,
  `2026-11-29T14:00`, `…:SS`, a space for the `T`, a `Z` taken).
  Individual `connection` rows (HS-111) are excluded unless `--kind
  connection` is explicitly supplied, including with `--sandbox` or `--json`.
  Their WHAT shows session, host and port (`-` when unknown), outcome, byte
  counts and duration; `connection_total` WHAT shows session, omitted count,
  summed byte counts and duration; `--kind connection_total` selects totals;
  unfiltered output includes totals and the session's connection summary
  (`; connections on (lost, capped)`, or `; connections off`), and before it
  `; usage lost` when the session's CPU was not known (HS-230). The JSON form
  carries the same details. A `profile` row's WHAT prints a list
  of profiles as its names joined by `+`, where one name was
  (`profile deps-rust+github`; a change `github -> deps-rust+github`), and
  a sandbox's own hosts after them, each after a `+` (`profile
  github+api.example.com`; a change `github+api.example.com -> github`).
- `hostsided ps [--config PATH] [--json]`: every client's sandboxes that hold a
  guest (starting, running, stopped and kept), with status, profile (a
  list joined by `+`, then its own hosts each after a `+`), vCPUs,
  sizes and last use, and under each its running commands with their age
  and argv (from the audit); beside each, what its runner's list says (its
  state, the deadline, the disk used; `missing`, or `?` when the runner did
  not answer), and a line per runner. A held sandbox whose guest is `gone` is
  in `hostsided control ls` and not here: this lists only the starting, running
  and stopped ones. Under each client, after its sandboxes, a line per
  environment: its name, build, disk size, and beside it what its runner's
  list says of its disk (`sealed`, the disk used; `missing`, or `?`); and a
  line per disk awaiting deletion, with its age.
  `--json` prints one object, `{"sandboxes": [...]}`, the same sandboxes in
  the same order: `client`, `name`, `status`, `profiles`, `allow`,
  `persistent`, `held`, `protected`, `vcpus`, `mem_mib`, `disk_mib`,
  `last_used`, `runner`, `on_runner` and `commands`, every key always there.
  `on_runner` is what the runner's list says: `state` (the guest's, or
  `missing`, or `unknown` when the runner did not answer), `deadline` (`null`
  unless it runs) and `disk_used_bytes`; it is `null` where there is no guest
  or no such runner to ask. A command has `id`, `started`, `detached`, `root`
  and `argv` (the last two `null` with no audit row). The environments, the
  disks awaiting deletion and the runners' lines are not in it;
  `hostsided control ls --json` lists environments.

Every string of a client's or a guest's is printed with its control
characters and bidirectional overrides escaped (`\u{1b}`), so a row cannot
move the cursor or recolour the terminal; `--json` escapes them as JSON does.

```
TIME                  CLIENT      SANDBOX         KIND     WHAT
2026-11-29T15:12:24Z  chatbot-a  chatbot-a-1  create   profile github, persistent, 1 vcpu, 1024 MiB, disk 2048 MiB, git https://github.com/o/r
2026-11-29T15:12:24Z  chatbot-a  chatbot-a-1  command  c-1 cargo test -- 'it'\''s'  (cwd /work/sandbox; env RUST_LOG)  => nonzero exit 3 in 0.0s
2026-11-29T15:12:24Z  chatbot-a  chatbot-a-1  command  c-2 [detach] yes  (cwd /work/sandbox)  running
2026-11-29T15:12:24Z  assistant  assistant-2  command  c-3 printf '\u{1b}]0;pwned\u{7}'  (cwd /work/sandbox)  => nonzero exit 3 in 0.0s
2026-11-29T15:12:24Z  chatbot-a  chatbot-a-1  command  refused: broker_secret
```

## Control socket

An optional listener of its own, for the operator and the warden, that no
client or guest can reach:

```toml
[control]
listen = { path = "/run/hostside/control/api.sock", uid = "root" }   # `kind = "unix"` need not be written since 2026-12-06
stop_holds = true   # the default; false: a stop holds nothing
share_client_uid = false   # the default; true: the uid may be a client's
```

Its uid is the operator's or a dedicated warden account's, never a
client's: the start and `--check-config` resolve every listener's uid and
refuse a control socket whose uid is a client's, because whatever runs
as that uid could then stop, revoke, release and unprotect every client's sandboxes, and delete its environments
(HS-38). `share_client_uid = true` allows it, for a machine where every
listener runs as one uid (a desktop, a test); `--check-config` then warns
and the start logs a warning, each naming the clients. `--check-config` also
warns when the key is set and no client has the control socket's uid: the
key is not needed, and left in place it would let a later client on that uid
through. Its path may not be a client's listener's
(`--check-config` refuses that too). The router it serves is mounted on that one socket alone: a
client's socket keeps `/v1`, and `/control/v1/*` there is a 404 like any
path it does not know. The wall between the two is the bind and the peer's
uid, not a check in a handler. Leave `[control]` out and the broker is
exactly what it was.

| call | what it does |
|---|---|
| `GET /control/v1/sandboxes` | the fleet: every client's sandboxes that are not deleted, newest first, with name, client, status, `profiles` and `profile` (by the key rule of *Profiles that compose*), `grants`, `persistent`, `tainted`, `revoked`, `held`, `protected`, runner, `mem_mb`, `disk_mb` (`mem_mib` and `disk_mib` beside them, the same value, as in every sandbox object), `stopped_reason` (the sandbox object's, *The sandbox object*: `null` unless `stopped`), `created`, `last_used`, `allow` when it has hosts of its own (*A client's own hosts*), `own` when the sandbox holds own capabilities, running or stopped, the names sorted as the sandbox object says them (*A client's own capabilities*), and `net_since` (null on `deny-all` alone or stopped); a held `gone` one is not in `hostsided ps` |
| `POST /control/v1/sandboxes/{name}/revoke` | network and capabilities revoked. A running sandbox: its proxy list is swapped to `deny-all` and its grants to `{}`, and the grants call is `PUT /v1/vms/{id}/grants` with `{"grants": {}, "own_grants": [], "revoke": true}` when capabilities are enabled, grants are present, or own names are present, which has the runner take the session's own capabilities back with its grants; a sandbox made without capabilities has no registration and is sent no grants call (its proxy list is still swapped to `deny-all`) (a runner from before the field refuses `revoke` as unknown, `bad_request`, which is a failure of the call as any other); the network swap kills open tunnels and the grant swap cuts capability streams. The revoked mark, the empty grants and the deny-all profile are written in one statement before the runner calls (HS-206). The row's own names are cleared when the whole revoke is confirmed (the network swap and the grants call both) or when the guest stops; a confirmed revoke whose clearing the database does not take is recorded and told as any other, and answered `broker_internal` (500): the next sweep, or the revoke asked again, clears them, and neither records or tells of them again (a broker that starts before that revokes again, as below, and records and tells that revoke). If either call is not confirmed the guest is stopped instead; if that stop fails too, the names stay on the row and stay visible while it runs (even where the grants call itself was answered). Any later end of a revoked sandbox's session, an ordinary stop, its deadline or the sweep's, a failure, its guest found gone or a delete, clears its names, and takes any of them out of its stored grants. While it runs, a revoked sandbox is granted none of its client's capabilities it was not granted already (`PUT …/grants`, and a resume of it that names grants, are `broker_widen`; a resume that names none changes nothing), and takes no fresh keys (`PUT …/own/keys` is `broker_refused`). A stopped one: its stored profiles are forced to `deny-all` (a list of one) and its stored grants to `[]`, so the next resume starts shut; nothing is sent to the runner, unless the answer to its last resume was lost: the guest that boot may have left running is stopped before the call answers, and if it can't be, the call is `broker_upstream` (502), the row closed all the same (*A revoke that fails*, below). One whose guest had ended on its own before the sweep recorded it (the runner's `conflict`, and the guest reads as ended) is answered as a stopped one, `"stopped": false`: its end is recorded at once under its own reason, with its own notice. Otherwise, if either runner update fails, including any grants refusal, the guest is stopped instead (fail closed). The `revoked` mark is sticky. At its start, before any socket is bound, the broker revokes every running sandbox marked revoked again, by the same path, so that a revoke cut short by the broker dying takes effect (HS-208); the start waits 10 seconds for them at most, and what a slow runner has not answered by then goes on beside the listeners; one that fails (the runner took neither the calls nor a stop) does not stop the start, is logged, and is tried again by the sweep once its runner answers. So is an operator's revoke that fails while the broker runs (*A revoke that fails*, below). |
| `POST /control/v1/sandboxes/{name}/stop` | the emergency stop: any running sandbox, from outside the client. A non-persistent one is then the broker's to delete (*Resume*). With `stop_holds` (the default) a persistent one is also **held**: see below. A persistent sandbox that is already stopped is held as it lies (`changed: false`, `held: true`). One whose last resume had no answer from the runner may have a guest left running: it is held, and that guest is stopped before the call answers, with `changed: true` if one still ran. If it can't be stopped, or the runner has no such guest (the sandbox is then `gone`), the call is `broker_upstream` (502), the hold kept; the sweep tries the stop again. A stop of a running row whose guest already stopped on its own before the sweep recorded it answers 200 with `{"sandbox", "client", "status": "stopped", "changed": true, "held": <bool>}`: the hold is kept, the session's usage is ledgered at once as the sweep would have ledgered it, and the client is sent the guest's own `stopped` notice with the end's reason (`timeout`, `crash`, `out_of_memory`, `host_restart`, `sweep`), with the end recorded as the guest's (`"end": "halt"`, or the word its end gives, rather than `"control"`) and the audit row's `was: "running"`, `guest_already_stopped: true` and `end_reason`; before this, the stop answered `broker_upstream` (502) and held and ledgered nothing. The answer carries `held`. |
| `POST /control/v1/sandboxes/{name}/unprotect` | the operator's override of a client's protect (*Protected sandboxes*): clears `protected` under the sandbox's turn, any client's, and the sandbox is then under the normal kept-sandbox rules again; no expiry is restored. The client's `max_persistent` is **not** asked, so a client left over it cannot keep another sandbox until it is under. As a release does for a held sandbox, it gives one that is past its unused days (`persistent_unused_secs` above 0) a full warning period from then, with the `warning` sent at once, rather than leaving it to an unwarned delete at the next sweep. The mark and that period are written together or not at all, for a release too: a write the database does not take is `broker_internal` (500), with the sandbox still protected (or held) and no `warning` sent. The answer is `{"client", "sandbox", "status", "protected": false, "changed"}`, with `changed` true only if it was protected; an unprotected sandbox is a no-op (200, nothing written), an unknown name `broker_not_found` (404) and a deleted one `broker_conflict` (409), as the other calls. |
| `POST /control/v1/sandboxes/{name}/release` | clears the hold. The answer is `{"client", "sandbox", "status", "held": false, "changed"}`, with `changed` true only if it was held. |
| `GET /control/v1/drain`, `PUT /control/v1/drain`, `DELETE /control/v1/drain` | the drain switch: nothing new boots while it is on (*Draining a host*). The answer of all three is the state, `{"draining", "since", "until", "reason", "running"}` |
| `GET /control/v1/environments` | every client's environments (*Environments*), by client and then name: `{"environments": [{"client", "name", "build", "built_ms", "runner", "disk_mib", "disk_used_bytes"}…]}` (a new list, so its size has the new name alone). Its defaults, its record and its `recipe` are its client's, and are not in it |
| `DELETE /control/v1/environments/{client}/{name}` | the operator's delete of one environment, named `<client>/<name>` since a name is unique only within its client: as its client's `DELETE` does (*Environments*), under that client's environments lock, waiting for the creates from it in flight. The answer is `{"client", "environment", "build", "deleted": true}` (200), with the build it deleted; a `{client}` that is not a client's name (`^[A-Za-z0-9_-]+$`, 128 at most, as the config's rule) or a `{name}` off the environment rule is `400`, before any lock, and an environment that client does not hold, a client the config does not have included, `broker_not_found` (404), read under the lock after its wait. One whose disk is on a runner the config no longer has is `broker_upstream`, as for the client's `DELETE`. The disk's delete keeps its console as every delete of an environment's disk does (*Environments*, *Consoles*), and the call holds the client's environments lock until that delete is answered or given up on. The client is sent `environment_deleted` (reason `control`) |

**The hold.** A sandbox held by a control stop is the operator's until the
operator releases it. The client's `resume` and `delete` of it are refused
with `broker_held` (409), and so are a create whose `source.from` is it (a copy
would be a sandbox nobody holds) and an environment `PUT` whose
`source.sandbox` is it (its disk would become an environment nobody holds);
every other call on it behaves as on any stopped sandbox, and its object has
`"held": true`. The sweep leaves it alone in
every pass that could delete it (the persistent sandbox's idle and
workspace-expiry limits, and disk pressure), and says so in its log, with the
sandbox's name, once a pass; one that was `gone` and whose guest its runner
lists again comes back held, its guest stopped first if it runs, and its end
ledgered once (*A sandbox that comes back*). The daily `reminder` pauses while
it is held (the client can do nothing about it), and the time-limit `warning`
is not sent. When the operator releases a sandbox that is past its time limit,
or within its warning window, the limits move to a warning period from then,
and the `warning` goes out at once, so the delete comes a full period later.
That period is a warning's time (*The warning before a deletion*, *Sweep*),
or a later one a warning standing from before the hold gave, and a stopped
sandbox's kept workspace expires no sooner; `last_used` stays the last use.
With `persistent_warn_secs` 0 (or below) a release gives no period and no `warning`.
The `stopped` notice of a held stop has
`"held": true`; the field is left out otherwise. The mark is a column of the
sandbox's row, so it survives a restart. Set `stop_holds = false` in
`[control]` and a stop holds nothing: the client may resume at once, as before
holds existed. A stop that finds its sandbox stopped already does nothing
then, as before; a stop of a running row whose guest has already stopped on
its own does the row's end, as above, held or not by `stop_holds` alone.

The hold is recorded before the runner is asked to stop, and by the stop's own
write: a stop the runner cannot make because it no longer has the guest still
leaves the sandbox held (a stop that fails with the guest still running holds
nothing). The hold survives a restart; if config then has no `[control]`, the
broker logs a warning at start with the count of held sandboxes, since nothing
can release them. `hostsided ps` marks a held one `HELD`, and `audit`
prints a control stop's `held` and a `release` row in words.

A revoke, a stop, a release and an unprotect take the sandbox's turn as any change does, behind a
call already mid-way on it, and an environment's delete takes its client's
environments lock, behind the creates from it in flight; no such call's length is the guest's to set
(an upload's exchange with the agent is outside the turn), so they wait
for the broker's and the runner's own bounded steps at most (the longest:
a create's clone, `clone_secs`). Each runs to its end once begun, whether
or not the operator's client stays for the answer.

For revoke, stop, release and unprotect, POST an empty body, `{}`, or
`{"client":"dev"}` to select one client. Other fields and queries are
`400`. With no client and multiple owners (including spent names), the
broker returns `409 broker_conflict` listing the clients and takes no
action. An explicit client matches only that client's sandbox. Refusals are
the broker's own shapes: `400` for a name that is not a sandbox's, `404`
for one that is none, `409` for a deleted one (its name is spent) or one
still starting (`retry`), `502` when the runner refused the swap and the
fallback could not stop the guest either. A revoke's answer carries
`changed` (whether the profiles moved, or the sandbox's own hosts were
cleared, or own capabilities were removed: a sandbox on `deny-all` and names is `changed: true`) and `stopped` (whether the fallback
had to come down to a stop), `own_removed` (the names of the client's own
capabilities the revoke took from the session, sorted; absent when there
were none, whether the session ran or not: a stop has taken them already),
and the sandbox's profiles after it by the key
rule (*Profiles that compose*): `"profile": "deny-all", "profiles":
["deny-all"]`. The audit's `grants` row of a revoke that removed own
capabilities carries their names as `own_revoked` (and no `own`: none is
held after), and a `stop` row of the fallback does too; `hostsided audit` ends both lines with
`own capabilities notes,search removed`, and `hostsided control revoke`
prints `revoked, profile deny-all; own capabilities removed: notes,search`
(*A client's own capabilities*).

Everything the socket does is kept in the private audit (*The audit*) with
`"by": "control"`: a `profile` row for a swap or a forced close, a `grants`
row when stored grants or the session's own capabilities were cut (the
latter's names as `own_revoked`, *The audit*), and a `stop` row for a stop (`reason:
"revoke_fallback"` when it was the fallback, `held: true` when the stop held the sandbox, `own_revoked` with the names a fallback took from the session), a `release` row for a release that cleared a hold, a `protect` row (`protected: false`, `was: true`) for an unprotect that changed one, a `drain` row for the drain switch turned on, replaced or off, and an `environment_delete` row for an environment's delete. The client hears the usual
notice: `done` (action `cut_network` or `cut_grants`, `by: "control"`),
`stopped` (reason `control`) or `environment_deleted` (reason `control`).

**A revoke that fails** (HS-294). When the runner takes neither the cut nor
the stop, the call is `502` and the guest may still hold the access,
though its row is closed already. The sandbox's revoke is then owed: each
sweep tries it again, by the same path, once its runner answers, until it
is applied or the session ends. A session that ended owes nothing, though
the sandbox is resumed before the next sweep: the resumed one begins closed,
and no revoke is applied to it or recorded as its. A broker that starts keeps
no note of what was owed, so it makes the revoke of every running revoked
sandbox again, whichever session it runs: one that is closed already stays
closed, and as after any revoke, one whose runner will not take the cut is
stopped. A stopped sandbox's revoke fails the same way when the guest a lost
resume may have left running can't be stopped; the sweep then tries that
stop again, and the guest's end is what is recorded of it, or
`revoke_applied` if the revoke is asked again first. Where the runner has no
such guest the call is `502` too, with the row closed and `gone`. The audit has:

- a `profile` row with `reason: "revoke_failed"`: `session`, the profiles
  and hosts it was on (`from_profiles`, `from`, `from_allow`), `grants`,
  and `own`, the client's own capabilities it holds, when there are any. It
  has no `to`: nothing is known to have changed. The runner's words are in
  the log alone.
- the same row, with `already_revoked: true` in place of the profiles and
  grants, when the operator's own second revoke fails too, or the one a
  broker makes at its start for a revoke that has no such row: the
  sandbox's row was closed by the first, and no longer says what it was on.
- nothing for a later try of the broker's that fails.
- one `profile` row with `reason: "revoke_applied"`, `session` and
  `to: "deny-all"`, when a later revoke, the sweep's or the operator's, cuts
  the access. If that one stops the guest instead, its `stop` row
  (`revoke_fallback`) says so; if the session ends in another way first,
  its own end does (its `session` row, where
  it has one).

The client is told nothing of the failure. When a later revoke, the sweep's
or the operator's, cuts the access, it is sent the notice a first one that
worked would have sent (HS-300): `done` with action `cut_network`, once, if
the sandbox had a network before the revoke that failed, or else
`cut_grants`, once, if it held grants, the menu's or the client's own
(HS-302). What it had is read from the `revoke_failed` row, so it holds
across a restart of the broker; where the row was not stored, or says only
`already_revoked`, neither is sent, but for a `cut_grants` when the client's
own capabilities went with the cut. A later revoke that stops the guest sends `stopped`, as any
does.

`hostsided audit` prints the first as `revoke FAILED (by control), the guest
may still hold: profile deps-npm, grants gh.read` and the last as `revoke
applied after it had failed (by control), now deny-all`. A guest the runner
no longer has holds nothing: that revoke is `502` too, but is recorded as a
stopped sandbox's is.

**The operator's client.** `hostsided control` speaks for the person
at the terminal, over that one socket:

```sh
hostsided control ls     [--config PATH | --socket PATH] [--json]
hostsided control revoke <sandbox> [--client CLIENT] [--config PATH | --socket PATH]
hostsided control stop   <sandbox> [--client CLIENT] [--config PATH | --socket PATH]
hostsided control release <sandbox> [--client CLIENT] [--config PATH | --socket PATH]
hostsided control unprotect <sandbox> [--client CLIENT] [--config PATH | --socket PATH]
hostsided control rm-environment <client>/<name> [--config PATH | --socket PATH]
```

The socket comes from `--socket`, else from `[control]` in `--config`
(default `/etc/hostside/config.toml`; a config without it is told
apart plainly). `ls` prints a table — every string of a client's or a
sandbox's escaped, as `audit` prints its rows, a list of profiles joined by
`+`, then the sandbox's own hosts, each after a `+` (*A client's own hosts*) — or, with `--json`, the answer as it came. Since HS-88 it reads both lists: the table of sandboxes,
then, when there are any, a table of environments (`CLIENT ENVIRONMENT BUILD
BUILT RUNNER DISK_MIB USED_MIB`); with `--json`, one object with both answers'
keys, `sandboxes` and `environments`. `rm-environment` takes one argument,
`<client>/<name>`, and prints one line (`deleted environment
<client>/<name>, build <n>`). Anything from 400 up, or a socket that will not
answer, is a non-zero exit with the reason on stderr.

### Draining a host

An upgrade needs a host with nothing on it. The drain switch makes the host start no new sandboxes, so that those that run end in their own time, and the operator waits for them. It is the operator's: the three calls are on the control socket alone (a client's socket has none of them, and answers `404`, as it does for the rest of `/control/v1`). It stops nothing: running sandboxes run on, with their commands, uploads, extends and stops.

| call | |
|---|---|
| `PUT /control/v1/drain` | turns the switch on. The body is `{"reason": text, "for_secs": n}`, each key optional (an empty body is both left out). `for_secs` is a whole number from 1 to 86400, and 3600 when left out. `reason` is at most 200 characters with no control character. Anything else (a number out of range, a wrong type, an unknown key, a reason too long or with a control character) is `broker_bad_request` (400), and nothing changes. A second `PUT` while the switch is on replaces its end and its reason, and keeps its `since`: a `PUT` with no `reason` takes the old one away |
| `DELETE /control/v1/drain` | turns it off. With the switch off already, it is a 200 with the same body, and nothing is written |
| `GET /control/v1/drain` | the state, and changes nothing |

Each answer is `{"draining": bool, "since": text or null, "until": text or null, "reason": text or null, "running": n or null}`, every key always there, the middle three `null` when the switch is off. The times are RFC 3339 UTC strings, whole seconds, as a notice's `at`. `running` is how many sandboxes run or boot now, counted when the call is answered and not from the last sweep: for each configured runner, the larger of the rows of the table that say `starting` or `running` (a resume in flight included) and the runner's own list of its guests of this database's tag that are not `stopped`, added up. A runner that does not answer its list leaves the number unknown, since the table alone may miss a guest (the sweep can fail an abandoned `starting` row before it has listed the runner): `running` is then `null`, on `GET`, `PUT` and `DELETE`, never a number from the table alone, and the log says which runner. It is `null` too while a resume asked a runner for a boot and the answer was lost: the runner may still boot that guest, and shows it stopped until then. The sweep settles such a boot, and the count is a number again. The sandboxes are counted first and the switch is read after, in `GET` and in `PUT`. When the switch is on at that reading but was not on, by the same turning-on, before the count, the count is taken again (a boot may have been let in meanwhile), and is `null` after the third. So `draining: true` with `running: 0` says that nothing ran and nothing could start, and a `PUT` whose own time ran out during a slow list answers `draining: false` (the middle three `null`).

**It ends by itself.** `until` is written in the database with `since` and `reason`, so a restart of the broker in the middle keeps the switch and its end. At `until` the switch is off, with no call: `GET /v1/status`, the refusals and the metric read the one time. A broker started with no `[control]` has no call to turn the switch on or off, but one a config before it left in the database holds until its time (the start's log says so, and that nothing can end it sooner).

**What it refuses.** While the switch is on, nothing boots: a create (from an environment, a copy of a stopped sandbox, a `source.git` one, and so an import and an environment build, which are creates) and a resume of a stopped sandbox. A resume of a sandbox that runs boots nothing, and is as it was, as is every other call on a running sandbox, a stop and a delete too. A boot admitted before the switch goes on. A call that does not wait is refused at once: `broker_quota` (403), as a full host's, with **`cap: "draining"`** in place of `capacity` and **`until`**, the time the switch ends (RFC 3339), beside `cap`; a client can tell "an upgrade, back soon" from "full". The message names that time, and **shows the operator's `reason` to the client**, as `/v1/status` does: it is text the operator chose for clients to read, so it holds nothing private. The drain is judged before the other caps.

**A call with `wait_ms`** waits in the queue a full host has (*Waiting for room*), the runner's `capacity` queue, first come first served, and goes on when the switch ends, whether by its time or by `DELETE`. `/v1/status`'s `waiting` row says `waits_for: "draining"` for it (`hostside_waiting_calls` keeps `capacity`). The queue wakes by itself at the switch's time, with nothing else happening; a `PUT` or a `DELETE` wakes it at once to the new time. When its `wait_ms` runs out first, the call answers the last refusal it waited on: `broker_quota`, `cap: "draining"`, `until`, and the message `waited N s and this host is still draining, until …`. A call that waited for a running place and finds the switch on when the place is free waits for the switch then.

**No create slips through between the switch and a boot.** A create's `starting` row and a resume's claim are written under the same hold of the database as the check of the switch, and `PUT` writes the switch under that hold. So a call either saw the switch on and was refused, or has its row before the `PUT` is answered, and the `running` of the answer counts it: the answer never says less than what was admitted before it.

**To everyone.** `GET /v1/status` has a key `draining`, always there: `null` when the switch is off, else `{"since", "until", "reason"}` (`reason` `null` when none was given), the same times. `hostside status` prints a `draining` line while it is on. The gauge `hostside_draining` is 1 while the switch is on and 0 otherwise, read when `/metrics` is, from the same time the refusals are judged by.

**The operator's command** is `hostside drain [--for DURATION] [--reason TEXT] [--wait]` and `hostside drain --off` (docs/cli.md, *drain*). It speaks to the control socket, from `--sock`, else `$HOSTSIDE_CONTROL_SOCK`, and never `$HOSTSIDE_SOCK`. With `--wait` it exits 0 only on an answer with `draining: true` and `running: 0`; an answer of `draining: false` first (the time ran out, or someone turned it off) is exit 1, whatever runs; a `running` of `null` is not known, so it keeps waiting, says so once, and names nothing; and if the switch ends with it, that is exit 1.

## Changing the config

A reload (`hostsided --reload`, which `systemctl reload hostsided` runs; docs/config-cookbook.md,
*Changing the config without a restart*) puts the file in force in the running broker. **It does
to a running sandbox what a restart on the same file does, and cuts no open call.** So what a
changed config does to what runs is one set of rules, a restart's:

| you change | a sandbox that exists already |
|---|---|
| a profile's `open_secs`, or `network_open_secs` | goes by the new time from the next sweep (*The network clock and profile limits*). A shorter one can close its network then |
| `idle_secs`, `persistent_unused_secs`, `evictable` | goes by the new value from the next sweep. A shorter time can stop or delete it then (a delete for time only once its warning has stood, *Persistence and reminders*) |
| a profile's hosts, or a client's profiles | with named network grants: gets the new hosts at once (*Network grants*). Without: keeps its hosts until its next change of network, its resume, or the end of its window |
| a client's `grants` | keeps those it holds until its next change of grants, one's timed end, or its resume; those go by the new list |
| `timeout_max_ms`, `extend_max_ms` | keeps the end it has. Its next extend, resume and command go by the new limit |
| a budget, or `[limits]` | is not ended or slowed. Its next call goes by the new numbers |

Every decision reads one whole version of the config. A call open at the swap goes on under
the version it began with; the next call, a queued call at its turn and the sweep's next pass
read the new one. `long_calls_max` and a client's upload places are resized: a smaller number
cuts no call, and new ones are refused, or wait, until enough have ended. Running sandboxes with
named network grants are sent their network by the new version as at a start: under each one's
lock, after any call that read the old version under it, a create booting on the old hosts
included. A runner that refuses leaves the rest served, and is tried again; one that hangs holds
up the rest until the call to it times out (three minutes).

**Needs a restart**, which cuts every open call: `db_path`, `metrics_listen`, `[runners]`,
`[control]`, `secret_patterns_extra`, `sweep.interval_secs`, adding or removing a client, and a
client's `listen` and `runner`. A reload refuses a file that changes any of them, whole: nothing
changes, and each such key is named with why. So is a file with any problem `--check-config`
would find. Either the file on disk is in force, or the reload has said it is not.

What is in force is `in-force.json` beside `db_path` (0600): the sha256 of the bytes, when they
took effect, and what the last reload came to. Each reload that applies writes a `config` row in
the audit (*The audit*); so does a start on other bytes than the last row's.

## Metrics

Counters for requests by op and status, refusals by code, sweep actions
(`persistent_delete`, `disk_pressure_delete` for the sweep's disk-pressure
evictions, `environment_delete` for an environment's, `environment_gone`
for an environment whose disk its runner no longer had, `owed_disk_delete`
for a disk awaiting deletion that it deleted, `returned` for a `gone`
sandbox that is `stopped` again, `idle_stop`, `cut_network`, …),
orphans found, creates undone,
streams cut at the cap, unacked and stale notices, and CPU ms per client
this month.

`hostside_refusals_total{client,code}` has every code a call can be
refused with (*Refusals*, and `broker_client_gone`) at 0 for every client
from the start, so a rule's `increase()` sees a code's first refusal.
`broker_stream_cap` is not among them: it is a stream's last line, counted
by `hostside_stream_truncated_total`.

**Whether the sweep still runs.** When the sweep is on (`interval_secs`
above 0), `hostside_sweep_last_end_timestamp_seconds` is a gauge: the
wall clock's time, in Unix seconds, at which the last pass ended; 0 from the
broker's start until its first pass has ended. A pass that never ends moves
it no further, and everything a pass does stops with it (the idle stops,
the network cut, the runner's gauges below, which then keep their last
values): alert on its age, `time() - …` over a few intervals.
`hostside_sweep_seconds` is a histogram of a pass's time (`le` 0.1,
0.5, 1, 5, 15, 30, 120 and `+Inf`).

**How long calls take.** Two histograms, with the same buckets (`le` 0.01,
0.05, 0.25, 1, 2.5, 5, 15, 60, 180 and `+Inf`); a series appears with its
first observation, since which steps an op takes is the code's to say.

| histogram | |
|---|---|
| `hostside_request_seconds{op}` | a call's time from its request to its answer, by the op the request counter has; a streamed answer's is to its head. Not observed: a call that asked to wait (`?wait`: a notices long-poll, a command's wait, whose time is the client's choice), and a call refused as the caller's own (any 4xx: counted in the request and refusal counters). A 5xx is observed: its caller waited for it, so a runner call that ran into its limit shows as the op's tail |
| `hostside_step_seconds{op,step}` | each step of a call, as its `Server-Timing` named it (`runner`, `boot`, `clone`, `exec`, `files`, `stream`), whatever the call's status |

When at least one client has configured grants,
`hostside_cap_refusals_total{client,word}` counts the closed capability
service refusal words in ended sessions. The session audit keeps the same
grant counters; no grant name is a metric label.

`hostside_cpu_ms_month{client}` is a gauge: the client's active CPU ms this
UTC month as the ledger holds it, its ended sessions and its running ones up
to the sweep's last charge (*Budgets and caps*). Each sweep sets it, after
its charges, and its `# HELP` line says so; `hostside_usage_lost_total` has
one too, which says what it lacks.

`hostside_tainted_open{client}` is a gauge: the client's running
sandboxes that are tainted and either not on `deny-all` or holding a grant
whose configured `egress` is true. It reads the stored profiles, not what
they count as now: a profile since removed from config, and a stored list
that now counts as `deny-all` (*Profiles that compose*), count as not on
`deny-all`, since a running proxy keeps the names it was given until the
sandbox's next change, resume, cut, revoke or stop; any other list of two or
more is not on `deny-all` either, its union never being empty. Each sweep
computes it with the other per-client gauges.

`hostside_long_calls{client}` is a gauge: the client's long calls open
now, out of its `long_calls_max` (*Long calls*). It is read when `/metrics` is.

`hostside_waiting_calls{client,cap}` is a gauge: creates and resumes waiting
for room now, by client and `cap` (`running` or `capacity`).

`hostside_foreign_sandboxes` counts the guests on a runner that are
not of this database's tag. `hostside_left_guests` is a gauge, 0 from the
start: this broker's own guests that the last pass left on a runner because
nothing says anybody decided to end them (*A guest the broker left*). Above 0,
the log says which. Both count only the runners that answered that pass's list:
while one does not answer, its guests are missing from them.

**The runner's health**, per configured runner, labelled `runner` (its name
in config) and nothing else. Every sweep reads it, from the runner's
`GET /v1/health` and the sweep's own `GET /v1/vms`; a scrape never asks the
runner anything, and reads what the last sweep left (every `interval_secs`,
2 minutes by default; none at all while the sweep is off). So each of them
can be one sweep old: a runner whose limits or `slots` changed by a reload
(docs/runner.md, *Changing the limits without a restart*) shows it from the
next sweep. Each has a `# HELP` line that says so.

| gauge | at the last sweep, so up to one sweep old |
|---|---|
| `hostside_runner_up` | 1 when the runner answered both, else 0 |
| `hostside_runner_slots_free` | its health's `slots_free`: guests it can start now |
| `hostside_runner_guests_running` | the guests its list shows not `stopped` (`starting`, `running`, `stopping`), as its health's `running` counts them |
| `hostside_runner_state_free_bytes` | `state_free_bytes`: room on its state filesystem |
| `hostside_runner_disks_bytes` | `disks_bytes`: every guest's disk size, summed, running or stopped |
| `hostside_runner_mem_available_bytes` | `mem_available_bytes`: the lesser of the host's and its cgroup's |
| `hostside_runner_mem_budget_free_bytes` | `mem_budget_free_mib` in bytes: what of the runner's memory budget (its admission of guests, `limits.mem_budget_mib`) no guest holds; a create or start is refused `capacity` when its guest does not fit |
| `hostside_runner_kvm` | 1 when the runner's `/dev/kvm` is a character device, 0 when not; absent for a runner older than the field |

A runner that did not answer both is `up` 0 and has none of the other seven
until it does, rather than figures from an earlier pass.

`hostside_guest_ends_total{reason}` counts each session's end the
broker learns of, once (a stop that finds a session the sweep already
recorded counts nothing). Every word is there from the start, at 0. Where
the runner's `last_end` says the guest ended on its own or under it, its
word wins: a stop that finds the guest ended by its deadline is a
`timeout`.

| `reason` | the end |
|---|---|
| `timeout` | the runner's deadline (`deadline`) |
| `crash` | the guest crashed, or a halt ran out of grace and it was killed (`crash`, `killed`) |
| `out_of_memory` | the host's OOM killer killed the guest's VMM (`out_of_memory`); a runner from before this word says `crash` |
| `host_restart` | the runner was stopped or restarted under it (`runner_restart`); a runner that is stopped halts the guest first |
| `halt` | the guest halted on its own, and the sweep saw it (its notice says `sweep`) |
| `stop` | the client's own stop |
| `delete` | a delete of a running sandbox: the client's, or the sweep's of an unused persistent one |
| `idle` | the sweep's idle stop |
| `cut_network` | the runner would not cut its network, so the sweep stopped it, or a control revoke did (its fallback) |
| `create_failed` | a create that failed once its guest ran (the clone, the workspace), stopped and deleted again |
| `create_undone` | a create whose client hung up before the answer, deleted again |
| `stray` | a guest the runner ran that the table did not count as running, stopped by the sweep, or a resume's boot whose answer the broker never heard, recorded once its guest has ended — with no end the runner can show, as a lost usage (*Sweep*) — (the row's `boot_asked_ms`) |
| `gone` | the runner no longer had a running sandbox's guest |
| `other` | an end the runner gave a word the broker does not know |
| `control` | the control socket's stop (`POST /control/v1/sandboxes/{name}/stop`); its series is there from the start only when `[control]` is configured (*Control socket*) |

`hostside_usage_lost_total` counts each session whose active CPU the
broker could not charge because it was not known (HS-230): what it used
after the sweep's last charge of it, all of it when none was charged. That is
an end ledgered
with no usage or with a CPU the runner never read, and a running sandbox whose guest its runner no longer had —
that one's end is recorded by no row at all (no `session` audit row, no
ledger entry; both are written if the guest comes back, *A sandbox that comes back*), so the counter, with `hostside_guest_ends_total{reason="gone"}`
and the row's `gone`, is what an operator reads. No labels; 0 from the
start; once per session, counted only once the transaction that ledgered
its end has committed, so an end that fails and is retried counts once
(the audit's `session` row for the first case says `usage_lost: true`,
*The audit*; *Budgets and caps* says what is charged).

`hostside_commands_total{client,outcome}` counts each command's end
once, whoever records it first (its stream, a wait, the watcher, a stop),
by a closed `outcome`, every one at 0 for every client from the start: the
first that holds of `lost` (the guest ended under it), `oom`,
`signal` (a kill, a timeout), then `ok` (exit 0) or `nonzero`, and
`spawn_failed` (the agent could not spawn it). `hostside_commands_capped_total{client}` counts commands whose agent log reached its cap, once at their end, independently of their outcome. `hostside_stream_truncated_total{client,op="cmd"}` counts a cut command stream once whether the broker stream cap or agent log cap cut it.

`hostside_proxy_refusals_total{client,word}` sums the refusals in each
ledgered session's names (*The audit*) by the proxy's closed refusal word
(docs/runner.md, *Refusal words*: `greeting` … `not_tls`), every one at 0 for
every client from the start; a word the runner gives that is none of them is
not counted. A `warned` count is not a refusal and is not in it. No name is a label.

`hostside_control_actions_total{action}` counts what the control
socket did (*Control socket*), at 0 from the start when `[control]` is
configured: `revoke` (a swap to `deny-all`, or a stopped sandbox's stored
profile forced closed), `revoke_stop` (a revoke whose swap the runner
refused, and the fallback's stop), `stop` (the emergency stop, including one that only holds an already stopped sandbox), `release` (a hold cleared), `unprotect` (a protect cleared), `environment_delete` (an environment deleted), `drain` (the drain switch turned on, or replaced) and `drain_off` (turned off, from on).

`hostside_draining` is a gauge, 1 while the drain switch is on (*Draining a host*) and 0 otherwise, whatever `[control]` says; it is read when `/metrics` is, and agrees with what `/v1/status` shows and the creates and resumes are refused by.

`hostside_create_seconds{client}` is a histogram (`_bucket{le=…}`,
`_sum`, `_count`; `le` 1, 2, 3, 5, 10, 30, 60 and `+Inf`) of a create's time
from its request to its guest running (the disk made or copied, the boot,
the agent's `ready`; the clone after it is not in it). Only a create that
reached running is observed.

Every label is a closed word or a client's name: no profile's name is a
label, so a list of profiles adds none.

## Tests

- **Unit:** the rules (forced fields, refusals, tightening order, the
  secret-shape check, the paths a client sends), the frame codec and bodies
  (`hostside-proto`), the UTF-8 carry of stream lines, the table's migration and
  counters.
- **Integration:** a fake runner (`crates/broker/tests/common/fake_runner.rs`): the
  runner's API on a Unix socket, guests in memory, and behind `open` a fake
  agent (`crates/broker/tests/common/fake_runner/agent.rs`) speaking the real protocol
  through `hostside-proto`: scripted commands, detached commands with logs,
  `attach`, `wait`, `cmds`, `cmd_kill`, pruning, files in memory, the
  refusal words. Knobs: fail the next call (or the next of one key), delays,
  a guest that cannot boot, no room, a full disk, a directory, a symlink, a
  read-only workspace, a crash, a runner's restart, an OOM kill, a log at
  the agent's cap, a spawn that fails, a character split across frames, the
  names a session's proxy saw (`last_end.usage.names`). `SBX_LOG=debug`
  shows the broker's log in a test.
  - `crates/broker/tests/broker.rs`: listeners (the peer's uid), routing, ownership, create (the
    runner's body, the clone), commands and their lines, the command list,
    waits, tails, timeouts and their re-arm at a broker's start, files and
    the agent's refusals, network, stop and resume (with `disk_mb`), caps
    and their `cap` words, status, the refusal mappings, `--check-config`.
  - `crates/broker/tests/sweep.rs`: every row of the sweep's table, notices,
    the runner's health in the metrics and every session's end by its reason.
  - `crates/broker/tests/long_calls.rs`: the cap holds per client, other clients and the
    broker's own calls are not counted, every kind of long call takes a
    slot, a call that ends frees it, a client that hangs up frees it at
    once, and a command whose client hangs up runs on and is recorded.
  - `crates/broker/tests/taint.rs`, `crates/broker/tests/taint_log.rs`: taint and its log line.
  - `crates/broker/tests/own.rs` (*A client's own capabilities*): the part
    reaches the runner on a create and a resume and no database file nor
    audit row holds a byte of a definition; who may; the shape and the size;
    a body over the runner's 64 KiB; an older runner, failing closed; the
    gateway's refusal in its closed forms, and counted; the audit and the
    admin's lines; a copy of a revoked sandbox.
    `crates/broker/tests/own_log.rs`: alone in a binary (as `taint_log.rs`),
    that the part goes with every attempt of a retried and of a waiting
    create, and that the broker's log, every file under its directory and
    every audit row hold none of it.
  - `crates/broker/tests/observe.rs`: a call's id reaches the runner with
    every call made for it and the broker's own calls carry none; every
    refusal code at 0 from the start; a sweep's pass leaves its end and its
    time; a call's time and its steps' are kept, a wait's and a 4xx's are
    not.
  - `crates/broker/tests/audit.rs`: the audit: a row per kind with what
    was asked and nothing of the content, a refusal by its code alone, a
    session's names, retention, the admin commands and their filters, the
    database's mode, and the three metrics beside it;
    `crates/broker/tests/audit_log.rs`: nothing it keeps reaches the log.
  - `crates/broker/tests/environments.rs` (*Environments*): every refusal of
    a `PUT` by its checks, and the seal's `broker_refused`, each sealing
    nothing and leaving the sandbox as it was: a revoked
    sandbox, one the runner has running while the table
    has it stopped, one whose resume the runner has queued behind a copy, one
    made from the environment it would replace, and a `grants` default past
    the menu's grants of a sandbox with none by a `tighten-only` client (the
    same `PUT` with no list succeeds, and a create from it that names none is
    refused for the client's default set while one with `"grants": []` is
    made); a runner without
    the seal call (`broker_upstream`, the row not `gone`); a seal whose
    answer is lost after the guest was sealed, and a commit that fails after
    the seal (`broker_upstream` and `broker_internal`; in each the sandbox
    kept, its resume `broker_refused`, the `PUT` sent again makes the
    environment); a `PUT`
    and a `DELETE` held behind a create from the environment whose runner
    answer is held, and what each create then copied and was judged by; the
    replaced disk's delete made to fail (the sweep deletes it, or with the
    sweep off the next `PUT` of any name does, and is `broker_upstream` while
    it cannot); a lost answer sent again (`broker_not_owner`, `made_from`);
    another client's environment `broker_not_found` at every call; the cap
    and a lowered cap; a create's defaults by group and its judging against
    the kept sandbox; the grown copy and a shrink refused; `stale` in its
    three steps and down a chain; the origin in the object, the list and
    `/v1/status`; the disk-pressure order, the second read and `evictable`;
    the orphan rule; the control socket's list and delete; `--check-config`
    refusing `environments_max` without `persistent_allowed`; each delete of
    an environment's disk sent with its sandbox's `logs_until`, and that
    sandbox's console read after the environment is replaced and deleted; an
    environment whose disk is gone, found by the sweep and by a create; a
    create from an environment on another runner than its client's; an
    inherited size over a lowered `disk_mib_max`; the order of each list of
    checks; a disk a sweep's list left out but its runner still holds,
    kept; a `DELETE`'s name judged before its wait and the environment after
    it; an environment, and a disk awaiting deletion, on a runner gone from
    the config.
  - `crates/broker/tests/profiles.rs` (*Profiles that compose*): each
    refusal of a list, and the order where two apply, at a create, a
    profile change and an environment's `PUT`; the union the runner is sent
    at a create, a change and a resume; the switch rule both ways under
    each `widen` setting, and for a revoked sandbox, for a profile change,
    a `source.from` and a create from an environment; a `source.git` host
    in one profile of a list; the limit as the smallest of a list's, its
    clock kept from list to list, and its warning given again under a new
    limit; a listed profile removed from the config, at a resume, a change
    and a copy; a list saved while it passed, then a member reconfigured
    `mode = "allow-all"` (and, in turn, `mode = "deny-all"`, and the union
    widened past 100): the resume boots on `deny-all`, an upload is not
    refused as under `allow-all`, a switch under `tighten-only` allows only
    `deny-all`, a copy and an environment's `PUT` are judged against
    `deny-all`, a running one's resume swaps it to `deny-all` and clears its
    clock, the sweep cuts a running one at its list's limit (a removed
    member counting as one without `open_secs`, so `p` at 120 and a removed
    `q` at 1800 still cut at 120) and the gauge
    counts it until then; a profile change on a stopped sandbox with a bad
    body is `broker_not_running`; the key rule in the sandbox object, each notice, each audit
    row, the control socket's list and a revoke's answer, and a client that
    names one profile seeing every key it saw before.
  - `crates/cli/tests/build.rs` (*since HS-89*): `hostside environment
    build` (docs/cli.md) against the real broker and the fake runner: the
    calls of each step and their bodies, the digest sent as `recipe`,
    `--if-changed`, each check before a guest boots refusing with no create
    sent (an `allow-all` build profile by `allow_all_profiles`, and a
    status without the key), each failure after the create leaving the
    sandbox kept and stopped with no `PUT`, a refused `PUT`, a lost `PUT`
    answer sent again, a signal at each stage, the exit and the `--json`
    object of every path, and a build on another environment. By unit test
    in the library: the digest's vectors, the recipe's refusals
    (docs/recipes.md), and a command object's failure line in its order.
    `allow_all_profiles` in `crates/broker/tests/broker.rs`'s
    `status_has_the_stable_keys`, and the contract goldens that hold a
    status re-recorded. A build in a real guest is the proof's
    (`scripts/kvm_proof.sh`, HS-90).
- **Contract fixtures:** one JSON file per scenario. The file's top level is
  an **array** (not an object) of `{request: {method, path, query, body_json | body_b64}, response:
  {status, body_json | ndjson: [lines] | body_b64}}`. There are no auth
  headers anywhere.
  - `contract/broker/`: client ↔ broker, recorded by running the **real**
    broker against the fake runner, so the two can't drift. Re-recorded on
    purpose for step 3 (`UPDATE_CONTRACT=1`).
  - `contract/runner/` (planned, not done; the directory does not exist): real runner exchanges recorded by step 2's
    proof, and the fake runner checked against them.
- **Live smoke:** `scripts/broker_smoke.py`, against a running broker, by
  hand.

## Inside the guest

docs/engine.md is the spec of the guest: the image (Ubuntu 24.04, git,
Rust, Node, Python), the agent that is its PID 1, the workspace mounted at
`/work` (the sandbox's directory is `/work/sandbox`), and the bridge on its
loopback that is its only way out.

- **There is no privilege boundary inside the guest.** Commands run as the
  sandbox user (uid 1000) with passwordless `sudo`; `sudo: true` runs a
  command as root. The guest (and the runner's jail around it) is the only
  boundary.
- The workspace holds the overlay of the root's changes too, so what a
  command installs lasts with the workspace; the agent's caches
  (`CARGO_HOME`, npm's, pip's) live there.
- The overlay and the agent's own records are in `/work/.sb`, and a command
  that walks `/work` does not reach them: an empty tmpfs of its own covers
  that name in the guest. So `chmod -R` or `chown -R` over `/work`, even
  as root, succeeds and changes nothing the agent keeps (nor does one over
  `/`), and
  `rm -rf /work/.sb` fails (the mount is busy) and removes nothing
  (docs/engine.md, *The boot*, step 7). A root command that needs the real
  one takes the cover off in a mount namespace of its own
  (`unshare -m sh -c 'umount /work/.sb && ...'`), as an export's and an
  import's helper do; one that unmounts the cover for the whole guest
  reaches it too, and a `.sb` the next boot does not find root's in mode
  `0700` is removed, with the overlay, and the boot says so on the console
  (*The console*).

## Out of scope for the MVP

- A network request log. The proxy logs counts and refusal words alone,
  never a name a guest asked for; since 2026-11-29 (ADR-0009) it counts the
  names per session for the private audit (*The audit*), and since
  2026-12-09 (ADR-0010) the same counts go to the sandbox's own client on
  request (*The network counts*): never their addresses, times or bytes,
  and no request one by one.
- Approvals for widening a profile.
- Conformance test notices.
- Any model in the broker.
- Deploy automation.
- What a capability does. The broker carries grants by name and reads
  nothing of them; the gateway and its tools are [docs/cap.md](docs/cap.md).
- `stdin` for commands (the agent takes `stdin` frames already; `/v1` sends
  none).

## Open

- Final name.

## Settled

- **Clients connect over unix sockets.** The TCP listener, its tokens and
  `hostsided gen-token` were removed on 2026-11-29. A second broker, for
  one client alone, was rejected: it would split the ledger and the sweep.
- **The provider** (proposal 0003): Vercel Sandbox was a trial pick; since
  step 3 the broker drives its own runner and guests, and nothing of Vercel
  is left in it.

## How a client uses it

- **A typical flow:**
  1. create under `github` with `source.git` (the broker clones with
     `--depth 1` and no submodules);
  2. switch to `deny-all`, or to a `deps-*` profile to add a dependency, then
     back;
  3. builds and test runs `detach: true`, read with `?wait=<s>`, the command
     list and `?tail_bytes`, so that no single call has to last as long as
     the build.
- **Calls from one client are alike.** The broker doesn't care which of a
  client's processes creates a sandbox or switches its network.
- **One sandbox, one owner.** Who owns a sandbox within a client is the
  client's rule; the broker only knows the client.
- **Output from the VM is untrusted.** A client should cap it and label it
  untrusted before any model sees it.

## History

*Draft, 2026-11-08. Revised 2026-11-29 for step 3 of proposal 0003 (the
numbered proposals under `docs/proposals/` are this repository's design
records): the broker no longer drives Vercel Sandbox. It drives a **runner**
on its own host ([docs/runner.md](docs/runner.md)), which starts Firecracker
guests, and, through the runner's `open`, the **guest agent** inside each
one ([docs/engine.md](docs/engine.md)). `/v1` keeps its paths, its identity
by listener and its rules; what changed for a client is noted where it
applies in the body.*

The gateway's optional `[own] ceiling` config table sets the host's maxima for a client's own capability: `per_minute`, `concurrent`, `body_max_bytes`, `response_max_bytes`, and `max_secs`. A definition that asks for more is refused; omitted keys take the host limit. Ceiling refusals at call time identify the number and its source; their error codes are unchanged. See [the gateway reference](docs/cap.md#the-menu-etchostside-gatewayconfigtoml).

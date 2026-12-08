# 0004: Persistent in–out capabilities and long-lived guest daemons — broker groundwork

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/engine.md](../engine.md), [docs/cap.md](../cap.md)) say what is built.*

| | |
|---|---|
| **Status** | Stages 1–4 implemented, reviewed, merged to `main`, and proven live under Firecracker KVM (2026-12-01, 23/23 checks via `scripts/kvm_proof.sh`). Stage 5 (the capability service) is [proposal 0005](0005-capability-gateway.md). Re-read against the code on 2026-12-02 (§11, *Code against this proposal*): the code holds what stands here, and `SPEC.md`, `docs/engine.md` and `docs/runner.md` now describe it. The in-guest user split (`G-13`, `H-14`, `R-13`'s isolation) was withdrawn on 2026-12-01 (§12) |
| **Owner** | the repository owner |
| **Author** | Gemini 4 Carbon, 2026-11-30, from design discussion with the owner |
| **Builds on** | [SPEC.md](../../SPEC.md), [docs/engine.md](../engine.md), [docs/runner.md](../runner.md); proposal 0001 (`P-1`–`P-7`, `R-5`) and proposal 0002 (`P-8`–`P-10`), whose ids are in [README.md](README.md); [proposal 0003](0003-off-vercel-the-engine-and-the-guest-half.md) (`G-7`–`G-10`, `H-5`–`H-9`, `Q-18`, `Q-24`, `Q-26`, Slice 2); [ADR-0006](../decisions/0006-detached-commands.md)–[ADR-0009](../decisions/0009-a-private-audit.md); and the 2026-11-30 design discussion with the owner |
| **Review** | held 2026-12-01, with a follow-up adversarial re-review and a live KVM proof (§11) |

## 1. Summary

Today a sandbox is an isolated compute box: its owning host process sends
discrete commands and tarballs **in** over `open` (`vsock 2500`), public TLS
streams go **out** by hostname through `hostside-proxy` (`vsock 1080`), and no
credential ever enters the guest (`P-1`).

Two converging goals ask more of that boundary:

1. **Capabilities across the VM wall.** Code inside a sandbox (and host-side
   agents themselves) needs narrow, metered, token-backed operations — pushing
   a git branch or pull request (`Q-24`), calling a model under a token
   ceiling, fetching or searching the web through another service on the host, publishing
   rich artifacts, or calling back into scoped state owned by the host agent
   itself — without putting a credential in the guest or punching holes in
   `hostside-proxy` (`H-6`).
2. **Moving agent runtimes into the sandbox.** Rather than keeping a heavy
   agent process on the host driving a dumb shell over `/v1`, an owning host
   process can shrink to a thin event/chat bridge while each workspace runs a
   persistent, self-modifiable daemon *inside* its microVM — woken on demand,
   addressed over an inbound stream, calling outbound capabilities under
   explicit security grants, and walled off by guest UID from untrusted
   repository builds (`cargo test`, `npm test`) running in the same VM.

This proposal defines the **tool-agnostic groundwork inside this repository**
(`hostside-frame`, `hostside-proto`, `hostside-agent`, `hostside-runner`, `hostsided`, and a
small per-guest `hostside-gateway-front` binary) that makes both directions general:

- **Outbound capability pipe (`vsock 1081`)** — a framed byte-stream door out
  of the guest (`hostside-agent` → `hostside-gateway-front` → host capability service), with
  structural slot-UID identity, hot-restartable upstream daemons, and zero
  changes to `hostside-proxy`.
- **Opaque grant lifecycle & principal stamping** — `hostsided` owns
  which grants a sandbox holds, stamps `(agent, sandbox, session)` out of
  band, ties grants into taint accounting and `control revoke`, and records
  summary counts in the 30-day private audit (`ADR-0009`), without learning
  what any capability means.
- **Inbound persistent stream (`0003` Slice 2; command `stdin` deferred)** —
  persistent bidirectional connections from the owning host process through
  `hostside-agent` to a daemon listening inside the guest, with I/O-driven idle
  tracking so quiet streams still scale to zero.
- **Boot-launched daemon & read-only code mounts** — launching an in-VM agent
  daemon at boot (as the sandbox user, like any command), plus an optional
  read-only third drive (`/dev/vdc`) so fast-moving daemon code ships in under
  a second without rebuilding the 4 GiB base image. *(Amended 2026-12-01: the
  in-guest UID split that was here is withdrawn; everything in a guest holds
  that guest's grants, `P-15`.)*
- **Per-agent session & idle overrides** — letting daemon-backed workspaces
  stay warm past the global 10-minute idle cut and 30-minute session cap.

Once these five primitives exist, adding a new capability (`git.push`,
`llm.complete`, `web.fetch`, `artifact.publish`, or a callback into the owning
process) requires **no further changes to `hostsided`, `hostside-runner`, or
`hostside-agent`**.

---

## 2. Context

### 2.1 What exists today

`SPEC.md`, `docs/engine.md`, and `docs/runner.md` define the deployed Slice 1
stack:

- **`hostsided`** (`crates/broker`) serves `/v1` on one Unix socket per
  agent (`SO_PEERCRED`), enforces switch rules (`tighten-only`, `own-profiles`)
  and secret-shape checks, keeps cap-group ledgers and a 30-day private SQLite
  audit (`ADR-0009`), runs a 2-minute sweep, and exposes `/control/v1` for
  fleet listing, live network revocation, and emergency stop. It dials nothing
  on any IP network.
- **`hostside-runner`** (`crates/runner`) manages Firecracker jails, sparse
  `work.ext4` disks, cgroup v2 memory/CPU accounting, and monotonic deadlines
  (`H-7`). It depends on `hostside-frame` alone and links no parser of guest bytes
  (`H-8`).
- **`hostside-proxy`** (`crates/proxy`) runs as one unprivileged, cgroup-bounded
  process per running guest (`ADR-0007`), serving `v.sock_1080` (`SOCKS5` by
  hostname to port `443`, global unicast only, `H-6`).
- **`hostside-agent`** (`crates/agent`) is static musl PID 1 in the guest: checks
  and mounts `/dev/vdb` at `/work`, pivots onto an overlayfs root, serves
  control frames on `vsock 2500`, and runs the `127.0.0.1:1080` bridge.

### 2.2 Where Slice 1 hits a wall

1. **No authenticated or local-service verbs out of a VM.** `hostside-proxy` speaks
   raw TLS streams to public hostnames on port `443`. It cannot attach a
   host-held token (`P-1`), enforce an API route template or cost ceiling, or
   reach a service on the host (`H-6` rightly forbids host and private network
   addresses).
2. **Host-side agents still hold their own API keys.** Moving external keys
   (GitHub, search, model providers) behind one host capability service
   removes credentials from agent configs as well as from guests, while
   allowing the same capability to be granted to either by config.
3. **Callbacks to the owning process lack principal plumbing.** When a VM
   calls a capability provided by its owning host process (for example,
   reading that workspace's own channel history or publishing an artifact),
   the provider needs an unforgeable `(agent, sandbox)` claim. Today
   `hostside-runner` knows only `v-<tag>-<n>` and never sees `sw-<agent>-<n>`.
4. **No persistent inbound RPC or in-guest privilege split.** Inside the guest
   today, every non-root command runs as `uid 1000` with passwordless `sudo`
   (`ADR-0004`), and `/v1` has no `stdin` or stream upgrade (`0003` Slice 2).
   If an agent's own loop runs inside the VM alongside untrusted repository
   tests (`ADV-2`), `uid 1000` could otherwise call the capability socket
   directly, read daemon state on `/work`, or tamper with the daemon binary.

---

## 3. Goals and non-goals

- **G-11 Tool-agnostic engine and broker.** `hostsided`, `hostside-runner`,
  `hostside-agent`, and `hostside-gateway-front` know nothing of GitHub, model APIs, search
  engines, or chat protocols. Capabilities are opaque grant entries here and
  implemented in a companion capability service and its upstream providers.
- **G-12 Symmetric, grant-governed in–out channels per VM.** An owning host
  process can open persistent streams **into** a daemon in its VM, and the VM
  can make persistent capability calls **out** (including back to its owning
  process) governed by live-revocable grants and unforgeable principal
  stamping.
- ~~**G-13 In-guest separation between daemon and untrusted builds.** A VM can
  run a trusted workspace daemon under a dedicated UID that alone can reach
  the capability socket and private daemon state, while running untrusted
  commands/tests under a separate unprivileged UID without blanket root
  escalation.~~ — *withdrawn (2026-12-01, owner's decision): the in-guest user split is dropped; see `P-15`, `K-18` and §12.*
- **G-14 Independent daemon restarts and lifecycle decoupling.** Restarting or
  redeploying the host capability service does not drop listener sockets in
  running VMs or force VM restarts; capability grants are not cut by
  `hostside-proxy`'s 15-minute `network_open_secs` timer, yet are cut immediately by
  `control revoke`.
- **G-15 Unchanged `/v1` baseline.** Agents and sandboxes that configure no
  grants, streams, or UID overrides behave exactly as in `SPEC.md` today, and
  all existing `contract/broker/` goldens remain byte-identical (`R-5`, `G-7`).

- **NG-11 Upstream capability schemas and adapters.** Route templates,
  `git-receive-pack` ref checks, JSON token-budget accounting, and artifact
  hosting belong to the capability service's own specification, not to
  `hostsided`.
- **NG-12 Credentials, models, or content decisions in the broker or runner.**
  Neither `hostsided`, `hostside-runner`, `hostside-proxy`, nor `hostside-gateway-front` holds
  an external token or runs a model (`P-1`, `P-2`, `H-5`, `H-8`).
- **NG-13 Exceptions in `hostside-proxy` or the address rule.** `hostside-proxy` and `H-6`
  remain untouched; no magic hostname or private-IP carve-out is added.
- **NG-14 Memory snapshots as a prerequisite.** Scale-to-zero on `work.ext4`
  with ~1.8 s boot (`ADR-0002`) remains the persistence baseline.
- **NG-15 Multi-channel or multi-tenant packing inside one VM.** Each workspace
  (for example, one per channel) keeps its own microVM, cgroup budget, and
  `work.ext4` disk with scale-to-zero on idle (`Q-32`). *(Amended 2026-12-01:
  the in-guest UID separation this item mentioned is withdrawn, `P-15`.)*

---

## 4. Principles

`P-1` to `P-10` stand. Four more govern this layer:

- **P-11 Capabilities are a facade on a separate port, never a proxy
  exception.** A guest reaches capabilities over a dedicated vsock port
  (`1081`), naming an operation on a closed menu rather than a destination
  host. `vsock 1080` stays raw public TLS by name (`H-6`).
- **P-12 Parse guest bytes only in disposable per-guest processes.** Applying
  `ADR-0007` a second time: framing and HTTP bounds on `vsock 1081` are parsed
  in a per-guest unprivileged `hostside-gateway-front` process holding zero secrets,
  never in root `hostside-runner` and never directly in the singleton token-holding
  service (`H-8`).
- **P-13 The broker stamps the principal; providers never trust the caller.**
  `hostsided` is the one component that maps `sw-<agent>-<n>` to
  `v-<tag>-<n>`. It supplies `(agent, sandbox, session)` out of band with the
  sandbox's grants, and the capability service asserts that principal to
  providers.
- ~~**P-14 Inside a shared guest kernel, capabilities bind to a UID, not
  loopback.** Loopback TCP (`127.0.0.1`) is reachable by every UID in a network
  namespace. Where a guest runs both a trusted daemon and untrusted repository
  code, the capability endpoint is a permissioned Unix socket
  (`/run/hostside/cap.sock`) owned by the daemon's UID, and the untrusted UID holds
  no passwordless `sudo`.~~ — *withdrawn (2026-12-01, owner's decision): the in-guest user split is dropped; see `P-15`, `K-18` and §12.* *Review 2026-12-01: AF_VSOCK, like
  loopback, is reachable by every UID in the guest; `hostside-agent`'s relay to vsock
  `1081` carries no credential, so any process could dial `1081` directly and the
  socket's `0600` was never a wall.*
- **P-15 A guest's grants are the whole guest's.** *(Added 2026-12-01.)* The
  wall is the hypervisor, not the guest's users (`ADR-0004`): every process in
  a guest, whatever its UID, can use every capability granted to that guest.
  Code that must not hold a grant runs in another sandbox that has none.

---

## 5. Adversaries, assumptions, hard walls, and known weaknesses

`ADV-1` to `ADV-7` stand. Two new adversaries arise from in–out capabilities
and in-VM daemons:

- **ADV-8 Hostile build or test code sharing a VM with an in-VM daemon.** A
  cloned repository's `build.rs`, `setup.py`, or test suite runs inside the
  same guest kernel as the workspace's agent daemon. Without an internal
  boundary it tries to call `/run/hostside/cap.sock` directly (burning LLM/search
  budget or pushing malicious branches), read/poison channel notes, or write a
  backdoor into `/work/.sb/root/upper`. *(Amended 2026-12-01: no in-guest
  boundary is offered against this adversary; it is met by running such code in
  a sandbox that holds no grants, `P-15`, `K-18`.)*
- **ADV-9 A compromised `hostside-gateway-front` or re-entrant callback.** Hostile guest
  traffic exploits an HTTP/framing bug in its `hostside-gateway-front` process and tries
  to impersonate another slot's sandbox to the capability service, flood the
  runner's control pipe, or trigger a recursive callback deadlock
  (`Owner → Broker → VM → Capability Service → Owner`).

### Assumptions (attack these first in review)

- ~~**A-12**~~ — *withdrawn (2026-12-01, owner's decision): the in-guest user split is dropped; see `P-15`, `K-18` and §12.*
  ~~Standard Linux UID/GID permissions (`0600` on `/run/hostside/cap.sock`,
  `0700` on `/run/bot` and `/work/.bot`, separate `uid 1001` tool caches under
  `/work/.bot/`, `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`,
  `fs.protected_fifos=2`, `fs.protected_regular=2`, `kernel.yama.ptrace_scope=1`,
  and `/proc` mounted `hidepid=invisible`) prevent `uid 1000` from using
  capabilities or reading `uid 1001`'s memory and files, provided `uid 1000`
  runs under `PR_SET_NO_NEW_PRIVS` and `uid 1001` never runs `git` against a
  `.git` directory writable by `uid 1000`.~~
- **A-13** Because `hostside-runner` assigns a unique host UID
  (`cap_uid_base + slot`) to each slot's `hostside-gateway-front`, sends `clear(slot)`
  unconditionally in `end()` (even when `slot_stays = true`), and quarantines
  the slot until every process in `guests/<id>`, `proxies/<id>`, and
  `cap_fronts/<id>` has exited, `SO_PEERCRED` on the capability service's
  front socket uniquely identifies the active slot. *(Noted 2026-12-02, as
  built: a `clear` the service never acknowledged does **not** hold the slot.
  That is sound, for this reason: a slot's uid is of use only to a
  `hostside-gateway-front` the runner started, the runner starts one only after a `set`
  the service acknowledged, and that `set` replaces whatever record the slot
  had. A guest without capabilities in the same slot has no process of that
  uid. And a failed `clear` drops the registration connection, so the
  service's wipe at its end, or the `sync` that follows, removes the record.)*
- **A-14** Host processes exposing provider sockets back to their own VMs
  implement those endpoints as bounded, non-reentrant leaf handlers that do
  not acquire per-session turn locks held across `/v1` sandbox calls and do
  not spawn new sandbox or model turns.

### Hard walls

- ~~**H-10 `hostside-runner` links no parser of guest bytes.**~~ — *withdrawn
  (2026-11-30): duplicates `H-8` (`0003`) and collides with `control.rs`'s
  `H-10`; enforced directly under `H-8` (`cargo tree -p hostside-runner` contains
  `hostside-frame` and none of `hostside-proto`, `hostside-proxy`, or `hostside-gateway-front`).*
- **H-11 Zero credentials outside the capability service, and unforgeable slot
  identity.** Neither the guest, `hostside-runner`, nor `hostside-gateway-front` holds any
  upstream token. The capability service maps an incoming front connection to
  its active grant set solely via `SO_PEERCRED.uid` (`cap_uid_base + slot`),
  checked on **every request** (never cached per `accept()`), registered over
  a persistent privileged control session (`/run/hostside-gateway/register.sock`) before
  the slot opens and cleared unconditionally before the slot is freed (and on
  `end()` even when `slot_stays = true`, or on `register.sock` EOF if
  `hostside-runner` dies). If `cap_fronts/<id>` fails to empty after `SIGKILL`, the
  slot stays quarantined (`slot_stays = true`). *Test:* a connection from slot
  `k`'s UID cannot exercise slot `j`'s grants or assert slot `j`'s principal, a
  slot whose grant registration was cleared gets immediate refusal (`403`),
  and a `register.sock` disconnect clears all guest slots fail-closed.
- **H-12 Grants only narrow over `/v1`, empty config grants nothing, and
  `control revoke` cuts both doors immediately and persistently.** An agent
  with no configured grants gets none (`P-7`, no `hostside-gateway-front` spawned); `/v1`
  calls can only select a subset of the agent's configured capability names or
  named `grant_sets` (`P-3`, `G-11` — never inline `{scope, limits}` JSON);
  active grants are persisted on the sandbox row so `resume` preserves stored
  grants (or narrows them) and never widens past a revoke; and
  `POST /control/v1/sandboxes/{name}/revoke` clears stored grants for both
  running and stopped sandboxes, atomically sets `1080` to `deny-all` **and**
  `1081` to empty grants (issuing a `revoke` op to `hostside-gateway-front` to
  `TUNNEL_RST` open guest streams and cancelling in-flight upstream requests
  in the capability service), stopping the guest if either update fails.
  *Test:* integration tests on `broker` + `control.rs` covering running
  revoke, stopped revoke + `resume`, and in-flight stream abort.
  *(Amended 2026-12-02, as built since review `F-7`: a revoke leaves a
  `revoked` mark on the sandbox's row. While it is set, `PUT /grants`,
  `PUT /profile` and `resume` may only narrow, and a `source.from` copy
  inherits it. **Nothing clears it**: there is no `unrevoke`. A revoked
  sandbox stays cut for its life; the way on is a new sandbox. The owner
  kept it so (`Q-43`).)*
- **H-13 Inbound `/stream` never reaches control or capability endpoints.**
  `/v1/sandboxes/{name}/stream` routes exclusively through `hostside-agent`, which
  connects only to allowed Unix socket paths (under `/run` or `/work`, pinned
  via `openat2(..., O_PATH | O_NOFOLLOW | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`
  explicitly excluding `/run/hostside` and `/work/.sb`, **and** verified post-`connect()`
  with `SO_PEERCRED.pid != 1` so `hostside-agent` can structurally never connect to
  its own `/run/hostside/cap.sock` via symlink, TOCTOU, or mount tricks) or
  non-reserved guest loopback TCP ports — never to `AF_VSOCK`, never to
  `sb.port` (`2500`), never to `sb.bridge` (`1080`), and never to
  `/run/hostside/cap.sock`. *Test:* unit and integration tests attempting each
  reserved target and a symlink pointing to `/run/hostside/cap.sock` receive
  `broker_refused`. *(Amended 2026-12-01: with `P-15`, keeping `/stream` off
  `/run/hostside/cap.sock` is tidiness, not a wall: the same client can run any
  command in the guest. The refusals of the agent's own control port, its
  bridge and `/work/.sb` stand.)* *(Amended 2026-12-02, as built: the
  agent refuses TCP port `0` and its bridge's port. It has no check for
  `sb.port`, and needs none: `2500` is a vsock port, and `connect` can make
  no `AF_VSOCK` connection at all, so a loopback TCP port `2500` is some
  guest process's own. The broker refuses `?port=1080` and `?port=2500` by
  number before the agent is asked; the second protects nothing.)*
- ~~**H-14 Untrusted command UID cannot reach a UID-restricted capability
  socket, escalate privilege, or hijack `uid 1001` via shared state.** When a
  sandbox boots with `daemon_isolation = true` (`sb.cap_uid=1001`,
  `sb.untrusted_sudo=0`), `hostside-agent` spawns `uid 1000` commands with
  `PR_SET_NO_NEW_PRIVS` (blocking `sudo` and every setuid/setgid binary
  without mutating the overlay), mounts `/proc` `hidepid=invisible`, sets
  `fs.protected_*` and `yama.ptrace_scope=1`, isolates `uid 1001`'s caches and
  `.git` state under `/work/.bot` (`0700`, `1001:1001`), and creates `/run/bot`
  (`0700`, `1001:1001`). A command run as `uid 1000` gets `EACCES` on
  `/run/hostside/cap.sock`, `/run/bot`, and `/work/.bot`, and fails all setuid
  escalation. *Test:* guest-agent integration proof.~~ — *withdrawn (2026-12-01, owner's decision): the in-guest user split is dropped; see `P-15`, `K-18` and §12.*

### Known weaknesses

- **K-14 Capabilities with external side effects or free-text queries are
  egress channels.** Even with `1080` on `deny-all`, a live grant to
  `git.push`, `llm.complete`, or `web.search` can carry data out of `/work`.
  Taint accounting (`hostside_tainted_open` and taint warnings) treats
  `egress = true` grants the same way it treats non-`deny-all` network
  profiles (warn + metric only, matching `uploads_taint`; hard upload refusal
  stays on `allow-all` only for now, `Q-31`).
- ~~**K-15 In-guest UID isolation shares the guest Linux kernel.** Separating
  `uid 1001` (daemon) from `uid 1000` (untrusted build) stops ordinary process
  and filesystem access, not a guest-kernel privilege escalation (`ADV-6`).
  Even after a guest-kernel LPE, the attacker remains inside Firecracker with
  zero raw credentials — only the sandbox's own bounded grants.~~ — *withdrawn (2026-12-01, owner's decision): the in-guest user split is dropped; see `P-15`, `K-18` and §12.*
- ~~**K-16 Persistent root overlay drift and shared working-tree edits.**
  Because `/work/.sb/root/upper` persists across boots (`engine.md`), anything
  that runs as `uid 0` in the guest can alter binaries seen by `uid 1001` on
  later boots. In UID-separated workspaces, untrusted commands must never run
  as `uid 0`, and mounting daemon code from a read-only `/dev/vdc` bypasses
  the root overlay for `/opt/bundle` (`R-13`). Separately, while keeping `.git`
  under `/work/.bot` prevents `uid 1000` from hijacking `uid 1001` via
  `.git/config` or `.git/hooks`, if `uid 1000` is permitted to edit source
  files in `/work/sandbox` that `uid 1001` later commits and pushes, `uid 1000`
  can still influence the committed source content (testing on a copy closes
  even that).~~ — *withdrawn (2026-12-01, owner's decision): the in-guest user split is dropped; see `P-15`, `K-18` and §12.*
- **K-18 Everything in a guest can spend that guest's grants.** *(Added
  2026-12-01.)* An untrusted build, a dependency's install script or a test
  suite running in a guest can call every capability that guest holds, and can
  change what any later command or the boot daemon runs there (the root overlay
  persists). A workspace that must build or test untrusted code without its
  grants does so in a separate sandbox with no grants and `deny-all`; moving
  code between a running daemon's sandbox and such a sibling is not provided
  yet (`source.from` copies only a stopped sandbox).
- **K-17 Callback re-entrancy is enforced by provider contract, not by the
  transport.** The pipe cannot inspect host process locks; `hostside-gateway-front` and
  the capability service bound request concurrency and idle/wall-clock timeouts
  per sandbox so a wedged callback fails fast rather than hanging a slot
  forever.

---

## 6. Architecture and the five groundwork primitives

```text
  Owning Host Process (e.g. thin chat bridge, or agent-a)
     │                                              ▲
     │ /v1: create, commands, files,                │ Provider socket (optional):
     │      grants, & /stream (IN)                  │ Capability-Principal:
     ▼                                              │   agent=agent-b, sandbox=sw-agent-b-17
┌─────────────────┐                          ┌──────┴──────────────────┐
│ hostsided       │                          │   Capability Service    │──► External APIs
│  (unprivileged) │                          │ (singleton, own uid,    │    (git, LLM, web,
└────────┬────────┘                          │  holds all tokens,      │     search, ...)
         │ runner.sock: vms, open,           │  enforces scopes/caps)  │
         │ names, grants, principal          └──────▲─────────▲────────┘
         ▼                                          │         │
┌─────────────────┐  register.sock (slot, principal,│grants)  │ front.sock
│   hostside-runner     │─────────────────────────────────┘         │ (SO_PEERCRED =
│  (root, H-8)    │──spawns per guest──► [hostside-gateway-front]───────┘  cap_uid_base + slot)
└────────┬────────┘                       (fd 3 = v.sock_1081,
         │                                 unwraps frames, bounds HTTP,
         │                                 holds zero secrets)
         │ vsock 2500 (IN)        vsock 1081 (OUT: capabilities)     vsock 1080 (OUT: :443)
═════════╪═══════════════════════════════╪══════════════════════════════════╪═════════ VM wall
         ▼                               │                                  │
┌────────────────────────────────────────┴──────────────────────────────────┴────────┐
│  hostside-agent:  exec / connect             /run/hostside/cap.sock (0600, uid 1001)  :1080    │
│  Guest VM:  [workspace daemon (uid 1001, /opt/bundle ro)] [builds/tests (uid 1000)] │
└────────────────────────────────────────────────────────────────────────────────────┘
```

### 6.1 Primitive 1 — Outbound capability pipe (`R-8`, `R-9`)

- **R-8 Framed capability Unix-socket listener in `hostside-agent`.**
  - Extract the bidirectional framed stream relay (`TUNNEL_DATA` `0x00`,
    `TUNNEL_FIN` `0x01`, `TUNNEL_RST` `0x02`, 64 KiB backpressure) already in
    `crates/agent/src/bridge.rs` into a shared tunnel module.
  - Add kernel cmdline parameter `sb.cap=<vsock_port>` (default off when
    absent; `1081` when set). When `sb.cap` is set, `hostside-agent` creates
    `/run/hostside` (`0755`, root) and binds `/run/hostside/cap.sock` (`0600`, owned by the
    sandbox user). *(Amended 2026-12-01: `sb.cap_uid` withdrawn with `H-14`;
    the socket's mode is not a wall, `P-15`.)*
  - For each accepted guest connection (capped at 64 concurrent, matching
    `bridge.rs`), `hostside-agent` dials vsock `(sb.cid, sb.cap)` with **no SOCKS5
    greeting** and runs the framed byte relay. Command environments receive
    `HOSTSIDE_CAP_SOCK=/run/hostside/cap.sock`.
  - Ship a small static helper `/usr/local/bin/git-remote-cap` in `image/` so
    `git` (`url.cap::github/.pushInsteadOf https://github.com/`) maps
    `cap::github/<owner>/<repo>` onto the capability service's HTTP route
    (`http://cap/call/git.push/<owner>/<repo>`) over `/run/hostside/cap.sock` as the
    invoking user's UID.
  - *Acceptance:* a test client speaking plain HTTP/1.1 (including chunked
    requests and client half-close) over `/run/hostside/cap.sock` round-trips cleanly
    through the framed relay, and `TUNNEL_RST` immediately aborts the guest
    connection (Unix sockets deliver EOF rather than `ECONNRESET`; `hostside-gateway-front`
    refuses HTTP/1.0 and close-delimited responses so a revoked stream is never
    mistaken for a complete response — *amended 2026-12-01, review F-15*).

- **R-9 Per-guest `hostside-gateway-front` and runner slot registration.**
  - Add a small binary crate `crates/cap-front` (`hostside-gateway-front`), mirroring
    `crates/proxy` (`ADR-0007`): `hostside-runner` links nothing of it (`H-8`),
    binds `v.sock_1081` (`0600`, guest slot UID) in the jail, places the child
    in `cap_fronts/<id>` cgroup (`memory.max` 32 MiB, `pids.max` 16) under
    `cap_uid_base + slot` (`920000 + n`) with empty capability sets,
    `no_new_privs`, and `PR_SET_PDEATHSIG = SIGKILL`, and passes `v.sock_1081`
    as `fd 3` with JSON-line control on `stdin`/`stdout` (`ready`, `revoke`,
    `counters`, `shutdown`). `hostside-gateway-front`'s `counters` are transport-level
    only (`egress_bytes`, `ingress_bytes`, `bad_frame`, `bad_http`).
  - **Empty-grants fast path (`G-15`):** When an agent has no configured grants
    or `grant_sets`, `hostside-runner` skips spawning `hostside-gateway-front` and does not
    require `/run/hostside-gateway/register.sock` (saving 32 MiB/guest and keeping
    non-capability deployments independent). When an agent has configured
    `grant_sets` it may switch into later, `hostside-gateway-front` still starts with
    initial `{}`.
  - **Cgroup, budget, and death coupling:** `cap_front_mem_mib` (32 MiB) is
    counted in `Runtime::cost_mib` and `mem_budget_mib` checks; `cap_fronts`
    is included in `Cgroups::{populated, remove, reconcile}`. A dead or
    stdout-flooding `hostside-gateway-front` kills its guest (matching
    `end_the_guest_with_its_proxy`), and a `cap_fronts/<id>` cgroup that fails
    to empty after `SIGKILL` sets `slot_stays = true` so the slot's UID cannot
    be reused while an old front lives (`A-13`, `H-11`).
  - `hostside-gateway-front` unwraps `TUNNEL_DATA`/`FIN`/`RST`, validates well-formed
    HTTP/1.1 framing and header/body size ceilings (stripping any
    caller-supplied `Capability-*` headers), and forwards each request to the
    host capability service's Unix socket (`/run/hostside-gateway/front.sock`). On
    `revoke`, `hostside-gateway-front` immediately drops/aborts in-flight guest streams
    with `TUNNEL_RST`. `deploy/hostside-runner.service` adds `/run/hostside-gateway` to
    `ReadWritePaths=` so `hostside-runner` and `hostside-gateway-front` can `connect()` under
    `ProtectSystem=strict`.
  - **Persistent, hot-restartable registration:** `hostside-runner` maintains a
    persistent Unix connection to `/run/hostside-gateway/register.sock` (verifying the
    peer's `SO_PEERCRED.uid == cap_service_uid` on connect, *review F-10*):
    - On connect (startup or capability-service restart), `hostside-runner` sends a
      full-state `sync` of all active slots; the capability service replaces
      its guest slot table atomically so running VMs keep their `v.sock_1081`
      listeners while stale slots are wiped.
    - If `hostside-runner` exits/crashes, the capability service sees EOF on
      `register.sock` and clears the guest slots registered on **that**
      connection immediately (fail-closed; scoped per-connection so a stale
      connection's EOF never wipes a newer reconnected `sync`, *review F-10*).
    - `hostside-runner` sends `set(slot, principal, grants, generation)` **before**
      starting `hostside-gateway-front` (the capability service validates grants against
      its menu and fails loud on unknown names or out-of-ceiling limits),
      updates on live grant swaps (bumping `generation`, which cancels
      in-flight upstream requests for revoked capabilities), and sends
      `clear(slot)` unconditionally in `end()` (even when `slot_stays = true`)
      before freeing the slot. `clear(slot)` returns the slot's per-capability
      `{granted, refused}` counters from the capability service.
  - *Acceptance:* killing and restarting a stand-in capability service mid-run
    drops at most an in-flight HTTP call; the next call from the same running
    VM succeeds with its grants intact; killing `hostside-runner` immediately clears
    slots fail-closed; a wedged `hostside-gateway-front` quarantines its slot; and slot
    reuse after stop never leaks the prior guest's grants (`H-11`).

### 6.2 Primitive 2 — Opaque grant lifecycle, principal stamping, and audit (`R-10`, `R-11`)

- **R-10 Agent grant config, `/v1` subsetting, persistence, and principal stamping.**
  - In `crates/broker/src/config.rs`, `[agents.<name>]` gains an optional
    `grants` table (a map of capability names to opaque JSON `{scope, limits}`
    objects, or named `grant_sets` selectable on create/switch). Default is
    empty (`P-7`).
  - `/v1` calls may only select a subset of the agent's **configured
    capability names** or named `grant_sets` — never supply arbitrary inline
    `{scope, limits}` JSON (`G-11`, `H-12`).
  - Active grants are persisted on the `sandboxes` row in SQLite (matching
    `profile`). On `POST /v1/sandboxes`, `broker` resolves the requested
    subset (refused with `broker_widen` if outside the agent's configured
    grants, `P-3`) and passes `principal = {agent, sandbox: "sw-...", session: "s-..."}`
    plus the opaque `grants` map to `hostside-runner`.
  - On `POST /v1/sandboxes/{name}/resume`, `broker` preserves the sandbox's
    stored grants (or at most narrows within the switch rule) — never
    resetting to full agent defaults or widening past a `control revoke`.
  - `PUT /v1/sandboxes/{name}/grants` updates active grants live, judged by the
    agent's switch rule (`tighten-only` allows subsets down to `{}`;
    `own-profiles` allows switching among the agent's named `grant_sets`).
  - *Acceptance:* `contract`-style broker tests covering default-empty grants,
    create subsetting, refusal of inline JSON or widening (`broker_widen`),
    stored grants surviving `stop` + `resume` (including after revoke), live
    narrowing, and exact `principal` received by `fake_runner`.

- **R-11 Decoupled sweep, coupled `control revoke`, taint, and private audit.**
  - `SweepCfg::network_open_secs` continues to cut `1080` (`hostside-proxy`) to
    `deny-all` after 15 minutes without touching `1081` grants.
  - `POST /control/v1/sandboxes/{name}/revoke` clears stored grants to `{}`
    for **both running and stopped** sandboxes, and on a running sandbox cuts
    **both** `1080` (`deny-all`) and `1081` (`grants = {}`, with `hostside-gateway-front`
    `revoke` and capability-service in-flight cancellation), stopping the
    guest if either runner call fails (`H-12`).
  - Each configured grant has `egress = true` by default (`false` only when
    explicitly marked local/non-egress in config, `Q-31`);
    `hostside_tainted_open` and taint warnings trigger when a tainted
    sandbox is either off `deny-all` or holds any `egress = true` grant
    (`K-14`). Matching `uploads_taint`, taint on grants is **warn + metric
    only** for now (hard upload refusal stays on `allow-all` only).
  - At session end, `last_end.usage.caps` carries per-capability `{granted,
    refused: {<word>: n}}` counters — sourced from the **capability service**
    in its reply to `clear(slot)` on `register.sock` (not from untrusted
    `hostside-gateway-front`), bounded at 256 names and closed refusal words like
    `usage.names` — into `broker.db`'s `session` audit row and
    `hostside_cap_refusals_total{agent,word}` — never to journald/Loki
    (`G-9`, `ADR-0009`). Detailed per-request capability rows live in the
    capability service's own 30-day `0600` SQLite audit, correlated by the
    stamped `(sandbox, session)` (`Q-30`).
  - *Acceptance:* `sweep.rs`, `control.rs`, `taint.rs`, and `audit_log.rs`
    tests proving each rule and verifying zero capability names in shared logs.

### 6.3 Primitive 3 — Inbound persistent stream (`R-12`, `0003` Slice 2)

- **R-12 Bidirectional persistent guest stream (command `stdin` deferred from v1).**
  - Bump `hostside-frame::VERSION` from `2` to `3` with a new host→agent frame
    `CONNECT` (`0x28`): `{"unix": "/run/bot/rpc.sock"}` or
    `{"tcp_port": 8080}` (loopback `127.0.0.1` only).
  - `hostside-agent` validates the target (`H-13`: Unix socket under `/run` or
    `/work`, pinned via `openat2(..., O_PATH | O_NOFOLLOW | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`
    excluding `/run/hostside` and `/work/.sb`, plus post-`connect()` verification
    that `SO_PEERCRED.pid != 1`; TCP port must not be `sb.port` or
    `sb.bridge`), replies `OK {}` (or `ERROR`), and transitions the connection
    one-way into the `TUNNEL_DATA`/`FIN`/`RST` byte relay.
  - On `/v1`, expose `POST /v1/sandboxes/{name}/stream` (`Connection: upgrade`,
    `Upgrade: hostside-stream`, query `?unix=/run/...` or `?port=N`):
    - Counts as one `long_calls_max` slot while open, and is **exempt** from
      `stream_byte_cap` (16 MiB).
    - **Always-open stream + scale-to-zero (`Q-35`):** An open `/stream` does
      **not** hold `busy()` (`inflight`), so a persistent silent stream does
      not block `idle_secs` scale-to-zero. Instead, the broker's stream relay
      bumps `last_used` on **client→guest** I/O only (throttled to at most once
      per 30 s, so a chatty guest cannot defeat `idle_secs`, *amended
      2026-12-01, review F-9*), and enforces a bounded linger timeout after
      client EOF before sending `TUNNEL_RST` (*review F-8*). Active turns
      silent longer than `idle_secs` send periodic keepalives from the host
      over `/stream`, while `/v1/commands` builds keep the VM `busy()` via
      `running_count`.
  - Command `stdin` streaming on `POST /v1/sandboxes/{name}/commands` is
    **deferred from v1** (`Q-36`), since `/commands` already consumes a JSON
    body and detached commands (`ADR-0006`) wire stdin to `/dev/null`.
  - *Acceptance:* a persistent daemon inside a guest holds a long-lived
    `/stream` handling sequential and concurrent multiplexed RPCs with clean
    half-closes, throttled `last_used` updates, clean idle-stop EOF when
    silent past `idle_secs`, `long_calls_max` accounting, and `H-13` refusals
    on reserved ports and symlinks to `/run/hostside/cap.sock`.

### 6.4 Primitive 4 — Boot-launched daemon and read-only code drive (`R-13`)

*Amended 2026-12-01: the UID split below (the `bot` user, `daemon_isolation`,
`sb.untrusted_sudo`, `PR_SET_NO_NEW_PRIVS`, `hidepid`, `fs.protected_*`,
`/run/bot`, `/work/.bot`, separate caches, and `/v1`'s `"user"`) is withdrawn
with `H-14`. What stands of `R-13`: `daemon_entrypoint`, launched at boot as
the sandbox user (`uid 1000`) outside `running_count` and `DETACHED_MAX`, and
the read-only bundle drive. The rest of the text is kept as the record.*

- **R-13 Distinct guest UIDs, `PR_SET_NO_NEW_PRIVS`, boot-launched daemon entrypoint, and `extra_ro_drive`.**
  - Add a second unprivileged user in `image/Dockerfile` (`bot`, `uid 1001`,
    `gid 1001`, home `/work/.bot`).
  - When an agent configures `daemon_isolation = true` (opt-in; off by default
    so `ADR-0004` holds unchanged for existing callers), `hostside-runner` passes
    `sb.cap_uid=1001` and `sb.untrusted_sudo=0` on the kernel cmdline, and
    `hostside-agent` enforces `H-14` at boot and `fork`:
    - Mounts `/proc` with `hidepid=invisible` and writes
      `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`,
      `fs.protected_fifos=2`, `fs.protected_regular=2`, and
      `kernel.yama.ptrace_scope=1`.
    - Creates `/run/bot` (`0700`, `1001:1001`) and validates/creates
      `/work/.bot` (`0700`, `1001:1001`) using the same `symlink_metadata`
      ownership and non-symlink checks as `.sb` in `init.rs`.
    - In `ChildPlan::exec` (`exec.rs`), sets `prctl(PR_SET_NO_NEW_PRIVS, 1)`
      for `uid 1000` commands whenever `sb.untrusted_sudo=0` — blocking `sudo`
      and every other setuid/setgid binary without writing to
      `/work/.sb/root/upper`. `/v1` commands with `"sudo": true` (`uid 0`) or
      `"user": "daemon"` (`uid 1001`) still work directly through PID 1.
    - Gives `uid 1001` separate tool cache paths (`CARGO_HOME`,
      `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`) under `/work/.bot/` so `uid 1000`
      cannot poison them; `/work/sandbox` and `files_put` stay owned by
      `uid 1000`.
    - **Untrusted build path (`Q-34`):** `uid 1001` does not get a local
      `setuid` or guest-side exec IPC; it requests untrusted `uid 1000` builds
      through its owning host process (`POST /v1/sandboxes/{name}/commands`
      with `"user": "sandbox"`), preserving `broker.db` command auditing
      (`ADR-0009`) and `running_count` busy tracking.
  - **Boot-launched daemon entrypoint (`Q-33`):** Allow `[agents.<name>]` to
    configure an optional `daemon_entrypoint` (e.g. `/opt/bundle/bot-daemon`),
    passed to `hostside-agent` at boot. `hostside-agent` launches it as `uid 1001` right
    after mounts, `/run/bot`, and `/run/hostside/cap.sock` are ready, supervised
    outside `running_count` and `DETACHED_MAX` (so `idle_secs` works
    unmodified) with stdout/stderr routed to a small ring or `/dev/null`
    (never the 16 MiB kill-capped `cmdlog`), so `/run/bot/rpc.sock` is ready
    when the VM signals `ready`.
  - **Read-only bundle drive (`extra_ro_drive`):** Optionally allow
    `[agents.<name>]` / `[runners.<name>]` to name one read-only bundle image
    (ext4 by default; verify `CONFIG_SQUASHFS` in Firecracker's
    `vmlinux-6.18.62` before enabling squashfs), checked in `Config::check()`
    (same filesystem as `state_dir`, root-owned, not group/world-writable),
    attached by `hostside-runner` as `/dev/vdc` (`is_read_only: true`, hard-linked
    into the jail `0444` like `rootfs.ext4`), and mounted by `hostside-agent` at
    `/opt/bundle`. Bundle updates on the host MUST use atomic rename
    (`mv new.img bundle.img`) so running VMs' hard-linked inodes are never
    mutated in place.
  - *Acceptance:* under `daemon_isolation = true` with `daemon_entrypoint`,
    the daemon is already listening on `/run/bot/rpc.sock` at `ready`, reads
    `/opt/bundle`, and calls `/run/hostside/cap.sock`; a host-routed `uid 1000`
    command gets `EACCES` on `/run/hostside/cap.sock`, `/run/bot`, and `/work/.bot`,
    and fails `sudo` / setuid escalation via `PR_SET_NO_NEW_PRIVS`.

### 6.5 Primitive 5 — Long-lived workspace knobs (`R-14`)

- **R-14 Per-agent `idle_secs`, `timeout_default_ms`, and session lifetime ceilings.**
  - Add optional `idle_secs: Option<i64>` (`0` disables idle stop for that
    agent; `None` inherits `[sweep].idle_secs`) and optional
    `timeout_default_ms: Option<u64>` (clamped to `timeout_max_ms`; `None`
    preserves existing `timeout_max_ms.min(300_000)` default) on `AgentCfg`,
    matching how `persistent_unused_secs` already overrides `[sweep]`.
  - Allow `timeout_max_ms` up to `hostside-runner`'s `max_lifetime_secs` (configurable
    beyond 24 h where the operator chooses), so an active daemon workspace can
    stay up across a workday while still bounded by a monotonic runner deadline
    (`H-7`).
  - *Acceptance:* config and sweep unit/integration tests verifying one agent
    stays running past global `idle_secs` while another agent on the same
    broker still stops at 600 s.

---

## 7. Interface sketch across layers

### 7.1 `/v1` (`agent ↔ hostsided`, additive)

| endpoint | change | notes |
|---|---|---|
| `POST /v1/sandboxes` | optional `"grants": [...]` or `"grant_set": "<name>"` | names/sets subsetted within `AgentCfg` (no inline JSON); absent uses agent default (`{}` unless configured) |
| `POST /v1/sandboxes/{name}/resume` | preserves stored grants (optional narrowing only) | never widens past stored grants or undoes a `control revoke` |
| `PUT /v1/sandboxes/{name}/grants` | `{"grants": [...]}` or `{"grant_set": "<name>"}` | live swap on `1081`, judged by switch rule (`P-3`) |
| ~~`POST /v1/sandboxes/{name}/commands`~~ | ~~optional `"user": "sandbox" \| "daemon"` (alongside `"sudo": bool`)~~ | withdrawn 2026-12-01 with `H-14`: `sudo` alone picks `uid 0` or `uid 1000`, as before |
| `POST /v1/sandboxes/{name}/stream` | `?unix=/run/...` or `?port=N`, `Upgrade: hostside-stream` | persistent bidirectional stream through `hostside-agent` (`R-12`, `H-13`); counts toward `long_calls_max`, exempt from `stream_byte_cap`, non-busy with throttled `last_used` bumps on I/O |
| `GET /v1/status`, sandbox object | `"grants": [...]` (names only) | existing keys untouched. *As built (2026-12-02):* the key is present only for an agent with configured grants, and absent otherwise, so a client that has none sees the objects it saw before (`G-15`) |

### 7.2 `/control/v1` (`operator/warden ↔ hostsided`)

| endpoint | change |
|---|---|
| `GET /control/v1/sandboxes` | adds `"grants": [...]` (active capability names) |
| `POST /control/v1/sandboxes/{name}/revoke` | clears stored grants for running and stopped sandboxes; on running sandboxes revokes **both** `1080` (`deny-all`) and `1081` (`grants = {}`, aborting in-flight streams/requests) (`H-12`) |

### 7.3 Runner API (`hostsided ↔ hostside-runner`)

| endpoint | change |
|---|---|
| `POST /v1/vms`, `POST /v1/vms/{id}/start` | optional `principal: {agent, sandbox, session}`, `grants: Value`, `cap_enabled: bool`, `daemon_entrypoint: Option<String>`, `bundle: Option<String>` (`daemon_isolation` withdrawn 2026-12-01) |
| `PUT /v1/vms/{id}/grants` | live grant update pushed to `/run/hostside-gateway/register.sock` (bumps slot generation) + `revoke` op to `hostside-gateway-front` when shrinking/clearing |
| `last_end.usage` | adds `caps: BTreeMap<String, CapCounts>` returned by the capability service on `clear(slot)` |

### 7.4 Capability service boundary (`hostside-runner` & `hostside-gateway-front` ↔ capability service ↔ providers)

- **Registration (`hostside-runner → /run/hostside-gateway/register.sock`, root-only, persistent connection):**
  - On connect: `{"op": "sync", "slots": [...]}` (replaces all guest slots atomically; EOF clears all guest slots fail-closed).
  - Per slot: `{"op": "set", "slot": 0, "uid": 920000, "generation": 4, "principal": {"agent": "agent-b", "sandbox": "sw-agent-b-17", "session": "s-91"}, "grants": {...}}` (validated against the service menu; fails loud on unknown capabilities or out-of-ceiling limits) and `{"op": "clear", "slot": 0}` (returns `{"caps": {...}}` summary counters).
- **Guest call (`hostside-gateway-front → /run/hostside-gateway/front.sock`):**
  Capability service reads `SO_PEERCRED.uid` → resolves `slot` and current
  `grants` **on every request** → enforces limits and cancels in-flight
  upstream calls if `generation` shrinks/clears → either forwards to external
  upstream (attaching the service's credential) or forwards to an owning
  process's provider Unix socket with headers:
  `Capability-Principal-Agent: agent-b`
  `Capability-Principal-Sandbox: sw-agent-b-17`
  `Capability-Principal-Session: s-91`
- **Built-in guest introspection (`GET /_grants`):**
  Handled locally by the capability service with no upstream call: returns the
  caller's active capability names and remaining rate/budget counters so
  self-modifying guest code can discover what it may call.

---

## 8. Worked examples

### E-7 A channel daemon living inside its VM alongside untrusted `cargo test`

*Withdrawn 2026-12-01 with `H-14`: under `P-15` the `cargo test` of step 3
would hold the daemon's grants. Such a build belongs in a sibling sandbox with
no grants (`K-18`). Kept as the record.*

1. `agent-b` (a thin chat bridge on the host) resumes `sw-agent-b-17`
   (`daemon_isolation = true`, `extra_ro_drive = "bot-runtime"`,
   `daemon_entrypoint = "/opt/bundle/bot-daemon"`, grants: `llm.complete`,
   `web.fetch`, `git.push` scoped to `bot-forks/*`, `channel.history`). Raw
   network profile on `1080` is `deny-all`. `hostside-agent` boots the daemon as
   `uid 1001` before signalling `ready`.
2. `agent-b` opens a persistent
   `POST /v1/sandboxes/sw-agent-b-17/stream?unix=/run/bot/rpc.sock` and
   delivers channel messages over it (bumping `last_used` via throttled I/O
   activity; when the channel goes quiet past `idle_secs`, the VM halts and
   the stream hits EOF cleanly).
3. The daemon calls `llm.complete` and `web.fetch` over `/run/hostside/cap.sock`
   (`0600`, `uid 1001`). When it needs to build and test a stranger's cloned
   repository, it keeps `.git` under `/work/.bot/` (`0700`, `uid 1001`),
   places the build tree in `/work/sandbox`, and asks `agent-b` over `/stream`
   to run `cargo test` via `POST /v1/sandboxes/sw-agent-b-17/commands` with
   `"user": "sandbox"` (`uid 1000`): `build.rs` has no network (`1080` is
   `deny-all`), runs under `PR_SET_NO_NEW_PRIVS`, gets `EACCES` on
   `/run/hostside/cap.sock`, `/run/bot`, and `/work/.bot`, and cannot touch
   `.git/config` or `.git/hooks` (`H-14`). Meanwhile `running_count > 0`
   keeps the VM `busy()` until the build ends.
4. When tests pass, `uid 1001` pushes a branch from its own `.git`
   (`git --git-dir=/work/.bot/git/<repo> ...` with `core.hooksPath=/dev/null`,
   or its clean clone) via `git.push` over `/run/hostside/cap.sock` and streams its
   reply back to `agent-b`, which posts to the channel.

### E-8 Callback from a VM to its owning process

1. Inside `sw-agent-b-17`, the daemon requests
   `POST http://cap/call/channel.history` (`{"limit": 50}`) over
   `/run/hostside/cap.sock`.
2. `hostside-gateway-front` (`uid 920000`) forwards the HTTP request to
   `/run/hostside-gateway/front.sock`. The capability service maps `uid 920000` → slot 0
   → `(agent-b, sw-agent-b-17)`, verifies `channel.history` is granted, and
   calls `agent-b`'s `provider.sock` with
   `Capability-Principal-Sandbox: sw-agent-b-17`.
3. `agent-b` looks up which channel owns `sw-agent-b-17` in its own table and
   returns only that channel's last 50 public lines from an in-memory ring
   buffer (non-blocking, no session lock: `A-14`). Another channel's backlog or
   a private thread is unreachable by construction.

### E-9 Live emergency revoke

An operator sees runaway activity on `sw-agent-b-17` and runs
`hostsided control revoke sw-agent-b-17`. The broker swaps `1080` to
`deny-all` (closing open proxy tunnels with `RST`), clears `1081` grants
(`PUT /v1/vms/{id}/grants` → `{}` — which bumps generation to cancel in-flight
upstream calls in the capability service and sends `revoke` to `hostside-gateway-front`
to `TUNNEL_RST` open guest streams), clears stored grants in SQLite so a later
`resume` stays empty, records both in the private audit with `by: "control"`,
and notifies `agent-b`.

---

## 9. Staged roadmap

Each stage lands as its own reviewable PR on `main`, with `contract/broker/`
unchanged unless noted:

1. **Stage 1 — Per-agent workspace lifecycle knobs (`R-14`).**
   `crates/broker` + `crates/runner` config (`idle_secs`,
   `timeout_default_ms`, `timeout_max_ms`) and sweep tests only. No guest
   protocol or image rebuild.
2. **Stage 2 — Inbound persistent `/stream` (`R-12`, `0003` Slice 2).**
   `hostside-frame`/`hostside-proto` (`VERSION = 3`, `CONNECT` frame, shared tunnel helper),
   `hostside-agent` (`openat2` pinning + `SO_PEERCRED.pid != 1`), `broker` (`/stream`
   with `long_calls_max`, `stream_byte_cap` exemption, non-busy throttled
   `last_used`), `fake_runner`, and `image/build.sh`. Unlocks persistent
   daemons inside VMs immediately (command `stdin` streaming deferred, `Q-36`).
3. **Stage 3 — In-guest UID isolation, boot-launched daemon, & read-only bundle drive (`R-13`).**
   `image/Dockerfile` (`uid 1001`), `hostside-agent` (`PR_SET_NO_NEW_PRIVS`,
   `hidepid=invisible`, `fs.protected_*`, `/run/bot`, `/work/.bot`, separate
   `uid 1001` caches, `daemon_entrypoint`, `/opt/bundle` mount), `hostside-runner`
   (`extra_ro_drive`), and `/v1` `"user"` field. Folded into the Stage 2 image
   rebuild if scheduled together.
4. **Stage 4 — Outbound capability pipe & opaque grant plumbing (`R-8`–`R-11`).**
   `hostside-agent` (`sb.cap`), new `crates/cap-front` (`hostside-gateway-front`), `hostside-runner`
   (`v.sock_1081`, empty-grants fast path, `cap_fronts` cgroup/budget/quarantine,
   persistent `register.sock` + `sync`, `PUT .../grants` + `revoke`,
   `clear(slot)` counters, `ReadWritePaths=/run/hostside-gateway`), and `hostsided`
   (agent grant config, stored grants, principal stamping, `control revoke` on
   running/stopped, taint metrics/warnings, private audit counters). Tested
   end-to-end against a stand-in capability server.
5. **Stage 5 — Capability service & initial capabilities (companion spec).**
   Host capability daemon + first host-agent migrations (removing raw keys from
   the bot's config), followed by guest grants (`llm.complete`, `web.fetch`,
   `git.push` / `github.pr`, `artifact.publish`, owner callbacks).

---

## 10. Questions settled in draft (2026-11-30)

Kept with their IDs per `docs/README.md` so reviewers can still attack any of
these calls:

- **Q-27 Where do `hostside-gateway-front` and the capability service live?** —
  **answered (2026-11-30):** `crates/cap-front` lives in this workspace beside
  `crates/proxy` (`R-9`), sharing `hostside-frame` and `hostside-runner`'s spawn contract
  under one `cargo test`; the token-holding capability service lives in its own
  repository and systemd unit/user, since host-side agents use it even without
  sandboxes and its upstream adapters evolve independently of the VM engine.
- **Q-28 Should `hostside-runner` or `hostsided` talk to `/run/hostside-gateway/register.sock`?** —
  **answered (2026-11-30):** `hostside-runner` (`R-9`, `H-11`). `hostside-runner` is the
  sole owner of physical slot lifetimes (including monotonic deadline kills and
  crash/restart cleanup when `hostsided` is absent), so registering over
  a persistent session before spawning `hostside-gateway-front` and clearing
  unconditionally in `end()` eliminates cross-process teardown races while
  keeping `principal` and `grants` an opaque JSON blob to `hostside-runner`.
- **Q-29 Guest capability endpoint: Unix socket only, loopback TCP, or both?** —
  **answered (2026-11-30):** Unix socket (`/run/hostside/cap.sock`) **only** (`P-14`,
  `R-8`). Binding loopback TCP would expose capabilities to every UID in the
  guest network namespace; `/run/hostside/cap.sock` (`0600`, owned by `uid 1000` by
  default or `uid 1001` under `daemon_isolation`) gives kernel-enforced access
  control in one mechanism, with `/usr/local/bin/git-remote-cap` bridging `git
  push` over the Unix socket under the caller's own UID. *(Amended 2026-12-01:
  the access control was not real — vsock `1081` is dialable by every UID — and
  the split is withdrawn, `P-15`. The Unix socket stays as the guest's one
  documented door; its mode is not a wall.)*
- **Q-30 Audit split between `broker.db` and the capability service.** —
  **answered (2026-11-30):** Separate self-contained 30-day `0600` SQLite
  audits (`R-11`). Because host-side agents call the capability service
  directly without sandboxes, the capability service keeps its own per-request
  audit (`cap.db`), while `broker.db` records per-session summary counts
  (`last_end.usage.caps`, returned by the capability service on `clear(slot)`
  matching `usage.names`); stamped `(sandbox, session)` correlates the two
  without coupling their databases.
- **Q-31 Taint granularity for grants (`K-14`).** —
  **answered (2026-11-30, amended 2026-11-30):** Every grant defaults to
  `egress = true` (`R-11`), failing closed for accounting unless explicitly
  marked `egress = false` for purely inbound local reads. Taint on grants is
  **warn + metric only** (`hostside_tainted_open`) for now, matching
  `uploads_taint`; hard upload refusal stays on `allow-all` only.
- **Q-32 Packing multiple channels into one VM by UID vs. one VM per channel.** —
  **answered (2026-11-30):** One VM per workspace/channel with scale-to-zero on
  idle (`NG-15`). Multi-channel VM sharing couples cgroup CPU/RAM fate and puts
  independent channels behind one guest kernel (`K-15`); stopped disks cost
  zero RAM and ~1.8 s cold resume keeps each channel in its own Firecracker VM.
- **Q-33 How is an in-VM workspace daemon started and supervised?** —
  **answered (2026-11-30; amended 2026-12-01, review F-20):** Boot-launched
  `daemon_entrypoint` in `hostside-agent` (`R-13`). Launching via detached
  `/v1/commands` would keep `running_count > 0` (blocking `idle_secs`
  scale-to-zero) and hit `cmdlog`'s 16 MiB kill cap. For v1, `hostside-agent`
  launches the entrypoint once at boot as the sandbox user (`uid 1000`)
  outside `running_count` with stdio redirected to `/dev/null`, logs exit, and
  reports `daemon_alive` in `pong`; restart-with-backoff and a bounded log ring
  are deferred until a real daemon exercises them (without blocking that later
  extension).
- ~~**Q-34 How does `uid 1001` run untrusted `uid 1000` builds?**~~ — *withdrawn
  2026-12-01 with `H-14`; see `K-18`.* Was:
  **answered (2026-11-30):** Host-routed via `POST /v1/sandboxes/{name}/commands`
  with `"user": "sandbox"` (`R-13`, `E-7`). Keeps zero guest-side exec IPC in
  PID 1 (`hostside-agent`), keeps every untrusted build in `broker.db`'s private
  audit (`ADR-0009`), and automatically marks the VM `busy()` via
  `running_count` for the duration of the build.
- **Q-35 How does a persistent `/stream` interact with `idle_secs` (`busy()`)?** —
  **answered (2026-11-30; amended 2026-12-01, review F-8/F-9):** Always-open
  stream, **non-busy**, with throttled `last_used` bumps on **client→guest**
  I/O only (`R-12`, so a chatty guest cannot defeat `idle_secs`), plus a
  bounded linger timeout after client EOF before `TUNNEL_RST`. The host bridge
  keeps one persistent multiplexed stream per warm VM; silent streams allow
  `idle_secs` to halt the VM and close the stream with EOF cleanly, while
  active turns silent longer than `idle_secs` send periodic keepalives from the
  host.
- **Q-36 Command `stdin` streaming on `/v1/sandboxes/{name}/commands`?** —
  **answered (2026-11-30):** Deferred from v1 / Stage 2 (`R-12`). `/commands`
  already consumes its request body as JSON and `ADR-0006` detached commands
  wire stdin to `/dev/null`; `/stream` covers interactive bidirectional needs.
- **Q-43 An operator's way to clear `revoked`?** — **answered (2026-12-02,
  owner: "keep it"):** no. The mark is permanent (`H-12`). A revoke is an
  emergency stop on a sandbox somebody stopped trusting; the honest way on
  is a fresh sandbox, and `files_get` still reads the old one. An `unrevoke`
  would be a second operator verb whose only use is to trust again what was
  cut.

---

## 11. Review plan

An adversarial review is by a different model family (`docs/README.md`).
Attack these first:

1. **Slot-UID identity, quarantine, and restart races (`A-13`, `H-11`, `Q-28`):**
   Can a dying or wedged `hostside-gateway-front` overlap with the next guest assigned to
   the same slot, survive a `slot_stays` Firecracker hang with live grants, or
   outlive a `register.sock` reconnect/disconnect?
2. ~~**In-guest UID isolation and `.git` / `git-remote-cap` (`A-12`, `H-14`, `K-15`, `K-16`, `Q-29`):**
   Every path by which `uid 1000` under `PR_SET_NO_NEW_PRIVS` could still reach
   `uid 1001` or `uid 0` (`/tmp` sticky-bit races, `/work` permissions, shared
   working tree vs. `/work/.bot` `.git`, overlayfs upper layer, `/proc`).~~ — withdrawn 2026-12-01 with `H-14`.
3. **Callback deadlocks and amplification (`A-14`, `K-17`):** Failure modes
   when a running command or `/stream` call triggers callbacks into its owning
   process while the broker or owner holds locks or `long_calls_max` permits.
4. **Inbound `/stream` escape and idle races (`H-13`, `Q-35`):** `openat2` /
   `SO_PEERCRED` edge cases on `?unix=...` (including symlink swaps or mount
   tricks aimed at `/run/hostside/cap.sock` or `/work/.sb`), loopback port collisions
   in `hostside-agent`, and races between throttled `last_used` updates and idle stop.
5. **`control revoke` and `resume` completeness (`H-12`, `K-14`):** Any window
   where a revoked or stopped sandbox still completes an in-flight capability
   request, or regains revoked grants via `stop` + `resume` or `source.from`.

### Code against this proposal (2026-12-02)

A second read of `main` against this proposal and the first review,
by three read-only passes of another model family (the runner, the broker,
the guest side) and then by hand. Every finding `F-2` to `F-22` is fixed in
the code, or deliberately left as this proposal now says (`F-20`: the boot
daemon is launched once, `Q-33`). No wall was found open. What it did find:

- **The specs had not followed the code.** `SPEC.md`, `docs/engine.md` and
  `docs/runner.md` said nothing of grants, `/stream`, the capability front,
  the bundle drive or the boot daemon, and `engine.md` still called `/stream`
  unbuilt. Brought up to the code on 2026-12-02.
- **`sb.port` and `connect`** (`H-13`, amended above): the code is right and
  the text was not.
- **`"grants"` in `/v1`'s objects** is present only for an agent with grants
  (§7.1, amended): the code's choice keeps `G-15`.
- **`revoked` cannot be cleared** (`H-12`, amended; `Q-43`, answered: it
  stays so).
- **An unacknowledged `clear` does not hold a slot** (`A-13`, noted): sound.
- **Left open, as the review left them:** registry operations go one at a
  time, so a capability service slow to answer delays every create and stop
  by up to 5 s each (`F-10`); work in a runner handler is not protected from
  the handler's cancellation; and when a grant change fails at
  the runner **and** the stop that should follow fails too, the broker
  answers an error with the guest's grants unknown until its deadline.

### Live KVM proof (2026-12-01, `F-24`)

Proven end-to-end on real Firecracker v1.18.0 + kernel 6.18.62 + `jailer` +
cgroups v2 (inside Docker with `--device /dev/kvm --device /dev/vhost-vsock`
and the runner unit's exact nine capabilities, repeatable via
`scripts/kvm_proof.sh` driving `scripts/cap_smoke.py` and
`scripts/fake_cap_service.py`, a stand-in removed on 2026-12-02 when `hostside-gateway`
itself took its place in the proof): **23/23 checks passed** in ~8 s total:

- **Phase 1 — No-caps boot (`G-15`), `/stream`, & `H-13`:** real `v3` microVM
  (~1.6 s to `ready`), `grants` omitted on empty-grants
  agent, `git-remote-cap` installed (`545 kB` / `533 KiB` static musl; image build caught
  and fixed missing `!git-remote-cap` in `image/.dockerignore`),
  `POST /v1/sandboxes/{name}/stream` returned `101` and completed a
  bidirectional round-trip + half-close to `/work/smoke-echo.sock`, and `H-13`
  refused `/run/hostside/cap.sock`, `/work/.sb/x`, and loopback port `1080` (`403`).
- **Phase 2 — Capabilities (`vsock 1081`), `SO_PEERCRED`, & sticky revoke:**
  real `hostside-gateway-front` under slot UID `920000`; guest
  `curl --unix-socket "$HOSTSIDE_CAP_SOCK"` with spoofed `Capability-Agent` and
  `Capability_Slot` headers succeeded (`200`), spoofed headers stripped, and
  `SO_PEERCRED.uid` authenticated the stamped principal; ungranted capability
  returned `403`; live `POST /control/v1/sandboxes/{name}/revoke` answered in
  15 ms, immediately severed an open chunked streaming `/call/slow` tunnel,
  refused follow-up calls (`403`), refused `PUT /grants` widening (`403
  broker_widen`, sticky `F-7`), exited `hostside-gateway-front` cleanly (`status 0`),
  and returned exact `caps` counters on `clear(slot=0)`.
- **Phase 3 — Read-only `/opt/bundle` & boot `daemon_entrypoint`:** `/dev/vdc`
  mounted read-only at `/opt/bundle` (`EROFS` on write), and the boot-launched
  daemon answered over `/stream` (`101`), followed by a clean `halt`.

---

## 12. Changelog

| date | change | why |
|---|---|---|
| 2026-11-30 | First draft | owner request to turn the in–out capability and guest-daemon groundwork into a reviewable proposal and roadmap |
| 2026-11-30 | Settled `Q-27`–`Q-32` (`NG-15` added; `H-13`, `R-8`, `R-11`, `R-12`, `R-13`, and §11 updated): `crates/cap-front` here and capability service in its own repo; `hostside-runner` registers slot grants; `/run/hostside/cap.sock` Unix socket only + `git-remote-cap`; separate 30-day SQLite audits correlated by `(sandbox, session)`; `egress = true` default and `tighten-only` taint refusal; one VM per workspace | owner agreed with all six recommendations ("agreed with all of these, yeah - update the doc") |
| 2026-11-30 | Codebase review pass & settled `Q-33`–`Q-36` (withdrew duplicate `H-10`; tightened `A-12`, `A-13`, `H-11`–`H-14`, `K-14`, `K-16`, `R-8`–`R-14`, §7, `E-7`, `E-9`, §9, §11): boot-launched `daemon_entrypoint` in `hostside-agent`; host-routed `uid 1000` builds; always-open non-busy `/stream` with throttled `last_used` bumps and `stream_byte_cap` exemption; deferred command `stdin` streaming; `PR_SET_NO_NEW_PRIVS` + `hidepid=invisible` + `fs.protected_*` + `/run/bot` + separate `uid 1001` caches + `.git` kept under `/work/.bot`; `H-13` `SO_PEERCRED.pid != 1` check; `hostside-runner` unconditional `clear(slot)`, `cap_fronts` quarantine/budget, persistent `register.sock` + `sync`, `hostside-gateway-front` `revoke` op, `ReadWritePaths=/run/hostside-gateway`, empty-grants fast path; stored grants persisted across `control revoke` and `resume`; `caps` counters sourced from capability service on `clear(slot)`; `Q-31` amended to warn + metric only; added `timeout_default_ms` | review against `crates/{broker,runner,agent}` and owner decisions on trade-offs |
| 2026-12-01 | Withdrew the in-guest user split: `G-13`, `P-14`, `A-12`, `H-14`, `K-15`, `K-16`, `E-7`, `Q-34`, §11 item 2, `R-13`'s isolation, `sb.cap_uid`, `daemon_isolation` and `/v1`'s `"user"`; amended the summary, `NG-15`, `ADV-8`, `H-13`, `R-8`, §6.4, §7.1, §7.3 and `Q-29`; added `P-15` and `K-18`; status to *In review* | the first review found the split bypassable (any guest UID can dial vsock `1081`; the relay carries no credential), and it contradicted `ADR-0004` ("the wall is the hypervisor, not the guest's users"). The owner chose fewer features with clear boundaries: "I would rather have a solid product with less features than a product with more features but more confusion in security boundaries" |
| 2026-12-01 | Addressed the first review (`F-2`–`F-22`): sticky `revoked` flag on `control revoke` (`F-7`), client→guest-only `/stream` `last_used` + half-close linger (`F-8`, `F-9`), `cap_service_uid` `SO_PEERCRED` check and per-connection EOF wipe on `register.sock` (`F-10`), `R-8` HTTP/1.0 & close-delimited refusal (`F-15`), `Q-33` v1 launch-only boot daemon with `pong.daemon_alive` (`F-20`), global `[sweep] idle_secs > 0` preserved (`F-22`), and keeping Stages 1–4 in one stacked change (`F-23`) | owner decisions on the adversarial review |
| 2026-12-01 | Merged Stages 1–4, fixed `image/.dockerignore`, completed live Firecracker KVM proof (`F-24`, 23/23 checks via `scripts/kvm_proof.sh`), and recorded results in §11 | live KVM validation on Firecracker v1.18.0 + kernel 6.18.62 |
| 2026-12-02 | Code re-read against the proposal (§11, *Code against this proposal*): amended `H-12` (the `revoked` mark, permanent), `H-13` (`sb.port`), `A-13` (an unacknowledged `clear`), §7.1 (`"grants"` only for an agent that has them); added `Q-43`; Stage 5 is proposal 0005 | owner's request for a check of the built code against this text; the specs were brought up to the code the same day |
| 2026-12-02 | `Q-43` answered: `revoked` stays permanent, no `unrevoke`. The proof's stand-in `scripts/fake_cap_service.py` removed (`hostside-gateway` runs in its place) | owner: "keep it"; "let's delete it" |

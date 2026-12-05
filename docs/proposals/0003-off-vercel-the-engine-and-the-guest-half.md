# 0003: Off Vercel: what a local engine must replace, and the guest half

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/engine.md](../engine.md), [docs/cap.md](../cap.md)) say what is built.*

| | |
|---|---|
| **Status** | **Implemented, in its first slice** (2026-11-29). Steps 1–4 are built and deployed: merged on 2026-11-29, on the broker's host since that day. Step 1 is the image and the guest agent, step 2 the runner, its proxy and the agent's detached commands, step 3 the broker on the runner, step 4 the deploy on the broker's host. Not built: the second slice (stdin, the stream endpoint) and what section 11 leaves *Out of the first slice*; the bot's tool and its `!privacy` text, which section 11 puts in the slice, are the bot's repository's. *Was: Draft (2026-11-28). A first draft from exploration: nothing in it is built, and it plans no build.* |
| **As built** | [SPEC.md](../../SPEC.md) (the broker), [docs/engine.md](../engine.md) (the guest) and [docs/runner.md](../runner.md) (the host) are what is built; [docs/decisions/](../decisions/) (ADR-0001 to ADR-0008) has why. Where this note and they differ, they win: this note is the design's record of its day |
| **Owner** | the owner |
| **Author** | pi (glm-5.4), a second session of 2026-11-28, on the exploration session's notes and numbers of that day |
| **Builds on** | `SPEC.md` as of 2026-11-28; proposals 0001 and 0002 (0002's section 2 holds the owner's words; neither is published here, and [README.md](README.md) carries the ids this note cites from them); |
| **Review** | one, 2026-11-28, by a different model family; reviews were held and are not published here. Its ten findings are answered in place below, each with its date; all ten were accepted, one with a correction (A-11) |

## 1. Summary

The owner wants the dependency on Vercel's sandboxes gone, and the main reason
is cost. This note is not about what the two brokers share, but about
what Vercel does today that a local engine must replace, who does each
part, and what the trial by hand has already shown about it.

- **What must be replaced** (section 3): what Vercel's control plane and
  image do for the broker behind each `/v1` call, read from `SPEC.md` and
  `src/`.
- **Three parts that exist nowhere yet** (section 4): a runner on each
  host, a guest agent in the image, and an image and kernel to keep
  patched. The broker keeps every rule it has; its Vercel client becomes a
  runner client.
- **The half that is in neither repository** (section 4): the guest agent,
  and a session that lasts for days. The renderer's design, the plan of
  2026-11-28, is built to need neither.
- **What the trial showed for a sandbox** (section 5): four findings.
- **What the two machines have** (section 6), measured on 2026-11-28.
- **What is the owner's** (section 9): the questions still open, with six of
  them answered, in part or in whole, on 2026-11-28.
- **The first slice** (section 11): the three capabilities the owner chose that
  day, in one build, with a workspace as a disk.
- **The three interfaces, sketched** (section 12), with three scenarios run
  over them.

**Two words for what is settled**, as the web-fetch broker's repository has them.
*Decided*, on the owner's words of 2026-11-28: the aim, and why;
Vercel off; the desktop and the host as the places sandboxes run, and which of
them a client may use its own settings' choice; the pace; and, later that
  day, the three capabilities of the first slice, and that the capability is
the bet, with no caller waited for (section 2). Everything else here is a
*working position*: this session's, awaiting the owner's word.

## 2. Context: the owner's brief of 2026-11-28

The goals that shape this note, as the owner's brief gave them:

- **The aim.** Replace the dependence on a hosted sandbox provider, chiefly
  because of its cost.
- **The shape.** MicroVMs as a general capability for agents, with oversight:
  one gateway and a runner on one host, perhaps runners in other places too,
  with security boundaries set per client.
- **Vercel.** Vercel is not kept as a backend. The session had proposed that
  Vercel stay behind a seam until a local engine had run a month; the answer
  was no.
- **Where.** The desktop and the host; client settings decide where a client
  may choose to run.
- **Who first.** Not settled; consider the IRC bot as well as the assistant.
- **The pace.** Exploratory: no rush to build.

The session then proposed a shape: extend sandbox-broker as the gateway and
leave the web-fetch broker out; a runner as its own small spec; caps without
a quota; the runner's threat model; the bot's `run_python` as a first
caller. The owner has not said yes to it. This note assumes it
only as far as it must: that `/v1` stays, and that something behind it
changes. *(2026-11-28: `run_python` is no pull. The bot's sessions already
have it, served by a bubblewrap jail on the desktop at no cost per use:
Python's standard library, no network, ten seconds. It is the poor cousin
of the first capability below.)*

**Decided, 2026-11-28, later the same day**, in the review session, on the
owner's answers:

- *On waiting for a pull:* the capability is the bet. If the work waits for
  what callers ask for, nothing will be built, because callers only name the
  capabilities they already have, and nobody is asking the bot for anything
  that has not already been built.
- *Which capabilities the "more capabilities with some oversight" meant:* a
  real environment; clone, read, change and test; and a workspace that
  lasts. For handing back a patch, the owner wanted something better.

So **the capability is the bet, and no caller is waited for.** An agent's
menu is its tool list, and a channel asks within the menu. What follows for
this note: the first slice is those three capabilities (section 11), the
bot's tool is written in the same change, and the ledger is read afterwards,
not waited on before. The lesson of the first attempt is the last mile, not
the demand: the broker ran, and nothing offered it.

- *Asked where the first runner lives, for a go for the two spikes, and
  what the bot hands back:* the first runner on the host for now; go for the
  two spikes; and what the bot hands back needs to be a pull request, a
  branch, or a local branch the code can be exposed through somehow.
  (Q-17, section 10, Q-24.)


## 3. What Vercel does today, and what must replace it

Read from `SPEC.md` and `src/` on 2026-11-28. The last two columns are a
reading of where the work would go, not a design.

| `/v1` gives the agents | Vercel does today | A local engine must | Where |
|---|---|---|---|
| **create**, with `vcpus`, a timeout, `env` and a source | Starts a Firecracker microVM from `vercel/sandbox/universal` in `lhr1` with the network policy. **Clones a git source itself**, whatever the profile says; for `source.from`, starts from another sandbox's snapshot | Start a VM from an image, in a jail, with the caps. **Clone a git source inside the guest, through the proxy**, under the profile from its first byte: the broker's rule that the host be on the profile becomes a second check, not the only one. For `source.from`, copy the agent's own workspace disk, on the host it lies on (H-9). *(2026-11-28: "restore ... snapshot", as first written.)* | runner; the guest agent for the clone |
| **commands**: run, stream, wait, kill; a detached one outlives its call | Runs the command in the VM as uid 1000, streams ND-JSON, kills by id; the broker caps a stream at 16 MiB and kills the command | Fork and exec with a cwd, an env and a chosen user; stream stdout and stderr over the vsock, in the broker's own line shapes; kill by id; keep a detached command running when its connection is gone, and report its end | guest agent, all of it |
| **files** in (a tar.gz to 32 MiB, a cap on the unpacked size) and out (the bytes, cut off past the cap) | Writes the tarball into the sandbox; returns a file's bytes | Unpack a tar stream to a path, refusing what would escape it; stream a file back. The broker's secret-shape check stays where it is: on the upload, before it is sent | guest agent |
| **stop**, which returns usage and, for a persistent sandbox, keeps a snapshot | Stops the VM and snapshots it (about 820 MB each, measured 2026-11-08); returns `active_cpu_ms`, `duration_ms`, `ingress_bytes`, `egress_bytes`; a non-persistent one is deleted | Pause, and take a full snapshot: **the guest's memory on disk, not sparse** (trial). Or end it. CPU time: Firecracker's metrics page lists a vCPU's exit timings, not its CPU time (read 2026-11-28), so a vCPU's time is its thread's, in `/proc` (**untried**). *(Simpler, and tried on 2026-11-28: the VM's own cgroup, `cpu.stat`'s `usage_usec`, 3.26 s for a boot. The review's F-8.)* Duration: the runner's clock. Bytes: the proxy's counts, which see every byte the guest sends or receives. *(2026-11-28: and for a workspace that lasts, none of this is the form: a disk outlives the guest, section 11.)* | runner |
| **resume** | Restores from the snapshot; the broker re-applies the profile and checks Vercel's readback of it (P-5) | Load the snapshot and resume (45 ms to load, 86 ms to a shell, in the trial). **Hand the guest the time.** The profile needs no readback: the proxy's list *is* the policy, and every connection the guest had is gone at resume anyway | runner; the guest agent for the clock |
| **profile**, switched while running, only as the switch rule allows | Replaces the network policy live; SNI-only matching; plain HTTP reset; `deny-all` blocks DNS | Swap the proxy's list, and close the tunnels that no longer pass. Matching is by the name the guest hands over, and the address rule judges every lookup. **A decision:** whether port 80 is ever allowed (Q-23) | runner: one proxy per sandbox |
| **extend** | Extends the timeout | Move the runner's deadline, under the broker's clamp | runner |
| **timeouts** | Stops a sandbox at its timeout | End the VM at the deadline, whatever the broker does. A guest cannot outlive its process | runner |
| **the sweep**: orphans, idle, expired, stray snapshots | Lists sandboxes and snapshots; the broker deletes only `sw-<agent>-<n>` | List what it runs and what lies on its disk, by the broker's names; the same rule, only its own by name. Firecracker's exit code says nothing of the guest (trial), so "running" means the vsock answering | runner; the broker unchanged |
| **notices, status, the ledger, caps, identity** | Nothing: these are the broker's | Nothing. The ledger's CPU column needs the runner's number; the caps become the machines' own (Q-23) | broker, unchanged |
| **the image** | `vercel/sandbox/*`, patched by Vercel: node and npm for the assistant's `web`, apt for its `deps-e2e`, a Rust toolchain and pip for the bot | An image to build, to keep patched and to refuse when stale, and a **guest kernel** of our own to patch. The trial used Firecracker's CI kernel, 6.18, and Ubuntu 24.04 | a pipeline (Q-20) |
| **the machine's own safety** | A VM boundary and nothing inside it: uid 1000 with every capability set, and `sudo` without a password (measured 2026-11-08) | The hypervisor's wall, the same kind Vercel gives. Inside the guest, our choice: the assistant's Phase 2 `e2e` wants bubblewrap, which those capabilities broke | the image |

**What does not change:** `/v1`'s paths, the sandbox object, the refusal
codes, the files in `contract/broker/` (R-5), identity by listener,
the secret-shape check, the ledger, notices, and the sweep's rule.

## 4. Three parts that do not exist, and who does what

```
The assistant, the bot ──► sandbox-broker `/v1` (unchanged for its callers)
                     │  a Unix socket on the host; the tailnet and a bearer token to the desktop (Q-14)
                     ▼
          the runner (new; one on each host; the one thing that opens /dev/kvm)
                     │  start · stop · snapshot · restore · the profile · the deadline · usage · one raw stream to the guest
                     │  one checking proxy per sandbox, with the profile's names
                     ▼
          firecracker, in a jail ── vsock ──► the guest agent (new; in the image)
                                                  commands · files · the clock · a clean halt
```

- **The runner.** A service on each host, started by systemd, holding only
  what a VM needs: `/dev/kvm`, the image and the kernel read-only, a
  directory for snapshots. It is the only thing that opens `/dev/kvm`; the
  broker never does (a test of what links what, as P-9 says). It
  admits the broker alone, as the broker admits an agent: by peer uid on a
  Unix socket, by a bearer token's hash on the tailnet. It **never parses
  what it carries**: the broker and the guest agent speak a framing between
  them, over one raw stream to the guest (`open`, section 12), and the runner
  shuttles its bytes and speaks only of the lifecycle.
  So it has nothing to log but counts, closed words and times. It holds no
  credential (H-5, H-8).
- **The guest agent.** A small static program in the image, PID 1 or
  started by a small init. It mounts `/proc` and a tmpfs, sets the clock
  from what it is told, listens on a vsock port, and over the broker's
  connection runs commands (a cwd, an env, a user, two streams, a kill, a
  detached one), moves files, and halts the guest cleanly. It is the only
  new code that runs **inside** the wall, and the only new code that
  executes a stranger's command. Everything Vercel's image does for the
  broker today is this.
- **The image and the kernel.** Built by a timer when the base changes,
  smoked once, switched by a symlink, refused when stale: the plan of
  2026-11-28 has the shape (its 1f). In it: the agent, and what the agents'
  tasks need. Node and npm for the assistant's `web`, apt for its `deps-e2e`, a Rust
  toolchain and pip for the bot.

**What is one design with the renderer's, and what is not** (P-8).
One: the jail, the starter, the pinned release, the image pipeline, the
vsock plumbing, the proxy's parts. Not one: the guest. The renderer's is a
tiny init that runs one job for 14 seconds and keeps nothing. A sandbox's
is an agent under a session that lasts for days, is stopped to disk and
woken.

**Where the broker ends.** `src/lib.rs`, `src/proxy.rs` and `src/sweep.rs`
speak Vercel at twenty-two call sites: create, get, stop, delete, list,
network-policy, extend-timeout, fs/write, cmd, kill, the snapshot calls.
Behind one client they become the runner's calls, and the broker's own
egress to Vercel through `egress_proxy` (SPEC, *Egress*) goes with them:
its one outbound thing becomes the runner's socket. The fake Vercel of
`tests/common/fake.rs`, built from `contract/vercel/`, becomes a fake
runner; the tests that record `contract/broker/` should not notice.

## 5. What the trial by hand showed, for a sandbox

The trial of 2026-11-28 was a render's: a guest that lived 14 seconds, kept
nothing and ran one job. Every figure in it is **nested**, in a container
on the desktop, nested. Four of its findings are about what a sandbox
does and a render does not.

- **A restored guest's clock is the snapshot's instant.** After each of
  five restores the guest gave the same moment, and `clock_realtime: true`
  made no difference in the one try. npm, cargo and git all read the clock:
  a sandbox stopped for a day and woken would see certificates out of date
  and files from the future. **So the guest agent sets the time at every
  resume**, from what the runner hands it, and checks it at boot.
- **A full snapshot is the guest's memory on disk.** 256 MiB of guest
  memory made a 256 MiB file, and 1 GiB made 1 GiB, "not sparse, although
  only 86 MiB of its 4 KiB pages hold anything but zeros". A diff snapshot
  is in developer preview in v1.18 and "generally not resume-able" alone
  (Firecracker's snapshot page). Config allows ten persistent sandboxes
  (Q-21).
- **The first work after a restore pays for its memory.** A render took
  3.4 s after a restore against 1.4 s fresh, with the memory file still in
  the page cache. A resumed sandbox's first command will be its slowest.
- **A hard kill can leave a writable image unmountable**, once in about
  forty boots: a journal half written. The trial's advice: "Keep the root
  filesystem read-only or throw it away." A sandbox's writes are the thing
  it keeps, so the form is a read-only base and a scratch disk of each
  sandbox's own, made fresh and checked at a resume (**a question for the
  spike**, with the journal risk on the scratch disk too). *(2026-11-28, the review's F-1, accepted: the check is the guest's, never the host's. The init runs `e2fsck -p` on the workspace before it mounts it, the runner treats the disk as bytes and mounts or parses nothing of it, and every stop is a halt with a few seconds' grace before any kill.)*

Also from it: the serial console drops characters, so everything crosses
on the vsock; a guest reached a prompt in 2.5 s with systemd and a full
Ubuntu, and would be faster with a small init (**unmeasured**); and a
listening vsock socket survives a restore while its open connections do not
(the trial's step 4; Firecracker's snapshot page says the same), so the
guest agent must expect every stream to be gone after a resume.

**And from the host, the same evening** (the spike's finding): **a half-close does not
travel.** `shutdown(SHUT_WR)` on a vsock stream from the guest did not
become an end of stream at the host's Unix socket; the host saw one only
when the VM ended. A host that waits for the end of a stream waits for
ever. So nothing carried over the pipe may lean on an end of stream: every
frame is length-prefixed, and an end is a frame. For a proxied connection
that end is a frame to carry, and to test against the tools (the review's
note on the spike). The same question stands for the web-fetch broker's
renderer, whose job ends its writing side by a half-close.

## 6. The two machines

What the design uses of the two candidate machines, measured on 2026-11-28:

- **Both run guests nested** under another hypervisor: the host is a rented
  VM, and the desktop is under a second hypervisor of its own.
- **The host has 4 CPUs and about 4 GiB of memory to spare.** That fits one
  or two sandboxes of 1 to 2 GiB, and fewer while a build runs. The desktop
  has more; not measured.
- **`/dev/kvm` and `/dev/vhost-vsock` work unprivileged** on the host, for a
  user in the `kvm` group. At the first look no vhost module was loaded;
  Firecracker's first opening of the device loaded it. The door out is fast:
  a round trip of 75 to 116 µs and 0.6 to 1.35 GiB/s (section 10). On the
  desktop the vsock worked both ways in the trial (step 3).
- **Firecracker v1.18** validates host kernels 5.10, 6.1 and 6.18.
- **A runner on the host is reached over a Unix socket** (Q-14). The desktop
  would be reached over the tailnet listener and bearer token the bot's
  agents use today.

The caps in `deploy/config.toml` are Vercel Hobby's (10 running and 20 vCPUs
in all; for the groups, 2 vCPUs per sandbox, and 2 running for the bot's),
and do not describe either machine (Q-23). And the host is shared with
another service whose renderer may add a render's memory to the same 4 GiB,
and later a render guest of its own. So the caps are cut for the two of
them, with a `MemoryMax` on every sandbox unit (the review's F-7).


## 7. Goals and non-goals

- **G-7** `/v1` stays as it is for its callers: the assistant's and the bot's clients change nothing
  they can see, and `contract/broker/` keeps its bytes; what section 12 adds
  is additive (the review's F-10).
- **G-8** No cost per use. The caps become the machines' own, and the
  ledger measures what the runner can see.
- **G-9** Nothing of a sandbox's content is logged on the host, and nothing
  of it is parsed in the runner or the proxy. The broker scans an upload for
  secret shapes before it sends it, and logs nothing of it. P-2 and
  P-9, kept where the broker does not look today. *(2026-11-28, the review's
  F-6: as first written, "parsed or logged ... not in the broker", this
  contradicted section 3. When `stdin` comes it is streamed, not scanned: a
  weakness to write down then.)* *(2026-11-29: amended by
  [ADR-0009](../decisions/0009-a-private-audit.md). The host's shared logs,
  journald and Loki, still carry nothing of a sandbox's content; the broker
  now keeps a private audit of what its agents ask of it (argv, paths,
  hostnames, never output or contents), in its own database, for 30 days.)*
- **G-10** Which machine a sandbox runs on is the client's setting, never
  the request's (the owner: "client settings will decide where it can choose to
  run").
- **NG-7** No seam with Vercel behind it (the owner: "vercel - no"), and no
  abstraction over two engines while one is all there is (NG-1,
  first half).
- **NG-8** No hosted or multi-tenant service (NG-2): the owner's agents
  alone.
- **NG-9** The web-fetch broker's gateway is not this one's (NG-5),
  and its renderer's guest is not designed here (NG-6).
- **NG-10** No tap device and no firewall rule of the host's for a guest:
  its only way out is the proxy over the vsock. The plan decided it for the
  render (its 1e); taken as given here.

## 8. Adversaries, assumptions, hard walls and known weaknesses

Proposal ADV-1 to ADV-5 stand. Two more, and two assumptions.

- **ADV-6 A taken guest.** Hostile code (ADV-2) through the guest's kernel
  holds the hypervisor: one fault in KVM or in Firecracker from the host,
  and on the host from every key there.
- **ADV-7 A taken runner.** The runner opens `/dev/kvm` and builds the
  jail; a slip in it is every sandbox's. A broker taken over could ask for
  an open network; the switch rules and H-2 are the guard, and they
  do not change.
- **A-10** That `/dev/kvm` on the host, nested, runs a guest at a speed a
  sandbox can live with. It is the one number nobody has measured there.
- **A-11** That vhost-vsock loads and works on the host's kernel. The node is
  there; the module was not loaded. *(Shown the same evening: Firecracker's
  first opening of the device loaded it, unprivileged, and the door out
  worked. Section 10.)*

- **H-5 The runner holds no credential,** and admits the broker alone.
- **H-6 A guest has no network device.** Every connection it makes is
  judged by name against the profile, and every answer of its lookup by the
  address rule, which allows global unicast alone and so refuses private
  ranges, loopback, link-local, the shared address space the tailnet is in
  (`100.64.0.0/10`) and the host's own addresses (the web-fetch broker's
  `address.rs`). The tailnet and the metadata service are out of reach by
  construction. *Test:* a guest that asks for an address in the tailnet is
  refused, and the log says why in a closed word.
- **H-7 The runner enforces the deadline,** whatever the broker does, and a
  guest cannot outlive its process.
- **H-8 The runner never parses what it carries,** and a test of what links
  what says it links no parser of commands, of files or of a disk's filesystem
  (the review's F-1).
- **H-9 A sandbox resumes where its workspace lies,** and only from the
  broker's own table: a name maps to a runner and a local id, and a request
  cannot move it. *(2026-11-28: "where its snapshot lies", as first written;
  with a workspace as a disk (section 11), the disk is what lies. The
  review's F-10.)*

- **K-8 The wall is KVM and the monitor.** On the host the web-fetch broker's
  api unit holds its clients' keys and the model provider's, on the same
  kernel. That repository's plan says of strangers' code: a sibling host
  that holds no key (its section 3, and 6's fifth item). The owner was told, and
  answered on 2026-11-28: the first runner on the host, "for now" (Q-17).
- **K-9 Every figure so far is a nested one,** on both machines.
- **K-10 A proxy that judges by name cannot tell a good request to an
  allowed host from a bad one.** K-1, unchanged.
- **K-11 Egress is from the owner's own address.** On Vercel a sandbox's
  requests left from `lhr1`; here they leave from the host's address, or from
  a home address for a desktop runner. Rate limits are per address,
  reputation is the owner's, and the bot's `!privacy` text, which says code, repo
  URLs and commands go to Vercel, says something else now. It ships with
  the tool.
- **K-12 A second kernel and a monitor to patch,** an image to rebuild,
  and a VMM escape now a CVE on the owner's on-call. What Vercel was paid for.
- **K-13 A resumed sandbox's first command is its slowest,** and its clock
  is right only if the agent sets it. *(Only with a memory snapshot: a fresh
  boot's clock was 0.28 s out in the desktop's trial, and the agent need not
  set it.)*

## 9. Questions for the owner

*2026-11-29, after the build.* The questions the built system
answers, or whose answer of the owner's is now a decision record, are marked
`— answered` in place, with their text and dated notes kept: Q-19 and Q-26
(ADR-0003) and Q-25 (ADR-0001). Q-22 was answered on 2026-11-28 (section
2). Answered in part: Q-17 (the runner on the host, ADR-0005; which gateway was
never decided by the owner, this broker is only what was built), Q-20 (one image;
who patches it is open), Q-21 (a workspace is a disk, a snapshot later,
ADR-0002; the sizes and the seven days are still the owner's) and Q-23 (the
machine's limits and each agent's sizes; the groups' split and port 80 are
open). Open: Q-18 and Q-24.

- **Q-17 The runner and the keys.** — answered in part: the runner, see
  [ADR-0005](../decisions/0005-the-first-runner-on-the-brokers-host.md). The gateway
  was never decided by the owner: sandbox-broker is the gateway only as built
  (SPEC.md), and that half is open. Is the runner on
  the host, beside the web-fetch broker's api unit and its keys, or on a machine
  that holds no key? And is sandbox-broker the gateway, as the session
  proposed, or the web-fetch broker, as the owner presumed ("presumably the
  [web-fetch broker]")? Section 6 has what the host has.
  *Answered in part, 2026-11-28:* "first runner on the host for now, yes." So
  K-8 stands as a weakness the owner has taken, for now, and "for now" leaves a
  runner that holds no key as the later form. The half about which gateway
  is not yet answered.
- **Q-18 Boundaries per client.** The owner: "configurable security boundaries
  (i.e. one client can run vms on the desktop with internal network
  access)". A session's reading, not the owner's decision: each agent's settings
  name the runners it may use and the profiles it may take; a request names
  one of them and never widens. "Internal network access" would mean named
  internal hosts on named ports through the proxy, never a place on a
  network, because H-6 refuses every address that is not global unicast,
  and an exception to that is a promise weakened, which is the owner's to give.
  What is the first thing a client should get that it cannot today?
  *2026-11-29: the broker's side is built: each agent names its runner in
  its settings (`runner`, G-10). The question stands.*
- **Q-19 The guest agent.** — answered: see
  [ADR-0003](../decisions/0003-our-own-guest-agent.md); our own, `sb-agent`,
  as built (docs/engine.md). Our own, small and static, on a line protocol
  of this broker's over the vsock; or an existing one, read first? Known
  of on 2026-11-28, none of them read: kata-agent (Rust, about 300 KB,
  ttRPC over vsock with Firecracker, made for a runtime that starts
  container processes in the guest); E2B's `envd` (a daemon in each sandbox
  serving commands, files and process streams; the runtime is said to be
  `e2b-dev/runtime`, formerly `infra`: Apache-2.0, read on 2026-11-28. It
  listens on TCP inside the guest, so it would need a vsock forwarder, and
  it carries the platform's own behaviour to switch off (a metadata poll at
  start, a log exporter, a port scanner, an upgrade hand-over);
  microsandbox's agent (PID 1 over the console; Q-15).
  *2026-11-28, tried:* microsandbox's, with its engine, on the desktop (Q-15). It does what
  section 3 asks of an agent: commands with the two streams apart and the
  exit code kept, detached jobs, files, and a clock right after a restore.
  The engine around it fails three of this note's walls by design (H-6,
  H-8, G-9). A session's reading: our own, small, on the vsock.
  *Read the same day: its protocol.* A Process service: `Start` (a command with args,
  env, cwd, an optional PTY, a tag, stdin held open) answered by a stream of
  events, start, data (stdout, stderr or pty), end (the exit code, or an
  error) and keep-alive; `Connect`, to attach to a running process's events
  again, which is how a detached command is picked up later; `StreamInput`
  for stdin over time; `SendSignal`; and `CloseStdin`, the end of stdin **as
  a request**, never a socket's half-close. A Filesystem service for stat,
  list, move, remove and watches; file contents by HTTP routes. It listens on
  TCP inside the guest. A session's reading: the shape to take, on
  length-prefixed frames over the vsock, a connection to the agent per
  stream, with a uid on the command and the bridge beside it; the daemon
  itself stays unborrowed.
- **Q-20 The image.** — answered in part, by what was built: one image
  (docs/engine.md, *The image*), built by hand with `image/build.sh`. Who
  patches it and the guest kernel, and when, is open. What goes in it, one
  image or one per task, and who patches it and the guest kernel? Vercel
  patches both today.
- **Q-21 Persistence.** — answered in part: see
  [ADR-0002](../decisions/0002-a-workspace-is-a-disk.md), a workspace is a
  disk, a snapshot later. The sizes and the seven days are still the owner's: as
  built they are seven days unused and ten persistent sandboxes among the
  three agents (SPEC.md, *Persistence and reminders*; `deploy/config.toml`),
  not a decision of the owner's. Keep it as spec'd (ten persistent sandboxes, seven
  days), shrink it, or defer it? A full snapshot is the guest's memory on
  disk, a diff is in developer preview, and a woken guest's clock is the
  snapshot's until the agent sets it. The bot's use ("check out this repo,
  explain how X works, add a test and run it", across many turns) wants it
  most.
  *Answered in direction, 2026-11-28:* in the first slice, as "a workspace
  that lasts"; and a disk first, a memory snapshot later (section 11). The
  sizes and the seven days are still the owner's.
- **Q-22 Who goes first.** the assistant, the bot, or one shape both can use? The owner:
  "what the assistant gets first - not sure. consider not just the assistant, but the irc
  bot."
  *Answered, 2026-11-28:* the capability is the bet, and no caller is
  waited for (section 2). The slice is section 11's; the bot's tool comes
  with it, and the assistant's after.
- **Q-23 Local caps, and port 80.** — answered in part, by what was built:
  the machine's limits are the runner's (`deploy/runner.toml`: on the host, two
  guests at once, each at most 2 vCPUs and 1536 MiB), and each agent has
  caps on its memory, disk and workspaces (SPEC.md, *Budgets and caps*).
  The cap groups' figures are placeholders until the owner settles the split
  (`deploy/config.toml`), and port 80 is open: the bridge serves no plain
  HTTP. Running, vCPUs, memory and CPU-seconds
  per agent, in place of Vercel's Hobby totals (section 6 says what the
  machines have). And whether plain HTTP on port 80 is ever allowed:
  Vercel reset it, so the assistant's `deps-e2e` rewrites apt's sources to https
  first; a proxy holds whatever port it is given.
- **Q-24 What the bot hands back.** The owner, on "a patch": "i think we can do
  better". A branch pushed to a fork of its own, a pull request, or a link
  into the workspace? The first two need a credential, and the guest must
  not hold one (P-1; ADV-2): a push would go through something on
  the host that holds the token and admits only the repositories named for
  that agent, as the proxy holds the door for the network.
  *Answered in direction, 2026-11-28:* "really it needs to be a pr, or a
  branch, or a local branch. maybe code locally we can expose somehow."
  Three forms, in falling order of what they need: a pull request and a
  pushed branch need a credential held outside the guest; a local branch
  needs none, and "exposed somehow" is a question of interface: who looks
  at a workspace's code, and through what. For the runner's design; the
  interface is the owner's.
- **Q-25 Is the hypervisor non-negotiable on the host?** — answered: see
  [ADR-0001](../decisions/0001-our-own-firecracker-engine.md). Asked on 2026-11-28,
  after "this sounds like quite a bit": the lean that shrinks the build most
  is Docker itself, already on the host. Image, commands with streams, tar files
  in and out, a workspace that lasts (the container's layer), stop and
  start, caps and deadlines, usage: all calls on its API, with
  `--network none` and the proxy's socket. The agent and the image pipeline
  disappear. The cost is the wall: strangers' code on the host's own kernel,
  with the keys one kernel bug away, not one hypervisor bug away (K-8);
  gVisor would stand between, at the price of restarting the container
  daemon to install it and slower builds. A session's reading: the
  hypervisor, on that host; a container engine first on the desktop, if a
  sooner slice is wanted.
  *Answered, 2026-11-28:* "i think the hypervisor is non-negotiable, we
  can't run just containers." So no container engine on either machine,
  and the desktop's sooner slice is out with it.
- **Q-26 Whose agent: the engine's, or the caller's?** — answered: see
  [ADR-0003](../decisions/0003-our-own-guest-agent.md); the engine's, as
  built. Asked by the owner on
  2026-11-28: "so you see an agent on our side and not on the side of the
  caller?" Two models. **The engine's** (section 4 as written): a generic
  agent inside the guest that runs commands and moves files, so `/v1` stays
  what the assistant and the bot are written against, and a caller needs no code
  inside its sandbox. **The caller's**: the engine gives a pipe, a payload
  drive and the proxy, and the caller ships its own program as the guest's
  init, speaking its own protocol (the renderer's design, and the pattern
  of agent runtimes that put their own server in the sandbox); `/v1` would
  need one primitive more, a raw stream to a port, and commands and files
  would be each caller's to implement. A session's reading: the engine's
  for the first slice, with the stream primitive as the cheap way to let a
  caller run its own helper beside it.

The engine (Q-15), the desktop's link (Q-14), the log form
(Q-13) and who reviews (Q-16) stay where they are.

## 10. What a second trial, on the host, would settle

Q-15 asks for two trials by hand, one on each machine. The desktop's
Firecracker trial is done, and so is the desktop's microsandbox spike (Q-15).
This is the other, cut to what a sandbox needs. **The owner's go,
2026-11-28, was given for the two spikes.** It touches a running host, so it
runs by hand at a quiet hour, each step under a time limit, as a user in the
`kvm` group with no capability at all (`setpriv`: the login user, that group,
no other, an empty bounding set), and nothing outlives its step. Nothing of
it is a build.

The trial used Firecracker and jailer v1.18.0 (each checked against the
archive's own sums), the guide's kernel (6.18.62) and rootfs (Ubuntu 24.04),
the same builds the desktop's trial used. As that user, `/dev/kvm` opened, a
VM and a vCPU were made, and every extension the desktop's trial listed was
there. A guest is given **no invariant TSC** and no 1 GiB pages.

1. **That vhost-vsock works there.** The whole design has one door out, and
   this is it.
2. **Boot and restore, nested, on that kernel**: ten boots to a prompt; a
   full snapshot of a 1 GiB guest and five restores; the guest's clock
   against the host's after each.
3. **The jailer**, which the desktop could not try, having no root: what
   capabilities it asks for, and how long its jail takes.
4. **One command through a proxy**: a stand-in for the agent in the guest
   (`socat`), listening on a vsock port, running one command and sending its
   output back over the same connection, through a proxy of the fetcher's
   kind with a list of one name.
5. **What it writes down:** the times, the memory of a guest idle and under
   a build, the snapshot's size, the clock's offset after each restore, the
   capabilities the jailer asked for.

The pass and rule-out lines for a boot: under 2 s to a shell; worry between
2 and 5; rule out above 5.

**Done on 2026-11-28**, one guest at a time, as the login user in the `kvm`
group with no capability at all. No guest process was left behind, and the
host's kernel log held nothing.

| step | done? | the host (nested) | the desktop's trial (nested) |
|---|---|---|---|
| 1 vhost-vsock | yes | the node was there with no module loaded; Firecracker's first opening of the device loaded it, unprivileged | worked |
| 2 boot, 1 GiB, ten times | yes | to a login prompt **2.74 s median** (2.64 to 2.82); 117 MiB resident at idle; all ten ended by `reboot` | 2.88 s (2.73 to 3.39); 113 MiB |
| 2 with a small init | yes | the kernel reaches init at **1.23 to 1.32 s**; the guest answers on the pipe at **1.5 s** | not measured |
| 3 the jailer | yes | **2.76 s** from start to the pipe; the process as the login user, **no effective capability**, `NoNewPrivs`, its seccomp filter, its own cgroup (`memory.max` 1500M, `pids.max` 64) | not tried |
| 4 the pipe | yes | a round trip **75 to 116 µs** (p99 0.17 to 0.34 ms); **607 to 637 MiB/s guest to host, 848 to 1350 MiB/s host to guest** | 235 µs; no throughput |
| 4 in the guest, against the host | yes | a shell loop **1.0×**; gzip of the same bytes **1.17× slower**; a 200 MiB write **230 MiB/s** against 525 on the host | not measured |
| the review's F-8 and F-9 | yes | CPU time from the VM's cgroup, `cpu.stat` (3.26 s for a boot); a fresh workspace's copy on ext4, which has no reflink, **0.37 s** | — |
| 5 a build in a guest | no | the benchmarks above stand in for it; a real `cargo build` waits for an image with a toolchain | — |
| 6 snapshots and restores | not run | optional since section 11 | 45 ms to load, 86 ms to a shell |

Under the pass line, a boot is a pass: 2.74 s to a prompt with systemd and
a full Ubuntu, and faster with a small init. Two rules came out of it, both
now in section 5: nothing is ever typed into a guest, and a half-close does
not travel. The jailer's own habits were four: where its API socket lives,
the `/dev/vhost-vsock` it does not make, the disk that must be the VM user's,
and the cgroup it leaves when signalled.


## 11. The first slice, on the owner's bets of 2026-11-28

*Decided, the owner's words in section 2.* The three capabilities, in one build, on
one host, with the bot's tool written in the same change. How each is met
is a *working position*.

1. **A real environment.** An image with git, a Rust toolchain, node and
   npm, python and pip, apt; and network by profile through the proxy: the
   profiles in `deploy/config.toml` today (`github`, `deps-rust`,
   `deps-npm`, `deps-py`).
2. **Work on a repo.** Create from a git URL, cloned in the guest through
   the proxy under the create profile; read, change and test with commands
   and files in and out, and a raw stream for a helper of the caller's own
   (Q-26). What the bot hands back is not a patch: better, and
   the owner's to say (Q-24).
3. **A workspace that lasts.** A workspace is a **disk**, not a memory
   snapshot. Each sandbox has a scratch disk of its own; a stop ends the
   guest and keeps the disk; a resume boots a fresh guest on it. Clones,
   edits and build caches last; processes do not, which is what repo work
   needs. So the first slice has no memory snapshot in it, and with it none
   of section 5's traps for a sandbox: a fresh guest has a fresh clock,
   nothing is written the size of the guest's memory, and there is no
   restore to pay for. One remains, the journal on a hard kill: a graceful
   halt before any kill, and a check of a disk before it is next attached, **by the guest's own `e2fsck` and never on the host** (the review's F-1).
   And the agent need not set the clock in this slice either: a fresh boot
   gets the right time from the hypervisor (0.28 s out, in the trial); only
   a restore froze it.
   - `source.from` becomes a copy of a workspace: a sparse file, `--reflink`
     where the filesystem allows it.
   - `/v1` does not change: `persistent`, `stop`, `resume` and the sandbox
     object's `snapshot` field are read as "the workspace is kept", and its
     `size_bytes` is the disk's.
   - A memory snapshot keeps what it is worth: a speed-up for a resume (86 ms
     against a 2.5 s boot, nested), if "comes back tomorrow" ever wants
     running processes to survive. Not in the first slice. *(Accepted by
     The owner, 2026-11-28: "ok, fair point - snapshots optional".)*
     *The owner asked the same day: "we could make the vms pause and resume-able
     right?" Yes, by Firecracker's own means: pause, a full snapshot, a
     restore. The contract does not change (`stop`, `resume`), so it is an
     upgrade after the slice, not a redesign. Three things come with it: the
     clock is the snapshot's until the agent sets it; the memory file is the
     guest's memory in size (hole-punching it afterwards is untried); and a
     snapshot holds only on the host, kernel, CPU and Firecracker version it
     was taken on, so it is a cache over the disk, with a boot as the
     fallback when it will not load. The contract should say so now: files
     survive a stop; processes may not.
   - A workspace's disk has a size of its own, and the sweep's seven-day rule
     already deletes what is unused.

**Two things inside the guest that section 4 left out** (the review's F-2
and F-4; working positions):

- **A bridge on the guest's loopback.** No tool in the guest speaks the
  vsock. So the guest's init starts a small bridge on `127.0.0.1`: it speaks
  HTTP `CONNECT` and SOCKS5, what every tool takes from `HTTPS_PROXY` or
  `ALL_PROXY`, and forwards each connection, **by name**, as a SOCKS5
  request over the vsock to the host's proxy. The host's proxy stays SOCKS5
  alone and blind to headers, and the guest needs no resolver of its own.
  Commands get the proxy variables in their environment by default.
- **A writable root by overlayfs.** `apt` writes under `/usr`, `/etc` and
  `/var`, so a read-only base is not enough. The init mounts the base
  read-only as the lower layer and the workspace disk as the upper and work
  directories, then starts the system in the overlay: what `apt` installs
  lasts with the workspace, and a patched base shows at the next boot. The
  fallback is a copy of the base per sandbox: 0.37 s and 327 MiB on the host,
  simpler, with the base's patches not reaching a sandbox until it is made
  again.

**What it leans on** (2026-11-28, on the owner's "nothing we can lean on?").
Docker, as the image builder only: any Dockerfile, `docker export`,
`mke2fs -d`, and a bootable rootfs. systemd, as the jail. The
web-fetch broker's proxy and address rule. Firecracker's
own API, through a client crate or a few hundred lines. And, for the agent,
one candidate read before ours is designed: E2B's `envd` (Q-19). Not leaned
on: a container engine (Q-25, refused); Kata's container-in-a-VM (root
networking, and a host directory for the guest); microsandbox's and
libkrun's networking (Q-15).

**Out of the first slice:** memory snapshots and the clock at a restore;
diff snapshots; a second host and boundaries per client (Q-18), though the
broker's side of "which runners a client may use" is cheap enough to design
in from the start (G-10); port 80 (Q-23).

**What three scenarios of 2026-11-28 ask of the slice** (E-4 to E-6, section
12): stopped workspaces as the unit, with caps on their count and their
bytes rather than on the running; a fast resume, which puts the host's boot time
among the trial's important numbers; templates by copy; a quota on each
workspace; and a clone as a command under a profile, public repositories
only. *(2026-11-28: stdin and the stream endpoint were in this list; the
review's F-5 moved them to the second slice, none of E-4 to E-6 needing
them, with the agent's framing kept ready for both.)* What they do not ask for: every
channel's sandbox running at once, which is capacity (section 6).

**The last mile is part of the slice.** A capability does not exist for a
channel until the bot's tool list offers it and the model is tuned to reach
for it. That is the lesson of the first attempt, in the owner's words ("i never
nudged or tuned any of my bots to try to use it"): about fifteen
CPU-seconds in the broker's ledger for November as a whole (Prometheus,
2026-11-28). So in the same change: the bot's tool, a sibling of
`run_python` with the same `for_model` handling of hostile output; its
`!privacy` sentence (K-11); and, after it, the assistant's side.

## 12. The three interfaces, sketched, and the scenarios on them

*A working position, accepted by the owner on 2026-11-28 ("ok, that seems pretty
good to me, yeah"). Paths, fields and codes are the owner's to settle, one by one,
before any of it is built; until then `SPEC.md` and `contract/broker/` say
what they say.*

Callers see only the first layer, and it barely changes.

### `/v1`: the bot and the assistant to the broker

| call | as today | what would change |
|---|---|---|
| `POST /v1/sandboxes` | `task`, `profile`, `persistent`, `vcpus`, `timeout_ms`, `env`, `source` | `source.from` copies a **workspace**, so a template is a sandbox of the caller's own; and a new `disk_mb`, the workspace's quota, clamped by the caps |
| `POST …/{name}/commands` | ND-JSON of `stdout` and `stderr` lines, then `exit_code`; or `{"id"}` with `detach` | **second slice** (the review's F-5): `stdin`, frames upstream on the same stream. The read-only shape stays as it is |
| `POST …/{name}/stream?port=N` | nothing | **new, second slice**: raw bytes to a TCP port on the guest's **loopback**, for a helper of the caller's own (Q-26), relayed by the agent; never to a vsock port, and never to the agent's own (the review's F-3) |
| `POST …/{name}/stop`, `…/resume` | usage; a persistent one is kept | nothing. The promise, written down: **files survive a stop; processes may not** |
| files, profile, extend, delete, notices, status | | nothing; `status` grows the runners and the bytes in use |

### The runner: the broker to each machine (new)

A Unix socket on the host; the tailnet and a bearer token's hash to the desktop
(Q-14). It admits the broker alone (H-5). All lifecycle, no content
(H-8).

| call | does |
|---|---|
| `create {image, kernel, vcpus, mem, disk, profile, deadline}`, with `disk` new, of a size, or a copy of another's | boots a guest on the shared image with a disk of its own; answers when the agent says `ready` |
| `open {sandbox}` | a raw stream to the guest's agent, and to no other port: the broker speaks the agent's protocol through it, and the runner relays without reading |
| `set_profile {sandbox, names}` | swaps the proxy's list and closes the tunnels that no longer pass |
| `extend`, `stop {keep}`, `resume`, `delete` | the deadline; the disk, and later the snapshot cache; the end of both |
| `list`, `usage` | what runs and what lies on disk, with sizes; CPU time and bytes |

### The guest agent: the broker to inside the VM (new)

Framed bytes over `open`: `exec {argv, env, cwd, uid}`, then framed `stdout`
and `stderr`, then `exit {code}`; `stdin`; `kill`; `files_put` (a tar to a
path, escapes refused); `files_get` (a file, capped); `halt`; `ready` and
`ping`. It obeys the host alone: on a vsock, the peer's CID says who asks. Every frame is length-prefixed,
and an end of stream is itself a frame: a half-close of the socket proved
not to travel (section 5), so a proxied connection's end is carried as a
frame too. With the agent lives the **bridge** of section 11, on the
guest's loopback.

So a `/v1` call maps: create to `create`, `open` and, for `source.git`, an
`exec` of the clone through the proxy; commands to `open` and `exec`; files
to `files_put` and `files_get`; profile to `set_profile`; stop and resume to
the runner's own.

### E-4 A sandbox for each channel

```
POST /v1/sandboxes {"task":"#chan","persistent":true,"profile":"deny-all",
                    "source":{"from":"sb-template"},"disk_mb":4096}
PUT  /v1/sandboxes/{n}/profile {"profile":"github"}
POST /v1/sandboxes/{n}/commands {"command":"git","args":["clone", …]}
PUT  /v1/sandboxes/{n}/profile {"profile":"deny-all"}
PUT  /v1/sandboxes/{n}/files?cwd=/notes     (the channel's memory: only now, with the network shut)
POST /v1/sandboxes/{n}/stop                 (later: a pause and a snapshot, in about a second)
GET  /v1/notices?wait=120  …  POST /v1/notices/{id}/ack     (a reminder a day)
```

What it meets: the image is shared and read-only, the workspace is the
channel's own disk, stopped costs a file and not a machine. The order is the
spec's own, fetch, tighten, then run, with one addition for durable state:
private memory goes in only once the network is shut. Nothing enforces that
yet (the taint is recorded, not enforced).

### E-5 Later, the same one, a repo

```
POST /v1/sandboxes/{n}/resume
PUT  …/profile {"profile":"github"}
POST …/commands {"command":"git","args":["clone","https://github.com/o/r","/work/o-r"]}
PUT  …/profile {"profile":"deps-rust"}
POST …/commands {"command":"cargo","args":["fetch"]}
POST …/commands {"command":"cargo","args":["test"],"detach":true}
                                      (fifteen minutes off deny-all, by the wall clock; then the sweep cuts it back)
GET  …/files?path=/work/o-r/src/lib.rs      POST …/commands {"command":"cargo","args":["test"]}   (offline)
```

What it meets: the bot's own profiles and its `own-profiles` rule, step by
step down to `deny-all`; public repositories only, as today, with no
credential in the guest (Q-24 for the rest); and the disk's quota, which is
the disk's size, coming back as an error the bot can act on.

### E-6 the assistant: its notes, and its Python tool

```
POST /v1/sandboxes {"task":"notes","persistent":true,"profile":"deny-all","source":{"from":"assistant-notes"}}
GET  …/files?path=/notes/plan.md    PUT …/files?cwd=/notes    POST …/commands {"command":"python3","args":[…]}
POST …/resume                          (after the sweep's ten idle minutes; nothing resumes implicitly)
POST /v1/sandboxes {"task":"web","profile":"deps-npm","source":{"git":{"url":…}}}
POST …/commands {"command":"npm","args":["ci"]}   PUT …/profile {"profile":"deny-all"}   PUT …/files?cwd=…   (its tree)
```

What it meets: it is tighten-only, so a sandbox's widest moment is its
birth. Two workspaces, not one: notes born at `deny-all` and never open; a
project born at the widest profile it will ever need, then narrowed.

The bot's model sees none of this. Its tools are `sandbox_create`,
`sandbox_run` and `sandbox_files`, and `for_model` does to their output what
it does to `run_python`'s.

**What is new, then:** stdin on commands, the stream endpoint, `disk_mb`, and
the two small protocols underneath. Everything else is the `/v1` the assistant and
the bot already speak.

## Changelog

| date | change | why |
|---|---|---|
| 2026-11-28 | First draft | the owner, after a review: "i'm more interested in replacing vercel than code sharing for now, tbh. go ahead and make the changes yeah, and start on the guest half draft" |
| 2026-11-28 | Decided, in section 2: the capability is the bet, and no caller is waited for; the three capabilities of the first slice. `run_python` corrected as no pull. Section 11 added: the first slice, with a workspace as a disk. Q-21 and Q-22 answered; Q-24 added | the owner, on waiting for callers: "if we wait for what callers ask for we won't end up building anything"; then, on the capabilities: "real env for sure, clone read change test for sure (hand back a patch - i think we can do better). and a workspace that lasts, yep." |
| 2026-11-28 | A workspace is a disk, not a memory snapshot: a working position, accepted | the owner, to the argument in section 11: "ok, fair point - snapshots optional" |
| 2026-11-28 | Q-17 answered in part (the first runner on the host, for now); Q-24 answered in direction (a pull request, a branch, or a local branch exposed somehow); the go for the two spikes recorded in section 10; K-8 notes the answer | the owner: "first runner on the host for now, yes. yes go for the 2 spikes"; and, on the hand-back: "really it needs to be a pr, or a branch, or a local branch. maybe code locally we can expose somehow." |
| 2026-11-28 | Section 10: both spikes' go recorded, where their records live, and what the host trial has staged and passed so far; Q-19: microsandbox's agent tried, and read | the two spikes, on the owner's go |
| 2026-11-28 | Q-19: E2B's runtime read (`e2b-dev/runtime`, Apache-2.0) and its daemon's frictions named; Q-25 added: is the hypervisor non-negotiable on the host | the owner: "this sounds like quite a bit. and there's nothing we can lean on to do some of this for us?" |
| 2026-11-28 | Q-25 answered: the hypervisor is non-negotiable. Section 11: what the slice leans on, and what it does not | the owner: "i think the hypervisor is non-negotiable, we can't run just containers." |
| 2026-11-28 | Q-26 added: whose agent, the engine's or the caller's; section 11: the agent need not set the clock in a slice of fresh boots | the owner: "so you see an agent on our side and not on the side of the caller?" |
| 2026-11-28 | Section 12 added: the three interfaces sketched (a working position, accepted), with E-4 to E-6 run over them; the stream to the guest added to the runner's calls in section 4 and to the repo work in section 11; what the scenarios ask of the slice | the owner: "ok, that seems pretty good to me, yeah" |
| 2026-11-28 | After a review by a different model family (not published here), all ten findings accepted: F-1, the disk's check moved into the guest; F-2, a loopback bridge named; F-3, the stream endpoint to loopback ports only, never the agent's; F-4, a writable root by overlayfs; F-5, stdin and the stream to the second slice; F-6, G-9 made true; F-7, the host budgeted for both brokers; F-8 and F-9, measured; F-10, G-7, H-9, A-11, K-13 and the summary brought in line. Section 10 filled with the host trial's results; the half-close finding in section 5 | the owner asked that the review of 2026-11-28 be read |
| 2026-11-29 | Status: implemented in its first slice, steps 1–4 (deployed on the broker's host), with the specs as built and the decision records named in the header as the current truth. Section 9: Q-19, Q-25 and Q-26 marked answered, each with its record; Q-17, Q-20, Q-21 and Q-23 answered in part (Q-17's gateway half and Q-21's sizes and seven days are still open); a dated note on Q-18; Q-18 and Q-24 left open. Nothing else rewritten | the first build merged and deployed on 2026-11-29; the first decision records, ADR-0001 to ADR-0008, written from this note's answers and the build |
| 2026-11-29 | A dated note on G-9: amended by ADR-0009, a private audit in the broker's database. Nothing else rewritten | the owner, asked whether to track the shell calls: "somebody should, why not us?"; then "yeah, i agree. 30 days is fine for a start." |

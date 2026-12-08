# ADR-0007: The checking proxy is a process of its own per guest, under its own uid; the runner links no parser of a guest's bytes

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-29: "ok, is this to give us some process isolation?", then, asked whether it should stand, "adr007 can stay yes yeah"; it is: the proxy parses a hostile guest's bytes, so it runs as its own uid with no capabilities and its own cgroup, never inside the root runner). From the security review of the step-2 spec (one of the two reviews [docs/runner.md](../runner.md)'s header says are folded in) |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from the build |
| **Built** | In the first build of the engine, merged 2026-11-29 |

## Context

The checking proxy (`hostside-proxy`) is a guest's only way out: SOCKS5 by name,
every lookup judged by the address rule (H-6). So it parses bytes from a
guest whose root is hostile (ADV-6). The runner is root; it enforces every
guest's deadline (H-7) and must never parse what it carries (H-8).

## Decision

- The proxy is a **process of its own for each guest**, a binary the runner
  starts already unprivileged: a proxy uid of the guest's slot, never the
  guest's own (a guest out of its VMM as its slot's uid must not be able to
  signal or trace its proxy); no capabilities and an empty bounding set;
  `no_new_privs`; `PR_SET_PDEATHSIG` `SIGKILL`; a cgroup of its own
  (`memory.max` 128 MiB, `pids.max` 32).
- It is handed its listening socket, the jail's `v.sock_1080`, as fd 3; its
  control channel is its stdin and stdout, JSON lines (ADR-0008).
- **The runner links no parser of a guest's bytes.** `crates/runner` does
  not depend on `hostside-proxy`, a test of H-8 anyone can read in its
  `Cargo.toml`; of the agent's protocol it reads only `ready`, `halt` and
  the frame header, from `hostside-proto`.

## Consequences

- A fault in the proxy's parsing is a uid with no capabilities in one
  cgroup, not the host's root. A guest that floods its proxy ends only its
  own proxy, and cannot starve the runner's deadline timers.
- A taken proxy has no say over the runner beyond its control channel,
  which is bounded: four answers queued at most; past that, or after eight
  lines it does not speak, it is killed, and its guest with it.
- Costs: a process and a uid per guest; the runner needs `CAP_SETUID`,
  `CAP_SETGID` and `CAP_SETPCAP` to start it unprivileged; a control
  protocol to keep; and the unit must allow `AF_NETLINK`, for the proxy's
  `getifaddrs` (found missing on the host).

## Alternatives rejected

- **The proxy inside the root runner**, as a library on its runtime: a
  fault in that parsing would be the host's root, and a flood of lookups
  could starve the deadline timers (H-7).
- **The proxy under the guest's own uid**: a guest out of its VMM could
  signal or trace it.

## Links

- [docs/runner.md](../runner.md), *Pieces*, *Why a process of its own*,
  *The proxy's process*, *Security review of 2026-11-29*.
- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md):
  ADV-6, H-6, H-7, H-8.
- [crates/proxy](../../crates/proxy),
  [crates/runner/Cargo.toml](../../crates/runner/Cargo.toml).

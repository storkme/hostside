# ADR-0010: A sandbox's console and its session's network counts are served to its own agent; ADR-0009 amended

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-12-09, with the interfaces of HS-57, the console, and HS-59, the network counts) |
| **Recorded** | 2026-12-09, by Claude (Opus 5.5), with the HS-59 build |
| **Built** | 2026-12-09: HS-57 (the console) and HS-59 (the network counts), in the broker, the runner and the gateway |
| **Amends** | [ADR-0009](0009-a-private-audit.md) |

## Context

ADR-0009 kept a sandbox's content off the host's shared logs and kept a
private audit of what agents ask, never served over `/v1`: "it is a record
of the agents, not theirs to read or shape". Two things an agent needs to
look after its own sandbox sat behind that line. A guest that crashed left
its cause on its serial console, which nobody could read once the broker had
deleted the sandbox (HS-57). A build that failed on the network left its
cause in the proxy's per-name counts: which names were refused, and why,
which only the audit had (HS-59).

Both are the guest's own output and choices: the console is what its kernel
and init wrote, and the names are the names it asked for. Handing them back
to the agent that drives that guest tells it nothing it could not have
caused or seen from inside.

## Decision

- **A sandbox's console** (HS-57; SPEC.md, *The console*) and **its
  session's names and capability counts** (HS-59; SPEC.md, *The network
  counts*) are served to **that sandbox's own agent**, on request: while it
  runs, while it is stopped, and for `[logs] retention_secs` (a day) after it
  ends for good. Another agent's sandbox looks like none.
- **They are read from the runner, not from the audit.** The console from
  the runner's file and its pool of kept consoles; the counts from the
  proxy's counters and the gateway's counts of the slot, live, or as the
  session's end gave them. The broker keeps a copy of the last session's
  counts on the sandbox's row for after the delete, for the retention.
- **The audit itself is still never served.** No endpoint reads it, and
  `hostsided audit` reads it on the host as before. Its session row changes
  in one way: a session whose counts were lost, or whose end came with no
  usage, has `counts_lost: true` and neither names nor caps, so the private
  record never says a session asked for nothing when its counts were not
  read.
- **Still never logged, never in a notice, never shipped to the shared
  logs.** A notice says until when they are served (`logs_until`), never
  what they hold. The broker and the runner log counts and closed words,
  never a console line or a name a guest asked for.
- **Guest-chosen strings are untrusted.** The names are the guest's
  choosing, and a proxy or a gateway that was taken could write anything:
  the broker keeps name-shaped keys, closed refusal words and whole counts
  alone, within the audit's bounds (256 names and `(others)`, 20 KiB of
  names and 8 KiB of caps as JSON). The console is served as text, invalid
  UTF-8 replaced, and never interpreted.
- **No per-agent setting turns it off.** The host's `[logs]
  retention_secs` sets only how long after a sandbox's end they are served
  (0: not after the delete).

## Consequences

- Nothing reaches anyone new: each read goes to the agent that drives the
  guest the content came from.
- A gone or deleted sandbox's row now holds its last session's names (at
  most 28 KiB) until its `logs_until`, or, for a gone one without one,
  `[logs] retention_secs` after it was last used (the row keeps no time of
  its going gone); the sweep empties it after. The runner
  holds deleted guests' consoles in a pool of its own, bounded by
  `consoles_kept_max_bytes`.
- A read never changes a sandbox: a runner that cannot answer (one from
  before the call) is `broker_upstream`, and the sandbox goes on.
- The gateway's `register.sock` has a read-only `counts` op beside
  `clear`, which the runner alone may call.
- ADR-0009's "it rules out an agent reading its own record" still holds for
  the record, the audit; what is served is the guest's own output and the
  counts of its own session, not the record of the agent.

## Alternatives rejected

- **Serving the audit's `session` rows**: the audit is the record of the
  agents (ADR-0009); its rows also carry what the agent asked (argv, paths)
  and are kept 30 days. The counts it needs are the session's, which the
  runner has.
- **A per-agent setting to turn it off**: there is nothing to protect from
  the agent that caused it.
- **Logging the names or the console for the agent to read from the logs**:
  G-9's reason, and ADR-0009's.

## Links

- [SPEC.md](../../SPEC.md), *The console*, *The network counts*, *The
  audit*, *Out of scope for the MVP*;
  [docs/runner.md](../runner.md), *The API*, *What a delete keeps*.
- [ADR-0009](0009-a-private-audit.md).
- `crates/broker/src/{api,db,lib,sweep,runner}.rs`;
  `crates/runner/src/{runtime,kept,console,cap,api}.rs`;
  `crates/cap-gateway/src/{register,table}.rs`; `crates/cli/src/show.rs`.

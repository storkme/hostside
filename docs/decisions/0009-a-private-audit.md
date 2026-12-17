# ADR-0009: A private audit: the broker keeps what its agents ask of it, in its own database, for 30 days; G-9 amended

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-29). The owner asked whether we should track the actual shell calls ("somebody should, why not us?"), agreed to the proposal ("yeah, i agree. 30 days is fine for a start.") and to its network half ("and yeah we can include hostnames") |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), with the build |
| **Built** | 2026-11-29, in the broker |
| **Amends** | G-9 ([proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md) §7) |
| **Amended by** | [ADR-0011](0011-private-connection-audit.md) (HS-111, 2026-12-15); [ADR-0010](0010-a-sandboxs-own-console-and-network-counts.md) (2026-12-09): a sandbox's console and its session's names and capability counts are served to that sandbox's own agent, read from the runner; the audit itself is still never served |

## Context

G-9 says nothing of a sandbox's content is logged on the host: no
argument, guest path, hostname asked for, address, byte of output, file,
tunnel or console line. So nobody keeps what an agent ran: `events` has an
op, a status and byte counts, and the proxy counts refusal words. The bot's
model is steered by strangers on IRC, and the owner's aim for the engine is
"more capabilities with some oversight" (0003 §2). Oversight needs a record
of what was asked, kept somewhere a sandbox's content can't spread from.

## Decision

- **G-9 holds for the host's shared logs.** Nothing of a sandbox's content
  goes to journald or on to Loki, from the broker, the runner or the proxy.
- **The broker keeps a private audit** of what agents ask of it: an `audit`
  table in its own database (`broker.db`, mode 0600 in a 0700 state
  directory), readable by root and the broker's user alone, pruned by the
  sweep after `audit.retention_days` (30). Deletes use `secure_delete`, which
  overwrites a pruned row in the database file but not in the write-ahead
  log; so after a prune that deleted something the broker runs
  `PRAGMA wal_checkpoint(TRUNCATE)`, and the rows do not linger in
  `broker.db-wal` (unless a reader holds the log, in which case the next
  prune that deletes something does it). It is never logged and never
  served over `/v1`; `hostsided audit` and `hostsided ps` read it
  on the host.
- **Recorded**: per command, the agent, sandbox, argv (at most 4096 bytes in all, cut on a
  char boundary, with `argv_bytes` and `argv_truncated: true` when cut), cwd, root or
  not, the **names** of its env variables, start and end, exit code or
  signal, `oom`, `capped`, `lost`; per file transfer, its direction, path
  and size; per profile switch, from and to; the lifecycle (a create with
  its profile, sizes and git URL; stop; resume; delete; extend); per
  session, the hostnames its proxy granted and refused (by refusal word),
  with counts. A refused call is recorded by its kind, agent, sandbox and
  refusal code alone, never its arguments. A command is recorded once the
  broker's own checks have passed and its exec is sent, and its outcome as it
  becomes known: its end, `refused: <code>` if the agent refused it, `unknown`
  if no answer came whole and it may have run.
- **Bounded**: what an agent supplies is cut when kept (a cwd, a path, a git
  URL, a task or an env name at 1024 bytes, each with `<key>_bytes` and
  `<key>_truncated: true` when cut; at most 64 env names; no row over 32
  KiB), so a steered client's 1 MiB request is not a 1 MiB row. Only the
  30-day prune bounds the table's rows in number.
- **Not recorded**: command output, file contents, env values, addresses,
  bytes of a tunnel. HS-111 amends this for per-connection byte counts and
  durations when explicitly enabled; addresses and content remain excluded
  ([ADR-0011](0011-private-connection-audit.md)).
- **The names' path**: the proxy counts per hostname (at most 256 names;
  past that, `"(others)"`) into its `counters` answer and still logs none;
  the runner carries the last counters' names into its guest's
  `last_end.usage.names`, and logs none; the broker writes them into the
  session's row when it ledgers the end. A session whose counts were not
  all read (HS-59, ADR-0010: a runner's restart, a proxy or a gateway that
  never gave them) or whose end came with no usage has `counts_lost: true`
  in their place, never an empty `names`.

## Consequences

- Only the **top-level command** is recorded: `bash -lc "<string>"`
  records the string, not what it spawns.
- Anything secret-shaped in env or args is already refused by the broker
  and so never stored; anything subtler would be, which is why the
  audit stays on the host, in a file of the broker's, and expires. (An
  upload's contents are never stored. Since 2026-12-13 an upload is no
  longer refused for a secret shape unless its client's
  `uploads_secret_check` is on, and the row of one taken with a shape in it
  keeps the shape's kind and, when it can be shown, its file, never the
  value: SPEC.md, *The check on uploads*.)
- Hostnames now rest on the host: in the audit for 30 days, and in the
  runner's record of a guest (`meta.json`, root's) until its next end or
  its delete. Root on the host can read both (not in scope, §3).
- The runner takes a proxy's control line up to 256 KiB (16 KiB before),
  so a counters answer with 256 names of 253 bytes fits; the broker
  buffers a runner's answer up to 16 MiB (4 before), for a list of guests
  that each carry them.
- Costs: a row per call (a few hundred bytes; a command's argv is the
  largest), and three metrics (SPEC.md, *Metrics*).
- It rules out an agent reading its own record, and a sandbox's content in
  a dashboard: the metrics carry closed words and agent names only.

## Alternatives rejected

- **The audit in the broker's log**, so journald and Loki: shared, kept on
  their own terms, and G-9's reason.
- **Recording output or file contents**: a stranger's bytes, at volume.
- **A trace inside the guest** (auditd, eBPF in the agent): an image
  rebuild, and the guest's root can forge or stop it; the broker sees
  every request whatever the guest does.
- **Addresses or bytes per name**: the address rule already judges every
  answer; an address adds nothing an overseer needs.
- **Serving it over `/v1`**: it is a record of the agents, not theirs to
  read or shape.

## Links

- [SPEC.md](../../SPEC.md), *State*, *Metrics*, *The audit*;
  [docs/runner.md](../runner.md), *The proxy's process*, *The API*;
  [README.md](../../README.md), *Oversight*.
- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md) §2 and §7.
- `crates/broker/src/{db,lib,api,sweep,admin}.rs`;
  `crates/proxy/src/proxy.rs`; `crates/runner/src/{proxy,meta,runtime}.rs`.

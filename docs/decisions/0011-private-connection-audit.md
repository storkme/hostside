# ADR-0011: Optional private audit of egress connections; ADR-0009 amended

| | |
|---|---|
| **Status** | Decided; implemented 2026-12-15 (HS-111) |
| **Recorded** | 2026-12-14 |
| **Amends** | [ADR-0009](0009-a-private-audit.md) |

## Decision

An operator may enable `audit_connections` on `[clients.<name>]` (default
false). For that client's sessions,
the proxy collects a bounded record of egress connection attempts, including
refusals and failures. The broker writes individual connection rows and, past
the bound, one total row in its private audit. The fields, outcomes, limits,
end and failure semantics are in [SPEC.md](../../SPEC.md#the-audit).
`hostsided audit` reads the rows on the host; individual rows appear only
under `--kind connection`. No client `/v1` route serves them.
They expire with the audit (30 days by default). They are never logged or
made metrics. Gateway capability calls remain in `cap_audit`.

This amends ADR-0009's exclusion of tunnel bytes: byte **counts** and
durations per connection are allowed only when enabled. IP addresses and
content remain excluded. Off means no collection, additional wire field,
connection rows or connection-record memory.

## Consequences

The record is bounded and best effort, not a durable packet trace. At most
4096 individual attempts and one total are kept per session; at most 512
individual places are held by refused-only attempts, with granted tunnels
taking precedence over them at the bound. Which attempts of a class are
kept is not promised; the total counts the rest, each once (SPEC.md,
*Connection audit*). The proxy hands finished records to the runner by
question-and-answer pages, each below the 256 KiB proxy line limit, including
the rest after shutdown finalizes open attempts. Live per-tunnel byte counts
must survive interruption. The runner keeps the records in a private
per-session file, not in `counters`, guest objects, lists or `meta.json`.
The broker fetches one ended guest's records on a dedicated runner route,
whose answers stay below the 16 MiB broker limit, and commits them with the
session row and running-to-stopped transition in one transaction. The file
goes at the next session start or sandbox deletion. SPEC gives the bounded
storage and loss rules.

A runner's own stop or restart, proxy death or interrupted end can lose
records; a restart is not proof that no connections happened. Failed boots
and vanished guests write no rows. A session row records whether collection
was on, and flags loss and capping. Capability advertisement at both hops
prevents sending the setting to an older part; the runner records the actual
session setting. Operators should read SPEC's rollout and loss rules before
relying on the rows.

One loss carries no flag: a stray guest of a sandbox the table does not count
as running, whose end fails to be written or whose broker stops before writing
it. SPEC's loss rules say so.

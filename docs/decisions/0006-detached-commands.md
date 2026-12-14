# ADR-0006: Detached commands are the agent's; every /v1 command runs detached in the guest

| | |
|---|---|
| **Status** | In two parts. **Detach: Accepted** (the owner, 2026-11-29): a detached command is the guest agent's to keep. **Every command detached: Accepted** (the owner, 2026-11-29: "ok, fine. i'm not sure i understand enough about this"; the coordinator's design, step 3, explained to the owner the same day as running every command as if under `nohup`, its output in a log on the workspace): every `/v1` command runs detached in the guest, and an attached one at the eight-detached limit falls back to a plain exec |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from the build; the owner's words as written |
| **Built** | both parts, in the first build of the engine, merged 2026-11-29 |
| **Amended by** | HS-138 (2026-12-14, the owner's decision): a command whose log reaches its 16 MiB cap is no longer killed. Logging stops, the command runs on, and its record says `capped`. See CHANGELOG.md. |

## Context

The bot's tool calls are bounded at 25 to 60 s, so a build or
a test run must outlive the call that started it. `/v1` already had
`detach`, its `done` notice and `…/logs` on Vercel, and they are in
`contract/broker/`. In step 1 the agent's `exec` was a plain one: the
connection was the command's life ([docs/engine.md](../engine.md), *exec*).

## Decision

- **Detach.** The owner, 2026-11-29: "i think we should be able to detach, seems
  necessary". A detached command is the agent's: it runs on when its
  connection goes, its output is logged on the workspace, and it can be
  attached to again (from an offset or a tail), waited on, listed and
  killed by id. The agent holds it, so a broker that restarts loses nothing.
- **Every command detached** (accepted, 2026-11-29). Every `/v1` command is a detached
  agent command (`exec` with `id: c-<n>` and `detach: true`), an attached
  one too, so a hang-up never kills one and any can be listed, waited on,
  tailed and killed by id. At the agent's limit of eight running, a `/v1`
  detach is `broker_quota` (`cap: "detached"`), and an attached command
  falls back to a plain exec, whose connection is its life, so a quick `ls`
  is never refused while builds run.

## Consequences

- The broker watches every command with the agent's `wait`, which carries
  no output, so it still reads none it is not streaming to a client;
  timeouts are the broker's, armed again at every start.
- A client that hangs up frees its long-call slot at once, and its command
  runs on (a change for clients, recorded in `contract/broker/`).
- Logs cost disk: 16 MiB a command at most (then it is killed, `capped`),
  the 64 most recent commands and 256 MiB in all; older logs are
  `broker_logs_gone`.
- A guest whose workspace is not `rw` can keep no log: there a command is a
  plain exec, and `detach` is `broker_workspace_unavailable`.
- The fallback is a seam a client can meet: an attached command started at
  the limit ends with its connection.
- A stop ends every command (ADR-0002); one a stop ends is `lost`.

## Alternatives rejected

- **No detach, the connection as the command's life**: a bounded tool call
  could never run a build.
- **Detached only when asked**, attached commands as plain execs: a hang-up
  or a client's retry would kill a running command, and only some commands
  could be found again by id.
- **An attached command at the limit refused** with `cap: "detached"`, as
  step 3 was first built: a quick read would be refused while eight builds ran.
- **The broker holding each command's connection**: a broker that restarts
  would end them.

## Links

- [docs/engine.md](../engine.md), *exec*, *Detached commands*.
- [SPEC.md](../../SPEC.md), *Long calls*, the commands of *The broker's own
  API*, *Limits: clamped or refused*, *Sweep*.

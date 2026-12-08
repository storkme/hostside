# ADR-0003: Our own small guest agent, on a framed protocol over vsock; the engine's agent, not the caller's

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-28), as part of the three interfaces of proposal 0003, section 12: "ok, that seems pretty good to me, yeah". Section 12 left paths, fields and codes to be settled one by one; [docs/engine.md](../engine.md) is what was built |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from proposal 0003 and the build; the owner's words as written |
| **Built** | In the first build of the engine, merged 2026-11-29 |

## Context

Something inside a guest must run commands, move files and halt it cleanly;
Vercel's image did that for the broker (proposal 0003, section 3). Two
questions: which program (Q-19), and whose (Q-26: the owner asked, "so you see
an agent on our side and not on the side of the caller?"). And the host
trial of 2026-11-28 found that **a half-close does not travel** over vsock:
`shutdown(SHUT_WR)` on a vsock stream from the guest did not become an end
of stream at the host's Unix socket; the host saw one only when the VM
ended (section 5).

## Decision

- **The engine's agent.** One generic agent in the image runs commands and
  moves files, so `/v1` stays what the assistant and the bot are written against,
  and a caller needs no code inside its sandbox (Q-26).
- **Our own, small.** `hostside-agent` (`crates/agent`), static musl, PID 1 of
  the guest: it checks and mounts the workspace, runs commands, keeps
  detached ones (ADR-0006), moves files, and serves the loopback bridge to
  the host's proxy.
- **A framed protocol over vsock**: `u32_be length | u8 type | payload`, at
  most 1 MiB a frame; one vsock port, one connection per operation; the
  host's CID alone is obeyed. Its one definition is `hostside-proto`
  (`crates/proto`), spoken by the agent, by the broker through the runner's
  `open`, and by the runner for `ready` and `halt`.
- **Every end of a stream is a frame, never a socket's half-close.** A
  command's last frame is `exit`; data ends with `end`; stdin with
  `stdin_eof`; the bridge's tunnel carries `fin` and `rst`. No operation
  reads an end of stream as a message.

## Consequences

- It is the only new code inside the wall, and the only code that runs a
  stranger's command: ours to review and patch, and the image is rebuilt
  when it changes.
- No tool speaks the protocol: its contract is docs/engine.md and
  `hostside-proto`'s tests.
- Nothing is typed into a guest: the serial console drops characters, so
  everything crosses the vsock.
- A caller that wants a helper of its own gets, later, a raw stream to a
  port on the guest's loopback (the second slice's `/stream`, never to the
  agent's port), not an init of its own.

## Alternatives rejected

- **E2B's `envd`** (its protocol read on 2026-11-28): it listens on TCP
  inside the guest, so it needs a vsock forwarder, and it carries its
  platform's behaviour to switch off (a metadata poll at start, a log
  exporter, a port scanner, an upgrade hand-over). Its shape was taken
  (start a process and stream its events, attach to it again, the end of
  stdin as a request); the daemon was not.
- **kata-agent**: ttRPC over vsock, made for a runtime that starts container
  processes in the guest.
- **microsandbox's agent** (tried on 2026-11-28): it does what an agent
  must, but speaks over the console, and the engine around it fails H-6,
  H-8 and G-9 (ADR-0001).
- **The caller's agent** (Q-26): each caller ships its own init on a pipe, a
  payload drive and the proxy; commands and files would be every caller's
  to write, and `/v1` would need a raw stream first.

## Links

- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md):
  sections 4, 5 and 12, Q-19, Q-26.
- [docs/engine.md](../engine.md), *The protocol*, *Detached commands*,
  *The bridge*; [crates/agent](../../crates/agent), [crates/proto](../../crates/proto).

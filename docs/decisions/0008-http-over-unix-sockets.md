# ADR-0008: HTTP/1.1 over Unix sockets for /v1 and for the runner; identity is the socket, and the TCP listener is gone

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-29: "ok, sounds good."). The owner asked the same day why HTTP and not an RPC, and was given the reasons below |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from the build |
| **Built** | In the first build of the engine, merged 2026-11-29; the TCP listener removed in a later change |

## Context

On one host, the agents (the assistant's daemon, the bot's two) call the broker, the
broker calls the runner, and the runner drives each guest's proxy; the
broker also speaks to each guest's agent, through the runner. Each callee
must know who calls. While the bot ran on another machine, its agents reached
the broker over the network, by TCP and a bearer token each; since
2026-11-23 they run on the host.

## Decision

- **`/v1` and the runner's API are HTTP/1.1 over Unix sockets**, with JSON
  bodies.
- **Identity is the socket.** One listener per agent, whose peer must have
  the agent's configured uid (`SO_PEERCRED`); no header is read. The
  runner's socket admits the broker's uid alone (H-5).
- **The TCP listener is gone** (2026-11-29): the bot connects over Unix
  sockets like the assistant, and a config with `kind = "tcp"` is refused.

The reasons, as given to the owner: the socket gives identity and no network
exposure; HTTP gives status codes, streaming (ND-JSON lines), long-poll
(`/v1/notices?wait=`), the `Upgrade` that `open` needs
(`Upgrade: hostside-agent`), and curl; it is the convention of Docker's and
Firecracker's own APIs; gRPC and ttRPC need codegen, and JSON-RPC has no
streaming or upgrade.

**Three protocol styles remain**, each for its link:

| link | style | why |
|---|---|---|
| an agent to the broker (`/v1`); the broker to the runner | HTTP/1.1 and JSON over a Unix socket | the reasons above |
| the broker to a guest's agent, through `open`; the runner's `ready` and `halt` | the framed protocol, `hostside-proto` (ADR-0003) | a vsock carries no half-close, so every end is a frame; output and files cross as bytes in frames; the agent, a static PID 1, needs no HTTP stack |
| the runner to its proxy | JSON lines on the child's stdin and stdout | a parent and its child, a handful of control lines, no socket to bind or guard: the pipe is the identity (ADR-0007) |

## Consequences

- The broker dials nothing on the network, and nothing of it listens beyond
  loopback (`metrics_listen` must be a loopback address).
- Every caller must be on the same host. A runner or a client on another
  machine needs a forwarder or a listener of a new kind: Q-14 comes
  back with a second host.
- No schema and no codegen: the contract is the specs and the goldens in
  [contract/broker/](../../contract/broker/).
- Three styles to keep, each small.

## Alternatives rejected

- **gRPC or ttRPC**: codegen.
- **JSON-RPC**: no streaming and no upgrade.
- **TCP with a bearer token**: network exposure, and a secret to hold;
  network identity was never trusted.

## Links

- [SPEC.md](../../SPEC.md), *Reference deployment* (identity is the listener), *The
  runner*; [README.md](../../README.md), *Identity is the listener*.
- [docs/runner.md](../runner.md), *The API*, *The proxy's process*;
  [docs/engine.md](../engine.md), *The protocol*.
- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md),
  H-5.

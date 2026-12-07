# ADR-0001: Our own Firecracker engine: Vercel goes, and a hypervisor is non-negotiable

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-28) |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from proposal 0003 and the build; the owner's words as written |
| **Built** | steps 1–4 of proposal 0003, in the first build of the engine, merged 2026-11-29 |

## Context

The broker rented Vercel Sandbox, and the cost is what kept it from being
pushed. The owner: "i really want to replace the dependency on vercel's sandboxes.
the main reason this feature didn't get pushed is because i didn't want the
cost." (proposal 0003, section 2). The first draft of proposal 0003 proposed that
Vercel stay behind a seam until a local engine had run a month, and asked
"Does Vercel stay as a backend at all?". Later the same day, after "this
sounds like quite a bit", the proposal offered the lean that shrinks the build most:
Docker, already on the host, with `--network none` and the proxy's socket
(Q-25).

## Decision

- **Vercel goes**, with no seam behind it. The owner, 2026-11-28, asked whether
  Vercel stays as a backend: "vercel - no" (NG-7). Step 3 removed the Vercel
  client, its config keys, `egress_proxy`, the recorded Vercel exchanges
  and the fake Vercel; a config that still has those keys is refused.
- **A hypervisor is non-negotiable.** The owner, 2026-11-28: "i think the
  hypervisor is non-negotiable, we can't run just containers." (Q-25.)
- **The engine is Firecracker v1.18** (v1.18.0, pinned and checked by
  `image/fetch-kernel.sh`), each guest started **through its jailer** by a
  runner of our own on each host ([docs/runner.md](../runner.md)): a uid and
  a CID per slot, a chroot, a cgroup. The guest kernel is Firecracker's CI
  kernel 6.18.62 ([docs/engine.md](../engine.md), *What it is*).

## Consequences

- What Vercel was paid for is ours (K-12): a guest kernel and a monitor to
  patch, an image to rebuild (Q-20), and a VMM escape on the owner's on-call.
- The runner runs as root, bounded by its unit, because the jailer needs
  root to build a jail (ADV-7).
- No cost per use (G-8). Capacity is the machines' own (section 6, Q-23);
  egress leaves from the owner's own address (K-11); every figure so far is
  nested (K-9).
- Ruled out: containers as the wall, on either machine, and with them the
  desktop's sooner container slice (Q-25); an abstraction over two engines
  while one is all there is (NG-7, NG-1).

## Alternatives rejected

- **Vercel behind a seam** until a local engine had run a month: refused,
  "vercel - no".
- **Docker** (`--network none` and the proxy's socket): strangers' code on
  the host's own kernel, with the host's keys one kernel bug away rather than
  one hypervisor bug away (K-8). **gVisor** between the two: a restart of the
  container daemon to install it, slower builds, and still no hypervisor
  (Q-25).
- **microsandbox's engine** (Q-15, tried on the desktop on
  2026-11-28): it resolves names itself and hands a proxy an address, so no
  checking proxy can judge by name; its policy cannot change while a sandbox
  runs; its host reads SNI and `Host` and writes arguments, output and
  environment in the clear. It fails H-6, H-8 and G-9 by design. libkrun,
  under it, was the named fallback if the host refused Firecracker; the host did not
  (0003, section 10).
- **Kata**, a container in a VM: root networking, and a host directory for
  the guest (0003, section 11, *What it leans on*). Its agent is ADR-0003's.

## Links

- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md):
  section 2 (the owner's words), NG-7, ADV-7, K-8, K-9, K-11, K-12, Q-25,
  section 10 (the host trial), section 11 (*What it leans on*).
- [docs/runner.md](../runner.md) (the runner and its jail);
  [docs/engine.md](../engine.md), *What it is*;
  [image/fetch-kernel.sh](../../image/fetch-kernel.sh).

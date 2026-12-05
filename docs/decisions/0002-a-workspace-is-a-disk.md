# ADR-0002: A workspace is a disk; memory snapshots are optional, later

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-28) |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from proposal 0003 and the build; the owner's words as written |
| **Built** | In the first build of the engine, merged 2026-11-29 |

## Context

One of the three capabilities the owner chose for the first slice is "a workspace
that lasts" (proposal 0003, section 2). Vercel kept one as a snapshot of the
stopped VM. The trials of 2026-11-28 (section 5) found what a memory snapshot
costs here: the file is the guest's memory in size, not sparse; a restored
guest's clock is the snapshot's instant; the first work after a restore
pays for its memory (3.4 s against 1.4 s); a diff snapshot is in developer
preview and "generally not resume-able" alone; and a snapshot holds only on
the host, kernel, CPU and Firecracker version it was taken on. What repo
work keeps is files: clones, edits, build caches.

## Decision

A workspace is a **disk**, not a memory snapshot (section 11, item 3).
The owner, 2026-11-28, to that argument: "ok, fair point - snapshots optional".

- Each sandbox has a disk of its own (`/dev/vdb`, ext4), made blank by the
  runner, then formatted, checked (`e2fsck`) and mounted at `/work` by the
  guest's agent. The host treats it as bytes (H-8, the review's F-1).
- A stop halts the guest, with a grace before any kill, and keeps the disk;
  a resume boots a fresh guest on it. **Files survive a stop; processes may
  not.**
- `/v1` does not change: `persistent`, `stop`, `resume` and the sandbox
  object's `snapshot` read as "the workspace is kept"; `source.from` copies a
  workspace; `disk_mb` is its size.
- The root's changes live on it too, as an overlay's upper layer, so what a
  command installs lasts with the workspace.
- A memory snapshot is optional, and later: a speed-up for a resume, a cache
  over the disk with a boot as the fallback when it will not load. Not
  built.

## Consequences

- A resume is a boot: 1.75 s on the host ([docs/runner.md](../runner.md),
  *Proving it*), not 86 ms. A fresh boot has the hypervisor's clock, so the
  agent need not set it (K-13 applies to a restore alone).
- A stop ends every running command, detached ones too: a command a stop
  ends is `lost`, since the agent writes no exit at a halt
  ([SPEC.md](../../SPEC.md), *Sweep*).
- The disk is a quota: `disk_mb`, `disk_mb_max`, `workspaces_max`,
  `broker_disk_full`. A resume may grow it, never shrink it.
- A hard kill's journal risk is the workspace's: a halt before any kill,
  `e2fsck` at every boot, and a damaged disk mounted read-only, never
  reformatted.
- Once a sandbox has run apt, its dpkg database is in its overlay, so a
  patched base does not fully reach it ([docs/engine.md](../engine.md),
  *Not in this slice*).
- Ruled out for now: processes that survive a stop, and setting the clock at
  a restore.

## Alternatives rejected

- **A memory snapshot as the workspace** (Vercel's form; Firecracker's
  pause, snapshot and restore): the costs above, to keep processes that repo
  work does not need kept. Kept as a later upgrade, since the contract
  (`stop`, `resume`) would not change.
- **Diff snapshots**: developer preview in v1.18, and not resume-able alone.

## Links

- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md):
  section 5, section 11 (item 3, with the owner's "we could make the vms pause and
  resume-able right?"), Q-21, H-9, K-13.
- [SPEC.md](../../SPEC.md), *Resume*, *Persistence and reminders*;
  [docs/engine.md](../engine.md), *The boot*; [docs/runner.md](../runner.md).

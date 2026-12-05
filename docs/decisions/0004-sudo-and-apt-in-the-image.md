# ADR-0004: sudo and apt stay in the guest image

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-29) |
| **Recorded** | 2026-11-29, by Claude (Opus 5.5), from the build; the owner's words as written |
| **Built** | In the first build of the engine, merged 2026-11-29 |

## Context

On Vercel a sandbox ran as uid 1000 with every capability set and `sudo`
without a password (proposal 0003, section 3, measured 2026-11-08). The
first slice's "real environment" names apt (section 11, item 1). The bot's
side asked for neither at first ("No `apt` or `sudo` for the bot at first"),
quoting the owner on 2026-11-28, "err on the side of a smaller image for
now", so that the read-only base could stay simple.

## Decision

The owner, 2026-11-29: "i changed my mind, i do want sudo and apt in the image."
and "having sudo/apt could be interesting and is kind of the point of a
microvm". This overrules the bot side's first request.

- The image has apt, its sources on `https://` and pointed at the loopback
  bridge, and sudo: the sandbox user (uid 1000) has `NOPASSWD: ALL`, and
  `/v1`'s `sudo: true` runs a command as uid 0.
- The root is writable by an overlay on the workspace (the review's F-4),
  so what apt installs lasts with the workspace.
- **The wall is the hypervisor, not the guest's users.** There is no
  privilege boundary inside the guest; the guest, and the runner's jail
  around it, is the boundary ([SPEC.md](../../SPEC.md), *Inside the guest*).

## Consequences

- Every review assumes root inside the VM: nothing the host trusts may rest
  on a command not being root.
- A bigger image, and a guest that changes itself: once a sandbox has run
  apt, its dpkg database lives in its overlay, so a patched base does not
  fully reach it.
- apt goes through the bridge like every tool, and plain HTTP is not served
  (Q-23), so its sources are https.
- A root command's caches are not set up: `sudo cargo` would write to the
  image's read-only `CARGO_HOME` ([docs/engine.md](../engine.md), *Not in
  this slice*).
- Ruled out: a privilege boundary inside the guest counted as a wall.

## Alternatives rejected

- **A smaller image with neither** (the bot side's first request, and the owner's own lean of
  2026-11-28: "err on the side of a smaller image for now"): the owner changed the decision; a microVM's point is a machine its
  agent can change.
- **A user boundary inside the guest** (no sudo, uid 1000 alone): the wall
  would still be the hypervisor, since a taken guest is assumed to hold root
  (ADV-6); a boundary inside adds friction and no wall.

## Links

- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md):
  section 3 (*the machine's own safety*), section 11 (item 1, and the
  review's F-4), ADV-6, Q-23.
- [docs/engine.md](../engine.md), *The image*, *Not in this slice*;
  [image/Dockerfile](../../image/Dockerfile), [image/README.md](../../image/README.md);
  [SPEC.md](../../SPEC.md), *Inside the guest*.

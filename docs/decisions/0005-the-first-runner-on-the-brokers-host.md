# ADR-0005: The first runner is on the broker's host, for now

| | |
|---|---|
| **Status** | Accepted (the owner, 2026-11-28) |
| **Recorded** | 2026-11-29, from proposal 0003 and the build; the owner's words as written |
| **Built** | the first build of the runner (2026-11-29); in use on that host since |

## Context

Q-17 asked whether the runner goes on the same host as the broker, beside
another service's API unit and its keys, or on a machine that holds no key.
On the shared host the wall between a stranger's code and those keys (its
clients' and the model provider's) is KVM and the monitor alone (K-8); that
service's own plan says of strangers' code: a sibling host that holds no key.
The host is also small and shared: a rented VM, so every guest is nested,
with 4 CPUs and 7.6 GiB beside other services and another broker
(proposal 0003, section 6).

## Decision

The owner, 2026-11-28: "first runner on [the broker's host] for now, yes."

- One runner, `sb-runner`, on the broker's host: root, bounded by its unit
  ([deploy/sb-runner.service](../../deploy/sb-runner.service)), the broker
  beside it on its Unix socket. The deploy script is not in this repository;
  [deploy/](../../deploy/) holds the unit and the configs it installs.
- **K-8 stands as a weakness taken, for now.** The later form is a runner on
  a host that holds no key.

## Consequences

- A VMM escape on this host is one step from the other service's keys.
- Capacity is the host's, shared with the other broker: the unit's
  `MemoryMax` bounds every guest and proxy with the runner, so the operator
  sizes its slots and that limit together ([docs/runner.md](../runner.md),
  *Where it runs, and as whom*).
- Every figure there is nested (K-9), and egress leaves from the host's
  address (K-11).
- A second runner is config, not a redesign: each agent names its runner
  (`runner = "<name>"`, G-10).

## Alternatives rejected

- **A runner on a host that holds no key, first**: the form K-8 points to.
  Deferred ("for now"), not refused, at the cost of a second machine.
- **The owner's desktop first**: not chosen. It is two hypervisors deep,
  it runs the owner's own work, and the broker has no way to
  reach a runner there yet.

## Links

- [Proposal 0003](../proposals/0003-off-vercel-the-engine-and-the-guest-half.md):
  section 2, section 6, K-8, K-9, K-11, G-10, Q-17.
- [docs/runner.md](../runner.md), *Where it runs, and as whom*, *Proving it*;
  [deploy/runner.toml](../../deploy/runner.toml).

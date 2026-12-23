# How the docs work

Documents here are written so they can be fleshed out, attacked and answered
by more than one reader: a proposal states its goals, assumptions and walls
by stable ID, and a review attacks them by ID.

| Kind | Folder | Changes | Job |
|---|---|---|---|
| **Proposal** | `proposals/NNNN-slug.md` | often, with a changelog | the design as it stands today |
| **Decision record** | `decisions/NNNN-slug.md` | never after it's accepted; superseded by a new record | why one choice was made, and what was rejected |

`SPEC.md` at the repo root is the design that is built and deployed today.

## What is where

**What is built**: each spec is the authority for its half, and says what
the code does. Where a spec and the code disagree, that is a finding.

| file | for |
|---|---|
| [SPEC.md](../SPEC.md) | **the broker**: `/v1`, identity, the runner as the broker sees it, caps, the sweep, notices, state, the private audit and its admin commands, metrics |
| [engine.md](engine.md) | **the guest**: the image, the boot, the agent's protocol, detached commands, the bridge |
| [runner.md](runner.md) | **the host**: the runner, its proxy and its capability front, their API and jail, what was proven, the known gaps |
| [cap.md](cap.md) | **the capability gateway** (`hostside-gateway`): its menu and grants, its sockets, what it enforces, and how to write a tool behind it |
| [walkthroughs.md](walkthroughs.md) | **by running it**: short scripts against a local stack of stand-ins, one feature each, and what is refused and by whom |
| [cli.md](cli.md) | **`hostside`, the command-line client**: install, the socket, each command with an example, a build in a sandbox, the shell and what it does not handle |
| [recipes.md](recipes.md) | **a recipe for an environment**: the directory `hostside environment build` takes, every key of `recipe.toml`, the setup script's rules, and the digest to the byte with its test vectors |
| [config-map.md](config-map.md) | **the files of [deploy/](../deploy/)**: which value in one must equal which in another, what happens when it does not, which of them `hostside-check` reports, capacity worked through, and the words with more than one meaning |
| [install.md](install.md) | **from a checkout to a running host**: build, `sudo scripts/install.sh`, the configs and the clients' socket lines, `--check`, `hostside-check`, start; what the script installs and never touches, upgrading, uninstalling |
| [quickstart.md](quickstart.md) | **the config, from nothing**: four setups, each one idea more than the last, as complete files in [examples/](../examples/) that a test loads |
| [agents.md](agents.md) | **a coding agent in a sandbox**: Claude Code, opencode, pi, Codex and agy, each with the install, the settings and the command that were run |
| [remote.md](remote.md) | **from another machine**: a client's socket forwarded over SSH, who you are on the host, keeping the forward up, and what a TLS front would have to do |
| [moving.md](moving.md) | **a workspace to another host**: export, copy, import; what goes and what does not, and what differs between two hosts |
| [mac.md](mac.md) | **from a Mac**: building the client there, connecting to a Linux host, leaving an agent at work, and what differs |
| [config-cookbook.md](config-cookbook.md) | **eight common setups**: the lines each needs (seven as additions to the files of deploy/, one that stands alone), and how to check them |
| [decisions/](decisions/) | **why**: one record per choice, and what was rejected |
| [README.md](../README.md) | what it is, the requirements, building, testing and trying it |
| [layout.md](layout.md) | the source tree: which file does what |
| [contract/broker/](../contract/broker/) | the goldens: what a client gets, recorded from the real broker |
| [image/README.md](../image/README.md) | what the image holds |

**Records**, kept as they were on their day:

| file | for |
|---|---|
| [proposals/](proposals/) ([ids defined in earlier proposals](proposals/README.md)) | 0003 is implemented in its first slice, and the specs above are what it became; 0004's Stages 1–4 are implemented, and the specs above say what they became; 0005 (the capability gateway, `hostside-gateway`) is built, and [cap.md](cap.md) says what it became; 0006 (pull requests of one's own) is built in its first two stages, and [cap.md](cap.md) says what they became |

**The decision records**:

| ADR | | status |
|---|---|---|
| [0001](decisions/0001-our-own-firecracker-engine.md) | Our own Firecracker engine: Vercel goes, and a hypervisor is non-negotiable | Accepted |
| [0002](decisions/0002-a-workspace-is-a-disk.md) | A workspace is a disk; memory snapshots are optional, later | Accepted |
| [0003](decisions/0003-our-own-guest-agent.md) | Our own small guest agent, on a framed protocol over vsock; the engine's agent, not the caller's | Accepted |
| [0004](decisions/0004-sudo-and-apt-in-the-image.md) | sudo and apt stay in the guest image | Accepted |
| [0005](decisions/0005-the-first-runner-on-the-brokers-host.md) | The first runner is on the broker's host, for now | Accepted |
| [0006](decisions/0006-detached-commands.md) | Detached commands are the agent's; every /v1 command runs detached in the guest | Accepted |
| [0007](decisions/0007-a-proxy-process-per-guest.md) | The checking proxy is a process of its own per guest; the runner links no parser of a guest's bytes | Accepted |
| [0008](decisions/0008-http-over-unix-sockets.md) | HTTP/1.1 over Unix sockets for /v1 and the runner; identity is the socket | Accepted |
| [0009](decisions/0009-a-private-audit.md) | A private audit: the broker keeps what its agents ask of it, in its own database, for 30 days; G-9 amended | Accepted; amended by 0010 and 0011 |
| [0010](decisions/0010-a-sandboxs-own-console-and-network-counts.md) | A sandbox's console and its session's network counts are served to its own agent; ADR-0009 amended | Accepted |
| [0011](decisions/0011-private-connection-audit.md) | An operator may turn on a private audit of egress connections, per client; ADR-0009 amended | Decided; implemented 2026-12-15 |

## Stable IDs

| Prefix | Meaning | Lives in |
|---|---|---|
| `G-` / `NG-` | goal / non-goal | proposal |
| `ADV-` | adversary | proposal |
| `A-` | assumption (reviewers attack these first) | proposal |
| `P-` | principle | proposal |
| `R-` | requirement, with its acceptance test | proposal |
| `H-` | hard wall: must hold against a determined attacker | proposal |
| `K-` | known weakness (stated by the author) | proposal |
| `E-` | worked example | proposal |
| `Q-` | open question | proposal |
| `F-` | finding | review |
| `ADR-NNNN` | decision record | decisions/ |

- **Never renumber, never reuse.** New items take the next free number.
- **Withdraw, don't delete.** Strike the item through and add a dated note
  saying why and what replaced it.
- **Answer a question by moving it:** `**Q-4** — answered: see R-14`.
- **Cite by ID** in commits, reviews and conversations.

A proposal moves `Draft` → `In review` → `Accepted` → `Implemented`, or
`Superseded by NNNN`. Every change adds a changelog row: the date, what
changed, and why.

A decision record is `Proposed` until the owner agrees, then `Accepted`, or
later `Superseded by ADR-NNNN`. It has a Status (the date and who),
Context, Decision, Consequences (what it costs, what it rules out),
Alternatives rejected (and why), and Links, and fits on a page.

## Who decides

The owner owns these documents and makes the calls. Agents draft, review and
propose. A decision record is `Accepted` only when the owner has agreed to it.

Old names: sandbox-broker is now hostside (`sb-runner` is `hostside-runner`, `sb-cap` is `hostside-gateway`, `SB_*` is `HOSTSIDE_*`). Quotes and command output in older records keep the old names.

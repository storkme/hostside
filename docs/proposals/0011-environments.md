# 0011: Environments — a named starting point for a sandbox, and profiles that compose

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/engine.md](../engine.md), [docs/cap.md](../cap.md)) say what is built.*

| | |
|---|---|
| **Status** | **Accepted; Stage 1 is being built and none of it is merged** (2026-12-12). The rename before it is merged (HS-86). Revised after three review rounds. The owner's decisions are in §9; no question is open |
| **Owner** | the repository owner |
| **Author** | Claude (a Claude Code session), 2026-12-12, from a discussion with the owner |
| **Builds on** | [SPEC.md](../../SPEC.md) (*Sandbox, workspace, session*; *Created from another sandbox*; *Narrowing a grant's scope*; *Protected sandboxes*; *Network*; *Sweep*); [decision 0002](../decisions/0002-a-workspace-is-a-disk.md) (a workspace is a disk); [proposal 0003](0003-off-vercel-the-engine-and-the-guest-half.md) (`H-8`: the host parses no guest's disk); [docs/runner.md](../runner.md) (*The API*: `copy_of`); [docs/engine.md](../engine.md) (*The boot*, and *Overlay drift*) |
| **Review** | two reviews by other models, 2026-12-12 (21 and 30 findings), both "not ready"; the larger then read each revision: 24 new findings, then 4 (both "not ready"), then none ("ready for the owner"). Three revisions follow them (§10) |

**A word.** This document says **client** for what SPEC.md calls an agent: one configured identity with its own socket. The owner decided that rename on 2026-12-12 (`Q-115`); it is a change of its own and landed before Stage 1 (HS-86). "Agent" below means only the guest's program.

The ids here start above those the draft proposals 0007 to 0010 hold.

## 1. Summary

Four things have each invented a named starting point for a sandbox: a job runner's templates for each project (a protected kept sandbox copied with `source.from`), the assistant's home, a CI run's warm build, and the bundle a coding harness arrives in. hostside has no noun for it, so each is a convention its consumer keeps by hand.

This proposal adds the noun and loosens one rule.

1. **An environment** is a name, a disk the broker never starts, and defaults for the sandboxes made from it. It is built from a recipe, in a guest, or saved from a kept sandbox by hand. A create names it as its source.
2. **Profiles compose.** A sandbox or an environment names several of its client's profiles, and its network is every name on any of them.

Sandbox and session do not change. A create that names no environment works as it does today. No model, no schedule and no recipe parser enters the broker.

## 2. Goals and non-goals

- **`G-40`** A client names a starting point once and makes any number of sandboxes from it, without keeping a template sandbox by convention.
- **`G-41`** A starting point can be made again from something written down, so a patched base image or a changed toolchain reaches it.
- **`G-42`** What a project needs and what a harness needs are stated apart and combined: by a list of profiles, and by an environment built on another.
- **`G-43`** Additive. Every call that works today works unchanged, and the assistant and the bot change nothing, apart from the rename to "client" (HS-86, `Q-115`), which is a change of its own.
- **`G-44`** A consumer above hostside (a job runner, a CI driver) keeps its own nouns. hostside learns nothing of models, harnesses, jobs or triggers.
- **`NG-40`** Sharing an environment or a sandbox with another client or a person.
- **`NG-41`** Anything across hosts. Each host builds its own, and the consumer picks the host.
- **`NG-42`** Clients defining profiles of their own under an operator's ceiling. With `R-50`, a few lists the operator wrote cover the combinations.
- **`NG-43`** Starting from a published image, reading a Dockerfile, or running containers inside a sandbox (§6; tracked as HS-83).
- **`NG-44`** The broker acting by itself. It does not rebuild a stale environment and holds no schedule.
- **`NG-45`** The cap on a sandbox's vCPUs.

## 3. The model

| noun | lives in | what it is | today |
|---|---|---|---|
| **environment** | hostside | a client's named starting point: a disk, defaults, and a record of what it was built on | new; a convention (a protected sandbox and `source.from`) |
| **sandbox** | hostside | a name, an owner, settings, and a workspace that began as a copy | exists; gains its origin |
| **session** | hostside | one boot of a sandbox | exists, unchanged |
| actor, job | the consumer | a harness with a model and a login; a brief in and a result out | not hostside's |

Who writes what:

| who | writes | where |
|---|---|---|
| the operator | each client's named profiles, its caps and its grants | the broker's config |
| a project's owner | the recipe: what the project needs, picking from those profiles | the project's repository |
| a client | builds the project's recipe into an environment, adds its own layers, creates the sandboxes | the API |

How a consumer maps its work onto these (one sandbox a job or several, kept or deleted at the stop, a follow-up in a copy or in a new sandbox) is its own choice, and this document does not state it.

Hosted agent platforms draw the same line (an environment, a container for each session, an agent, a session). One difference matters here: there the agent's loop runs outside the container, and here a coding harness runs inside the guest. So a harness needs its vendor's names, its program and its login from inside, and that is what `R-50` and `R-53` are for.

## 4. Assumptions and walls

- **`A-30`** A client is trusted with all of its own profiles at once. It can already move bytes between two of its sandboxes on different profiles through the API, so "one at a time" held little against the client. It held more against hostile code in a guest, which reaches only its own sandbox's list: on a composed sandbox it reaches every list at once, and a credential let into a command's `env` by `secret_env_allow` can be sent to any name of any of them (`K-94`).
- **`A-31`** A recipe's script is hostile code in the VM (`ADV-2`), as any command is. The disk it leaves is trusted as a kept workspace of the same client is today, and no further: an environment keeps its sandbox's last profile, grants with their scopes, and taint, a create from it is judged as a `source.from` of that sandbox is, and a revoked sandbox cannot become one (`R-51`, `R-55`).
- **`A-32`** The runner's copy of a stopped guest's disk is whole and sparse (docs/runner.md, `copy_of`). Read in the document, not checked in the code.
- **`H-35`** An environment's disk is never started, and the runner holds that, not the broker: the `PUT` that makes one seals its guest, and the runner refuses a sealed guest's start for good (`R-51`). The broker's only use of the disk is as the source of a copy. (`R-57`, later, adds a read-only start.)
- **`H-36`** `H-8` stands. Nothing on the host interprets an environment's disk or, later, a session's outputs. A recipe passes through the broker as any upload does (unpacked to be scanned for secret shapes, SPEC.md *Secret-shape check*); the broker stores the digest the client gives and never interprets a recipe or a disk. Following a build's log is the client's read of its own command, as any command's.
- **`H-37`** An environment is its client's alone. Another client's environment answers as one that does not exist (`broker_not_found`), and a name one client holds is free for another.
- **`H-38`** Composition adds no name to the proxy's policy: every name in it is on a profile the operator wrote for its client. That is all it claims. What an allowed name lets through is as today: under the runner's `tls_name_check = "log"`, the default, a tunnel whose TLS server name is another site on a shared edge is let through and counted (SPEC.md, *Network*).

## 5. Requirements

Field and command names below are this proposal's. SPEC.md settles them when each stage is built. The examples assume the client `chatbot-a` of [deploy/config.toml](../../deploy/config.toml) (profiles `github`, `deps-rust` and others, 1536 MiB and 8192 MiB at most, kept sandboxes allowed, no grants), with an `environments_max` added, since absent means none.

### `R-50` Profiles compose

- A create body and `PUT /v1/sandboxes/{name}/profile` take `"profiles": ["<name>", …]`: one to eight of the client's own profile names, none twice. `"profile": "<name>"` stays and means a list of one. Both keys in one body is `broker_bad_request`, as two names of one size field are (`Q-118`). A name the client has not is `broker_unknown_profile`, as today.
- The sandbox's allowed names are the union of the lists. The broker already hands the runner a list of names, so the runner and the proxy do not change.
- A list of two or more whose union holds more than 100 names is `broker_bad_request`. A name is at most 253 bytes, 258 in the runner's JSON with a `*.`, its quotes and a comma; 100 take at most 25,800 bytes, under half of the runner's 64 KiB body (docs/runner.md, *The API*). What else a create sends is bounded as it is today. A list of one is as today.
- `deny-all` and `allow-all` stand alone. Either in a list with another name is `broker_bad_request`.
- The switch rule reads over sets. Under `tighten-only` the new union must sit inside the current one, and `deny-all` is always allowed. Under `own-profiles` any list of the client's own is allowed, and never `allow-all`. A `source.from` is judged the same way against its source's last profiles, a `source.environment` against its build sandbox's (`R-55`), and a `source.git` host must be in the union.
- A list's limit off `deny-all` is the smallest of its members' limits: a profile's `open_secs`, or the sweep's `network_open_secs` for one without. Composing never lengthens a limit. The clock and the warning are as today (SPEC.md, *Sweep*, *The network clock and profile limits*).
- A list that names a profile since removed from the config counts as `deny-all`, the whole list: a resume boots on it, as on one removed profile today, and a copy is judged against it (`R-55`).
- Wherever a record names a sandbox's profile (the sandbox object, a notice, an audit row, the control socket's list), it carries the list always and keeps the existing string key when the list has one name, so a client that never asks for several sees no change. A row that records a change carries both sides the same way. SPEC.md settles the key names at Stage 4.
- CLI: `--profile NAME` may be repeated on `new`; `hostside profile BOX NAME…`.

*Acceptance:* unit tests over a table of lists (one, several, a name twice, an unknown name, each stand-alone profile with company, more than eight, a union past 100 names); a list's limit against its members' `open_secs`; the switch rule both ways under each setting; a resume with one listed profile removed from the config boots on `deny-all`; a notice for a sandbox on one profile carries the string and the list, and one for a sandbox on two the list alone, and an audit row of a change from one to two carries its `from` as both and its `to` as the list. From a real guest, with two lists that have no name in common (`github` and `deps-rust`): a sandbox on both reaches a name of each and is refused a name of neither; narrowed to one, it is refused the other's names.

### `R-51` The environment

An environment belongs to one client. Its name matches `^[a-z0-9][a-z0-9-]{0,39}$` (else `broker_bad_request`) and is unique within the client; another client may hold the same name. It holds a disk (on the runner, a sealed guest: `H-35`), defaults for its sandboxes, what it was built on, and what its sandbox was allowed.

`PUT /v1/environments/{name}` makes or replaces one from a stopped kept sandbox:

```json
{"source": {"sandbox": "sw-chatbot-a-12"},
 "recipe": "<64 hex: the client's digest of what built it>",
 "sandbox": {"profile": "deps-rust", "mem_mib": 1536,
             "persistent": true, "snapshot_expiry_ms": 604800000}}
```

**Which sandbox.**

- `source.sandbox` must be one of the caller's kept sandboxes, as a `source.from` must. None of that name, another client's, one not persistent and one deleted or gone are all `broker_not_owner`, so no name leaks (`H-37`).
- One not stopped, in the broker's table or on the runner (the seal, below), is `broker_refused`. So is one an operator revoked: the `revoked` mark is sticky and a new sandbox is the way to have grants again (SPEC.md, *Narrowing a grant's scope*), so an environment is not a way round it.
- One protected is `broker_protected`, one an operator holds `broker_held`: the words `source.from` and a protect already use.
- One whose origin (`R-55`) is the environment `{name}` itself is `broker_bad_request`: an environment is not built on itself (`R-54`).
- Making one past `environments_max` is `broker_quota` with `cap: "environments"`, a new closed word, scoped as `protected` is. A replacement adds none.

**What it keeps.** The environment records, from the sandbox as it stood: its last profile's name (or names, `R-50`), not the hosts it held then (`R-55`), its grant names with their scopes (narrowed ones included), its taint (taint travels with a copy, and a recipe has no exemption: `K-91`), and `base`, the image its last boot ran on (`R-54`).

**Its defaults.** `sandbox` holds the defaults of `R-55` and `R-56`.

- Its keys are `profile` or `profiles`; `grant_set` or `grants`; `vcpus`; `mem_mib`; `persistent`; `snapshot_expiry_ms`; `timeout_ms`. No other: not `disk_mib` (the environment's disk size is the default, `R-55`), not `env`, `task`, `source` or `narrow`, not the old `_mb` names. Any other key is refused as an unknown create field is (`broker_refused`). Two keys of one pair (`profile` with `profiles`, `grants` with `grant_set`) are `broker_bad_request`, as in a create.
- The `PUT` judges of them what cannot change from one create to the next without a config change: the names exist (a profile the client has not is `broker_unknown_profile`, a grant or a set it has not `broker_widen`, as at a create); the pairs; the `widen` rule against the sandbox, as `R-55` judges a create; sizes against the client's caps (`broker_quota`); durations, clamped. So a default every create would be refused is refused here. Admission is judged at each create and not here: kept and running places, budgets and the host's capacity.
- Defaults that name neither `grants` nor `grant_set` leave a create's grants to the client's `default_grant_set`, as a create that states none has today (SPEC.md, *Create*), and the `PUT` judges that set as the default. So under `tighten-only`, a build with no grants by a client whose default set is not empty is `broker_widen` at the `PUT`, and `"grants": []` in the defaults is the way through.
- The defaults carry no `env`. A create's `env` is refused on a persistent sandbox because it would sit in a kept record (SPEC.md, *Create*), and an environment's record is kept longer than any sandbox's. A variable every sandbox needs is written into the disk by the recipe's script, or stated at the create or at the command. `secret_env_allow` is about a command's `env` alone (SPEC.md, *Naming an env variable exempt*); what a command of the build printed or wrote is on the disk (`K-90`).

`recipe` is optional. It is stored and returned, `null` for an environment saved without one (`Q-122`). The broker does not check it (`K-82`).

**The `PUT`, in order.** Nothing is copied: the sandbox's workspace becomes the environment's disk.

1. The broker takes the client's environments lock whole (below), then the sandbox's turn (SPEC.md, *Calls that change one sandbox take turns*), and reads the row again. It makes here every check that needs no runner, the quota's among them: the lock is held whole, so the count cannot change before the commit, and a refusal comes before anything is sealed.
2. If a disk of the client's still awaits deletion, whatever its name, it asks the runner to delete it. A runner that cannot, other than because the disk is already gone, makes the `PUT` `broker_upstream`, with nothing changed. So a `PUT` starts with none on a runner the config has, and those do not pile up, with the sweep on or off; one on a runner that has left the config is passed over and waits for the sweep or the operator.
3. It seals the guest, a new runner call (`POST /v1/vms/{id}/seal`). The runner takes the guest's turn, so the seal waits behind any start, copy or delete already queued for it, and seals only a stopped guest whose process is gone. From then the runner refuses that guest's `start` (`conflict`) for good, and its guest object says `"sealed": true`; a copy of it, its `GET` and its delete work as before, and sealing a sealed guest succeeds. A runner that does not answer is `broker_upstream`, with the table unchanged (`K-97`); `not_found` is `broker_upstream` too, and the row is not marked `gone`: a runner from before the seal answers `not_found` for a path it does not have, whatever guest it holds (docs/runner.md, *The API*), as SPEC.md has it for a read against an older runner, and the sweep, or the sandbox's next call, finds a guest that is really gone; `conflict` (a guest running, or one whose process survived its kill: `K-96`) is `broker_refused`.
4. In one database transaction, the commit point: the quota's claim (checked in step 1); the environment's row, pointing at the guest's disk, with a new `build` number (`R-54`); the sandbox's row marked deleted, kept as any deleted sandbox's row is (its console and network counts until its `logs_until`); and a replaced environment's disk marked as awaiting deletion.
5. After it, the runner deletes a replaced disk. The delete waits for the turn of any copy from it that the broker gave up on (`K-95`); one that outlasts the broker's call leaves the disk awaiting deletion.

A failure before step 3 leaves everything as it was. One between the seal and the commit leaves a kept sandbox whose guest is sealed (`K-97`). One after the commit leaves at most a disk awaiting deletion, which the sweep deletes, or the client's next `PUT` (step 2); one on a runner that has left the config waits for the sweep or the operator. The sweep's orphan rule does not take an environment's disk or one awaiting deletion, since the broker knows both, and a disk awaiting deletion does not count against the client. The `PUT` is not idempotent, and it runs to its end when its client hangs up (SPEC.md: "a call runs to its end"). A client that lost the answer sends the `PUT` again: the second call waits for the lock behind the first, so it is answered once the first is done. If the first landed, the sandbox is gone and the second is `broker_not_owner`; if it did not, the second does the work. The environment's `made_from` names the sandbox its `PUT` took, and a sandbox's name is never used again (SPEC.md, *Sandbox, workspace, session*), so while that build is the current one the client's own sandbox's name there says its `PUT` landed. A read alone settles nothing while the first call may still run.

The answer is the environment object, 201 when the `PUT` made it and 200 when it replaced one. A `PUT` and a `DELETE` are each an audit row of a kind of their own: the names and the build, never content.

**The lock.** A call that takes the client's environments lock takes it before any sandbox's turn. A create from an environment takes it shared, before its policy check and its row, and holds it until the runner has answered its create (the runner's one answer, after the copy and the boot) or the broker has given up on it, so a replacement lands wholly before it or wholly after it, and the disk it copies is the one whose record judged it. A `PUT` and a `DELETE` (the client's, the operator's, the sweep's) take it whole, and one waiting holds back the creates that come after it. Each holder is bounded (a create by the broker's limit on one runner call), so a wait is bounded by those in front of it, as a wait for a sandbox's turn is: SPEC.md gives that wait no limit or word of its own. The sweep waits at most 30 s for it, as for a sandbox's lock, and leaves the environment to its next pass. Reads take no lock.

`GET /v1/environments` answers `{"environments": [environment…]}`, the caller's only; `GET /v1/environments/{name}` answers one:

```json
{"name": "sandbox-broker", "build": 3, "built_ms": 1797066720000,
 "made_from": "sw-chatbot-a-12",
 "base": "<64 hex>", "recipe": "<64 hex>", "disk_mib": 8192,
 "disk_used_bytes": 3649999872, "stale": false,
 "sandbox": {"…": "the defaults"}}
```

with `"from": {"name": "…", "build": n}` when it was built on another (`R-53`), left out otherwise. `build`, `base` and `stale` are `R-54`'s; `built_ms` is information only.

`DELETE /v1/environments/{name}` takes the lock whole, so it waits until the runner has answered the creates from it in flight, or the broker has given up on them. It then removes the row and asks the runner to delete the disk, and answers 204. Reads see the environment until the delete commits, and `broker_not_found` after. A copy the broker gave up on may still hold the disk's turn on the runner: a delete that outlasts the broker's call leaves the disk awaiting deletion. Sandboxes made from it, and environments built on it, hold their own disks and are not touched; those built on it are stale from then (`R-54`).

**Caps and accounting.**

- `environments_max` for each client in the broker's config; absent, 0: the client may hold none (`P-7`, `Q-120`). Above 0 for a client without `persistent_allowed` is refused at load (`--check-config` first), since making one needs a kept sandbox.
- An environment counts in `workspaces_max` and in nothing else: not in `max_persistent`, not in `protected_max`. A derived `workspaces_max` adds `environments_max`. On the runner its disk counts in `disks_max_bytes`, as every guest's does.
- `/v1/status` gains `usage.environments` and `caps.environments_max`: 0 when absent, `null` when `persistent_allowed = false`, as `caps.protected_max` is. `usage.workspaces` and `usage.disk_bytes` include environments.
- Lowering `environments_max` below what a client holds, or turning `persistent_allowed` off (with `environments_max` then 0, above), frees nothing, as for protected sandboxes (SPEC.md, *Protected sandboxes*): what exists stays, serves creates and can be deleted, and `usage.environments` shows the real count beside the cap. A new name is then `broker_quota`; a replacement adds none and is allowed where a build is still possible.
- A build's sandbox holds one of the client's `max_persistent` places until the `PUT` takes it (`K-92`).

**The sweep and the operator.**

- An environment is not a sandbox: it does not expire and is sent no `reminder`.
- Under disk pressure, where the operator has turned reclaiming on, environments go after every unprotected kept workspace and before protected ones, least recently created-from first (the time of its last create, kept on its row; `Q-125`). A client's `evictable = false` exempts its environments as it does its workspaces, and `disk_reclaim_min_age_secs` counts from the later of an environment's build and its last create (one never created from is aged by its build). Once it has the lock, the sweep reads the environment again and acts only if its `build` and its last create are those it chose it by (SPEC.md, *The sweep takes a sandbox's lock before acting on it*). It deletes one as the client's `DELETE` does, and the client gets a notice of a type of its own that names the environment.
- The operator addresses an environment as `<client>/<name>`, since a name is unique only within a client. The control socket lists environments with their client (`GET /control/v1/environments`: each one's client, name, build, `built_ms` and disk sizes), `hostsided control ls` shows them, and `hostsided ps` lists them under their client. The control socket gains its first delete, `DELETE /control/v1/environments/{client}/{name}`, which removes one as the client's `DELETE` does (`hostsided control rm-environment <client>/<name>`; `Q-124`).

*Acceptance:* each refusal above, by test, with nothing changed by any of them: a refusal by a check, and the seal's `broker_refused`, seal nothing and leave the sandbox as it was, while a `broker_upstream` from the `PUT` may leave it sealed (`K-97`), and sending the `PUT` again or deleting the sandbox is the remedy; among them a revoked sandbox, a sandbox whose guest the runner has running while the table has it stopped, a sandbox whose resume the runner has queued behind a copy (the seal answers after that boot: `broker_refused`), a sandbox made from the environment it would replace, and defaults that name no grants, from a sandbox with none, by a `tighten-only` client whose default grant set is not empty (the same `PUT` with `"grants": []` in the defaults succeeds). At the runner, a sealed guest's `start` is `conflict`. A runner without the seal call (its `not_found`): `broker_upstream`, with the sandbox as it was and not marked `gone`. With the broker stopped between the seal and the commit: the sandbox is kept, its resume is `broker_refused`, and the `PUT` sent again makes the environment. With the runner holding its answer to a create from an environment, a `PUT` over that environment and a `DELETE` of it stay unanswered. Once the runner has answered: the create got the old disk and was judged by the old record, and its sandbox is whole; after the `PUT` the next create gets the new disk and the old disk is deleted; after the `DELETE` the next read is `broker_not_found`. With the runner's delete made to fail after the commit: the environment is made, and a later sweep deletes the old disk; with the sweep off, the client's next `PUT`, of any name, deletes it first, and is `broker_upstream` while it cannot (a disk on a runner that has left the config is passed over and waits for the sweep or the operator). A `PUT` whose answer is dropped: sent again it is `broker_not_owner`, and the environment's `made_from` names its sandbox. Another client's environment answers `broker_not_found` on every call, a create's `source.environment` included, and a `PUT` to a name only another client holds makes the caller's own. Past `environments_max` is `broker_quota`, `cap: "environments"`, and nothing is taken from the sandbox, which is not sealed and still resumes; with the cap lowered below what the client holds, each still serves creates, a new name is `broker_quota` and a replacement is made. A sweep that chose an environment which a `PUT` replaces before the sweep has the lock deletes nothing, and a client with `evictable = false` loses none. `/v1/status` counts an environment in `usage.environments`, `usage.workspaces` and `usage.disk_bytes`. A config with `environments_max` above 0 and no `persistent_allowed` fails `--check-config`.

### `R-52` Building one

`hostside environment build NAME DIR [--if-changed]`, where `DIR` is a recipe directory:

```toml
# recipe.toml
from        = "sandbox-broker"   # optional: an environment to build on (R-53)
setup       = "setup.sh"         # a file of this directory, run as root in /work
profile     = "deps-rust"        # the build's network; `profiles = [...]` once R-50 is built
# grant_set = "..."              # optional: the build's capabilities; none when absent
timeout     = "10m"
mem         = "1536M"
disk        = "8G"
keep_failed = "24h"              # optional: how long a failed build's sandbox is kept

[sandbox]                        # R-51's defaults
profile     = "deps-rust"
# grants    = []                 # or grant_set = "..."; absent: the client's default_grant_set
keep        = "7d"               # kept after a stop, for seven days (R-56)
```

The command, in order:

1. Takes a digest of the directory (below).
2. With `--if-changed`: if the environment exists, holds this digest and reads `"stale": false`, it stops here, successfully.
3. **Before a guest boots**, from `/v1/status` and the environment's own `GET`: every profile and grant set the recipe names (the build's and `[sandbox]`'s) is the client's; the sizes are within its caps; there is room under `environments_max`, unless the build replaces one; the build's profile is not `allow-all` (an upload is refused under it, SPEC.md *Network*); `[sandbox]`'s grants, or the client's `default_grant_set` when it names none, pass the client's `widen` rule from the build's (`R-51`); and `from` is not the environment's own name. Any failure ends the command here, with nothing made.
4. Creates a persistent sandbox that states its profile and its grants itself (`"grants": []` when the recipe names no grant set), its sizes, `source.environment` when `from` is set, and `snapshot_expiry_ms` from `keep_failed` (24 hours when absent, clamped by the broker to the client's cap), so a failed build's sandbox expires.
5. Copies the directory into the guest at `/work/.recipe` (one upload; its cap applies) and runs `setup` from there as root, with `/work` as its working directory, detached, following its log. If the log stream fails or reaches `stream_byte_cap`, it goes on by waiting on the command's status.
6. Success is a command that finished with exit 0 and is not `timed_out`, `capped` or `lost`, then the removal of `/work/.recipe` and the sandbox's stop, both done. Then it sends `R-51`'s `PUT` with the `[sandbox]` table and the digest.
7. Anything else is a failure, and no `PUT` is sent: a session that ends during the script or before the removal has run, and a removal or a stop that fails, included. It stops the sandbox if it still runs, leaves it kept, prints its name, and exits non-zero. Its owner resumes it to look, finishes it by hand with `hostside environment save` (`Q-122`), or deletes it; its expiry removes it otherwise. A failed build, or a refused `PUT`, leaves an existing environment of that name as it was and the build's sandbox kept; a `PUT` whose answer was lost is sent again (`R-51`).

**The digest** is SHA-256 over the directory's entries, sorted by path: for each, its type (file, directory or symlink), its mode (the nine permission bits an upload keeps), the path's length and bytes, then the content's length and bytes, or for a symlink its target's, each length a 64-bit big-endian integer. So two directories that differ in a path, a type, a mode or a content cannot give one input.

**`keep`** in `[sandbox]`: `false` (the default: not kept), `true` (kept, with the client's default expiry, the one a create that asks none gets), or a duration.

Also `hostside environment save NAME BOX [OPTIONS]` (`Q-122`): `R-51`'s `PUT` alone, with no recipe, and the defaults that `new`'s options name (`--profile`, `--grant-set` or `--no-grants`, `--vcpus`, `--mem`, `--timeout`, `--keep`, `--keep-for`). It is how a build is finished by hand after a failed last step, and how someone makes an environment without a recipe. And `hostside environment ls`, `show NAME`, `rm NAME`, and `hostside new --environment NAME`. The noun is spelled out because `--env NAME=VALUE` already sets a variable (`Q-119`).

A recipe is the CLI's format. The broker reads none (its bytes pass as an upload's do, `H-36`), and a client that does not use the CLI makes the same calls itself. A build is a sandbox like any other: it runs behind the same wall, is ledgered to its client, and must fit one session's limits (`K-87`) and its profile's open limit (`K-93`).

**The CLI is one driver, not the only one.** A build is ordinary calls and `R-51`'s `PUT`, so any caller can drive one: a consumer's own code, or an MCP frontend later. The steps live in a library the CLI calls, so a second front does not write them again.

**Considered and not taken: the broker drives** (`Q-117`). The client would upload the recipe, and the broker would create the guest, run the script and hold four states (not built, building, ready, failed). It would let the broker say that a disk came from a recipe (`K-82`). It would cost the broker its first long-running job, one that must survive a restart, and a recipe format to parse. It can be added later without undoing this.

*Acceptance:* from a real guest: a recipe that installs a package builds, and a sandbox made from it finds the package with the network closed. A recipe whose script exits 1 leaves a kept sandbox with an expiry, no new environment, and an existing environment of that name as it was; so does a build whose session is ended after its script and before the removal, with no `PUT` sent. `--if-changed` on an unchanged directory starts nothing when the environment is not stale, and builds again when it is. A recipe naming a profile or a grant set the client does not have, in the build or in `[sandbox]`, or `allow-all` as the build's profile, or its own name as `from`, or, by a `tighten-only` client whose default grant set is not empty, no grants for the build and none in `[sandbox]`, is refused before a guest boots. By unit test: the digest changes with a file's mode (a read bit as well as the executable bit), with a symlink's target, and with a byte moved between a path and its content.

### `R-53` Built on another

With `from`, step 4 of `R-52` starts the build from a copy of that environment's disk. The sandbox records its origin (`R-55`), and `R-51`'s `PUT` carries that origin into the new environment's `from`, `{name, build}`: the broker's own record, not the client's word.

A build takes from the one beneath its disk, and the sizes the recipe leaves out (`vcpus`, `mem_mib`, `timeout_ms`) from its defaults. It never takes its network or its grants: the build states both (`R-52`, step 4). A recipe states its own `[sandbox]` defaults.

*Acceptance:* in Stage 1, an environment saved from a sandbox made from another has a `from` naming that one and its build. An environment built on another holds what both recipes installed; its `from` names the first and the build it was made from. A layered build whose recipe names no grant set runs with no grants, whatever the defaults of the one beneath say.

### `R-54` Stale

`stale` is computed when it is read, in this order:

1. `true` when the environment it was built on is gone, has another `build` than `from` records, or is itself `true`, whatever the image; so staleness carries down a chain.
2. Else `null` when its `base` is `null`, or the broker has no reading of the runner's image (the sweep is off, or the runner is older and reports none), or the one beneath it is `null`.
3. Else `true` when its `base` differs from the runner's current image, and `false` when not.

A stale environment still serves creates, as a protected template on an old image does today (docs/engine.md, *Overlay drift*: a patched base image does not fully reach a disk that has run apt). The broker reports it and does nothing more (`NG-44`). `hostside environment build --if-changed` builds a stale one again.

- **A build number.** Each successful `PUT` gives the environment a new `build`, from a counter that never goes back (as command ids do). `from` is `{name, build}`. `built_ms` is information only, since the wall clock can step back.
- **Not built on itself.** A `PUT` whose sandbox came from the environment it would replace is `broker_bad_request` (`R-51`), and the CLI refuses a recipe whose `from` is its own name before anything starts.
- **The image, by content.** The runner hashes its base image file (SHA-256) when it starts. It reads the file's identity (device, inode, size, mtime) each time it answers its health and at each boot, and hashes the file again when that differs, so a replaced image shows in the health at the sweep's next read, with no boot needed. Each boot links the file anew (docs/runner.md, *State, and the jail*): after linking, the runner compares the linked file's identity with the one it hashed and hashes again if they differ, so a guest's hash is of the file its jail links. The guest object gains `"image"`, the hash of the image its last boot used, and `GET /v1/health` gains `"image"`, the current one (`Q-121`). The environment's `base` is the `image` in the runner's answer to the `PUT`'s seal, the runner's record of the guest's last boot, so `base` is what the build ran on and not what the health said later. A guest last booted before the runner recorded images has none, and an environment made from it has `"base": null` until it is built again. The sweep's read of the health is the broker's reading of the current image.

It is one of the runner's three changes in Stages 1 to 4, with `R-51`'s seal and `R-55`'s grown copy.

*Acceptance:* with the image replaced under a running stack: the next boot's guest object carries the new hash; once the sweep has read the runner's health again, with no boot between, an environment built before shows `"stale": true` and one built after `"stale": false`; with the sweep off, `stale` is `null`. Building the one underneath again makes the one on top stale, and so does deleting it, with the sweep on or off; in a chain of three, building the bottom again makes the top stale. An environment saved from a sandbox last booted before the runner recorded images has `"base": null` and `"stale": null`. By unit test in the runner: an image replaced between its hash and its link gives the guest the linked file's hash.

### `R-55` Create from an environment

`source: {"environment": "<name>"}` in a create body:

- `source` holds one of `git`, `from` and `environment`. More than one is `broker_refused`, as any other `source` is. A clone into a copy is a command after the create.
- An environment the caller does not have (none of that name, or another client's) is `broker_not_found`. This differs on purpose from `source.from`'s `broker_not_owner`: another client's environment looks the same as none (`H-37`).
- The workspace is a copy of the environment's disk (the runner's `copy_of`), at the environment's size, or at the create's `disk_mib` when that is larger. For that the runner's `copy_of` gains an optional size, grow only: the runner admits the copy at that final size before it copies, checks it against the source's under the source's turn (smaller is `bad_request`), grows the copy before its first boot, and records the final size as the guest's; the agent already grows the filesystem at a boot when the device is larger (docs/engine.md, *The boot*). A `disk_mib` below the environment's is `broker_bad_request`, as a resume's shrink is, and one over the client's `disk_mib_max` is `broker_quota` (`cap: "disk"`), as for any create.
- **Defaults, by group.** `{profile, profiles}`, `{grants, grant_set}` and `{persistent, snapshot_expiry_ms}` are each taken whole or not at all: a create that states any key of a group takes nothing of that group from the defaults. Every other key (`vcpus`, `mem_mib`, `timeout_ms`) is taken or not by itself. A create's old size names count as the new ones (`mem_mb` states `mem_mib`). `disk_mib` is the environment's disk size when the create leaves it out. `env` has no default (`R-51`).
- The create is then judged as if it had stated every field, clamped or refused as SPEC.md does for each today, and against the environment by the rules SPEC.md gives `source.from` under the client's `widen` setting, as if the build sandbox were its source (*Created from another sandbox*; *Narrowing a grant's scope*): its profile against the sandbox's last, its grants and scopes against the sandbox's, and taint travelling with the copy. Under `own-profiles` those rules allow a configured `grant_set` and scopes within the configured ones; where they refuse, the word is `broker_widen`.
- It is judged with the client's config as it stands at the create, as a `source.from` is: the environment keeps profile names, so an operator who widens a profile widens it for every sandbox on it and every copy judged against it. A recorded profile since removed from the config counts as `deny-all` (`R-50`), as at a resume (SPEC.md, *Resume*); SPEC.md does not say what a `source.from` does with one.
- The sandbox object gains `"environment": {"name": "…", "build": n}` for its life: what it was made from, and which build.

`source.from` and `source.git` stay as they are.

*Acceptance:* a create naming only the environment gets every default and the environment's disk size; one stating a field gets that field and the other defaults. One stating `"persistent": false` takes neither `persistent` nor `snapshot_expiry_ms`; one stating `"grants": []` has no grant over a default `grant_set`; once `R-50` is built, one stating `profile` over a default `profiles` is not refused for having both; one stating `mem_mb` takes no `mem_mib` default. Under `tighten-only`, a create wider than the build sandbox's last profile, or with a scope past its narrowed one, is `broker_widen`; under `own-profiles`, one naming a configured `grant_set` the sandbox did not hold is made. A profile widened in the config after the `PUT` is judged as it now is; one removed is judged as `deny-all`. From a real guest, from an environment smaller than the client's disk cap: a create with a larger `disk_mib` shows, from inside the guest, a filesystem of that size; one below is `broker_bad_request`. The origin is in the object, the list and `/v1/status`.

### `R-56` The retention default

Delete-at-stop suits a sandbox whose result is pulled out before the stop. A consumer that reads a result after the worker has stopped wants the workspace kept. Which of the two a consumer is, is its own choice (the first consumer expects to be the first kind, with tens of jobs a day against a cap of a few kept sandboxes). So an environment's defaults may say whether its sandboxes are persistent and for how long (`persistent`, `snapshot_expiry_ms`; `keep` in a recipe); absent, they are not. A create may say otherwise: the two are one group (`R-55`), so a create that states either replaces both, and `hostside new --no-keep` states `"persistent": false` over a default that keeps (`Q-123`). The client's caps hold as today: a create over `max_persistent` is refused.

*Acceptance:* a create from an environment whose defaults keep its sandboxes for seven days is persistent, and after its stop its object's `snapshot.expires_at` is seven days after the stop; one made with `--no-keep` is not kept and has no expiry; at `max_persistent`, a create that takes a keeping default is `broker_quota`, `cap: "persistent"`.

### `R-57` Later: a read-only start

*An outline; designed in full when picked up (HS-91).* Reading a stopped sandbox's files today takes a resume: a whole session at its stored size, which writes to the disk. A read-only start attaches the workspace read-only, at the smallest memory that boots, with no network and no capabilities, for a short time, and serves file reads alone. It would also be the one way to look inside an environment, and the one start a sealed guest allows (`H-35`). It needs two things built: the runner attaches the drive read-only (today the workspace's drive is always writable, docs/runner.md *State, and the jail*), and the agent, told so, skips its check, repair, format and ownership steps (docs/engine.md, *The boot*, step 3). Today `work: ro` is what the agent falls back to for a damaged disk, not a mode it is asked for. Open: whether it is a session, how it is ledgered, and a workspace whose journal a crash left unclean.

### `R-58` Later: declared outputs

*An outline; designed in full when picked up (HS-92).* A create, or an environment's defaults, names paths under `/work` as outputs. When a session ends in an orderly way the agent packs them and hands the bytes to the host before it halts. The host keeps one opaque blob for the session, within a size cap and for a kept time, readable by its client after the sandbox has stopped or been deleted, as a deleted guest's console is kept today. The host never unpacks it (`H-36`). A build or a test run then needs no kept disk. It touches the agent, the runner and the broker. Open: a crash or a kill leaves none; what fits in the halt's grace; how many are kept.

## 6. What a recipe is not

A recipe is a script and a few fields, not a Dockerfile (`Q-110`). A Dockerfile promises things a build in a guest would not honour, and accepting one while ignoring most of it would be a contract that says one thing and does another.

| Docker gives | a recipe gives | missing? |
|---|---|---|
| a start from any published image | one base image, or another environment | yes: the real loss |
| each step cached | the script runs whole; a layer reuses the disk beneath it | partly |
| a build context | the recipe directory, within the upload cap; source comes by clone | no |
| stages, to ship a slim image | none | no: a workspace wants its toolchain |

A published image is a project of its own because every guest boots the same read-only root, the agent is that root's first process, and the features lean on what that root holds (the sandbox user and its sudo rule, git and the capability helper, the relay, apt's proxy settings). Running an image as a container inside a sandbox is the cheaper answer to most of the need. The guest's kernel has what a runtime needs. On 2026-12-12, by hand, as root and with no network, `runc` copied into a guest ran a container; and in a second run, by the first consumer, Docker's daemon started in a guest, loaded an image, ran and built containers, applied memory and process limits and published a port. The base image holds no runtime, and no `iptables` or `nft`, and it needs neither: in later runs the same day, by the first consumer, the distribution's own Docker and Compose packages installed in a guest in 14 s under a profile that allows the distribution's archive, bringing `iptables` with them. With them, containers on a network of their own found each other by name, images were pulled through the proxy under a profile naming the registries, and a Compose file with a database passed its test. Two things a recipe must do: put Docker's data on the workspace's own filesystem (the guest's root is an overlay, and an overlay on an overlay does not mount), and give the daemon the guest's proxy. A container on a bridge does not reach that proxy, so a container that needs the network runs on the host's network with the proxy set. The runs are the first consumer's and were not repeated by the author (HS-83 has them). Either stays an addition if this proposal keeps three things true: a recipe has one "built on" field (`from`), an environment records what it was built on (`R-54`), and an image is unpacked in a guest and never on the host (`H-36`).

## 7. Known weaknesses

- **`K-80` What a build fetched is in every sandbox made from it.** A poisoned dependency stays until the environment is built again. A protected template has this today; an environment at least can be rebuilt from its recipe.
- **`K-81` Disks multiply.** An environment built on another is a whole copy, not a layer, and the runner counts a disk by its size. Five projects with three harness layers each, at 8 GiB, are 20 disks and 160 GiB against the example's `disks_max_bytes` of 100 GiB. A filesystem with reflinks makes the copies cheap; the count against the cap is the same.
- **`K-82` The digest is the client's word.** The broker cannot say that a disk came from a recipe. It matters only if environments are ever shared (`NG-40`), and `Q-117`'s alternative would close it.
- **`K-83` Private means built twice.** Two clients serving one project each build it and each hold its disk.
- **`K-84` A stale environment serves with drift** until its client builds it again. Nothing forces that.
- **`K-85` Several profiles at once.** A sandbox can reach several of its client's lists together, where today it reaches them one after another (`A-30`). The owner accepted this on 2026-12-12 (`Q-111`).
- **`K-86` A `tighten-only` client builds wide.** Its sandboxes' profiles must sit inside the build's (`R-55`), so its build must run under at least what its sandboxes get. A harness layer shows it: built under a registry's profile to install, run under a vendor's. Its client needs `own-profiles`, or builds the layer under both.
- **`K-87` A build fits one session.** A warm build of a large project must finish inside the client's session limit and on a sandbox's vCPUs.
- **`K-88` A pull request can change a recipe.** A consumer that builds whatever a branch says gives that branch its build's network and grants. Building from the default branch's copy is the consumer's rule to keep, not hostside's.
- **`K-89` Two meanings of "environment".** The noun, and a command's variables (`env`). The CLI and the API spell the noun out.
- **`K-90` What a build's commands left is in every sandbox made from it.** A recipe's script must not log in: a login made during a build is on the disk. A credential goes to a command (`secret_env_allow`, which is about a command's `env` alone) or stays on the host behind a grant, and even then a value a command printed or wrote is on the disk too: the agent keeps commands' logs on the workspace (SPEC.md, *Log retention*), and the workspace becomes the environment. The broker cannot see what a script wrote (`H-36`), so this is the recipe's author's rule to keep.
- **`K-91` A build by the CLI is tainted.** Taint travels with no exemption for a recipe, and the build uploads its directory, so where the client's `uploads_taint` is on (the default) every environment it builds is tainted, and so is every sandbox made from it, which counts in `hostside_tainted_open` whenever it is off `deny-all`. The operator's signal gets noisier. `uploads_taint = false` is the setting that exists for a client whose every sandbox gets a routine upload. A recipe that arrives by a clone, and so taints nothing, is not designed here.
- **`K-92` A build holds a kept place.** Its sandbox is persistent, so it takes one of the client's `max_persistent` places until the `PUT` takes it or its expiry removes it. A client at that cap cannot build.
- **`K-93` A long build ends on `deny-all`.** The sweep cuts a sandbox's network at its profile's open limit (15 minutes by default) and sets its last profile to `deny-all` (SPEC.md, *Sweep*). A build that runs longer ends there, and under `tighten-only` that is then all its environment's sandboxes may have (`R-55`). The build's profile needs an `open_secs` that covers the build.
- **`K-94` A composed sandbox can send a credential to any name it reaches.** A value let into a command's `env` by `secret_env_allow` is meant for a profile that reaches only the key's own API (SPEC.md, *Naming an env variable exempt*). On a sandbox with several profiles it can be sent to any name of any of them (`A-30`).
- **`K-95` Creates from one environment take turns.** The runner holds a source's turn for each copy, 600 s at most (docs/runner.md, *The API*), so creates from one environment at once copy one after another. One that waits past the broker's 180 s limit on a runner call is `broker_upstream`, and the guest the runner then makes is an orphan the sweep deletes (SPEC.md, *The runner*). A filesystem with reflinks keeps each copy short.
- **`K-96` A guest whose process survived its kill.** Closed by the seal: the runner refuses to seal a guest whose process survived SIGKILL and keeps its slot (`conflict`), so `R-51`'s `PUT` is `broker_refused` and no environment is made from it.
- **`K-97` A sealed sandbox that is not an environment.** The `PUT` seals the guest before it commits (`R-51`). A broker that fails between the two (it stopped, or gave up on the runner's answer) leaves a kept sandbox whose guest is sealed: a resume of it is `broker_refused`, a copy of it works, and its client sends the `PUT` again (safe to repeat up to the commit) or deletes the sandbox. A refusal never leaves one: every check that needs no runner comes before the seal, and a runner that refuses the seal has sealed nothing.

## 8. Stages

Stages 1, 2 and 4 add API or config, so each of their merges is the owner's. Stage 3 adds none.

0. **This proposal** (HS-85).
1. **The rename** of the configured identity to "client" (HS-86), before anything below is written.
2. **Stage 1: the environment as a thing** (HS-88): `R-51`, `R-54`, `R-55`, `R-56`, and of `R-53` the broker's part (a `PUT` whose sandbox came from an environment records `from`), so `from`, `build` and `stale` are whole from the start. The record, the `PUT`, list, show and delete, the caps, the operator's view; a create from one, the origin on the sandbox, the defaults; the runner's three changes (`R-51`'s seal, `R-54`'s `image` and `R-55`'s grown copy). In the CLI: `environment save`, `ls`, `show`, `rm`, `new --environment` and `new --no-keep`. Its acceptance uses environments saved by hand. By my guess 2,000 to 3,000 lines, from merged changes of its shape.
3. **Stage 2: building one** (HS-89): `R-52`, and of `R-53` the recipe's `from`. The build from a recipe, and a recipe built on another. 700 to 1,200 lines.
4. **Stage 3: the proof** (HS-90): the held stack's settings and live steps in `scripts/kvm_proof.sh` for each acceptance above that says "from a real guest". No API. 500 to 1,000 lines.
5. **The first consumer** builds its backend against the held stack. Then the desktop, when that consumer is ready to use it; the host later, on the owner's go.
6. **Stage 4: `R-50`**, profiles compose (HS-87), with its own live steps. 600 to 1,200 lines. Until it lands, an environment's defaults and a recipe name one profile, by `profile`; `profiles` arrives with it and takes nothing back.
7. **Later, each on its own:** `R-57` (HS-91), `R-58` (HS-92).

Environments come before composition because the first consumer's first use (one harness on the base image, under one vendor's profile) needs the first and not the second (`Q-116`).

## 9. For the owner

Decided in the discussion of 2026-12-12, before the questions had ids: hostside's nouns are environment, sandbox and session; an environment is built from a recipe in a guest, with no separate "build" noun; `H-8` stays; a project writes its recipe in its own repository and the client that runs its work builds it, private to that client; an environment can be built on another; the command's verb is `build`; a published image waits (HS-83).

- **`Q-110`** *Answered 2026-12-12: a recipe directory, no Dockerfile* (§6).
- **`Q-111`** *Answered 2026-12-12: every client may combine its own profiles, with no new setting* (`K-85`).
- **`Q-112`** *Answered 2026-12-12: additive only.* A create without an environment works as today; protected sandboxes and `source.from` stay.
- **`Q-113`** *Answered 2026-12-12: the retention default lives on the environment* (`R-56`).
- **`Q-114`** *Answered 2026-12-12:* left out are `NG-40` to `NG-45`. A read-only start and declared outputs are brought in at low priority (`R-57`, `R-58`).
- **`Q-115`** *Answered 2026-12-12: "client",* in one change before Stage 1, the old config key accepted for one release. The wire follows at once: the JSON key `"agent"` becomes `"client"` in the same change, with no period in which an answer carries both (answered the same day; the list of names is HS-86's).
- **`Q-116`** *Answered 2026-12-12: the order of §8.* The owner first took composing profiles before environments, and the same day left the order to the author once the first consumer had said what its first use needs.
- **`Q-117`** *Answered 2026-12-12: the CLI drives a build,* as one interface among others that could (`R-52`). The brief the owner had read had the broker build and hold four states; the reasons for the change are in `R-52`.
- **`Q-118`** *Answered 2026-12-12: both `profile` and `profiles` are taken, and never both in one body.*
- **`Q-119`** *Answered 2026-12-12: the noun is spelled out* (`hostside environment …`, `--environment`), with no short alias. `--env` already sets a variable, and the whole word keeps the model plain.
- **`Q-120`** *Answered 2026-12-12: `environments_max` absent means none* (`P-7`), as every other capability is.
- **`Q-121`** *Left to the author by the owner, 2026-12-12: taken.* `"image"` in the runner's health, for `R-54`. It is a hash of a file the operator installed, read by the broker alone. (After the reviews, the author's: the guest object carries it too, and the runner hashes the file again when it has changed, found at a health answer or a boot; `R-54`.)
- **`Q-122`** *Answered 2026-12-12: yes.* `hostside environment save NAME BOX` makes an environment from a stopped kept sandbox: `R-51`'s `PUT` by itself, with no recipe. It is how a build is finished by hand after a failed last step, and how someone makes an environment without a recipe (`R-52`). A yes: the command, with that name. A no removes the CLI command alone. The `PUT` stays as it is, since a build ends with it, a client names only its own sandbox in it, and the broker cannot tell a recipe's build from a sandbox shaped by hand (`K-82`); `recipe` stays optional; and Stage 1's acceptance makes its environments by API calls. *Recommended: yes, with that name.*
- **`Q-123`** *Answered 2026-12-12: yes.* `hostside new --no-keep`, to say "not kept" over an environment's default (`R-56`). A yes: the flag and its acceptance. A no removes both; the API's `"persistent": false` stays. *Recommended: yes.*
- **`Q-124`** *Answered 2026-12-12: yes.* The control socket gains a delete for environments, its first delete (`R-51`). A yes: the operator deletes one as its client's `DELETE` does. A no: the operator has no delete, and only the client and the sweep (`Q-125`) remove one. That the operator sees environments (the fleet list with their client, `hostsided ps`) and names one as `<client>/<name>` is not asked: an operator must see what holds the disk. *Recommended: yes.*
- **`Q-125`** *Answered 2026-12-12: yes.* Under disk pressure, where the operator has turned reclaiming on, environments go after every unprotected kept workspace and before protected ones, least recently created-from first, and the client gets a notice of its own type that names the environment (`R-51`). An environment saved by hand (`Q-122`) cannot be built again and is reclaimed all the same; a client's `evictable = false` is the one way its environments are exempt. A yes: that order, with the sweep's second read (`R-51`). A no: environments are never reclaimed under disk pressure, and nothing else changes. *Recommended: yes, because an environment built from a recipe can be built again and a protected workspace cannot.*

## 10. Changelog

| | |
|---|---|
| 2026-12-12 | Drafted, from the discussion and the owner's answers of the same day. |
| 2026-12-12 | After the first consumer's read of the draft: an environment's defaults carry no `env` (the draft's example contradicted SPEC.md's refusal of `env` on a persistent sandbox); §3 and `R-56` leave a consumer's mapping to the consumer, and `R-56` no longer says delegated work wants a kept workspace; `K-86` names the harness layer; `K-90` (a login in a build) added; `Q-116` notes what the first use needs. No id renumbered. |
| 2026-12-12 | The owner's answers: `Q-117` the CLI drives (and is one driver among others); `Q-118` both fields, never together; `Q-119` the whole word; `Q-121` left to the author. The order of §8 changed: environments before composition (`Q-116`). `Q-120` is still open. |
| 2026-12-12 | `Q-120` answered: absent means none. `Q-115`: the rename reaches the wire's key at once. No question is open. |
| 2026-12-12 | §6 corrected: an earlier draft said no container runtime works in a guest. That was an inference, and two runs the same day showed one does: `runc`, then Docker's daemon. |
| 2026-12-12 | After two reviews by other models (21 and 30 findings, both "not ready"), each finding checked against SPEC.md and the docs, with the author's decisions on them. `R-51`: the environment keeps its sandbox's grants, scopes and taint, and a revoked sandbox is refused; the `PUT`'s lock, its check of the runner's state, its commit point and recovery, and a create's shared lock; the closed list of defaults; `broker_not_owner` for a source sandbox that is not the caller's kept one; accounting in `workspaces_max` alone, `cap: "environments"` and `/v1/status`; the sweep no longer treats an environment as a protected workspace; the answers, the list's envelope and audit rows stated. `R-55`: defaults taken by group; an unknown environment is `broker_not_found`; one source a create; the copy can grow, a second runner change. `R-54`: the image on the guest object, hashed again when the file changes; a `build` number; stale through a chain and when the parent is gone, `null` when unread; no environment built on itself. `R-52`: checks before a guest boots, a failed build's expiry, `/work/.recipe`, success defined, the digest framed, `keep`, `save`, and its acceptance. `R-53`: a build takes no network or grants from beneath. `R-50`: the smallest open limit, a bound of 128 names, a removed profile, notices keep `profile`, an acceptance with two lists that share no name. `R-56` gains an acceptance; `R-57` says what it needs. `G-43`, `A-30`, `A-31`, `H-35` to `H-38`, `K-81` and `K-90` reworded; `K-91` to `K-96` added; `Q-122` to `Q-125` added, open. §8 redrawn: the environment and a create from it first, the build second. Examples fit deploy/config.toml. No id renumbered. |
| 2026-12-12 | After a second review round (the larger reviewer read the revision: 24 new findings, "not ready", and three open questions with no stated "no"), each finding checked against SPEC.md and the docs, with the author's decisions on them. `H-35`, `R-51`: the runner seals the guest in place of the broker's `GET`; `K-96` closed by it, `K-97` added. `R-51`: the lock's order, fairness and waits, a `DELETE` that waits for creates in flight, reads with no lock; two disks a name at most; `made_from`, for a lost answer; what the `PUT` judges of the defaults, and the `default_grant_set`; the sweep reads again, `evictable` and the age rule; a lowered cap frees nothing. `R-54`: the image checked at each health answer and hashed as linked, a `null` `base`, `stale` in order. `R-55`: SPEC's widen rule, the config at the create, a removed profile as `deny-all`, the grown copy's admission. `R-52`: the removal and the stop part of success, a refused `PUT` against a lost answer, the digest over the mode, `[sandbox]` grants, `--no-grants`. `R-50`: 100 names, one rule for every record that names a profile. Growth and retention acceptances made testable. §8: `R-54` and `R-53`'s broker part move to Stage 1; three runner changes. `Q-122` to `Q-125` state a yes and a no, `Q-124` narrowed to the delete; all four still open. No id renumbered. |
| 2026-12-12 | After a third review round (the same reviewer, asked only for holes and contradictions: 4 findings, "not ready", with the four open questions found ready to ask). `R-51`: every check that needs no runner, the quota's among them, comes before the seal, so a refusal never seals a sandbox (`K-97`); a runner's `not_found` at the seal is `broker_upstream` and marks nothing `gone`, since an older runner answers so for a guest it holds; a `PUT` first deletes any of the client's disks awaiting deletion, not only that name's; a lost answer is settled by sending the `PUT` again, with `made_from` to confirm it; the acceptance for a `PUT` or a `DELETE` beside a create is stated by the runner's answer, where the lock ends. |
| 2026-12-12 | The same reviewer read the third revision: no finding, "ready for the owner" (the four open questions, and a go to build Stage 1). Nothing in the design changed. |
| 2026-12-12 | The owner answered `Q-122` to `Q-125`: yes to each, and a go to build Stage 1. No question is open. The rename (HS-86) is merged. |
| 2026-12-12 | §6: Docker in a guest needs nothing in the base image. The first consumer installed it from the distribution's packages in a guest, pulled images through the proxy and ran a Compose test; what a recipe must do for it is stated. |
| 2026-12-12 | Stage 1's contract text (SPEC.md, docs/runner.md) settled two points after its own reviews, and this proposal follows it: `R-54`'s `base` is the `image` in the runner's answer to the seal, and the broker no longer stores an image at each boot; `R-51`'s acceptance says which failures of a `PUT` leave the sandbox unsealed and which may leave it sealed (`K-97`). SPEC.md is what is built from. No id renumbered. |
| 2026-12-17 | The command gained the alias `env` (`hostside env ls`) on the owner's word; the flag stays `--environment`, and `Q-119`'s reason holds for the flag (`--env NAME=VALUE` sets a variable). `Q-119`'s answer is as it was. |

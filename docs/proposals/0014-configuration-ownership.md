# 0014: Trusted clients — what must hold against a caller, and what is the caller's own

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/cap.md](../cap.md)) say what is built.*

| | |
|---|---|
| **Status** | **Accepted by the owner**, 2026-12-16. Stage 1 (`R-75` and `R-70`) has his go and is being built. Stages 2 and 3 each still need his word. Nothing is built yet. All new keys and fields below are proposed until their stage merges. This version replaces the first draft of 2026-12-15, whose design is withdrawn (section 7). |
| **Owner** | the repository owner |
| **Author** | The first draft: Codex, at the owner's request. This version: Claude (a Claude Code session), 2026-12-15, from a discussion with the owner |
| **Baseline** | `d3088e3` on `origin/main` |
| **Builds on** | [SPEC.md](../../SPEC.md) (*Limits*, *Network*, *Capabilities*, *The audit*); [docs/cap.md](../cap.md) (*Each kind's default ceiling*); [proposal 0011](0011-environments.md) (`NG-42`); proposal 0001 (`P-3`, `P-7`, carried in [README.md](README.md)); draft 0013, A client's own menu, on branch `proposal-0013-capabilities-a-client-brings` (`P-20`); HS-124 |
| **Review** | One review of the first draft (Claude), and the experiment its review brief asked for, on foreman's case. Both are recorded on this proposal's pull request. Five narrow checks of this version by Haiku subagents, 2026-12-15, are worked in (section 11). A review of the rewrite by GLM-5.4, through foreman, 2026-12-15: "not ready", three deciding findings, all worked in (section 11). A second round by the same reviewer on the text after those fixes and the owner's answers: "not ready" again, on three findings that are worked in too. A third round on those fixes: "ready for the owner", with two small items, one worked in and one found wrong against the spec. |
| **Beside it** | [0014-scenarios.md](0014-scenarios.md): five uses walked through on paper. [0014-worked-examples.md](0014-worked-examples.md): the files, their owners and the commands in each. |

**Words.** The **operator** is whoever has root on the host. A **user** is
the account a client acts for, a person or a service. A **client** is one
configured identity with its own socket. A **caller** is the program that
makes a request on that socket. "The owner" below is the repository's
owner, as in every proposal.

## 1. Summary

1. For each client, ask one thing: **does anything need to hold against
   this caller?** A limit that a program cannot override has to be kept
   where the program cannot write, which today means root's config, a
   deploy and a restart. Every setting of every client is kept that way
   now, whoever the client is.
2. **A client may be marked trusted** (`trusted = true`, a placeholder
   name). By default the host's load limits hold against a trusted client,
   with a short list of rules that hold for every client (`R-75`). Its sizes, its counts, its network destinations and the daily
   spend on its keys are its own to choose, request by request. It stores
   no settings in the broker. A limit the operator does write still
   holds.
3. **Trust is a setting, not a kind of program.** The operator chooses it
   for each client on each host. Every client the owner runs today would be
   trusted.
4. **Three things to build**, all for trusted clients: the key itself
   (`R-75`), destinations a client names for its own sandboxes (`R-76`),
   and limits a caller sets for one sandbox, with no default ceiling on
   spend (`R-77`). A fourth makes a new client cost a few lines (`R-70`),
   and a fifth lets a project's own file say what its build fetches from
   (`R-78`).
5. **A client that is not trusted is configured as it is today.** A
   lighter way to keep its rules out of its reach is designed in section 6
   and not built, because nothing needs it yet.
6. **Withdrawn from the first draft:** the provisioning renderer, the
   client-side resolver with its bindings, presets and contexts, and the
   plan check with its digest (section 7).

## 2. The problem

One file does two jobs. It records a user's choices, which should be easy
to change. It is also tamper-proof against the client, which is what needs
root, a deploy and a restart. A trusted client needs only the first job and
pays for the second.

Foreman, a review tool, is the measured case. By its own record, its client
on the desktop needed the changes below to root's config. The list is
foreman's and was not checked against the live config.

| Change to root's config | Must it hold against foreman? | What removes it here |
|---|---|---|
| The model capability's daily call limit, written and then raised, from 300 a day to 1,000,000 | No. The key is its user's own. | `R-77`: no number need be written |
| The vCPU cap, `environments_max` and `max_persistent` | Only as far as the host's load limits | `R-75` |
| Two vendor network profiles, and one for the project's package registry | No | `R-76` for the tool's; `R-78` for the project's |
| A grant set `model`, because under `own-profiles` a sandbox made from an environment takes a configured set and refuses a list as a widen | No | `R-75`: that rule is lifted |
| An env name let past the secret-shape check, for a login | No | `R-75`: recorded, not refused |
| One capability, and its key in the gateway | The key's place is draft 0013's subject | `Q-155`, not here |

The first draft proposed a client-side resolver for this. Its review brief
asked for an experiment, and the experiment was run on foreman's case. The
resolver would have removed none of these changes, and about eleven lines
of foreman. Foreman's create bodies already state their network, grants and
persistence.

The gateway's ceiling shows the same two jobs in one table
([cap.md](../cap.md), *Each kind's default ceiling*).

| Key | What it bounds | Whose number it is |
|---|---|---|
| `per_day` | What a client spends of a key in a day, across its sandboxes | The credential holder's |
| `per_minute`, `concurrent` | What one sandbox, and so one guest, can do | The caller's to lower. The default is the host's. |
| `body_max_bytes`, `response_max_bytes`, `max_secs` | The host | The operator's |

Every capability has a strict default for all six, and cap.md calls a
default a security limit, never "unlimited". The same page says where a
spend limit belongs: "on the key, at the provider". For a trusted caller
using its own key, the first row is not the host's to choose.

## 3. Goals and non-goals

**`P-21`** *Keep out of a client's reach only what must hold against that
client.* Everything else about a client is its own to set, within the
host's load limits.

**`P-20`**, from draft 0013, is adopted here: *whoever holds the credential
writes the ceiling.*

- **`G-54`** A trusted client changes its own sizes, counts, destinations
  and spend without a change to root's config.
- **`G-55`** A new client costs a few lines of root's config.
- **`G-56`** A project's own file says what the project needs, and needs
  no entry in root's config to mean it.
- **`NG-57`** No work on a key shared among several people through the
  host's menu. The owner judged it an unlikely case (2026-12-15). The menu
  stays as built.
- **`NG-58`** No noun in hostside for a kind of job, and no client-side
  resolver, bindings, presets or contexts. A tool builds its own create
  body, as foreman does. The project's side has a file already, its
  environment recipe, and `R-78` lets that file say more.
- **`NG-59`** Not here: a project's file that defines routes for a
  client's own key. That is draft 0013's subject and is deferred with it.
  The rule that keeps both futures open: a definition takes effect only
  from the user's side, never from a checkout alone.
- **`NG-60`** Not built now: rules kept out of an untrusted client's reach
  in a place its user can edit (section 6).

## 4. The model

### 4.1 Two kinds of client

| | Trusted | Not trusted |
|---|---|---|
| What it is | A caller its user trusts with everything it holds | A caller whose user wants limits it cannot lift |
| What must hold against it | The host's load limits, the few rules `R-75` keeps for every client, and whatever else the operator chooses to write | Its scope and its spend as well |
| Who sets the rest | The caller, in each request | Its user, where the caller cannot write |
| Where that is today | Root's config, which is the problem | Root's config, which is right |

A trusted client still leaves a full record. The trust rests on someone
watching, so the audit matters more for it. Hostside records what a
trusted client does, and refuses only what the host's limits, the
operator's written ones and the kept rules of `R-75` refuse.

### 4.2 Trust is a setting

It is a key on the client, in root's config.

```toml
[clients.foreman]
listen  = { uid = "dev" }        # the path is derived (R-70)
trusted = true                   # a placeholder name (Q-156)

[clients.foreman.grants."model.messages"]   # which keys it may use stays written
```

The key has to be explicit because of what a missing value means. For a
client without it, an absent limit is a cautious default: no environment,
no kept sandbox, `deny-all` alone, 1024 MiB of memory at most, a session of
30 minutes. For a trusted client an absent limit is the host's. That change
of meaning must never happen by accident, and an empty config still grants
nothing (`P-7`). The broker refuses a key it does not know, so a config
with `trusted` does not load on today's build.

The owner's clients, as he placed them on 2026-12-15:

| Client | Trusted? | Why |
|---|---|---|
| Foreman, which carries his own work | Yes | It runs as him and can already use his logins |
| His own interactive client | Yes, until it goes | The same account as foreman's |
| Bots on the desktop, the staging machine | Yes | They are watched, and hold test keys |
| Bots on the production host | Yes | Their process is trusted. See `K-125`. |

Clients are one to a consumer. Each bot gets a client and a service account
of its own, so the audit can tell them apart. The owner's own interactive
client goes away in time, and its work moves to foreman's.

### 4.3 What is steered, and what is not

A bot is two things. Its harness is plain code, and text from a stranger
does not rewrite it. Its model is steered by that text. If the model acts
only through the tools the harness gives it, and never touches the socket,
then the limits the harness applies hold against the model. The harness is
a trusted caller. The model and the guest are what is not trusted, and the
sandbox's wall holds them whatever the client's setting.

One thing a harness must not do is run code the model wrote on the host,
under its own uid, where that code can open the client's socket. The
broker's gate is the peer's uid, and a child of the harness has the same
one. Both of the owner's bots run model-written code in a jail on the host,
and hiding the socket from that jail is then the only guard (`K-130`).

A harness that wants a key out of its own process can already put it in a
tool of its own. The gateway's `backend` kind forwards a call to a tool on
a Unix socket and stamps which client, sandbox and session is calling. The
tool runs as its own uid with its own credentials ([cap.md](../cap.md)),
and applies its own quotas. One of the owner's bots already takes its
guests' calls this way.

### 4.4 Four parties

A launch must satisfy all four, even when one account plays several.

| Party | Decides | Where it is written |
|---|---|---|
| Operator | What the machine runs: runners, images, capacity, sockets, the host's load limits, which clients exist and which are trusted | Root's config |
| Credential holder | What a key may do: its scope and its spend | For a trusted caller's own key, with the caller. Otherwise where the caller cannot write. |
| Caller | What one sandbox gets, within the two above | The request |
| Project | What it needs. It grants nothing. | The checkout |

A repository file that happens to be checked out under a user's uid is
still project input. A program in the guest cannot reach the socket.

### 4.5 Identity

The client is the only identity the broker knows (`Q-143`). A kind of job,
such as a reviewer, is the calling tool's own word. A tool that wants it on
record writes it in the create's `task`, which the audit's `create` row
already keeps. A task is a short tag, at most 32 of `a-z`, `0-9` and `-`
today; HS-148 would make it 64, so a job's id fits.

### 4.6 The test

Sam runs a review tool on Sam's own machine, as a trusted client. On Monday
the tool needs more memory and a higher call rate on Sam's model key. On
Tuesday it needs to reach a new vendor's API from its sandboxes. On
Wednesday Sam adds a bot. **Which day needs root?**

Wednesday alone, for a few lines that name the bot's client. Today all
three do. If Sam did not trust the bot's process, its scope and spend would
need root as well, and that is the right cost for that case.

## 5. Requirements

### `R-75` The key

For a client with `trusted = true`, a limit of its own that is left out is
the host's limit, where the host has one, and is no limit where it has
none.

| Left out | What holds in its place |
|---|---|
| `mem_mib_max`, `disk_mib_max` | The runner's `mem_mib_max` and `disk_mib_max` |
| The vCPUs a sandbox may have, where its budget states no `max_vcpus` or it has no budget | The runner's `vcpus_max`. Without the key it is 2. |
| `timeout_max_ms` | The runner's `max_lifetime_secs`. In the example that is eight days, where the default without the key is 30 minutes. |
| `extend_max_ms` | No limit on one extend. The session's whole length still holds. |
| `max_persistent`, `environments_max`, `protected_max`, `workspaces_max` | No count. The host's disk bounds them: the runner's `disks_max_bytes` and `state_reserve_bytes`. |
| `persistent_allowed` | Yes |
| `profiles` | Every profile the config defines, except one that allows every host. Those are still listed by name. |

- Every other key keeps its meaning and its default. `long_calls_max`
  protects the broker and stays. The sizes a create gets when it asks for
  none (`mem_mib_default`, `disk_mib_default`, `timeout_default_ms`) stay.
  So do `evictable`, `uploads_taint`, `uploads_secret_check`, the idle
  stops and `runner`.
- The rules that judge the caller under its `widen` setting are lifted
  (`Q-152`). They are: a change of a running sandbox's profiles; a change
  of its grants beyond a subset or a configured set; a resume or a grants
  change whose scope is wider than the stored one; and a copy, a create
  from an environment or an environment's defaults judged against their
  source. Taint still travels.
- What the `widen` lift does not touch, though some of it answers with the
  same refusal word today:
  - A sandbox the operator revoked stays tighten-only for good. The revoke
    is the operator's act.
  - A `narrow` stays within the scope the client's config gives a grant,
    and a stored scope is still checked against the config as it stands.
    Those are the operator's written rules.
  - A grant named in a request is one the client's config has.
  - An operator's hold, and a protected sandbox, are unchanged.
- The secret-shape check records what it finds in the audit and does not
  refuse, in all four places it looks: a command's env, a create's env, a
  command's string and its arguments (`Q-152`, `Q-161`). A client's
  uploads are already taken that way unless `uploads_secret_check` is on.
- A limit that is written still holds. Written caps are optional
  (`Q-159`): a trusted client is trusted to respect the host, and two
  things that stay as they are keep accidents small. A request that asks
  for no size or time gets a small default. A create that finds the host
  full is refused, or waits its turn with `wait_ms`. Expiry is a third
  only where it is on: a kept sandbox expires when its create asked for
  that, as the CLI does, or where the operator set an expiry, which is
  never by default. Protected sandboxes and environments do not expire.
- `GET /v1/status` says that the client is trusted, and a cap with no
  limit is left out of `caps`. A `null` keeps its meaning. That is a
  change to a contract clients pin, and the CLI is one of them: today its
  check before an environment build reads a missing `environments_max` as
  "may keep nothing" and refuses, and it judges a recipe's grants by the
  `widen` rule that status reports. Both change with this, and `hostside
  status` prints "no limit".
- A budget is otherwise unchanged, and optional as it is today. It shares
  the host among clients, which is the host's load. A `max_vcpus` it
  states still holds. For this a budget must tell a stated `max_vcpus`
  from an absent one, which it cannot today. The broker's judging of a
  create, the status answer and hostside-check's rule that holds a
  budget's number to the runner's all take the runner's `vcpus_max` for a
  trusted client, and 2 otherwise.
- The runner's limits are then a trusted client's only caps on a size:
  `vcpus_max`, `mem_mib_max`, `disk_mib_max`. They are root's, and an
  operator sizes them to the machine once. As installed they are small: 2
  vCPUs and 1536 MiB a guest.
- Which capabilities a client may use stays written, as `grants`. A menu
  entry spends someone's key, and that is the credential holder's to give.
- `hostsided --check-config` prints, for each trusted client, each limit
  in force and where it came from. `GET /v1/status` shows the numbers in
  force.

*Acceptance:* a trusted client with no sizes written asks for the runner's
largest memory and gets it, and is refused one larger, with the host's
maximum named. With no `max_vcpus` stated it asks for as many vCPUs as the
runner allows and gets them. A create that asks for no size gets the default it gets
today. It keeps a sandbox and saves an environment with neither
count written, and `hostside environment build` works for it. After an
operator's revoke of one of its sandboxes, a change of that sandbox's
profile or grants, a resume with more, and a copy with more are refused as
today. A `narrow` past the client's configured scope is refused as today. A client without the key, on the same config, is refused
all three as today, and the existing contract recordings do not change.
`--check-config` on an example with a trusted client prints its limits
and their sources.

### `R-76` A trusted client's own destinations

A trusted client may give a sandbox network destinations the operator did
not list, by name, in a create and in a change of its profile.

One rule covers the rest: **a sandbox's own names are one more list in its
union, kept by value with the sandbox.**

- They count toward the limit on names in a sandbox's list.
- They take the host's window, `[sweep] network_open_secs`, and its warning
  notice, as a profile without `open_secs` does.
- A resume keeps them, and a copy takes its source's, since nothing in the
  config can go missing under them.
- An operator's revoke and the sweep's cut clear them, as they set a
  sandbox's stored profiles to `deny-all`.
- A create's git source may be on one of them.
- A trusted client may change them on a running sandbox, as it may change
  its profiles (`R-75`). A change states the whole network, as a create
  does: a change to `deny-all` clears a sandbox's own names too.
- The field is a list of names beside `profiles` (`Q-153`). Its name is
  settled at the build.
- They cannot express "every host". `allow-all` stays a profile the
  operator defines, and uploads are still refused under it.
- The names are public ones. The proxy's address rule, which has no
  switch, refuses a name that resolves to a private address.
- The audit keeps the names, as it keeps profile names today.

This narrows `NG-42` of proposal 0011, which ruled out clients defining
profiles of their own. It stands for a client that is not trusted.

A profile limits what a guest can reach. It was never a limit on the
caller, who already has the host's whole network.

*Acceptance:* from a real guest, a trusted client's sandbox reaches a name
that no profile lists, and is refused one it did not name. A name that
resolves to a private address is refused. The same request from a client
without the key is refused before a guest boots. The audit's row carries
the names.

### `R-77` Limits for one sandbox, and no default ceiling on spend

1. A create, a grants change and a resume may carry limits for a grant,
   for that sandbox, lower than those in force. `narrow` does this for
   scope today. Any client may use it, since narrowing is free (`P-3`).
   The field is a `limits` table for each grant, beside `narrow`
   (`Q-154`). It holds `per_minute` and `concurrent`, which the gateway
   already counts for each sandbox.
2. For a trusted client, the kind's default for `per_day` does not apply.
   Where neither the capability's written ceiling nor the client's grant
   gives a daily number, there is none. Every other key keeps its default
   for everyone, `per_minute` among them: it bounds one guest, and the
   GitHub ownership rule needs it to be a number.

A ceiling the operator wrote still holds. Marking a client trusted is the
operator's own statement, so `P-20` is kept: an operator who holds a key
in the menu and wants a daily bound on a trusted client writes one. What a
runaway program in one sandbox may do in a minute is the caller's to
lower, sandbox by sandbox.
A daily count for one sandbox, or one shared by a user's sandboxes, is a
later step.

Part 2 changes two things that are settled today. It amends the decision
of 2026-12-06 that a default is never "unlimited", for a trusted client's
daily count alone. And the gateway resolves a ceiling's defaults for each
capability when it loads its config, with no notion of a client's trust.
Here the registration of a sandbox's grants says that its client is
trusted, and the gateway takes that from the runner as it takes the
client's name (`Q-154`). That is a change to their contract.

*Acceptance:* a trusted client, on a route with no ceiling written and
without the GitHub ownership rule, makes more calls in a day than the
kind's default and is not refused. A client
without the key is refused at the default. A sandbox created with a limit
of two a minute is refused its third call in a minute, while another
sandbox of the same client is not. A limit above the one in force is
refused as a grant over its ceiling is today. `GET /_grants` shows the
limits in force for that sandbox, and leaves a key out where there is no
limit.

### `R-78` A project's recipe names its own destinations

`R-75` to `R-77` move a trusted client's settings out of root's config and
into the request. In practice that is the calling tool's code, where they
are harder to see than they are today. What a project's build fetches from
is the project's knowledge, and the project's file should say it. Today a
recipe can only name a profile, and the profile's hosts are in root's
config.

A recipe may list host names, beside `profile` or in place of it: at the
top level for the build's network, and in `[sandbox]` for sandboxes made
from the environment. The key's name is settled at the build; `allow`, the
key a profile uses, is the placeholder. At the top level a recipe must
state one of the three: `profile`, `profiles` or the names.

- `hostside environment build` sends them as the names of `R-76`: in the
  build's create, and as the environment's defaults. `R-76`'s rules hold,
  so only a trusted client's are taken.
- **The names are part of the network group of an environment's
  defaults**, with `profile` and `profiles`. That group is taken whole or
  not at all. A create that states any of the three states its whole
  network, and takes none of the environment's. So a caller that sends
  `"profile": "deny-all"` gets no network, whatever the recipe lists. The
  same holds for a build `from` another environment.
- What changes with it, beyond the recipe's parser:
  - `PUT /v1/environments/{name}` takes the names in its `sandbox`, and
    refuses them for a client that is not trusted. That call is also
    `hostside environment save` by hand, which no check of the CLI's
    guards.
  - The environment's record keeps the names, and its `GET` shows them.
  - `hostside environment show` prints them, `environment save` has an
    option for them, and the line the build prints for finishing by hand
    carries them.
  - The build's `--json` answer carries the hosts the recipe states, for
    the build and for its sandboxes. They are the recipe's own, read
    before anything is created, and not the build sandbox's last network.
- A recipe may still name a profile the operator defined. The two are two
  ways to state a destination. Neither overrides the other, and a sandbox
  reaches what both allow together.
- Before it creates anything, the build says on stderr which hosts it will
  open for the build, and which for sandboxes made from it. A recipe is the
  project's text, and it takes effect because the caller chose to build it
  (section 4.4). That line is where a person sees what they are adopting.
  A tool that builds as a routine step reads the `--json` answer
  (`K-133`).
- For a client that is not trusted, the CLI's check before the build
  refuses, names the hosts, and says a profile from the operator would do.
- A changed list is a changed recipe, as any edit to it is.
- A recipe still defines no capability and names no key (`NG-59`).

The hosts a tool itself needs, such as a model CLI's API, are the tool's
knowledge. They go in the tool's own config and its requests, under
`R-76`, and need nothing more from hostside.

*Acceptance:* on a host whose config defines no profile, a trusted client
builds an environment from a recipe that lists a package registry's hosts.
From a real guest, the build reaches a listed host and is refused another.
A sandbox made from the environment by a create that states no network
reaches the `[sandbox]` names and no others. One whose create states
`"profile": "deny-all"` reaches nothing. The build's stderr lists the
hosts before any create, and its `--json` answer carries them. An
`environment save` by hand with names, from a client without the key, is
refused. The same
recipe built by a client without the key is refused before a guest boots,
with the hosts named. After an edit to the list, a build with
`--if-changed` builds again.

### `R-70` A new client is a few lines

Kept from the first draft, and narrowed. A client's socket path is derived
from its name when `listen.path` is left out, and a mode of
`hostside-check` prints the tmpfiles lines the config needs (`Q-157`). An
exceptional path can still be written. The control listener is unchanged.

*Acceptance:* a client whose entry is a uid and `trusted = true` loads, and
listens on the derived path. The printed lines, installed, give each
client its directory. Two clients that would share a path are refused at
load, as they are today.

### `R-72` The disk matters

Kept from the first draft. A build that was online can leave code on a
disk that runs later with a grant. Separating the build's request from the
run's does not make that code trustworthy.

- Taint travels with every copy, for every client, as today.
- The sandbox's object and the audit name the environment and the build it
  copied, as today.
- The rules that judge a copy against its source stand as they are for a
  client that is not trusted. A trusted client's copies are not judged
  (`R-75`), except a copy of a sandbox the operator revoked. What a disk
  may be trusted with is otherwise that client's own call.
- A reviewer that needs independent evidence starts from a known build and
  the revision under review, never from the implementer's disk.

## 6. Out of a client's reach: designed, not built

One case is left where something must hold against a client: its harness is
taken over (`K-123`). Then nothing the harness applies to itself holds, and
only rules outside its uid survive. Today those are root's config, and that
still works.

A lighter form, which the owner found workable on 2026-12-15, is a small
directory for the client that the client cannot write.

| In it | Read by |
|---|---|
| Rules: grants, scopes, limits, network names | The broker, when it judges a create or a grants change |
| Capability definitions | The gateway |
| Key files | The gateway, as it reads the menu's key files today |

- Its owner is root, or an account other than the one the client's socket
  admits. The broker refuses a directory that the socket's uid could
  write, as sshd refuses an `authorized_keys` with loose permissions. That
  check is not optional, because a rule the client can edit enforces
  nothing.
- The gateway already reads fragments of its menu from a directory, and
  refuses one that is not root's or its own user's (cap.md, *The files'
  owner*). The change there would be to admit a fragment owned by the
  account this client's entry names.
- It is optional for each client: root's config names the directory, or
  does not.
- An edit takes effect at the next request, with no restart.
- The broker still holds no key. Keys sit beside the rules, not in them.

No client needs this today, so it is not built. Not checked: how the
gateway would read a changed definition without a restart.

## 7. Considered and not taken

**From the first draft.** Its full text is in this branch's history (commit
`9a0f561`). [0014-walkthrough.html](0014-walkthrough.html) and
[0014-review.md](0014-review.md) describe that draft and are kept as its
record.

| Item | What it was | Why it is withdrawn |
|---|---|---|
| ~~`G-53`~~ | The unit of administration is a client and its allocation | It assumed an administrator who is a different person from the client's user. `G-54` replaces it. |
| ~~`R-69`~~ | Named policies, one per client, as allocation templates | A trusted client's entry has almost nothing left to repeat |
| ~~`R-71`~~ | The order in which a resolver takes sizes from six sources | Withdrawn with the resolver (`NG-58`) |
| ~~`H-53`~~ | A resolver gives a project only what the caller approved | The rule stands in section 4.4: a project grants nothing. As a wall it was enforced by a local tool that any holder of the socket can skip. |
| ~~`R-73`~~ | A read-only plan call, and a digest a create must match | No consumer has met the race it closes. `GET /v1/status` and a create's answer already carry what a caller checks. |
| ~~`H-54`~~, ~~`R-74`~~ | How a project names an operation on a client's own key | Deferred with draft 0013 (`NG-59`) |
| ~~`Q-145`~~, ~~`Q-146`~~ | Whether a tool's request is portable, and whether provisioning writes all three configs | Withdrawn with the resolver and the renderer |
| The renderer, `host.toml`, `policies.d`, `clients.d` | One source that writes the broker's config and the client directories | Only its derived socket path is kept (`R-70`) |

**A role the broker knows.** A named ceiling on a sandbox, such as
"reviewer", recorded and enforced by the broker. It would stop an existing
sandbox being widened. It would not stop the same caller creating a new one
with everything the client has. Against a caller that is not trusted, the
answer is a client of its own either way (`Q-143`).

**A file in the user's home that the CLI reads.** The first draft's
contexts. Hostside would not enforce it, and a caller that is taken over
skips it.

**What the withdrawal above took too far.** Both reasons given for
dropping the first draft's client-side files were about a client that is
not trusted: nothing enforced them, and they removed no change to root's
config. For a trusted client the request is what counts, so a file the CLI
reads is a readable way to write the request and needs no enforcing. The
resolver, with its bindings, presets and precedence order, stays
withdrawn. The idea that a project's needs belong in the project's file
comes back as `R-78`, on the file that already exists.

## 8. Known weaknesses

- **`K-123`** A trusted client that is taken over can do everything the
  client may do. For a limit set on that process from outside, hostside is
  then a way out. Section 6 is the remedy when a consumer needs one.
- **`K-124`** Trust rests on watching. A trusted client on a host where
  nobody reads the audit is simply unlimited. HS-111, one audit row for
  each connection out of a guest, makes the watching better and is not
  built.
- **`K-125`** The risk is whatever a client's keys can do. A trusted bot on
  the production host holds real keys and reads text from strangers. That
  holds only while its model acts through the harness's tools alone
  (section 4.3). A staging host should hold test keys.
- **`K-130`** Hostside cannot tell a harness from a child it runs under
  the same uid. Both of the owner's bots run code their model wrote in a
  jail on the host, as the bot's uid. One hides all of `/run` from that
  jail, and its own code calls that the only guard against a jailed command
  opening a sandbox with a network. The other's jail mounts no `/run` at
  all. Both are their sessions' readings of the code; neither was measured
  on a live host. Trust in a client reaches every process of its uid that
  can see its socket, and hostside cannot check that a harness hides it.
- **`K-126`** Two clients whose sockets admit one account can be used by
  any session running as that account. On the desktop that is foreman's
  and the owner's own. The audit then names the client and not the session.
- **`K-127`** A destination a trusted caller opens for a sandbox is open to
  everything in that sandbox, and to any credential the caller let into a
  command's env. Proposal 0001's `K-1` says of any open list that it is an
  exfiltration window which a time limit shrinks and does not close.
- **`K-133`** With `R-78`, a destination can be the checkout's word. A
  recipe already chooses among the operator's profiles for its build; now
  it may name any public host. The build's guest holds more than the
  checkout's files: the disk of the environment it builds `from`, with
  every earlier build's log. A tool that builds with `--if-changed` as a
  routine step sees no stderr line, so a changed recipe in a repository it
  did not write opens what that recipe says. The `--json` answer carries
  the hosts for a tool that wants to check them.
- **`K-134`** A recipe's names get the host's window for an open network,
  15 minutes in the example, as any names of `R-76` do. A build that needs
  its registry for longer loses it part-way. A profile from the operator
  with its own `open_secs`, named alone, remains the way to a longer one;
  beside names, the shorter window holds.
- **`K-128`** The audit cannot say which kind of job a sandbox ran as,
  beyond the caller's own word in `task` (`Q-143`).
- **`K-131`** A trusted client can take a shared host from its other
  clients. The limits left out in `R-75` were also how clients shared the
  host, and the runner's limits are for the whole host.
  - *A session's length.* The spec has no quota stop in mid-run; a
    session's overrun of its budget's CPU time is bounded by
    `timeout_max_ms`. With the runner's backstop in its place, one session
    can run for days against a monthly budget, and a guest that keeps
    polling a closed network is never idle.
  - *Disk.* Disks are admitted by size. A kept sandbox expires only where
    the operator turned expiry on, which is seven days in the example and
    never by default. Protected sandboxes and environments never expire.
    Reclaiming under disk pressure is off until the operator configures
    it, and takes protected sandboxes last. A trusted client can fill the
    runner's reservation, and every other client's create is then
    refused.
  - *Slots.* A trusted client whose budget sets no running cap can hold
    every slot.
  - *Held uploads.* `workspaces_max` also bounds what the broker holds in
    memory for a client's uploads.

  On a host whose clients are all one user's, that user is watching, and
  the owner takes written caps as optional (`Q-159`). A host that several
  users share is where they would matter. A full disk answers `capacity`
  as full memory does, by the spec's wording, so a create can wait for it;
  that was read and not run.
- **`K-132`** With the `widen` rule lifted, the broker no longer promises
  that a sandbox born narrow stays narrow. A harness that closes a
  sandbox's network before it puts private files in still can; the broker
  will not stop the same client opening it again. The same goes for a
  network the sweep cut at the end of its window: the caller may open it
  again, and the window starts anew.
- **`K-129`** With no daily count, nothing in hostside bounds what a
  trusted client's sandboxes together spend of a key. cap.md already says
  the per-minute limit does not bound a client, and to size the daily one
  as the burst. For a trusted client the bound is the key's own cap at its
  provider, or a daily limit the operator writes on the client's grant
  for a key the host holds.

## 9. Stages

Stage 1 has the owner's go (2026-12-16). Each later stage needs his word. Each changes a config
key or an API field, so each carries a changelog row and its part of
SPEC.md.

0. **The owner's answers** to section 10.
1. **The key** (`R-75`) and the derived listener (`R-70`). This removes
   foreman's cap edits, its grant set and its env name.
2. **A client's own destinations** (`R-76`), and a recipe's (`R-78`).
   This removes its profile edits.
3. **Limits for one sandbox** (`R-77`). This removes its limit rounds.

A new capability for a trusted client is still a change to the gateway's
menu after all three (`Q-155`).

## 10. For the owner

**Answered, 2026-12-15.**

- **`Q-143`** — answered: yes. The client is the only identity the broker
  knows. A kind of job is the calling tool's own word, and a tool that
  wants it on record writes it in `task`. The cost is a weaker audit
  (`K-128`).
- **`Q-144`**, **`Q-149`** — answered: a trusted client may name its own
  public destinations. The host keeps its address rules. `NG-42` stands for
  the rest (`R-76`).
- **`Q-147`** — answered: the setting is a literal key on the client, a
  client without it is not trusted, and `trusted` is its name for now
  (`Q-156`).
- **`Q-148`**, **`Q-150`** — answered: by default the host's load limits
  hold against a trusted client, and it stores no settings in the broker
  (`R-75`).
  For a client that is not trusted, section 6's directory is workable and
  is not built.
- **`Q-151`** — answered: an interactive coding session that runs as its
  user reaches that user's clients, which are trusted. Nothing in hostside
  holds against it. The agents a tool starts run in sandboxes, and the
  guest's wall holds them.
- No strict default ceiling for a trusted caller. A caller sets ceilings
  for a sandbox, and a shared count may come later (`R-77`, which lifts the
  daily default alone, for the reasons it gives).
- The host's menu gets no further work (`NG-57`).
- "User" is the word for the account a client acts for, and a bot can be
  one.
- **`Q-152`** — answered: `trusted` lifts the `widen` rule and the
  secret-shape check on a command's env, each recorded in the audit
  (`R-75`, `K-132`). The owner's view: the rules that judge a caller were a
  permission system nobody asked for. Choosing grants for a sandbox, and
  the gateway that keeps keys out of a guest, are not that and stay.
- **`Q-153`** — answered: a list of names beside `profiles` (`R-76`).
- **`Q-154`** — answered: a `limits` table for each grant beside `narrow`,
  holding `per_minute` and `concurrent`; the client's trust is carried in
  the registration the runner already sends (`R-77`).
- **`Q-156`** — answered: `trusted` stays as the name until a better word
  sticks.
- **`Q-157`** — answered: a mode of `hostside-check` (`R-70`).
- **`Q-158`** — answered: no. The operator gets no way into a client's
  sandbox. A sandbox is reached as its client's user
  ([scenario 2](0014-scenarios.md)).
- **`Q-159`** — answered: a trusted client is trusted to respect the
  host's capacity and to handle a full host gracefully. Caps the operator
  writes are an optional extra (`R-75`, `K-131`). In `/v1/status` a cap
  with no limit is left out, and `null` keeps its meaning.

- **`Q-161`** — answered: yes. A trusted client's other three secret-shape
  checks record and do not refuse, as its command env does (`R-75`).

**Put off by the owner, 2026-12-15.** No question is open.

- **`Q-155`** A trusted client's own capabilities. Section 6's directory
  could serve a trusted client too, as definitions and keys the host's
  gateway reads and the client itself may write. On one host that needs no
  key sent through the broker, which is draft 0013's main cost. To be
  taken up with 0013.
- **`Q-160`** Does the path for a client that is not trusted earn its
  keep? Every client the owner runs would be trusted, so the rules that
  hold a caller would have no user, and the cleaner shape would be to
  remove them instead of adding a key that steps round them. The owner
  agreed with the recommendation: build the key first, live with it on
  foreman, and decide after. The key is cheap and can be undone; removing
  the rules for everyone cannot.

## 11. Changelog

| Date | Change | Reason |
|---|---|---|
| 2026-12-16 | A third review round, on the vCPU change: `R-75` names what changes with it (a budget must tell stated from absent; the judge, status and hostside-check's rule) and says the runner's limits are then a trusted client's only caps on a size, 2 vCPUs and 1536 MiB as installed. The worked examples' table of everyday changes said a trusted client needs nothing else for more vCPUs or memory; it now says within the runner's limits. | The review's verdict was "not ready" on that table's vCPU row: on the installed config a third vCPU still needs root, in the runner's config. |
| 2026-12-16 | Accepted by the owner. Stage 1 has his go, with `trusted` as the key's name and `"trusted": true` in the status answer. Its done condition: foreman's client entry on the desktop is four lines; a job runs with 4 vCPUs and 4 GB, keeps a sandbox and builds an environment with no cap written; a client without the key behaves as before; the KVM proof passes. | The owner's words, 2026-12-16: "1 - yes", "2 - yes, go", "3 - yes". |
| 2026-12-16 | A second review round on `R-78`: "ready for the owner". Three small items worked in: the `--json` answer carries the recipe's own hosts; a change of a running sandbox's network states the whole network, so a change to `deny-all` clears its own names (`R-76`); `K-134` says a longer window needs the profile named alone. | The reviewer's remaining items. A fourth, a way for a tool to pin a recipe's hosts before the build's guest starts, is left as `K-133` says. |
| 2026-12-16 | `R-75`: a trusted client whose budget states no `max_vcpus`, or that has no budget, may ask for as many vCPUs as the runner allows. The example in section 4.2 has no budget. | The owner asked why changing what a build needs should mean editing root's config. Checking that for each size found one left: a budget's `max_vcpus` is 2 when absent, so a third vCPU still needed root. |
| 2026-12-16 | A review of `R-78` by GLM-5.4 worked in. The names join the network group of an environment's defaults, taken whole or not at all, so a create that states `deny-all` gets no network. `R-78` lists what changes beyond the parser: the environment `PUT` and its refusal for a client that is not trusted, the record, `show`, `save`, the by-hand line and the `--json` answer. `K-133` and `K-134` added. | The review's verdict was "not ready": the text did not say whether a caller's stated profile or the recipe's names wins, and `environment save` by hand was a way round the refusal. |
| 2026-12-16 | `R-78` and `G-56` added: a project's recipe may name its destinations by host. Section 7 says what the withdrawal of the first draft's client-side files took too far. | The owner, reading the worked examples: the project's file is thin because everything is defined in the system's config, and a project's needs should be able to live in the project's file. His word to add it, 2026-12-16. |
| 2026-12-15 | `Q-161` answered by the owner: the secret-shape check records and does not refuse for a trusted client, in all four places. No question is open. | The owner's answer of 2026-12-15. |
| 2026-12-15 | A third review round: "ready for the owner". `R-72` says a copy of a revoked sandbox is still judged. The round's other item, that a create's own expiry does nothing on a default config, was not taken: the spec and the example config say a kept workspace is deleted at the expiry its create asked for. | The reviewer's two remaining items. |
| 2026-12-15 | A second review round worked in. `R-75` now lists what the `widen` lift covers and what it does not: a revoked sandbox, a `narrow` within the configured scope and a stored scope against the config all stay. `R-76`'s names are cleared by a revoke and by the sweep's cut. `/v1/status` says a client is trusted, and the CLI's check before an environment build changes with it. Expiry is stated as it is: off by default, and never for protected sandboxes or environments. `Q-161` opened on the secret-shape checks `Q-152` did not cover. | The review found that "the `widen` rule does not apply" also switched off the operator's revoke and the configured scope, that leaving a cap out of status made the CLI refuse every environment build for a trusted client, and that `R-75` and `K-131` said opposite things about expiry. |
| 2026-12-15 | `Q-155` and `Q-160` put off by the owner: the first to draft 0013, the second until the key has been lived with. | The owner's answers of 2026-12-15. |
| 2026-12-15 | `Q-152` to `Q-154` and `Q-156` to `Q-159` answered by the owner, and worked into `R-75`, `R-76`, `R-77`, `R-70` and `R-72`. `K-132` added: with the `widen` rule lifted, the broker no longer promises that a sandbox born narrow stays narrow. `Q-160` opened: whether the not-trusted path earns its keep. | The owner's answers of 2026-12-15. |
| 2026-12-15 | A review by GLM-5.4 worked in. `K-131` and `Q-159` added: a trusted client can take a shared host's session time, disk and slots from other clients, since the limits `R-75` leaves out were also how clients shared it. `R-75` says `widen` stays unless `Q-152` lifts it, and that `/v1/status` needs a way to say "no limit". `R-77` squares its daily lift with `P-20`. `R-76` names the requests that carry names. Smaller corrections to three acceptance tests and the example. | The review's verdict was "not ready" on three findings: the runner's backstop standing in for a session cap, the counts mapped to a reservation every client shares, and the per-minute default (already corrected by the checks below). |
| 2026-12-15 | Five narrow checks by Haiku subagents worked in. `R-75`'s table corrected (counts have no host count; one extend has no limit; a session may be eight days; keys that stay). `R-76` given one rule for its names under the existing network rules. `R-77` lifts the daily default alone, and names the decision and the contract it changes. Section 2's table of ceiling keys corrected. Section 6's owner stated by the socket's uid. `K-129`, `K-130` and `Q-158` added. Three citations tightened. [0014-scenarios.md](0014-scenarios.md) added. | The checks found `per_minute` wrongly called a spend limit, a mapping of counts to byte limits, twelve network rules `R-76` did not address, and three loose citations. The scenarios and the two bot sessions' answers gave `K-130` and `Q-158`. |
| 2026-12-15 | Rewritten around trusted clients. New: `G-55`, `NG-57` to `NG-60`, `R-75` to `R-77`, `K-123` to `K-128`, `Q-152` to `Q-157`. Answered: `Q-144`, `Q-147` to `Q-151`. Withdrawn: `R-69`, `R-71`, `R-73`, `R-74`, `H-53`, `H-54`, `Q-145`, `Q-146`. Kept and narrowed: `R-70`, `R-72`. The title changed. | The owner's decisions of 2026-12-15, and his word to rewrite the draft to match them. |
| 2026-12-15 | Sections 1 to 3 rewritten around one question: does anything need to hold against this caller? `P-21` and `G-54` added, `G-53` withdrawn, `Q-147` to `Q-151` opened. | The owner's decisions of that day, and the review brief's experiment on foreman's case: the resolver removed no operator edit. |
| 2026-12-15 | The goal's id was set to `G-53`. The first draft, which was never committed, had it as `G-57`. | `G-53` was the next free number after draft 0013's `G-52`. |
| 2026-12-15 | `Q-143` answered: the client is the only identity. "Worker" removed as a hostside word; a kind of job is the calling tool's own. | The owner's decision. The broker never saw a worker, so the word named nothing hostside enforces. |

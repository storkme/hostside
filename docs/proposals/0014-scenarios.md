# 0014, scenarios: five uses walked through on paper

A working paper beside [proposal 0014](0014-configuration-ownership.md),
2026-12-15. For each use it lists who calls what, and whether each step
works on the build at `d3088e3` or needs something the proposal adds.
Nothing here was run. The demos at the end are suggestions. The files and
commands of each scenario are written out in
[0014-worked-examples.md](0014-worked-examples.md).

"Today" means the step works on that build. An `R-` or `Q-` id means the
step needs that item of the proposal. "The consumer's" means the step is
the calling tool's own work and hostside has no part in it.

## At a glance

| Scenario | Where the model runs | Works today? | What 0014 adds |
|---|---|---|---|
| 1. A foreman job | In the guest | Yes, after a run of edits to root's config | Removes those edits (`R-75`, `R-76`, `R-77`) |
| 2. Looking inside that job's sandbox | No model | Yes, as yourself on foreman's socket, while the sandbox exists | Nothing. It raised `Q-158`, answered no. |
| 3. A channel bot | On the host, in the harness's process | Yes | Little. It shows `K-130`. |
| 4. A CI runner | No model | Yes | A client in a few lines (`R-70`, `R-75`) |
| 5. An agent started by a webhook | In the guest | Yes, recorded on 2026-12-14 | A spend limit for one sandbox (`R-77`) |

## 1. A foreman job

Foreman reviews a commit with a model's CLI in a sandbox. The facts are
foreman's own report of its main at `e7d2e5e`; its create body was checked
against its code.

| Step | Who | Interface | Status |
|---|---|---|---|
| The client's entry: socket, budget, sizes, counts, profiles, grants, a grant set, an env name | Operator | Root's broker config | Today, by a run of edits over two days. With 0014: a uid, a budget, `trusted` and the grants (`R-70`, `R-75`). |
| Build the project's environment | Foreman | `hostside environment build --if-changed --json` | Today |
| Create the sandbox from it | Foreman | `POST /v1/sandboxes`: `source.environment`, `profile`, `vcpus`, `mem_mib`, `persistent: false`, `timeout_ms`, `grant_set` or `grants: []`, `wait_ms` | Today |
| Reach a vendor's API from the guest | Foreman | `profile: "vendor-…"`, a profile root defined | Today. With `R-76` foreman names the hosts itself. |
| Give the model grant on a copy | Foreman | `grant_set: "model"`, a set root defined because a list is refused as a widen | Today, under `own-profiles`. With `R-75` a list would do. |
| Put the code and a login file in | Foreman | `PUT …/files`; an env value past the secret-shape check | Today. The file is taken as sent; the env name is listed by root. With `R-75` the env value is recorded and not refused. |
| Run the worker | Foreman | `POST …/commands` | Today |
| The worker calls its model | Guest | The gateway, or the vendor's host through the proxy | Today |
| Hold what one job may spend | Foreman | Limits for this sandbox | `R-77`. Today only the client's daily count, which root raised four times. |
| Mark the sandbox with the job's id | Foreman | `task` on the create | Today, and foreman does not set it |
| Fetch the result and delete | Foreman | `GET …/files` or `hostside git fetch`; `DELETE` | Today |

**What it shows.** Every step works today. The proposal removes root's
edits and adds one thing foreman has asked for, a limit for one job. Two of
foreman's three workers put a login file inside the guest. No key path in
0013 or 0014 covers that.

## 2. Looking inside a foreman job's sandbox

The owner wants to open a shell in a sandbox foreman made, to see it for
himself.

| Step | Who | Interface | Status |
|---|---|---|---|
| Find the sandbox | The owner | `hostside ls --sock /run/hostside/foreman/api.sock` | Today. Which sandbox belongs to which job is in foreman's ledger alone, since no `task` is set. |
| Open a shell in it | The owner | `hostside shell --sock … BOX` | Today, because foreman's socket admits his account |
| Read its console after it ends | The owner | `hostside console` | Today, for as long as `[logs] retention_secs` keeps it |
| Do the same as root, through the operator's socket | Operator | `hostsided control …` | Not possible. The control socket lists, stops, revokes, releases and unprotects. It runs nothing in a sandbox and reads nothing from one. |

**What it shows.**

- It works as himself, not as root, and that is the right way in: he is
  the client's user.
- The sandbox has to exist. Foreman creates every sandbox with
  `persistent: false` and deletes it when the job ends, so there is nothing
  to open afterwards. Foreman's own decision of 2026-12-13 to keep a
  build's sandbox for about an hour is not built.
- The audit records his commands as foreman's. It cannot say a person
  typed them (`K-126`).
- `Q-158` asked whether the operator should have a way into any client's
  sandbox. The owner's answer is no: it would be a new power over every
  client.

## 3. A channel bot

A bot reads messages from people and does work in sandboxes. The owner
has two. Each one's session reported how it works on 2026-12-15, from its
own code (the assistant at `478b7af`, the channel bot at `dd62d43`). Those
reports were not checked here.

| Step | Who | Interface | Status |
|---|---|---|---|
| The client's entry, one for each bot, with its own service account | Operator | Root's broker config | Today |
| Read a message and decide what to do | The model, in the harness's process on the host | The consumer's: the model picks among tools the harness defines | Both bots |
| Run code the model wrote, on the host | A jail the harness starts, as the bot's uid | The consumer's: no network in the jail. The assistant's hides all of `/run`, the socket with it. The channel bot's mounts no `/run` at all. | Both by their sessions' reading of the code. Neither was measured on a live host. |
| Create or resume a workspace | Harness code alone | `POST /v1/sandboxes` with `task`, `profile`, `persistent`, `vcpus`, `timeout_ms`; the channel bot adds sizes and `grants` or `grant_set`; `…/resume`, `PUT …/grants`, `PUT …/profile` | Today |
| Run the model's commands | Harness | `POST …/commands`, in the guest. The assistant's come from a fixed table. | Today |
| Push work out with a key the guest never holds | Guest | The gateway's git and pull-request capabilities | Today, the channel bot |
| Take a guest's calls back into the bot | Guest, then the bot | A `backend` capability to the bot's own listener, the caller stamped | Today, the channel bot |

**What it shows.**

- Both models act only through their harness's tools, and only harness
  code calls the socket. Every credential stays in the harness or behind
  the gateway, and none goes into a guest.
- Each harness also runs code its model wrote on the host, in a jail, under
  the bot's own uid. The broker's gate is that uid. So the jail hiding the
  socket is the only thing between a steered model and every request the
  client may make (`K-130`). Hostside cannot check that it does.
- The proposal changes little for a bot. Neither one's limits were the
  cost; the assistant uses no grants at all.
- Both already set `task`.

## 4. A CI runner

A driver on the host runs a repository's tests for each push. It is a
hostside client like any other. No model is involved.

| Step | Who | Interface | Status |
|---|---|---|---|
| The client's entry | Operator | Root's broker config | Today. With 0014, a few lines (`R-70`, `R-75`). |
| Learn of a push | Driver | The consumer's: a webhook or a poll | The consumer's |
| Build the environment when the dependencies change | Driver | `hostside environment build --if-changed` | Today |
| Create a sandbox from it, with no network and no grants | Driver | `source.environment`, `profile: "deny-all"`, `grants: []`, `persistent: false` | Today |
| Put the commit in | Driver | `hostside git push`, or `PUT …/files` | Today |
| Run the tests and read the exit status | Driver | `POST …/commands` | Today |
| Report the result | Driver | The consumer's, with its own token, on the host | The consumer's |
| Wait when the host is full | Driver | `wait_ms` | Today |

**What it shows.** It needs nothing new but a cheap client. A pull request's
code runs only in the guest, and the token that reports the result never
enters it. A trusted client's session may last as long as the runner
allows, so the driver sets `timeout_ms` itself.

## 5. An agent started by a webhook

A pull request is opened, and a script starts a review agent in a sandbox.
This was recorded as a demo on 2026-12-14.

| Step | Who | Interface | Status |
|---|---|---|---|
| Receive the event | A script on the host | The consumer's | The consumer's |
| Create a sandbox for this pull request | Script | `POST /v1/sandboxes` with a grant set for the model and the git operations | Today |
| Hold it to this repository and branch | Script | `narrow` on the create | Today |
| Hold what it may spend | Script | Limits for this sandbox | `R-77` |
| Run the agent, which reads the pull request | Guest | `POST …/commands`; the model and git through the gateway | Today |
| Publish the review | Guest | `github.pr`, narrowed | Today |
| Delete the sandbox | Script | `DELETE` | Today |

**What it shows.**

- The text from a stranger is read inside the guest, and the script on the
  host never reads it. Nothing that can be steered is outside the wall.
  This is the strongest arrangement of the five.
- The one missing interface is a spend limit for the sandbox. With the
  daily default lifted for a trusted client, a flood of events could spend
  a key (`K-129`); the script should set a limit on each sandbox, and the
  key should carry its own cap at the provider.

## What the five say about the proposal

1. **Nothing is blocked today.** In all five, what the proposal adds
   removes edits to root's config or closes one gap. It unlocks no use that
   is impossible now.
2. **The order of need** is `R-77`'s limits for one sandbox (scenarios 1
   and 5), then `R-75` and `R-70` (1 and 4), then `R-76` (1).
3. **Where the model runs decides how much trust costs.** In 1 and 5 it
   runs in the guest and the caller is a short script. In 3 it runs on the
   host beside the socket, and so does code it wrote.
4. **`task` is worth setting.** Scenarios 1 and 2 both want to tie a
   sandbox to a job.
5. **Three things the proposal did not have:** `Q-158`, a trusted
   session's length (scenario 4), and `K-130` (scenario 3).

## Demos worth making

- **Scenario 4 on the dev stack.** It needs no key and no model, and a
  generous hand-written client stands in for a trusted one.
- **Scenario 2 on the dev stack.** A job that keeps its sandbox, then a
  shell into it as the client's user.

Scenario 5 is already recorded. Scenarios 1 and 3 need real keys.

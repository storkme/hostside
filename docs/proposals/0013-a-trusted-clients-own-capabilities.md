# 0013: A trusted client's own capabilities — defined in the project, sent with the sandbox

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/cap.md](../cap.md)) say what is built.*

| | |
|---|---|
| **Status** | **Accepted** (2026-12-17, the owner: "go on 0013"), **and built in three stages.** Stage 0, the spike, was done and thrown away (2026-12-17, section 8). Stage 1 (own `http_route`) merged on 2026-12-18. Stages 2 (own `http_api`, MCP over own routes, git over a project's own GitHub App key) and 3 (a tool of one's own on a socket) were built the same day at the owner's word ("1-3 yes"; section 10 has each decision). What the stages built differs from this text in places: this is a design record, and the specifications say what is built. |
| **Owner** | the repository owner |
| **Author** | Claude (a Claude Code session), 2026-12-17, at the owner's ask |
| **Baseline** | `a7e46ad8` on `origin/main` |
| **Builds on** | [proposal 0014](0014-configuration-ownership.md) (trusted clients; `P-20`; `Q-155`, which this takes up); [proposal 0011](0011-environments.md) (a recipe travels from the client); [docs/cap.md](../cap.md) (*Upstreams*; *The address rule*; the registration between the runner and the gateway); [SPEC.md](../../SPEC.md) (*Create*; *A client's own hosts*) |
| **Replaces** | The drafts of 2026-12-14 under this number, the last of which is kept on pull request 190 (`70e6d43`). That one is the same model with more machinery: section 7 says what is cut and why it can be. A draft of earlier today, a directory on the host that the client writes, is also in section 7. |
| **Review** | Six reads by another model (Codex, 2026-12-17, foreman job `20261217-204914-p0013-docker-1d3065` and five follow-ups, the last `20261217-205822-review-a0354e`). Not ready five times: nine findings, eight, four, one, one. None was against the model. Most were places where an own capability met the rules for grants, and the second round was answered by cutting, not by adding rules. The fourth read found the case that matters most to a person: a project's file can name any of their keys (`K-152`). The last read: ready to put to the owner. Facts about today's code in section 2 were read at the baseline, and the reviews read them too. |

## 1. Summary

This follows Docker's model. A project's files say what its sandboxes need, the client reads them and sends them with the request, and the host keeps nothing it was not sent.

A recipe already travels this way, and so do a trusted client's own host names. This proposal adds the last piece: **capabilities over the project's own keys**.

1. **A file in the project defines them**, in the form the host's menu has. It names where each key comes from on the client's side: a file, or an environment variable. It holds no key, so it can be committed.
2. **The client reads the file and the keys and sends both with the create.** `hostside up` does this (ticket HS-190).
3. **The host's gateway holds them in memory for that one sandbox**, and forgets them when it stops. No definition and no key is written to a disk of the host's; a capability's name is, as a grant's is today.
4. **The sandbox gets the narrow route, and the gateway gives it no key**, as with every capability.
5. **It is for a trusted client that the operator has put no hold on**: no list of profiles and no rule about widening. There is no new key in the operator's config.

Its main cost, said first: **the key travels.** It passes through the broker and the runner on its way to the gateway. Today neither holds a credential of any capability (`K-142`).

## 2. The problem

The owner, 2026-12-13: "sigh, a box change. sigh. to add a new capability for us." On 2026-12-14: "maybe 'docker' is the model to use here." On 2026-12-17: "we should bring back proposal 0013 before we launch", and of a directory on the host that the client writes: "i'm not sure i know this pattern … i'm definitely more interested in the docker model."

**What a new capability costs today** (read in the code at the baseline):

1. The key goes in a file that is root's or the gateway's user's (`crates/cap-gateway/src/secret.rs:36-52`).
2. The definition goes in the gateway's menu, a file of root's or the gateway's user's (`crates/cap-gateway/src/config.rs:1780`).
3. The gateway restarts: it reads its menu once, at start (`main.rs:123-141`).
4. The client's grant goes in the broker's config, which is root's. Being trusted does not change this: a name not under `[clients.NAME.grants]` is refused at the create (`crates/broker/src/rules.rs:976`).
5. The broker restarts. It has no reload.

**What already travels with a request.** A recipe directory, since proposal 0011. A trusted client's own host names, in a create and in a recipe (`allow`), unless the operator wrote that client a list of profiles. A trusted client's limits for one sandbox. Each was once a line in root's config.

**How a grant reaches the gateway today.** When a sandbox starts, the runner registers it at the gateway: the sandbox's slot, its client, and its grants by name, each with a scope and limits (`crates/cap-gateway/src/register.rs:5-12`). The gateway looks each name up in its menu then, and again at each call (`table.rs:186`, `serve.rs:475`). The runner keeps the registration in memory and sends it again after a gateway restart (`crates/runner/src/cap.rs:631`). It keeps none of it on disk: after a restart of the runner itself, a running sandbox's session has ended (`runner_restart`) and a kept sandbox is resumed. This proposal lets that registration carry a definition as well as a name.

## 3. Goals and non-goals

- **`G-61`** A trusted client gives its sandboxes a capability over its own key with no root, no restart and no edit to any file on the host.
- **`G-62`** The definition lives in the project, beside its recipe, and holds no key.
- **`G-63`** The host stores no definition and no key. What a sandbox was sent is gone when its session ends. The capabilities' names are stored, as grant names are today.
- **`G-64`** Additive. A request that brings none behaves exactly as today, except for one reserved name prefix (`Q-168`).

- **`NG-66`** Not for a client that is not trusted, or one the operator has held: to a list of profiles, or by a `widen` rule. Its capabilities stay on the host's menu, written by someone it cannot act as.
- **`NG-67`** Not a key in the sandbox, and not a way to use the operator's keys: an own definition can name only keys that came in the same request (`H-57`).
- **`NG-68`** Not a menu kept on the host. An own capability belongs to one sandbox's session.
- **`NG-70`** Not a grant. An own capability is not part of the broker's grant model: no grant set names one, `narrow` and `widen` do not apply to one, and the operator's ceilings are not applied to one (5.2).
- **`NG-71`** Not a budget. An own definition's ceiling holds a rate and a number at once. A day's count is not kept for it in stage 1 (5.3).
- **`NG-69`** No private addresses in stage 1. An own upstream follows the rule a trusted client's own hosts follow: a public name (`H-60`).

## 4. The model, in one picture

```text
 in the project     .hostside/env/recipe.toml          what to build, what the sandbox starts with
                    .hostside/capabilities.toml        routes, and where each key comes from (no key in it)

 hostside up        reads both, reads the keys from the user's files or environment,
                    and sends everything with the create

 broker  →  runner  →  gateway        passed on, held in memory, written nowhere
                       the gateway keeps them for this sandbox's slot until it stops

 in the sandbox     GET /call/own.search.query/v1/search?q=…        no key, one route
```

## 5. The design

### 5.1 The project's file

```toml
# .hostside/capabilities.toml   (proposed). The tables and keys are the host's menu's.
[upstreams.search]
kind = "http"
base = "https://api.search.example"
auth = { kind = "bearer", env = "SEARCH_API_KEY" }        # or: file = "~/.config/keys/search.key"

[capabilities."own.search.query"]
kind = "http_route"
upstream = "search"
methods = ["GET"]
path_template = "/v1/search"
allow_query_keys = ["q", "limit"]
ceiling = { per_minute = 20, concurrent = 2 }
```

- The one difference from the host's menu is `auth`. The menu's kinds name a file on the host (`bearer_file`, `header_file`). Here **a key's source is the client's**: `kind = "bearer"` or `kind = "header"` (with its `header` name), and one of `env` or `file`, an environment variable or a file of the person who runs the command. The client reads it. A source that is missing fails the command before anything is sent, naming the upstream and the source. Stage 1 has these two kinds and no other. An upstream may also have no `auth`, for a public API a project wants narrowed to one route; it then has no key.
- The file is self-contained: a capability's `upstream` names an upstream **in the same file**. Names in it are the project's own and collide with nothing on the host (`H-57`).
- **Every capability name starts `own.`** A reader of a grant list can tell whose a capability is, and the host's menu is never shadowed.
- Every capability in the file is the sandbox's. A client that wants a sandbox to have fewer sends fewer.
- `hostside up` reads the file when it is there, **once the person has approved that file** (below), and says on stderr which capabilities it sent and where each key came from (never the key). `hostside new` and `hostside resume` take it by a flag (`--own FILE`, *proposed*). A client that is not the CLI sends the same field.
- **A project's file is not trusted because it is there** (`K-152`). The file chooses which of the person's keys is read and which host it is sent to, and a cloned repository or a contributor's change can write it. So `hostside up` asks before it sends a file it has not seen, or has seen with other contents, as ssh asks about a host's key the first time. It reads the file once, prints each capability, the host its upstream leads to, the source of its key, and the file's digest, and asks. A yes approves **those bytes**: the request is built from the same read, and the digest is remembered in the person's own config directory. A file that changes is asked about again. When there is no terminal to ask on, it sends nothing and fails, and names the one way a script approves: `--trust DIGEST` (*proposed*), with the digest it printed, which is refused if the file no longer has it. A recipe needs no such step: it reads none of the person's secrets.

### 5.2 The request, and a sandbox's life

- A create and a resume take one new field (*proposed*). It has two parts, kept apart: the definitions (the file's tables, with each `auth` keeping its kind and its header's name and losing its `env` or `file`), and one key for each upstream that has an `auth`. An upstream with an `auth` and no key, a key with no such upstream, a name that does not start `own.`, more than 8 capabilities, or a body over a fixed size is refused.
- **Who may send it:** a trusted client whose config has no `profiles` and no `widen` written. That is a trusted client as it is first set up. An operator who wrote either has said what that client's sandboxes may reach or how they may change, and a definition the host does not keep cannot be judged against such a rule. From any other client the field is refused.
- **An own capability is not a grant** (`NG-70`). The broker's rules for grants do not see it, and it is stated in each request that wants it:

| | what happens to own capabilities |
|---|---|
| create | the sandbox has those the create sends |
| resume of a stopped sandbox | it has those the resume sends, and no others. The host kept nothing to restore. This differs from a sandbox's network, which a resume keeps |
| resume of a running sandbox | the field is refused: a running session's own capabilities do not change |
| a copy of a stopped sandbox | it has those its own create sends; nothing comes from the source |
| `PUT …/grants`, `narrow`, a grant set | not applied to them, and cannot name one. A change of grants leaves a session's own capabilities as they are |
| a revoke | they are removed with the sandbox's grants, at once. From then on the field is refused for that sandbox and for a copy of it: a revoked sandbox gains nothing new, as today |
| an environment's `[sandbox]` defaults | cannot hold them in stage 1; `hostside up` sends them with the create |

### 5.3 What the host does with it

- **The broker** makes the checks above and passes the field to the runner without reading further. It stores the capabilities' names with the sandbox, so `hostside show` can list them. It writes the definitions and the keys nowhere (`H-56`), and that takes work: the field is kept out of the sandbox's rows, the audit, and every error and log line, and the copies a create or resume holds while it waits for room or retries stay in memory, as they do today.
- **The runner** adds them to that sandbox's registration at the gateway, as a part of it apart from the grants, and keeps them in memory while the sandbox runs, so that it can register again after a gateway restart. They are not in the guest's metadata file. Two things follow, and stage 0 checked both (section 8). A change of grants today replaces a registration's whole grant map; it must leave the own part alone. A revoke today sends an empty grant map; it must clear the own part too, in the runner's memory first, so that a reconnect cannot bring it back, and stop the guest if the gateway does not confirm. And a sandbox with own capabilities and no grant of the host's still needs its front and its registration, which today are made only for a client that has grants.
- **The gateway** judges each definition as it judges its own menu's, plus `H-57` and `H-60`. One that fails refuses the registration, and the create fails with a reason that names the capability and the rule and quotes nothing from the definition. The definitions, their upstreams and their keys are held with the sandbox's slot, as a set of their own: a call to a name that starts `own.` is resolved in the caller's slot, capability and upstream both, and never falls back to the host's menu or its upstreams. When the slot is cleared, they are gone.
- **In the guest** nothing changes: one socket, one URL. `GET /_grants` lists own capabilities with the others, and shows of each what it shows of any route today: its name, methods, path template, allowed headers and query keys, and limits.
- **Counts.** Each call is counted against the definition's own ceiling: `per_minute` and `concurrent`, which the gateway keeps in memory for every capability today, by sandbox and name. They behave as the host's do: a minute's window carries across a stop and a resume of the same sandbox, and both counts start from nothing when the gateway restarts. **`per_day` is refused in an own definition in stage 1** (`NG-71`): the host's day's count is a row in its store, keyed by a name, and names a client invents should not grow it. Two changes make that true and are part of stage 1: an own definition's ceiling is resolved with no daily default (a host `http_route` has one, 50 a day), and a call to an own capability does not touch the daily store at all. The defaults for a body's size, a response's size and a call's length apply as they do to the host's. Own names share one label in the gateway's metrics. So the ceiling is the project's own guard on its sandbox's rate. It is not a limit the operator set, and not a budget.
- **The record.** A call is in the gateway's audit as any call is, under the limits that has today (refusals are rate-limited, and a row can be lost under load), kept as long as the audit is kept. The row holds the capability's name and the request's target.

### 5.4 What holds

- **`H-55`** An own capability exists for one sandbox's session. It arrives in that sandbox's create or resume and is gone when the session ends.
- **`H-56`** The broker, the runner and the gateway write no definition and no key to a file, a database, a log, an audit row or an error. What is written, as today: the capabilities' names, and for each call its audit row, which holds the request's target. This says nothing of swap or a core dump.
- **`H-57`** A sandbox's own definitions are a closed set. An own capability names an upstream sent with it, and that upstream uses the key sent with it. Neither is ever resolved against the host's menu, the host's upstreams or another slot, whatever the names are.
- **`H-58`** A name that starts `own.` is never looked up in the host's menu; the host's menu refuses the prefix at load, and the broker refuses it in a client's grants and grant sets.
- **`H-59`** One sandbox's own capabilities cannot be called from another sandbox, of the same client or any other.
- **`H-60`** An own upstream is `https`, to a name, at public addresses only (docs/cap.md, *The address rule*). A definition that sets `allow_private` or `ca_file` is refused.
- **`H-61`** The gateway gives the guest no key. It cannot stop an upstream from answering with one: an upstream that echoes the request's headers hands the guest the key, as on the host's menu today.
- **`H-62`** From a client that is not trusted, or that the operator has held (5.2), nothing here is reachable.
- **`H-63`** A revoke takes a sandbox's own capabilities with its grants and ends their calls. Neither that sandbox nor a copy of it is given own capabilities again.

## 6. Threats and known weaknesses

- **`K-142`** The key travels. It goes from the client through the broker and the runner to the gateway. The runner and the gateway hold it in memory for as long as the sandbox runs; the broker while the request is in hand, which includes a create that waits for room. Today the broker and the runner hold no capability's credential. A taken broker or runner sees every key that passes. None of the three wipes its memory.
- **`K-143`** The host's gateway parses definitions a client wrote and connects where they say. A flaw in that judging, in the address rule or in keeping one slot's set apart from the rest is reachable by a trusted client, and through it by whatever steers that client. Today only root's files reach that code. A gateway for each sandbox would bound such a flaw (section 7).
- **`K-144`** Own keys sit in the same process as the host's keys and other clients'. A taken gateway has them all.
- **`K-145`** A taken-over harness can write any route over any key it can read, to any public host. Nothing here holds against the client itself. That is what trusted means (0014, 4.2).
- **`K-146`** They last as long as the runner's memory of the session. After a gateway restart the runner registers them again. After a restart of the runner the session has ended, as today, and a kept sandbox needs a resume that brings its definitions and keys again.
- **`K-147`** A resume needs the keys again. A client that no longer has a key cannot bring that capability back.
- **`K-148`** The wall is as good as its author. A loose `path_template` gives a guest the whole API under that key, as on the host's menu. And a definition's own text is not secret from the record: a route whose path holds a private value puts it in the audit's target.
- **`K-149`** A definition is first judged at the create. A mistake is found then, not when the file is written. A check that needs no host (`hostside-check` reading the project's file) can come with stage 1.
- **`K-152`** A project's file can take a key. It names a source on the person's machine and an upstream of its choosing; `hostside up` reads the one and the gateway sends it to the other as soon as code in the sandbox calls the capability. A file from a repository the person does not trust, or changed by a pull request, could name `ANTHROPIC_API_KEY` and a host of the attacker's. The approval step in 5.1 is the guard, and it is only as good as the person's reading of what it prints. The file-mode check (`Q-174`) does nothing here.
- **`K-150`** The ceiling is the project's own, and it is a rate. A client can raise it or rename the capability, and its counts start again when the gateway restarts. There is no day's count: the operator has the audit, and a day's spend on the key is for its holder to cap where the key was issued.
- **`K-151`** The guest can see that a capability is the project's own and read its route: `GET /_grants` shows its name, with the prefix, its methods, path template, allowed headers and query keys, and its limits. So a private value written into a path template is the guest's to read, as well as the audit's (`K-148`). The upstream's address and the key are not shown.

What it does not weaken: hostile code in a guest (`ADV-2`) cannot change a definition or a limit (it can read the route and the limits, `K-151`), and has no path to a key except through what an upstream itself answers (`H-61`).

## 7. Considered and not taken

- **A gateway started for each sandbox, under a uid of its own** (the draft of 2026-12-14, pull request 190). The same model as this, with a process and a uid for each sandbox, an operator's table of limits for each client, a digest kept of each definition, and the guest's front routing between two gateways. It buys two things this does not have: a client that is not trusted can be served, and a flaw in the gateway's judging of a client's definitions is held to one sandbox's process, away from the host's keys (`K-143`, `K-144`). It costs the four parts, and a spike to check them. This design takes the smaller shape for the clients there are today, all of them trusted. That draft is where to start if either of its two gains is wanted.
- **A directory on the host that the client writes and the gateway reads** (a draft of 2026-12-17, taken from 0014's `Q-155`). No key travels. But capabilities then live on the host between sandboxes, a person writes files for a system service to read, and a client on another machine needs some other way to put them there. The owner did not recognise the pattern, and it is not Docker's.
- **Keys stored by name on the host** (`hostside secret set`, as hosted services do), with the project's file naming them. A familiar surface, but it makes the host a store of secrets, which Docker's model avoids. It could be added later as one more key source.
- **Send the path of a key file, not the key.** Something on the host must then read a user's file: a process running as that user, which the 2026-12-14 drafts tried and a review took apart, or a privileged reader, which is a new program with the right to read anyone's files.

## 8. Stages

- **Stage 0, a spike that is thrown away. Done, 2026-12-17** (branch `spike-0013`, never merged; about 320 lines in the gateway, 110 in the runner, 100 in the broker). What it showed, by tests at the process level and one run in a VM (the proof with a phase added: 532 of 532 checks):
  - **A slot's set is closed** (`H-57`). An own upstream with the name of a host upstream used its own key; two slots with the same upstream name and different keys each used their own, in 40 calls at once; a slot cleared and its number reused carried nothing over. It falls out of giving each slot its own set of upstreams, which the gateway's call path already takes as an argument.
  - **A gateway restart** brings the own capability back at the runner's next registration. The session's counters, the minute's window and calls in flight are lost, as for grants.
  - **A change of host grants** leaves the own part, and an own call in flight finishes whole.
  - **A revoke** ends an own call in flight in under a second, and the part is gone at the gateway and in the runner's memory. A reconnect does not bring it back. A revoke that is not confirmed stops the guest, by the path that does so for grants today.
  - **Nothing reached the broker's disk or its log**: in a test, every file under the broker's directory, its database included, and its captured log were searched for the key, the upstream's host and the capability's name. That search was of the broker alone. For the runner and the gateway, the places a definition or a key could be written were read in code, not searched; the run in a VM searched the gateway's log for the key and found none, and skipped its search of the guest's files (the stand-in's key was not of a form its search takes). Stage 1's proof must search all three programs' files and logs, and the guest.
  - **In a VM**: a trusted client created a sandbox with one own capability and no host grant; the guest called it through `$HOSTSIDE_CAP_URL` and got the upstream's answer, which only that key earns; `GET /_grants` listed the capability with its route and limits and nothing of the key or the address; an own name the project had not defined, and a capability of the host's menu, were refused; another sandbox of the same client could not call it; the upstream saw one request, with the key; the broker's audit row named the capability and held neither the key nor the address.
  - **Three things this text did not have, now part of stage 1:**
    1. *A revoke and a change of grants are the same message to the runner today.* The runner needs one new field to tell them apart, so that the first clears the own part and the second leaves it. A new broker with an older runner is refused the field, and the revoke then stops the guest.
    2. *A registration after a gateway restart is one message for every sandbox, at most 256 KiB.* Six sandboxes with large own parts pass that; the gateway then drops the connection, the runner tries again for ever, and no sandbox on the host gets its capabilities back. The runner must register one sandbox in each message.
    3. *The gateway's refusals of a definition quote its text.* They need a fixed list of words, so that a refusal cannot carry a definition's contents into an error or a log.
  - **What the spike left out, and stage 1 must do or decide:**
    - The gateway's checks of an upstream and of a capability are a method on the whole host configuration; the spike built a stand-in configuration around a definition to reuse them. Stage 1 takes those checks out into something both can call.
    - The spike kept no record of a sandbox's own names outside the audit row, so `hostside show` could not list them, as 5.3 says it does. Stage 1 keeps the names (never a definition, never a key).
    - No length limit on a key at the gateway: one of 44 KiB was taken.
    - `own.` was not refused as a prefix in the host's menu or in a client's grants (`H-58`).
    - Nothing wipes a key from memory: it sits in the gateway and the runner while the sandbox runs, and in the broker once for each attempt of a waiting create. Stage 1 decides whether to wipe, and says so.
    - Read in code and not run: a resume of a copy, and a create that waits in the queue and is tried again.
  - Its judgement: one gateway holding a set for each slot is a sound first stage for trusted clients; what it gives up is as `K-143` and `K-144` say.
- **Stage 1.** `http` upstreams and `http_route` capabilities over a bearer or a header key. What stage 0 found and what it left out (above). The field in create and resume and the rules of 5.2; the broker's checks; the runner's pass-through; the gateway's per-slot set and its counts; the reserved prefix; the project's file, `hostside up`, `--own` on `new` and `resume`; docs; a phase of the KVM proof.
- **Stage 2.** `http_api` and MCP routes. Git over the project's own GitHub App key, which first needs the gateway's token cache keyed by slot: today it is keyed partly by a name.
- **Stage 3.** The project's own tool on a socket (`backend`), which needs a rule of its own for whose socket it may be.

## 9. Questions for the owner

- **`Q-166`** The shape: a file in the project defines capabilities and names where each key comes from; the client sends definitions and keys with the create; the host holds them in memory for that sandbox and stores neither. *Recommended: yes.* **The owner, 2026-12-17: yes.**
- **`Q-167`** The key travels through the broker and the runner (`K-142`). *Recommended: accept it.* It is what Docker's daemon does with a build's secrets. The other ways each put something new on the host: a store of secrets, a process running as the user, or a privileged program that may read users' files (section 7). **The owner, 2026-12-17: "ok for now".**
- **`Q-168`** One gateway, the host's, holds every sandbox's own capabilities (`K-143`, `K-144`), and `own.` is a reserved prefix: a host whose menu has a name starting with it must rename that. *Recommended: yes*, for trusted clients. The other way is a gateway for each sandbox (section 7). **The owner, 2026-12-17: agreed.**
- **`Q-172`** Who may: every trusted client, or only one the operator has put no hold on (no `profiles`, no `widen`)? *Recommended: the second.* It is every client there is today, and it removes each case where a definition would have to be compared with one the host did not keep. The cost: a trusted client held to `tighten-only` cannot bring own capabilities at all. **The owner, 2026-12-17: agreed.**
- **`Q-173`** An own capability's ceiling is a rate and a number at once, with no `per_day` in stage 1 (`NG-71`, `K-150`). *Recommended: yes.* A day's spend on a key is its holder's concern (`P-20`), and it keeps the host's store out of a client's reach. A budget for one session could be added later. **The owner, 2026-12-17: agreed.**
- **`Q-174`** `hostside up` refuses a key file that group or others can read, and says how to fix it, as ssh does for a private key. The check is made on the file as opened, not on its path beforehand. *Recommended: yes.* **The owner, 2026-12-17: yes, "it enforces good hygiene", with a flag to override it** (the flag's name is settled with the CLI's part; the refusal is the default, and the override is the person's to give for one command).
- **`Q-169`** A key's source in the project's file: an environment variable, a file, or both? *Recommended: both.* A person at a desk has a file; a CI job has a variable. Each is a few lines in the client and nothing on the host. **The owner, 2026-12-17: both.**
- **`Q-170`** `hostside up` sends `.hostside/capabilities.toml` whenever it is there, saying on stderr what it sent; `new` and `resume` only with `--own`. *Recommended: yes.* `up` means "bring this project up"; `new` should not read a project's files unasked. **The owner, 2026-12-17: yes**, given before `K-152` was written down.
- **`Q-175`** Before `hostside up` sends a project's capabilities the first time, or after the file changed, it shows what it would send and asks, as ssh does with a new host's key; with no terminal it fails closed unless given the digest it printed (`--trust DIGEST`); the approval is of the bytes shown (`K-152`). *Recommended: yes.* Without it, cloning a repository and typing `hostside up` can hand one of the person's keys to a host the repository chose, which is the thing hostside exists to prevent. **The owner, 2026-12-17: agreed**, picturing it as marking a project trusted: "i understand what capabilities (i.e. secrets, or egress) this project is asking of me and i allow it". The approval here covers the keys; the hosts a recipe opens are shown with it and not asked about, which is left as it is until the command has been used.
- **`Q-171`** The spike as stage 0, before anything is built to keep? *Recommended: yes.* **The owner, 2026-12-17: yes.**

## 10. Changelog

| Date | Change | Why |
|---|---|---|
| 2026-12-18 | Stage 3 adds own Unix socket backends and a directory-owner peer UID check. | The owner requires a client-owned directory and a peer check. |
| 2026-12-18 | Own git over a project’s own App key; the owner decided that the App key travels as other own keys do. | Each own set has its own token cache. |
| 2026-12-18 | Stage 2 begun: own `http_api` capabilities; the owner decided MCP needs no separate kind. | HTTP routes and APIs carry MCP headers. |
| 2026-12-18 | Stage 1 built: registration, gateway, runner, broker, client and a proof phase. The owner added gateway `[own] allow_private` (2026-12-18), a `helper` key source (2026-12-18), and requires stages 2 and 3 to be planned again before they are built (2026-12-18). | Stage 1 implementation and owner decisions. |
| 2026-12-17 | From a read of the stage 0 entry against the spike's report (GLM, foreman job `20261217-230601-p0013-accept-b490a2`, six findings, all held): the entry says what was searched for a key and what was only read; it lists what the spike left out for stage 1; three sentences that still spoke as before the spike or the acceptance are corrected. | A different model's check before the merge. |
| 2026-12-17 | Accepted. No work is scheduled by that: each stage is the owner's word. | The owner, the same evening, after the spike and his questions about what it costs in simplicity and security. |
| 2026-12-17 | Stage 0 done: its results and the three things it found are in section 8, and the status says so. | The spike, run the same evening on the owner's go. |
| 2026-12-17 | A fifth read: the approval is bound to the bytes shown, the request is built from the same read, and with no terminal it fails closed unless given the printed digest (5.1). | Codex, foreman job `20261217-205721-review-2c28ee`. |
| 2026-12-17 | A fourth read found one more: a project's file can name any of the person's keys and any public host, so reading it unasked is a way to take a key (`K-152`). An approval step is added to 5.1 and put to the owner as `Q-175`; `Q-170`'s answer is marked as given before it. | Codex, foreman job `20261217-205627-review-2c6b5d`. |
| 2026-12-17 | The third read's four corrections: a minute's window is by sandbox and name and carries across a resume, as the host's does; an own ceiling has no daily default and its calls skip the daily store; what `GET /_grants` shows a guest of a route (`K-151`); stage 0 lists the grant change, the revoke and the reconnect it must exercise. | Codex, foreman job `20261217-205517-review-25ab22`. |
| 2026-12-17 | The second review's eight findings, answered mostly by cutting. Who may send the field is narrowed to a trusted client with no `profiles` and no `widen` written, which removes the tighten-only cases (`Q-172`). `per_day` is refused in an own definition, which removes a count that a gateway restart would have reset (`NG-71`, `Q-173`). A revoked sandbox and its copies are refused the field (`H-63`). The registration's own part is said to be apart from the grants, with what a change of grants and a revoke must do. The audit's promise is today's. A header's name stays in what is sent. The summary's claims match `H-56` and `H-61`. The owner's answers of the day are recorded in section 9, and `Q-174` (a key file's mode) is added from his question. | Codex, the follow-up to the job below; the owner's answers, 2026-12-17. |
| 2026-12-17 | The review's nine findings worked in: what is and is not written (`H-56`); own capabilities are not grants, with a table of what each operation does (5.2, `NG-70`); a sandbox's definitions are a closed set, upstreams included (`H-57`); counts kept for the session and not in the store (5.3, `K-150`, `Q-173`); a runner restart ends the session, which is today's rule (`K-146`); what a guest can see (`H-61`, `K-151`); the switch is own hosts' (`Q-172`); section 7 says what the per-sandbox gateway buys; `auth` in the project's file spelled out. | Codex, foreman job `20261217-204914-p0013-docker-1d3065`. |
| 2026-12-17 | Rewritten on Docker's model for trusted clients: sent with the create, held by the host's gateway for one sandbox, stored nowhere. The 2026-12-14 drafts' ids (`G-49` to `G-52`, `H-44` to `H-52`, `K-112` to `K-122`, `Q-134` to `Q-142`) are not reused and stay with pull request 190. | The owner, 2026-12-17: the Docker model, and `hostside up` as the way in. |

# Security

The design assumes that **the code in a sandbox is hostile**. Not buggy: steered by someone else. This page says what stands between that code and everything else, who trusts whom, how it was tested, and what is known not to hold.

## What a sandbox cannot do

| the code in a sandbox cannot | because |
|---|---|
| **Reach the host or another sandbox** | It runs in a virtual machine of its own, with a disk of its own and no network device. Its only links to the host are virtual sockets answered by three processes that parse everything and trust nothing it says. |
| **Get hold of a credential** | By default the broker places none in it (an operator may exempt named environment variables of a command, and then owns that key's risk; what a client uploads is taken as sent, and an operator may have uploads that hold text shaped like a credential refused). Upstream credentials live in one process on the host, and tokens that process mints are used there and never returned. The Firecracker proof ends by searching the guest's files and processes, and the gateway's log, metrics and audit, for any token: there is none. |
| **Reach an address you did not allow** | Connections are asked for by hostname and matched against the sandbox's list on the host. Every address a name resolves to must be public: a name that points at your LAN or the host itself is refused even when it is on the list. |
| **Pass as another sandbox or client** | Identity is never something a caller says. It is which socket a connection arrived on and which user the kernel reports at the other end. Each sandbox's helpers run as a user of their own; headers that claim an identity are stripped, and refused if they arrive anyway. |
| **Use more than its share** | CPUs, memory, disk and lifetime are fixed from outside. Every capability has limits in flight, per minute and per day, and clients share CPU budgets you set. |
| **Act without a record** | Every command, file transfer, profile change and capability call is written to an audit on the host that the sandbox cannot reach. |

## The boundary

**There is one boundary, and it is the virtual machine.** Each sandbox is a Firecracker microVM on KVM, started by Firecracker's jailer as an unprivileged user that belongs to that sandbox alone, in a root and a control group of its own.

There is no second wall inside the guest. The sandbox user has `sudo`, on purpose: nothing depends on the guest's own permissions holding.

What the guest can talk to is as small as it could be made. No network device, no shared folder. Three virtual sockets, each answered by a process that does one job.

| process | runs as |
|---|---|
| the guest | a user of its own, per sandbox, in a jail |
| its proxy | one per sandbox, no privileges, a memory limit of its own |
| its capability front | one per sandbox, a user of its own, holds nothing |
| the gateway | its own user; refuses to start as root |
| the broker | its own user; holds no upstream credential and dials nothing on the network |
| the runner | root, because the jailer needs it, bounded by its systemd unit |

## Who believes whom

Every hop checks the one before it by something the kernel reports, not by something in the message.

| who | believes | because |
|---|---|---|
| The broker, of your tooling | Which client it is, and nothing else | Each client has a Unix socket of its own, and only the configured user may connect to it. |
| The runner, of the broker | What to start, stop and allow | The runner's socket admits the broker's user alone. |
| The gateway, of a call from a sandbox | Nothing but the user it came from | The runner gave each sandbox's front a user of its own and registered it with the gateway before the front started. A stranger's connection is closed unread. |
| A tool, of the gateway | The headers that say which sandbox is calling | The tool's socket admits the gateway's user alone, and a sandbox's own copies of those headers never get that far. |
| An API, of the gateway | The credential | Only the gateway holds it. A caller's own `Authorization` is never passed on. |
| Anything, of the guest | Nothing | It asks, and is answered or refused. |

## If something is taken

A useful way to read a design is to ask what each part's compromise would cost.

| suppose an attacker controls | then they hold |
|---|---|
| **The code in a sandbox**<br>the expected case | That sandbox's disk, the hostnames on its current profile, and its grants within their limits. Not the host, not another sandbox, not a credential of the host's. |
| **Your agent's tooling**<br>a client of the broker | That client's sandboxes. It can choose among the profiles and grants the config names for that client. It cannot write a new scope, raise a limit, reach another client's sandboxes, or pass its group's budget. |
| **A tool behind a capability** | Whatever that tool holds itself, and the trust of the sandboxes that call it. Nothing of the gateway's. |
| **The gateway** | Every upstream credential: the GitHub App's key, and with it everything the App is installed on, at the App's own permissions. So where you install the App, and with what permissions, is the outer wall. |
| **The broker** | Every client's sandboxes, and the say over which sandbox holds which grant. The gateway still holds each grant to the menu's ceilings. So put nothing on the menu that the host's own services could not be trusted to hand out. |
| **The runner** | The host. It is root. |

## What is written down, and what never is

### The private audits

The broker and the gateway each keep an audit in a database of their own, readable by root and that service's user. Rows are kept 30 days by default.

The broker's holds what clients asked: creates, each command's arguments and how it ended, files moved, profile and grant changes, and each session's usage. The gateway's holds each capability call: who, which capability, the method and path, granted or refused and why, the status and the sizes.

### The logs

A sandbox's content does not go to the host's shared logs. Not a command's arguments, not a path, not a hostname it asked for, not a byte of output. Logs carry counts and closed words.

Neither audit holds a command's output, a file's contents, or a capability call's query, headers or body. The broker has no model in it and reads no output except to stream it to the caller that asked.

## How it was tested

### From a real guest

A proof script, `scripts/kvm_proof.sh` in the repository, boots real guests under Firecracker and drives everything through the real path: clone, fetch, push, refusals, revocation mid-stream, a gateway restart under a running guest. At its last recorded run, every one of the script's own checks passed; [docs/cap.md, *What was proven*](../../../docs/cap.md#what-was-proven) records the count. The project has had no outside security review.

### The push reader, against Git

The code that reads a push before it leaves the host is checked against real request bodies from Git, and every single-byte change of a valid push is compared with what a real `git receive-pack` makes of it.

### Refusals cost nothing upstream

Tests assert that every push the policy forbids costs the code host no connection and no token, and that no token, key or secret appears in any response, audit row, metric or log line.

### Reviewed, more than once

The capability work was reviewed adversarially before it merged and again after. What was done about the findings is in the dated amendments of the design records under `docs/proposals`; the reviews themselves are not published here.

### Decisions are on record

Why it is built this way is written down as proposals and decision records in [docs/](../../../docs/), kept as they were on their day.

### Not shown by a test

**Anything against GitHub itself.** Every upstream in a test is a stand-in, and nothing in CI talks to GitHub. It was run by hand once, on 4 December 2026, for one private scratch repository. That GitHub holds a token to its one repository is still its documented behaviour: the gateway refuses a call outside a grant before any token is used, so no run tries it.

<a id="gaps"></a>

## Known gaps

These are the places where the walls are not. The complete lists are in [docs/cap.md](../../../docs/cap.md#known-weaknesses) and [docs/runner.md](../../../docs/runner.md).

### By design

- **Everything in a sandbox can spend its grants.** The gateway tells sandboxes apart, not processes. Separate trust means separate sandboxes.
- **An allowed hostname, and any capability that carries free text, is a way out for data.** A list and a limit bound it and record it. They do not close it.
- **A profile allows names, and where the name sits on a shared edge, the name check is what keeps the list to that name.** A profile allows host names. For a name served from an edge it shares with other sites (a CDN), the proxy checks the server name in the TLS hello — `tls_name_check = "enforce"`, the shipped default — so the allow list is that name and not the whole edge. The proxy does not intercept TLS, so it never sees the HTTP `Host` header inside: for that it relies on the edge refusing a request whose `Host` is another site's, which the tested edge did (docs/runner.md, *One connection*, step 8). An operator who sets `log` or `off` gives up the check.
- **The gateway is one place for every upstream credential.** That is the price of no credential being anywhere else.
- **With `share_base_image`, one client's sandboxes can see which parts of the base image the others use.** It is off unless you set it for a client. Then that client's sandboxes all map one read-only copy of the base image, so one of them can time which tools another runs, and when. It cannot see another's workspace, files or memory. It can also push shared pages out of the host's cache, which slows the others' next reads. Each client gets its own copy, so sandboxes of different clients never share it.
- **With `guest_cache_keep_mib`, a sandbox has one more device it can talk to.** It is off unless you set it for a client. Then each of that client's sandboxes has Firecracker's balloon device, used only to report the memory the sandbox freed. Firecracker checks that every page reported is that sandbox's own, and no memory passes between sandboxes. It is no limit on the sandbox: the sandbox can ignore it.

### Capabilities

- **A push is code execution wherever CI runs on it.** A push is judged by the refs it names, never by what the commits hold. No token can change a workflow's definition, but a workflow runs the repository's own files.
- **An API route's body is not read.** A route is every operation its upstream serves at that method and path. One that posts a review can approve.
- **Whether a branch is new is the caller's claim.** The gateway cannot see the remote ref; the code host checks the claim and refuses a false one.
- **What a token can really do is the code host's word.** The gateway asks narrowly and refuses an answer that grants more than it asked. It cannot test the token.
- **The day's quota is the client's, shared by its sandboxes.** One of them can spend it for the others. The per-minute and in-flight counts start again when the gateway restarts.

### Operations

- **No bandwidth limit.** Bytes through the proxy are counted, not throttled.
- **One host.** The runner is root on it, and a failure of the host is a failure of every sandbox on it.
- **Run against GitHub itself once, by hand**, as above. No test repeats it.

> **Found something?** How to report it is in `SECURITY.md` in the repository. Where a page of this site and a specification disagree, the specification is right and the difference is a finding.

<details>
<summary>Compared with two other ways of keeping a key</summary>
<p>A proxy that swaps a placeholder for the real token keeps the key safe. The code still has the token's full reach while it runs. hostside moves the decision as well as the key: the sandbox asks for one operation, and the host checks which one.</p>
<div class="table-wrap" tabindex="0">
<table>
<thead><tr><th></th><th>Token in the sandbox</th><th>Token swapped in by a proxy</th><th>hostside</th></tr></thead>
<tbody>
      <tr><th scope="row">Where the key is</th><td>In the sandbox</td><td>On the host, in the proxy</td><td class="us">On the host, in the gateway</td></tr>
      <tr><th scope="row">What hostile code can take</th><td>The key</td><td>Nothing</td><td class="us">Nothing</td></tr>
      <tr><th scope="row">What it can do while it runs</th><td>Anything the key can</td><td>Anything the key can</td><td class="us">What you named: this repository, this branch prefix, this route, this many calls</td></tr>
      <tr><th scope="row">What the sandbox must trust</th><td>Nothing extra</td><td>The proxy's root CA</td><td class="us">Nothing extra. TLS stays end to end</td></tr>
      <tr><th scope="row">Unmodified <code>gh</code> and SDKs</th><td>Work</td><td>Work</td><td class="us lost">Don't. Git goes through a <code>cap::</code> remote. Other clients need a base URL you can point at the gateway</td></tr>
      <tr><th scope="row">Data leaving by an allowed host or a free-text field</th><td>Possible</td><td>Possible</td><td class="us lost">Possible</td></tr>
    </tbody>
</table>
</div>
</details>

---

Specifications: [docs/cap.md](../../../docs/cap.md) (the gateway), [docs/runner.md](../../../docs/runner.md) (the runner, the jail, the proxy), [docs/engine.md](../../../docs/engine.md) (the guest) and [SPEC.md](../../../SPEC.md) (the broker and its audit).

# Proposals

These are design records, kept as they were on their day. They give the
reasoning behind the broker, the runner, the guest and the capability gateway.
The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md),
[docs/engine.md](../engine.md), [docs/cap.md](../cap.md)) say what is built.

[0014, Trusted clients](0014-configuration-ownership.md) is accepted
(2026-12-16) and built.

[0013, A trusted client's own capabilities](0013-a-trusted-clients-own-capabilities.md)
is accepted (2026-12-17) and was built in three stages on 2026-12-18:
own HTTP routes and APIs, Git over a project's own GitHub App key, and a
tool of one's own on a socket.

[0017, Prebuilt binaries and a starter install](0017-prebuilt-binaries-and-a-starter-install.md)
is accepted (2026-12-22); its first stage, `install.sh --starter`, comes
before any download.

[0019, Layered network grants](0019-layered-network-grants.md) is accepted
(2026-12-30); its first stage is being built.

[0020, Change the broker's config without a restart](0020-reload-the-brokers-config.md) is
built (2026-12-30; the reload, 2027-01-01), but for adding a client, which still needs a restart.

Proposals 0001 and 0002 are not published here. Later documents cite some of
their ids, so the definitions are carried below, condensed. Stable ids, and
the rule that they are never renumbered, are described in [docs/README.md](../README.md).

## Ids defined in earlier proposals that are not published

From proposal 0001 (the shareable pattern, and widening a profile):

| id | definition |
|---|---|
| ADV-1 | A hijacked agent. An agent model steered by untrusted text (a repo's README, an issue, a web page). It wants to exfiltrate what is in the VM or in the agent, burn budget, or reach the operator's network. |
| ADV-2 | Hostile code in the VM. A repo's tests or install scripts. It is effectively root in the VM (measured: full capabilities, passwordless sudo). It wants a way out: the network, or a snapshot that outlives the run. |
| ADV-3 | Another process on the broker's host. It reaches a TCP listener (on the host, anything can reach a network listener), or tries the unix socket. |
| ADV-4 | An adopter with a careless config. Not malicious, but whatever the defaults allow, they get. |
| ADV-5 | A fooled or forged approver. A judge model talked round by the agent's stated reason, or a fake "approved" arriving from somewhere it should not. |
| NG-1 | No provider abstraction. Vercel only; see Q-7. |
| NG-2 | No hosted or multi-tenant service. One broker per operator. |
| P-1 | The agent never holds the provider's credential. A broker holds it and gives each agent narrow operations. Identity is the listener the agent connected on, never anything the agent says. |
| P-2 | No model and no content in the broker. It never reads command output or files, so there is nothing in it to prompt-inject. Quarantine of content stays in each agent. |
| P-3 | Narrowing is free; widening is someone else's decision. It is also time-boxed and logged. (Today's `tighten-only` is P-3 with nobody allowed to approve.) |
| P-4 | Safety actions never wait for the agent. The broker warns, then acts on schedule. Notices carry only facts the broker made. |
| P-5 | Provider state is re-verified, not trusted. After a resume, or after any policy change, the broker re-applies the policy and checks it. |
| P-6 | Fakes are built from live recordings, and live smokes still win. The fake is generated from recorded traffic, and clients pin the broker's recorded contract. |
| P-7 | An empty config grants nothing. Every capability is opt-in per agent. |
| R-5 | The existing `contract/broker/` files keep their names and bytes. The assistant and the bot pin them by sha256. New, generic scenarios may be added beside them. |
| H-2 | Widening never goes beyond the agent's own named profiles, and never to `allow-all` unless `allow_all_ok`. Test: a request for an unlisted profile gets `broker_unknown_profile`. |
| K-1 | A time-boxed widening is still an exfiltration window. SNI allowlists cannot tell a good request to github.com from a bad one, for example a push to an attacker's repo using credentials planted in the VM. The time box and the taint rule shrink the window; they do not close it. |
| Q-4 | Should the judge be another tool's judge, shared across tools, or one specific to the broker? |
| Q-7 | A provider abstraction, ever? Not now (NG-1). Revisit if a second provider is wanted. |

From proposal 0002 (sharing with the web-fetch broker):

| id | definition |
|---|---|
| NG-5 | No merging of the two gateways, and no common HTTP stack. |
| NG-6 | No plan here for the web-fetch broker's renderer in a microVM: that stays its own choice, to be picked up or not on its own. |
| P-8 | One engine, designed once. The runners need a starter now, and the renderer's slot may want the same wall later; a starter built to that shape from the start costs the second consumer little. Narrowed on 2026-11-28: true of the jail and the starter (the unit, the pinned release, the image, the vsock plumbing, the kill), not past them. A sandbox's guest is an agent with commands, files and a clock, under a session that lasts for days, and that is this repository's own work. |
| P-9 | The discipline travels; the stack need not. Worth carrying into the runner from the web-fetch broker: one plain log line a request and nothing in the clear (no command, no output, no address); refusals before any work; a test of what links what ("the broker never opens `/dev/kvm`", "the runner links no HTTP client"); an outside attack round; and, added 2026-11-28, that the runner never parses what it carries, so it has nothing to log but counts, closed words and times. |
| P-10 | One direction. This repository may depend on the web-fetch broker's repository; that one never on this one, and nothing of this one may be copied into it unscrubbed. |
| Q-13 | Do the two converge on one log form, so one log store reads both without two parsers? Cheap if the runner starts with the web-fetch broker's form; a rewrite if it is done later. |
| Q-14 | Two runners, the host and the desktop: how does the broker reach the desktop, which today only calls out? A network listener and a bearer token, as agents then used, is the candidate. A note of 2026-11-28 adds that one question of the host is not about reach: what else runs on it, and what it holds (0003, Q-17). |
| Q-15 | Which engine: Firecracker with the jailer and a starter of our own, or microsandbox, which is in Rust and embeds a monitor but is in beta and runs on a fork of libkrun? Two trials by hand decide it: one on the desktop, one on the host. |
| Q-16 | Who reviews the runner's design, and from which model family? Proposal 0001's review plan asks for a family other than the author's. |

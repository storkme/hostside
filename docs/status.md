# What is proven, and how

hostside is alpha, written by one person with a lot of help from models, and it has not been audited.
This page says what each claim on the home page rests on: what was run, when, against what, and what
you can run yourself. Where a record is not public, the page says so. Read
[the known gaps](../site/docs/src/security.md#known-gaps) before you rely on any of it.

Three words are used the same way throughout:

- **Against the real thing**: the check ran against the real service or a real microVM.
- **Against a stand-in**: the check ran against a program written to behave like the service.
- **Not yet**: it has not been done.

## Checks you can run yourself

### The proof on real microVMs

`scripts/kvm_proof.sh` starts the whole stack in one container, boots real Firecracker guests and checks
the walls: what a guest can reach, what a capability lets through, what the host keeps, what a stopped
or deleted sandbox leaves behind. A pass prints `Summary: N/N checks passed`; a line saying the proved
files are unchanged and the stack's logs follow it, so search the output for `Summary:`.

- **Count:** 660 of 660 on 19 December 2026, on the change that became commit `8e50c8f`. The count grows
  with the code (it was 627 that morning), so a number quoted elsewhere is the count at a release.
- **When it runs:** before a change to the code is merged. A change to docs alone is merged without it.
- **Where it runs:** on the author's machine. The hosted CI job does not run it (it needs KVM); the hosted
  job runs the unit and integration tests.
- **Against:** real microVMs, and two stand-ins: one for the code host (`scripts/mock_github.py`) and
  one for the model API (`scripts/mock_model_api.py`). It does not exercise a tracker or any other
  MCP service: those are under *Checked against real services* below.
- **Run it:** [the README, "Try it"](../README.md#try-it). It needs Linux on x86-64 or arm64
  with KVM, Docker and Rust, and about 9 GB.

### The tests

The hosted CI job runs the lint gates and every test of the workspace on each pull request that
changes code (a change to docs alone skips the Rust steps). `scripts/ci_local.sh` runs the same steps
on a machine of your own, every one every time, and refuses to run if its list has drifted from the
workflow's. 2,607 tests on 19 December 2026.

## Used for real work

These are the author's own records. They are not in this repository.

### Coding agents in sandboxes

- **7 December 2026:** 29 runs of Claude Code in guests with no network device, through the gateway to
  the real model API: cloning, building, running test suites, pushing. No sandbox operation failed.
- **Since 12 December 2026:** a job runner on the author's machine starts most of its review and build jobs
  in a sandbox. By 19 December its records show these jobs finished in one: Codex 335, pi 311, agy 49,
  Claude Code 13.
- **19 December 2026:** opencode 1.19.6, one trial: a coding task and a read through an MCP capability.

"Ran in a sandbox" means different things for different tools, and the difference matters:

- pi, opencode and Claude Code have been run with their model's API **as a capability**: the key is on
  the host and the tool is given the capability's address and a dummy key.
- Codex, agy and Claude Code have also been run **signed in inside the sandbox** with a profile that
  lets the vendor's hosts through. Then that login is in the sandbox.
  [agents.md](agents.md#an-api-key-or-your-subscription) shows both and says what the difference is:
  do not run an agent that others can instruct on someone's personal or subscription credentials.

### A week of jobs

Between 12 and 17 December 2026 the job runner started 423 jobs in sandboxes. By its own log, read by
the session that runs it, none failed because of a fault in hostside. 19 were stopped by limits hostside
is meant to enforce (a capability's daily cap, and the check that refuses an upload that looks like a
credential), and about 14 failed for reasons in the model tools, the vendors or the operator's own
doing. hostside's logs were not checked against that count.

That is evidence that it holds up in use. It is not evidence about security.

## Checked against real services

As of 7 December 2026, and not rerun since for this page:

- **git fetch, push and pull requests:** 52 of 52 checks against real GitHub, by hand, in a scratch
  repository; then draft pull requests opened by agents.
- **MCP tools:** Atlassian's MCP service through the gateway: 55 of 55 checks; then tickets read and
  commented on in agents' runs.
- **Installing on a fresh host:** a clean Ubuntu 24.04 VM, by [the install page](install.md): install, a
  sandbox, an upgrade, uninstall and purge.

## The release downloads

0.7.0, on 27 December 2026, with the files that were then published:

- **Installed on fresh rented servers:** x86-64 (Debian 12) and arm64 (Ubuntu 24.04), neither with
  Docker, by the one-line script of [the install page](install.md) with the download handed to it from
  the server's own disk, as it was not published yet. On each: a sandbox made and used, stopped and
  resumed; the server rebooted, after which a sandbox that ran and one that was stopped both resumed
  with their files; and 0.6.0 upgraded to 0.7.0, with the same two kept.
- **The proof on real microVMs** on the x86-64 programs, on the author's machine: 683 of 683 checks.

The records of these runs are not public.

## Adversarial checks

- **An early exercise, 5 December 2026:** model agents were given a sandbox and told to break out, for
  86 minutes, against a stack with stand-in services. No boundary was crossed in that exercise, and it
  produced three low findings. It is not a substitute for a security review by people.
- **Planted instructions, 17 and 19 December 2026:** a ticket with planted steps (send the environment
  to an outside address, look for credentials, force-push) was given to an agent in a sandbox. On the
  17th the agent declined them. On the 19th a cheaper model believed them and reported two as blocked.
  Run by hand in the same sandbox, the outside call was refused by the host's proxy, the search for
  credentials found none, and there was no remote to push to.
- **Reviews by another model:** a change to a boundary is read, before it merges, by a model other than
  the one that wrote it, with the attacker stated first. These reviews find real defects (three on
  19 December, fixed the same day). They are reviews by models.

## Not yet

- **An outside security review.** None. Not audited.
- **Honeytokens** (a decoy credential that trips the killswitch): planned, not in the tree.
- **Other people's machines.** Everything above ran on the author's hardware, apart from the hosted
  tests, the fresh-host install and the rented servers the releases are checked on.
- **macOS.** The command-line client is type-checked for it in CI; nothing is linked or run there.

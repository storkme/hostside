# Should Hostside know what a worker is?

Independent design review · 15 December 2026 · Draft for the owner

*This brief is about the first draft of 0014. Its experiment was run on
foreman's case the same day: the client-side resolver removed no operator
edit. The proposal was then rewritten around trusted clients, and its
section 7 says what was withdrawn. The brief is kept as that draft's record.*

## The decision

Should we spend one small experiment on a client library that turns a job
into an ordinary sandbox create request? The answer can be “keep the
current API and improve the example config”. No permission changes depend
on this decision.

A review tool needed an operator to change four settings before it could
build a Rust environment. It needed a saved environment, a kept build
sandbox, access to the package registry and a disk larger than 4 GiB.
A better initial allocation could have solved all four. **What remaining
problem would justify another abstraction?**

## First pass, before reading the proposals

Choose one perspective. Write your own recommendation before reading
anyone else's. Give one concrete case that would change your mind.

* **Application author.** You maintain the same review tool on two hosts
  with different names for equivalent grants. Write the smallest launch
  interface you would actually use. Which configuration can you delete?
* **Shared host operator.** A developer can read their own credentials.
  A channel bot must never read the shared credential. Draw who can
  read each key and who can select operations today and after your change.
  Identify one invariant that needs enforcement outside the caller.
* **Sceptical maintainer.** Try to solve both use cases with the existing
  API and a better sample allocation. Identify the first request you
  cannot express. Is that request worth a new server feature?

## Compare three options

| Option | What changes | Cost to look for |
|---|---|---|
| A · Better onboarding | Give the client the four settings once. Keep existing application code. | Another operator change for a new dependency or operation |
| B · Client library | Host allocates resources. Caller supplies a concrete specification. Environments supply reusable disks. Compile to today's API. | Adding a second language for the same request or losing information during translation |
| C · Extend authority | Separately consider user-specified network destinations and client-owned credentials. | Extra policy enforcement, disclosure of credentials to a remote host and operational cost |

B can stand alone. C contains two independent decisions. A successful
review of B gives no approval for either. The larger provisioning and
planning features in 0014 are also optional.

## A small experiment with a stopping rule

Use the same existing allocation in A and B. Run the current review tool
and a throwaway resolver against a recording client, using fake values.
Give the resolver one structured input and one output, the existing create
body. Skip new configuration files, a new endpoint and credential handling.
Start with the following cases from the broker contract at `d3088e3`.

| Case | Required observation |
|---|---|
| Offline test on an environment with defaults | Explicit `profile: deny-all`, `grants: []` and `persistent: false`. Omit disk size to preserve the source disk. |
| Reviewer on that environment | Keep the named `grant_set` when required. A list of its members may have a different admission result. Preserve refusals under `tighten-only`. |
| Second host calls the same set `inference` | Change only a trusted local binding. Fail on a missing binding. Record whether application code actually got simpler. |
| Bot with a managed grant | No credential path or key in the client. A changed checkout requesting an unapproved operation fails before launch. |
| Request for an unknown network or a personal credential | Report the unsupported request. No silent fallback, operator change or invented broker feature. |

Compare emitted bodies, including absent fields. For admission and refusal
claims replay against the existing broker test harness. A recording client
alone cannot prove enforcement. Count operator edits, duplicated policy
decisions and application-specific branches before and after. Include new
bindings and resolver code in the count.

**Stop at A** if onboarding solves the problem and B merely moves the same
decisions. **Try B in one real consumer** if it removes repeated decisions
across callers while preserving observed authority and refusals. Stop on
any unexplained change in access. Investigate C only for a named residual
case, with its own review.

## Second pass

Read 0014 for the broader design and 0013 for proposed credential transport.
The walkthrough illustrates the two credential sources. The simple library
experiment above is narrower than either draft.

Return a verdict (A, B, or an alternative), your strongest counterexample,
and the smallest next test. For each material finding give the affected
actor, the assumption that fails, what you observed and what would settle
it. Distinguish demonstrated behaviour from predictions.

## Changelog

| Date | Change | Reason |
|---|---|---|
| 2026-12-15 | Initial review brief | Separate the value of client tooling from changes to authority. |
| 2026-12-15 | A note at the top: the experiment was run, and the proposal rewritten | The brief now describes a withdrawn draft. |

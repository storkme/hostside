# 0005: Capability gateway (`hostside-gateway`) — host-side policy enforcement, GitHub App auth, and pluggable backends

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/engine.md](../engine.md), [docs/cap.md](../cap.md)) say what is built.*

| | |
|---|---|
| **Status** | **Built** (2026-12-02), all four stages: the gateway's core and the `backend` kind; the outbound client and the credentials; `http_route`, `git_fetch` and `git_push`; the guest's helper and the live proof (`scripts/kvm_proof.sh`, every check passing under Firecracker at the time, against a stand-in code host; [docs/cap.md](../cap.md) records the current count). What is built is specified in [docs/cap.md](../cap.md); where this text and that one differ, that one is the code's, and the dated amendments below say where they parted. **Deployed on the first host with an empty menu** (2026-12-04, `main`): the gateway runs under its unit and the runner registers with it; no credential is on the host and no agent holds a grant. **Run against GitHub itself** the same day, with one scratch repository on the menu: 52 checks and none failed, after one correction to the example menu |
| **Owner** | the repository owner |
| **Author** | Antigravity, 2026-12-01, from design discussion with the owner |
| **Builds on** | [SPEC.md](../../SPEC.md), [docs/runner.md](../runner.md), [docs/engine.md](../engine.md); proposal 0001 (`P-1`–`P-7`; [README.md](README.md) carries them); [proposal 0003](0003-off-vercel-the-engine-and-the-guest-half.md) (`H-5`–`H-9`, `Q-24`); [proposal 0004](0004-capability-groundwork.md) (`G-11`–`G-15`, `P-11`–`P-15`, `H-11`–`H-13`, `R-8`–`R-14`, amending `Q-27` and §7.4 header names); [ADR-0007](../decisions/0007-a-proxy-process-per-guest.md)–[ADR-0009](../decisions/0009-a-private-audit.md) |
| **Review** | Independent adversarial review (2026-12-01, `F-1`–`F-15` folded into this revision). A second review on 2026-12-02: this proposal's boundaries, and Stage 1 as built (cited below as review finding `F-n`). A third: Stages 2 to 4 as built, fixed the same day. A fourth read of the merged gateway. Reviews were held |

---

## 1. Summary

[Proposal 0004](0004-capability-groundwork.md) built and deployed the sandbox-side
capability plumbing (`hostside-agent` `/run/hostside/cap.sock` → `vsock 1081` → per-guest
`hostside-gateway-front` → `/run/hostside-gateway/front.sock`, paired with `hostside-runner`'s persistent
`register.sock` slot registry and `hostsided`'s grant lifecycle). Today,
only a test stand-in (`scripts/fake_cap_service.py`) speaks the host end of
those sockets. *(As drafted. The stand-in was removed on 2026-12-02: Stage 1
of `hostside-gateway` speaks that end now, in the tests and in the live proof.)*

This proposal specifies **`hostside-gateway`** (`crates/cap-gateway`), the production
**Capability Gateway** binary in this workspace (amending `0004` `Q-27`, which
had provisionally placed it in a sibling repo). Together with `hostsided`
and `hostside-proxy`, `hostside-gateway` completes the platform's host-side policy enforcement
layer:

- **One local gateway, many backends.** `hostside-runner` connects to a single pair of
  local Unix sockets (`/run/hostside-gateway/register.sock` and `/run/hostside-gateway/front.sock`).
  Behind that gateway, operators compose any number of external APIs, local
  Unix/HTTP services, or remote endpoints without changing `hostsided` or
  `hostside-runner`.
- **Two caller classes, one identity model.** MicroVMs authenticate via kernel
  `SO_PEERCRED.uid` on `front.sock` (`cap_uid_base + slot` → `SlotTable` lookup
  giving `{ agent, sandbox, session }` and active grants). Host agents can also
  connect over dedicated per-agent Unix sockets (`SO_PEERCRED.uid`) so host
  processes drop their raw credentials too.
- **Three extensible capability kinds in v1:**
  1. **`http_route`** — declarative REST route templates with single-segment
     placeholder validation, scope matching, header allowlisting, no redirects,
     global-unicast connect-time IP pinning, and outbound credential injection.
  2. **`backend`** — pluggable forwarding to external local Unix-socket or HTTP
     services (written in any language: Rust, TypeScript, Python, Go), with
     `hostside-gateway` enforcing grants, segment-bounded path prefixes, quotas,
     revocation, and audit once and stamping trusted `Capability-*` principal
     headers downstream.
  3. **`git_push` and `git_fetch`** — built-in Git smart-HTTP adapters enforcing
     repository allowlists, branch prefixes, protected refs, deletion rules, and
     pack size ceilings, paired with a streaming `fetch` extension to
     `git-remote-cap` so VMs can clone and push private repositories without
     ever seeing a token.
- **Least-privilege GitHub App token minting.** Rather than holding a broad
  personal access token, `hostside-gateway` mints short-lived (<= 1 h) GitHub App
  installation tokens scoped down to the **single target repository and exact
  non-empty permission set** (`contents: read`, `contents: write`,
  `pull_requests: write`, etc.), bound explicitly by owner to installation ID,
  and cached in memory with singleflight refresh—while still supporting `0600`
  static secret files for other upstreams.
- **Menu vs. grant, atomic quotas, instant cancellation, and private audit.**
  Menu ceilings live in `hostside-gateway`'s config; per-agent grants inherit or narrow
  them (never widen). Live revocation or slot clear cancels in-flight upstream
  requests immediately. Daily quotas live in a dedicated `daily_usage` SQLite
  table updated atomically before dispatch; detailed per-request rows stay in
  `hostside-gateway`'s own 30-day `0600` SQLite database (`G-9`), correlated with
  `broker.db` by `(sandbox, session)`.

---

## 2. Context

### 2.1 Why `hostside-gateway` belongs in this repository

Keeping `crates/cap-gateway` (`hostside-gateway`) in the `hostside` workspace—while
deploying it as a separate unprivileged systemd unit (`hostside-gateway.service`)—solves
three practical problems:

1. **Shared wire contract without drift.** `hostside-gateway` implements the exact
   `register.sock` (`sync` / `set` / `clear`), `front.sock` (`SO_PEERCRED` +
   `Capability-*` stripping), and `audit::CAP_WORDS` / `CapCounts` contract
   spoken by `hostsided`, `hostside-runner`, and `hostside-gateway-front`. Workspace
   integration tests and `scripts/kvm_proof.sh` prove the real gateway
   end-to-end under Firecracker KVM.
2. **One policy-enforcement triangle.** `hostsided` governs lifecycle,
   caps, and which grants an agent may delegate; `hostside-proxy` governs public
   outbound TLS; `hostside-gateway` governs authenticated and host-mediated operations.
3. **Strict process and dependency isolation stays intact.** `hostside-runner` still
   links zero bytes of `hostside-gateway` or `hostside-gateway-front` (`H-8`), and neither
   `hostsided`, `hostside-runner`, `hostside-proxy`, nor `hostside-gateway-front` ever holds a
   secret (`H-11`).

### 2.2 What already exists on the wire (Proposal 0004 baseline)

- **`crates/runner/src/cap.rs`**: `CapRegistry` connects to `cap_register_sock`,
  verifies `SO_PEERCRED.uid == cap_service_uid`, and exchanges 256 KiB-bounded
  JSON lines with a 5 s reply timeout:
  - `{"op":"sync","slots":[{"slot":u16,"uid":u32,"generation":u64,"principal":{"agent","sandbox","session"},"grants":{...}}]}` → `{"ok":true}`
  - `{"op":"set","slot":u16,"uid":u32,"generation":u64,"principal":{...},"grants":{...}}` → `{"ok":true}` (or `{"ok":false,"error":"..."}`)
  - `{"op":"clear","slot":u16}` → `{"ok":true,"caps":{"<cap>":{"granted":u64,"refused":{"<word>":u64}}}}`
- **`crates/broker/src/audit.rs`**: `sanitize_usage_counts` filters
  `last_end.usage.caps` through the closed `CAP_WORDS` set: `not_granted`,
  `scope`, `rate_limit`, `budget`, `quota`, `concurrency`, `bad_request`,
  `too_large`, `revoked`, `upstream_error`, `upstream_timeout`, `other` (with
  at most 256 capability keys, plus `"(others)"`).
- **`crates/cap-front/src/lib.rs`**: per-guest unprivileged binary running as
  `cap_uid_base + slot` in a 32 MiB cgroup (`pids.max = 16`); enforces HTTP/1.1
  framing (`64` headers / `16 KiB`, `16 MiB` request body, `300 s` request
  timeout, `16` inflight requests), strips every `Capability-*` and
  `Capability_*` header, rejects HTTP/1.0 and close-delimited upstream
  responses, and opens a fresh connection to `front.sock` per request.
- **`crates/agent/src/bin/git_remote_cap.rs`**: pure-std static helper in the
  guest image implementing Git remote-helper `push` for
  `cap::github/<owner>/<repo>` → `/call/git.push/<owner>/<repo>`.

### 2.3 What ships here, and what does not *(added 2026-12-02, review finding `F-5`)*

Three things are easy to run together and are kept apart:

| | lives | changes when |
|---|---|---|
| **the gateway** (`hostside-gateway`) and its generic kinds (`backend`; later `http_route`, `git_*`) | this repository | the mechanism changes |
| **the menu**: which capabilities exist on a host, their upstreams and ceilings | the operator's deployment, with every other config (`/etc/hostside-gateway/config.toml`, and `conf_dir` fragments) | an operator adds or tightens a capability |
| **a tool**: a process behind a `backend` capability | its own repository, unit and user, public or private | its owner says |

So a private tool needs nothing of this repository but the contract
([docs/cap.md](../cap.md), *Writing a tool*): an HTTP/1.1 server on a Unix
socket that admits the gateway's uid, a fragment naming it, and a grant in the
broker's config. Nothing private is compiled in, named, or configured here.
The repository's own tool is `scripts/cap_tool.py`: the example, and the live
proof's.

---

## 3. Goals and non-goals

### Goals

- **G-16 Complete, self-contained Capability Gateway (`hostside-gateway`).** Ship a single
  unprivileged Rust binary (`crates/cap-gateway`) that speaks `register.sock`
  and `front.sock`, enforces menu ceilings and grant scopes/limits, and passes
  the live Firecracker KVM proof in `scripts/kvm_proof.sh`.
- **G-17 Three-tier extensibility without touching `hostsided`.** Support
  declarative HTTP route templates (`http_route`), external Unix/HTTP backends
  in any language (`backend`), and built-in Git adapters (`git_push`,
  `git_fetch`) from one unified menu/grant/quota/audit engine.
- **G-18 Least-privilege GitHub App authentication.** Mint and cache short-lived
  installation tokens scoped down to the single target repository and exact
  non-empty permission set required by each capability, alongside `0600`
  file-backed static credentials for general upstreams.
- **G-19 Private repository fetch and scoped push with zero guest tokens.**
  Extend `git-remote-cap` with streaming `fetch` (`git-upload-pack`) alongside
  `push` (`git-receive-pack`) so microVMs can clone, fetch, and push private
  repositories strictly within granted scopes.
- **G-20 Shared gateway for VMs and host agents.** Allow host processes to
  connect on dedicated `SO_PEERCRED`-checked Unix sockets under the same menu,
  quotas, and audit store, removing raw API tokens from host agent configs too.

### Non-goals

- **NG-16 LLM token-budget accounting in v1.** `llm.complete` streaming usage
  parsing and dollar-budget metering are deferred to a follow-up proposal once
  the core gateway, GitHub App auth, and backend forwarding are proven in use
  (an operator can already proxy a custom LLM meter behind a `backend` route).
- **NG-17 Content inspection or model-in-the-loop decisions.** The gateway parses
  only protocol framing, paths, headers, and Git pkt-line ref headers—never
  request semantics or code diffs (`P-2`: *parse to enforce, never to decide*).
- **NG-18 Mutating `/v1` `source.git` in `hostsided`.** Broker-managed
  `source.git` on `POST /v1/sandboxes` continues to run public clones over
  `hostside-proxy`. Private clones run inside the guest via `git clone cap::github/...`
  (bridging `source.git` to `cap::` is tracked as `Q-41`).
- **NG-19 Multi-host token federation in v1.** `hostside-gateway` runs on the same host as
  `hostside-runner` (`ADR-0008`). Multi-runner deployments run one `hostside-gateway` per runner
  host (or forward from a local gateway to a central backend over `backend`).
- **NG-20 Arbitrary raw TCP/WebSocket tunneling.** Every call through `hostside-gateway`
  remains bounded HTTP/1.1 (`P-11`).

---

## 4. Principles

`P-1`–`P-15` stand. Four more govern `hostside-gateway`:

- **P-16 One gateway, many backends.** `hostside-runner` connects to a single local
  `hostside-gateway` instance. Scaling to dozens of capabilities scales menu entries and
  optional backend services behind `hostside-gateway`, never sockets wired into
  `hostside-runner`.
- **P-17 Menu ceilings bound every grant; never fail-open.** A capability does
  not exist unless declared in `hostside-gateway`'s menu with explicit ceilings (`per_day`,
  `concurrent`, body/response caps). Grants may inherit or tighten menu ceilings
  but never widen them: `set` and `--check-config` fail loud, while `sync`
  applies valid slots and drops invalid capabilities fail-closed so one stale
  guest never bricks the host.
- **P-18 Mint the narrowest token possible, and never redirect with it.**
  Credentials are attached outbound only after authorization and quota checks
  succeed, never echoed in logs or errors, and outbound HTTP clients disable
  automatic redirects and require TLS whenever targeting public hosts.
- **P-19 Re-check on every request, cancel on revoke.** Identity (`SO_PEERCRED`)
  and grant membership are verified per request, and a `set` dropping a grant,
  a `clear`, or a `register.sock` disconnect cancels in-flight upstream requests
  immediately.

---

## 5. Adversaries, assumptions, hard walls, and known weaknesses

`ADV-1`–`ADV-9` stand. Three gateway-specific adversaries are added:

- **ADV-10 Path-traversal, query-smuggling, and redirect-leak caller.** A
  hostile guest sends `/call/github.pr/repos/org-a/..%2Fother-org/pulls`,
  `/call/web.fetch/read_secret` against `allow_prefixes = ["/read"]`,
  duplicate headers, or triggers an upstream `302` hoping to cross its `scope`
  or leak the gateway's `Authorization` header to an attacker-controlled server.
- **ADV-11 Git wire-protocol abuse.** A guest with `git.push` granted for
  `branch_prefix = "bot/"` crafts a `git-receive-pack` body containing multiple
  ref updates (one allowed `refs/heads/bot/fix`, one forbidden `refs/heads/main`
  or `refs/tags/v1`), `Content-Encoding: gzip`, `push-options`, a zero-OID
  delete, malformed pkt-lines, or a giant pack.
- **ADV-12 Backend header forgery, counter flooding, or SSRF via `hostside-gateway`.** A
  hostile guest sends `Capability-Agent: admin`, `Authorization: Bearer ...`,
  floods `/call/000`..`/call/255` to evict real capabilities from
  `last_end.usage.caps`, or tries to aim an `http_route` upstream at loopback,
  cloud link-local metadata, or private LAN or overlay-network addresses via DNS rebinding.

### Assumptions

- **A-15** `hostside-gateway` runs as a dedicated unprivileged OS user (`hostside-gateway`) whose
  secret files (`/etc/hostside-gateway/keys/*`, `0400`/`0600`) and SQLite database
  (`/var/lib/hostside-gateway/audit.db`, `0600`) are unreadable by any agent user,
  `hostsided`, or VM/proxy/front slot UID.
- **A-16** Any local `backend` service that trusts `Capability-*` headers
  listens on a Unix socket (or loopback endpoint with mutual auth) that admits
  only `hostside-gateway`'s UID (`SO_PEERCRED.uid == hostside-gateway`), and remains a bounded,
  non-reentrant leaf handler (`A-14`).
- **A-17** The host clock is NTP-synced within +-30 s so GitHub App RS256 JWTs
  (`iat = now - 60`, `exp = now + 480`) are accepted by GitHub.

### Hard walls

- **H-15 Strict credential containment, TLS, connect-time IP pinning, and
  no-redirect outbound HTTP.**
  - No credential file, minted GitHub App token, or `Authorization` header ever
    appears in an HTTP response body, error message, response header, audit row,
    Prometheus label, or journald log.
  - Outbound `http_route` and `git_*` clients use `hyper` + `tokio-rustls`
    directly (zero env proxies, `Policy::none()` redirects, no OpenSSL): they
    resolve the upstream host with a trailing dot (`name.`), judge every answer
    via `hostside_addr::judge_lookup(&answers, &own)` (including
    periodically refreshed `hostside_addr::interface_prefixes()`), connect
    `TcpStream::connect` directly to the **judged IP address itself** (no
    second DNS lookup / zero TOCTOU DNS rebinding), and perform TLS with the
    configured hostname for SNI and WebPKI certificate verification.
  - Whenever `allow_private = false` (the default on `http` and `github_app`
    upstreams), `base` / `api_base` / `git_base` MUST use `https://`. Plain
    `http://` or private IPs are permitted only when an upstream explicitly sets
    `allow_private = true` (which logs a prominent warning in `--check-config`
    and at startup) or `kind = "unix"`.
  - Outbound clients reject HTTP/1.0 and close-delimited upstream responses (so
    a truncated upstream response can never be re-framed by `hostside-gateway` as a
    complete chunked `0\r\n\r\n` body).
  - Startup and `--check-config` refuse any secret/PEM file with group or other
    permission bits set (`mode & 0o077 != 0`).
  *Test:* unit and integration tests covering redirect non-following, private-IP
  DNS refusal, connect-to-judged-IP without re-resolution, HTTP/1.0 and
  close-delimited upstream rejection, `http://` refusal when `allow_private =
  false`, `0644` secret-file refusal, and assertion that token substrings never
  appear in errors, audit rows, or tracing output.
- **H-16 Per-connection `register.sock` ownership, safe `sync` handoff, and
  fail-closed revocation.**
  - `register.sock` admits `SO_PEERCRED.uid == runner_uid` alone (default `0`).
  - Each `SlotRecord` is tagged with `conn_id`; the registry tracks
    `active_conn_id`. On a new connection's `sync`, `active_conn_id` advances to
    the new `conn_id`, valid slots atomically transfer ownership, and any
    subsequent `set`/`clear` arriving on a stale `conn_id != active_conn_id` is
    rejected/closed.
  - On `sync`, validation is **per-slot and per-capability**: valid slots apply
    normally; any individual capability failing menu/ceiling validation is
    dropped from that slot (fail-closed) with a loud error log and
    `hostside_gateway_sync_rejected_total` increment, and `sync` still returns
    `{"ok":true}` so one stale VM after a config tighten never bricks healthy
    VMs or blocks `CapRegistry`'s reconnect loop.
  - On `set`, any invalid capability, scope, or over-ceiling limit rejects the
    slot cleanly with `{"ok":false,"error":"..."}` (failing loud at VM create or
    `PUT /grants`).
  - On any `register.sock` EOF, every slot still owned by that `conn_id` is
    wiped immediately and its in-flight upstream requests cancelled. On `set`,
    any in-flight upstream request for a removed or narrowed capability is
    cancelled immediately. On `clear`, all in-flight requests for the slot are
    cancelled before returning `caps`.
  *Test:* integration tests proving stale-connection EOF does not wipe a newer
  `sync`, stale-connection `set`/`clear` is refused, `sync` with one stale slot
  preserves healthy slots while dropping the stale grant fail-closed,
  runner-crash EOF wipes slots and cancels a slow upstream call, and live
  `set(grants={})` / `clear` aborts in-flight upstream requests within 200 ms.
- **H-17 Exact path/prefix/placeholder normalization, fail-closed `Capability-Scope`,
  and uniform header stripping.**
  - On `front.sock`, any incoming request carrying a header whose normalized
    name (`to_ascii_lowercase().replace('_', "-")`) starts with `capability-` is
    rejected immediately with `500` (proving `hostside-gateway-front` stripped them). On
    direct `[agents.*]` sockets, any caller-supplied `capability-*` header is
    rejected with `400`.
  - Only origin-form request targets (`/...`) are accepted; paths containing
    `%` (any percent-encoding in path segments, including `%2e`, `%2f`, `%5c`),
    `\`, `//`, `.` or `..` segments, NUL, or control bytes are rejected with
    `400` (`bad_request`) **across all capability kinds** (`http_route`,
    `backend`, `git_push`, `git_fetch`), and the outbound request is built from
    a freshly reconstructed canonical path—never raw guest bytes.
  - Every `http_route` placeholder segment and every `git_*` `<owner>` / `<repo>`
    segment must be non-empty, `<= 128` bytes, `[A-Za-z0-9._-]`, and not `.` or
    `..`. `backend` `allow_prefixes` matches strictly on **segment boundaries**
    (`subpath == p || subpath.starts_with(&format!("{p}/"))`, with `"/"`
    matching any canonical path).
  - Unlisted query parameters are refused on `http_route` (and `backend` unless
    `allow_query = true` or `allow_query_keys` is configured).
  - All outbound adapters strip guest `Authorization`, `Host`, `Cookie`,
    `Proxy-*`, `X-Forwarded-*`, `Capability-*`/`Capability_*`, all hop-by-hop
    headers (`Connection` and every header named in `Connection`, `Keep-Alive`,
    `TE`, `Trailer`, `Upgrade`, `Transfer-Encoding`), and `Content-Encoding` on
    `git_push`/`git_fetch`. Upstream responses strip hop-by-hop headers and
    `Set-Cookie`.
  - Compact ASCII-escaped `scope` JSON is validated `<= 4 KiB` at
    `set`/`sync`/`--check-config`; a non-empty scope is **never** silently
    omitted from `Capability-Scope`.
  *Test:* adversarial parser tests covering `%2F`, `%2e%2e`, `..`, `//`, `\`,
  `/read_secret` against `allow_prefixes = ["/read"]`, spoofed
  `Capability-Agent` / `Capability_Sandbox` on both `front.sock` (`500`) and
  `[agents.*]` (`400`), oversized `scope` rejection at `set`, and unlisted
  query keys.
- **H-18 Pre-forward Git pkt-line policy enforcement.**
  - `git_push` and `git_fetch` allowlist outbound request headers strictly
    (`Content-Type`, `Accept`, `User-Agent`, `Content-Length`), reject any
    `Content-Encoding`, `Git-Protocol`, or method-override header, and enforce
    exact query strings (`service=git-receive-pack` on `git_push` GET,
    `service=git-upload-pack` on `git_fetch` GET, empty query on POST) and exact
    `Content-Type` (`application/x-git-receive-pack-request` /
    `application/x-git-upload-pack-request`).
  - On `POST .../git-receive-pack`, `hostside-gateway` buffers and parses the complete
    pkt-line command section (`<= 64 KiB` header, `<= pack_max_bytes <= 16 MiB`
    total, acquiring concurrency + global body-buffer budget before reading)
    **before** opening or writing to GitHub:
    - Reject special pkt-lines (`0001`–`0003`), malformed lengths (`< 4`),
      truncated lines, uppercase/mixed OID lengths (all OIDs must be lowercase
      hex of uniform 40 or 64 length), duplicate `\0` on line 0, any `\0` on
      lines `1..N`, or `push-options` capability (refused in v1 so no unparsed
      second pkt-line section can smuggle bytes before `PACK`).
    - Validate every `<refname>` with full `git-check-ref-format` rules (no
      `..`, `@{`, `//`, `/./`, leading `.` in a component, trailing `/` or
      `.lock`, space/`~`/`^`/`:`/`?`/`*`/`[`/`\`, control bytes, or duplicate
      refnames in one push).
    - Enforce `refs/heads/` prefix (or `refs/tags/` only when `allow_tags = true`
      and matching `tag_prefix` if set), matching `branch_prefix` (required),
      never matching `protected_refs` (default `["refs/heads/main",
      "refs/heads/master"]`), deletion refused (`new_oid == 0`) unless
      `allow_delete = true`, existing-branch update refused (`old_oid != 0 &&
      new_oid != 0`) if `allow_update_existing = false`.
    - Menu policy flags (`allow_tags`, `allow_delete`, `allow_update_existing`,
      `protected_refs`) are ceilings that grants may only tighten, never loosen.
    - Verify the bytes immediately after the flush `0000` start with `b"PACK"`
      when any `new_oid != 0`, or reach EOF immediately when all updates are
      deletes.
  - A single violating ref rejects the entire push with `403` before any byte
    reaches GitHub.
  *Test:* unit and integration tests covering multi-ref pushes (allowed +
  forbidden ref in one pack), `Content-Encoding: gzip`, `push-options`,
  `Git-Protocol`, tag pushes, zero-OID deletes, `.lock` / `@{` / duplicate ref
  names, trailing garbage after `0000`, and over-limit packs proving zero
  upstream requests are sent on refusal.
- **H-19 Least-privilege, owner-bound GitHub App token downscoping.**
  - Every `[upstreams.<name>]` of `kind = "github_app"` maps owners explicitly
    via `installations = { "<owner_lowercase>" = <installation_id> }` (or single
    `owner = "<owner_lowercase>"` + `installation_id = <id>`). There is **no**
    fallback to a default installation ID for an unmapped owner.
  - Every capability using a `github_app` upstream MUST declare a non-empty
    `permissions` map (e.g. `{ contents = "read" }`) and target a specific
    owner + repository; every `POST /app/installations/{id}/access_tokens`
    request explicitly passes `"repositories": ["<repo_lowercase_no_git>"]` and
    `"permissions": { ... }`. `hostside-gateway` never mints, caches, or reuses an
    installation-wide token.
  - *(Amended 2026-12-02, owner's decisions on the review of Stages 2–4.)* The
    `permissions` a menu may name are an **allowlist** of repository permissions
    (`contents`, `metadata`, `issues`, `pull_requests`, and `checks`, `statuses`,
    `actions` read-only; docs/cap.md, *Permissions*): `organization_*` permissions
    are not bounded by the one repository a token is minted for, and the earlier
    denylist let them, webhooks, `actions` write and `secret_scanning_alerts`
    through. An `http_route` never holds `contents = "write"`, so a repository's
    refs change only through `git_push` and its judge (`H-18`). A `git_push` with
    `allow_delete` needs `allow_update_existing` (a delete then a create moves a
    ref anywhere), in the menu and in a grant. A `git_push` names a
    `branch_prefix` (owner's decision, 2026-12-02, the second read):
    there is no push to any branch.
  *Test:* mock GitHub App API tests verifying RS256 JWT claims (`iss`, `iat`,
  `exp = iat + 540 <= 600`), unmapped-owner refusal, empty-permissions config
  refusal, exact `repositories` and `permissions` JSON body per capability,
  `.git` stripping and case-normalization, cache isolation between
  `(installation_id, repo, permissions)`, and early refresh before expiry.

### Known weaknesses

- **K-19 Non-fast-forward force-push detection on existing branches.** Git's
  smart-HTTP `git-receive-pack` wire format carries no explicit "force" bit;
  proving `<old-oid>` is an ancestor of `<new-oid>` requires the remote's full
  commit graph, which `hostside-gateway` does not mirror. Therefore, `hostside-gateway` enforces
  protected-ref bans (`main`/`master`), `branch_prefix` scoping, deletion
  refusal (`allow_delete = false`), and optional create-only branches
  (`allow_update_existing = false`). True non-fast-forward blocking on mutable
  branches relies on GitHub repository rulesets (or setting
  `allow_update_existing = false` so each push creates a fresh branch).
- **K-20 Single-host token concentration.** Concentrating upstream credentials
  and GitHub App private keys in `hostside-gateway` means compromising the `hostside-gateway`
  process compromises those credentials. Mitigated by running `hostside-gateway` as a
  hardened unprivileged unit (`hostside-gateway.service`), parsing untrusted VM HTTP
  framing first in disposable 32 MiB `hostside-gateway-front` processes (`P-12`), and
  downscoping every minted GitHub token to one repository and <= 1 h (`H-19`).
- **K-21 `git.fetch` response size and timeout bounds.** While `hostside-gateway-front`
  streams responses without the 16 MiB request cap, very large repositories can
  still hit `hostside-gateway-front`'s `REQ_TIMEOUT` (300 s) or `hostside-gateway`'s
  `response_max_bytes` ceiling (default 256 MiB). Shallow fetches (`--depth 1`)
  are recommended for large repos.
- **K-23 A push is code execution wherever the repository's CI runs on it.**
  *(Added 2026-12-02, review finding `F-1`.)* `H-18` judges which ref a push
  names, never what the commit holds, and cannot. If a workflow runs on a
  push to a branch a guest may write, or on a pull request from one, the
  guest's code runs there with whatever that workflow is given: its secrets,
  its token. The menu never carries the `workflows` permission
  (`--check-config` refuses it, `R-15`), so a guest cannot change a workflow's
  definition; what a workflow *runs* is the repository's own files. Grant
  `git.push` only on a repository whose push-triggered workflows hold nothing
  worth taking.
  *(2026-12-02, owner: "isn't this up to our github app configuration?")*
  **Which repositories** is: the App's installation is the list, GitHub
  holds it, and no key on this host can pass it. That is where the choice is
  made, and `hostside-gateway` needs no setting of its own for it. **What a push sets
  running** is not the App's to say: that is each repository's workflow
  files and Actions settings, and a push made with an App's token does start
  workflows (unlike one made with a workflow's own `GITHUB_TOKEN`). So the
  rule is one for installing: put the App only on repositories where a
  pushed `bot/*` branch runs nothing that holds a secret.
- **K-24 The menu is the outer wall; a grant's scope is the broker's word.**
  *(Added 2026-12-02, review finding `F-2`.)* A guest's grants reach `hostside-gateway`
  from `hostsided`'s config, carried by the runner as an opaque blob.
  `hostside-gateway` holds each to the menu's ceilings, and takes the rest on
  `register.sock`'s word. A broker that was taken could give its guests any
  capability on the menu, at its ceiling, with any scope. For a `github_app`
  capability that is bounded by `installations`, by an optional menu-level
  `repos` allowlist (`R-15`), and by which repositories the App is installed
  on, which is the wall that does not depend on this host at all.
- **K-25 A comment is a command where a repository runs chat-ops.**
  *(Added 2026-12-02, review finding `F-7`.)* A capability that posts text as
  the App (`github.comment`, a pull request's body) can say whatever the
  repository's bots obey. Free text is also a way out for data (`K-14`).
- **K-26 A tool is trusted with its own meaning.** *(Added 2026-12-02,
  review finding `F-3`.)* For a `backend` capability `hostside-gateway` enforces who is
  calling, which methods and paths, and how much. The grant's `scope` is
  forwarded, not enforced: a tool that ignores `Capability-Sandbox` and
  `Capability-Scope` gives every holder the same reach. A grant narrower than
  a menu entry is not offered; a narrower capability is another menu entry,
  which `hostside-gateway` does enforce.
- **K-22 Short-window burst limits reset on `hostside-gateway` restart.** In-memory
  `per_minute` and `concurrent` counters reset across restarts; daily quotas
  (`per_day`) are persisted in `daily_usage` inside `audit.db` and survive
  restarts cleanly.

---

## 6. Requirements and design

### 6.1 Configuration (`/etc/hostside-gateway/config.toml`) and `--check-config` (`R-15`)

All tables use `#[serde(deny_unknown_fields)]`. Menu capability names are
validated with `valid_cap_name` (`^[a-z0-9][a-z0-9._-]{0,63}$`, matching
`crates/broker/src/config.rs`). Every menu capability MUST specify explicit
non-zero ceilings (`per_day`, `concurrent`, and `body_max_bytes`/`pack_max_bytes`
`<= 16 MiB` for VM-callable capabilities, plus `response_max_bytes`).
`metrics_listen`, if set, MUST be a loopback IP (`ip.is_loopback()`). No two
listeners (`front_sock`, `register_sock`, `[agents.*].listen.path`) may share a
path.

`hostside-gateway --check-config [PATH]` validates all rules above, verifies secret/PEM
file permissions (`mode & 0o077 == 0`), validates route templates and
`github_app` `owner`/`installations` + non-empty `permissions`, validates all
static `[agents.*]` grants against menu ceilings and `<= 4 KiB` compact ASCII
scope JSON, warns loudly if any upstream sets `allow_private = true`, and exits
`0` without binding sockets.

```toml
db_path = "/var/lib/hostside-gateway/audit.db"
metrics_listen = "127.0.0.1:9474"        # loopback only; optional

[listen]
front_sock = "/run/hostside-gateway/front.sock"         # mode 0666; SO_PEERCRED -> SlotTable
register_sock = "/run/hostside-gateway/register.sock"   # mode 0600; SO_PEERCRED == runner_uid
runner_uid = "root"                           # UidSpec (name or numeric uid, default 0)

[audit]
retention_days = 30

# --- Upstreams (the only place credentials live) ---

[upstreams.github_app]
kind = "github_app"
app_id = 123456
# Map every allowed owner (lowercase) explicitly to its GitHub App installation ID:
installations = { "example-org" = 98765432 }
private_key_file = "/etc/hostside-gateway/keys/github-app.pem"   # mode 0400/0600
# Optional overrides for local mock testing (requires allow_private = true for loopback/http):
# api_base = "https://..."
# git_base = "https://github.com"
# allow_private = false

[upstreams.fetcher]
kind = "unix"
socket = "/run/fetcher/cap.sock"
timeout_secs = 60

[upstreams.example_api]
kind = "http"
base = "https://api.example.org"
auth = { kind = "bearer_file", file = "/etc/hostside-gateway/keys/example.token" }
timeout_secs = 30
# allow_private = false   # default false: https:// + global-unicast address rule enforced

# --- Menu (capabilities, routes, hard ceilings) ---

[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "github_app"
permissions = { contents = "read" }
ceiling = { per_day = 200, per_minute = 20, concurrent = 4, body_max_bytes = 2097152, response_max_bytes = 268435456 }

[capabilities."git.push"]
kind = "git_push"
upstream = "github_app"
permissions = { contents = "write" }
protected_refs = ["refs/heads/main", "refs/heads/master"]
allow_tags = false
allow_delete = false
allow_update_existing = true
ceiling = { per_day = 100, per_minute = 10, concurrent = 2, pack_max_bytes = 16777216, response_max_bytes = 1048576 }

[capabilities."github.pr"]
kind = "http_route"
upstream = "github_app"
permissions = { pull_requests = "write", contents = "read" }   # GitHub wants both to open one on a private repository
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
allow_headers = ["content-type", "accept", "x-github-api-version"]
ceiling = { per_day = 50, per_minute = 5, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."github.comment"]
kind = "http_route"
upstream = "github_app"
permissions = { issues = "write" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
allow_headers = ["content-type", "accept", "x-github-api-version"]
ceiling = { per_day = 100, per_minute = 10, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."web.fetch"]
kind = "backend"
upstream = "fetcher"
methods = ["GET", "POST"]
allow_prefixes = ["/read", "/ask", "/search"]
allow_query = false
ceiling = { per_day = 500, per_minute = 30, concurrent = 4, body_max_bytes = 1048576, response_max_bytes = 16777216 }

# --- Optional direct host-agent listeners (ADR-0008 pattern) ---

[agents.agent-b]
listen = { path = "/run/hostside-gateway/agents/agent-b/api.sock", uid = "agent-b" }
[agents.agent-b.grants."github.pr"]
scope = { repos = ["example-org/example-repo"] }
limits = { per_day = 20 }
```

*Amended 2026-12-02, as built in Stage 1 and for Stage 3:*

- **`conf_dir`**: an optional directory of `*.toml` fragments, each holding
  `[upstreams.*]` and `[capabilities.*]` tables alone. A fragment adds a name
  and never defines one again (§2.3).
- **Who may write the menu**: the config, `conf_dir` and each fragment must be
  root's or the gateway's own user's, and writable by their owner alone.
- **`description`** on a capability: one line, at most 512 bytes, shown to a
  caller by `GET /_grants`.
- **`per_minute`** is the one ceiling that may be left out.
- **Kinds not built are not config**: `http`, `github_app`, `http_route` and
  `git_*` are refused as unknown until their stage is built, so no deployed
  menu can name a capability the gateway would not enforce.
- **For Stage 3**: `--check-config` refuses `workflows` in any `permissions`
  map (`K-23`); a `github_app` capability may carry `repos = ["owner/repo", …]`
  as a ceiling on every grant's `scope.repos` (`K-24`). An entry may be a
  whole owner, `owner/*`, in that one form (`Q-44`): no other pattern, no
  `*` anywhere else. A grant's `owner/*` passes a `repos` ceiling only where
  the ceiling holds that same `owner/*`; a ceiling of named repositories
  admits no whole owner.

*Amended 2026-12-02, as built in Stages 2 and 3
([docs/cap.md](../cap.md), *The menu*, *Upstreams*, *Git*):*

- **A `backend`'s upstream is `unix` and nothing else.** `R-18b` allowed a
  tool on loopback HTTP. A tool is believed because its socket admits the
  gateway's uid alone (`A-16`); nothing reached over TCP can check who
  connects to it, so any local process could forge `Capability-*` headers
  to it. Not built, and refused by `--check-config`.
- **The `git_*` kinds go to a `github_app` upstream alone** (no static
  Basic auth to another Git host). **`installations` is the one form**
  (no single `owner` + `installation_id`).
- **`permissions`**: `read` or `write` alone. Refused whatever the level:
  `workflows` (`K-23`), `administration`, `members`, and any name with
  `secrets` or `administration` in it. A push needs `contents = "write"`,
  a fetch `contents`.
- **`allow_headers`** may not name `authorization`, `cookie`, `host`,
  `user-agent`, a framing or hop-by-hop header, `proxy-*`,
  `x-forwarded-*`, `capability-*` or a method override.
- **`ca_file`** on an `http` or `github_app` upstream: roots that replace
  the public ones for it.
- **A grant's scope is judged by its capability's kind when it is
  registered**: for `http_route` and `git_*`, a key the gateway would not
  enforce refuses the grant (review finding `F-3`).
- **A push's defaults are the narrow ones**: `allow_tags`, `allow_delete`
  and `allow_update_existing` are off unless the menu turns them on;
  `protected_refs` are compared without regard to case.

*Acceptance (`R-15`):* unit tests covering valid parsing, unknown-field refusal,
invalid capability names (`valid_cap_name`), secret-file mode `0644` refusal,
non-loopback `metrics_listen` refusal, duplicate listener path refusal,
`body_max_bytes == 0` or `> 16 MiB` refusal, empty `permissions` on `github_app`
refusal, `http://` refusal when `allow_private = false`, over-ceiling static
agent grants, and `--check-config` CLI exit codes.

### 6.2 Slot registration, `SO_PEERCRED` dispatch, `/_grants`, and cancellation (`R-16`)

- **Listener startup order & atomic permissions:** Bind and listen on
  `front_sock` (`fchmod 0666` before/at bind) and every `[agents.*]` socket
  (`0660`, inside tmpfiles setgid directory) **before** binding `register_sock`
  (`0600`), so `hostside-runner` connecting to `register_sock` always sees
  `front_sock` ready. Direct `[agents.*]` listeners enforce the same HTTP/1.1
  framing bounds as `hostside-gateway-front` (`64` headers / `16 KiB`, `30 s` header
  timeout, `16 MiB` body cap, `300 s` request timeout).
- **`register.sock` server:**
  - Verify `SO_PEERCRED.uid == runner_uid` on `accept()`; close unread
    otherwise. Read newline-delimited JSON up to 256 KiB per line.
  - Maintain `SlotTable` keyed by `slot: u16` and secondary index
    `uid: u32 -> slot`, tracking `active_conn_id`, per-slot `conn_id`,
    `generation`, `principal`, validated `grants`, `counters` (keyed ONLY by
    menu-declared capability names plus `"(others)"` for unknown `<cap>` calls,
    preventing counter-key eviction past `CAP_NAMES_MAX = 256`), and
    per-capability `CancellationToken`s.
  - **`sync`:** Advance `active_conn_id = conn_id`. Validate each slot and each
    grant individually: apply valid slots/grants atomically, drop any individual
    capability that fails menu/ceiling/scope validation (fail-closed) with an
    error log and `hostside_gateway_sync_rejected_total` bump, preserve `counters` for
    matching `(slot, uid, principal.session)`, cancel in-flight requests for
    removed slots/grants, and reply `{"ok":true}` (`H-16`).
  - **`set`:** Reject if `conn_id != active_conn_id`. Validate `principal`
    (`<= 128` printable non-whitespace ASCII) and every grant against menu,
    ceilings, and `<= 4 KiB` compact ASCII scope JSON. Any violation rejects the
    entire `set` with `{"ok":false,"error":"..."}` (`P-17`). On success, update
    slot, cancel in-flight requests for any removed or modified capability, and
    reply `{"ok":true}`.
  - **`clear`:** Reject if `conn_id != active_conn_id`. Remove slot, cancel all
    its in-flight requests, clean up per-sandbox `QuotaState`, and return
    `{"ok":true,"caps":<counters>}`.
  - **EOF on `register.sock`:** Wipe every slot still owned by that `conn_id`
    and cancel their in-flight requests (`H-16`).
- **`front.sock` and `[agents.*]` dispatch:**
  - Lookup caller via `SO_PEERCRED.uid` on every request (`403` if missing on
    `front.sock`).
  - Reject spoofed `capability-*` headers (`500` on `front.sock`, `400` on
    `[agents.*]`).
  - Support `GET /_grants` (returning `200` JSON listing the caller's active
    granted capability names and effective limits—uncounted in `counters`,
    non-sensitive, matching `0004` §7.4).
  - Route `/call/<cap>` and `/call/<cap>/<rest>` (everything else → `404`
    `bad_request`). If `<cap>` is not in the menu, bump `"(others)"`
    `not_granted` and return `403`. If `<cap>` is in the menu but not in the
    caller's active grants, bump `<cap>` `not_granted` and return `403`.
  - Run handler under `tokio::select!` with the slot/capability
    `CancellationToken` (`H-16`).
  - Every response sets either `Content-Length` or `Transfer-Encoding: chunked`
    (never close-delimited).

*Amended 2026-12-02, as built (review finding `F-6`, `F-11`–`F-15`):*

- **A stranger is closed unread.** On `front.sock`, a peer whose uid no slot
  is registered under is closed before a byte is parsed (not answered `403`):
  only registered fronts reach the parser of the process that holds the
  grants. A registered uid holds at most 64 connections, all of them together
  1024, and a connection there carries one request.
- **The uid is the connection's; the lookup is the request's.** The kernel
  fixes a connection's peer uid at `connect`. What is done for every request
  is the table lookup of what that uid holds (`P-19`).
- **A refusal says it is the gateway's**: `Capability-Refusal: <word>` and
  the body `{"error":"<word>","message":"…"}`. A tool's `Capability-*`
  response headers are stripped, so it cannot forge one.
- **`GET /_grants`** answers, for each capability held: `kind`,
  `description`, `call`, `methods`, `paths`, `query`, `limits`, `used_today`
  and `scope`. It is how code in a guest finds its tools.
- **Bodies**: one that says its length is judged first and passed on as it
  arrives; one that does not is read whole (within its limit, from a shared
  64 MiB of which one caller holds a quarter at most) before the tool is
  connected to, so a body over the limit never
  reaches a tool in part. The gateway writes the one `Content-Length` a tool
  sees.
- **A session is a holder**: a `set` whose principal differs from the slot's
  record starts its counters again and ends the old one's calls.
- **`upstream:<status>` is not an outcome.** The audit keeps `granted` or
  `refused:<word>`, the status, and how a granted call's answer ended (`ok`,
  `revoked`, `timeout`, `too_large`, `error`). A refusal's row is kept only
  while its caller is under 120 a minute.

#### Refusal-word and HTTP status mapping (aligned with `crates/broker/src/audit.rs::CAP_WORDS`)

`register.sock` `clear.caps.refused` emits ONLY `CAP_WORDS` keys so
`hostsided` records 100% of refusals without silent drops:

| `CAP_WORDS` key (broker + `hostside-gateway`) | HTTP status | Meaning |
|---|---|---|
| `not_granted` | `403` | Capability not in caller's active grants (or unregistered UID) |
| `scope` | `403` | Placeholder, `repos`, `allow_prefixes`, or Git ref policy violation |
| `rate_limit` | `429` | Per-minute burst limit exceeded |
| `quota` | `429` | Persisted UTC daily (`per_day`) quota exceeded |
| `concurrency` | `429` | Max concurrent in-flight calls exceeded |
| `bad_request` | `400` / `404` / `405` | Invalid path, `%`/traversal, bad method, unlisted query, malformed pkt-line |
| `too_large` | `413` | Request body / pack exceeds ceiling or grant limit |
| `revoked` | `403` / aborted | Active call cancelled by live revoke or `clear` |
| `upstream_error` | `502` | Upstream connection error, invalid framing, or GitHub token mint error |
| `upstream_timeout` | `504` | Upstream connect/response timeout |
| `other` | `500` | Internal error or `front.sock` unstripped `Capability-*` invariant failure |

*Acceptance (`R-16`):* integration tests driving `hostside-gateway` with `hostside-runner`'s
real `CapRegistry` + `hostside-gateway-front` + `hostsided`'s `audit::caps` verifier
covering `sync` (including partial invalid-slot resilience), `set`, live
narrowing, `clear` counter preservation through `broker.db`, unknown `<cap>`
flooding into `"(others)"`, `GET /_grants`, stale-connection EOF non-wipe,
runner-crash EOF wipe, and < 200 ms cancellation of a slow upstream on revoke.

### 6.3 GitHub App token minter and static auth (`R-17`)

- **Static auth (`bearer_file`, `header_file`, `basic_file`):**
  - Read secret file at startup and on `SIGHUP`, strip single trailing `\r?\n`,
    refuse empty files or files with `mode & 0o077 != 0` (`H-15`), wrap in
    `zeroize::Zeroizing<String>`.
- **GitHub App auth (`github_app`):**
  - Load RSA PEM private key (PKCS#1 or PKCS#8) at startup and on `SIGHUP`
    (verifying `mode & 0o077 == 0`), using `ring` for RS256 signing (avoiding
    OpenSSL and `rsa` crate's `RUSTSEC-2023-0071`).
  - Compute `now` once per JWT: `alg = RS256`, `iss = app_id`, `iat = now - 60`,
    `exp = now + 480` (540 s total lifetime, safely below GitHub's 600 s hard
    cap).
  - Resolve `<owner>` (ASCII-lowercased) strictly in `installations` (no
    fallback to a default installation ID); strip at most one trailing `.git`
    from `<repo>` and lowercase it.
  - Mint scoped installation token via the `H-15` hardened `hyper` +
    `tokio-rustls` client (`POST <api_base>/app/installations/{id}/access_tokens`)
    with `Authorization: Bearer <jwt>`, `Accept: application/vnd.github+json`,
    `User-Agent: hostside-gateway`, and JSON body:
    ```json
    {
      "repositories": ["<repo>"],
      "permissions": { "contents": "write" }
    }
    ```
  - **Token cache:** In-memory LRU map (cap `128` entries) keyed by
    `(upstream_name, installation_id, repo_lowercase, canonical_permissions_key)`.
    Stores `Zeroizing<String>` token and `expires_at` (RFC 3339). Refreshes
    proactively when `now + min(300s, ttl / 4) >= expires_at` (handles both
    1-hour GitHub tokens and short-TTL test mocks). `SIGHUP` reloads PEM keys
    and flushes/zeroizes the token cache.
  - **Singleflight deduplication:** Concurrent callers needing the same cache
    key share one in-flight mint request; mint failures (`404`/`422`/`5xx`) are
    not cached and map to `upstream_error` (`502`, never leaking GitHub's error
    body verbatim to callers).
  - **On `401` from upstream:** Evict that cache key once and retry minting once
    **only** for requests whose body is empty or already buffered in memory
    (e.g. `GET`, `git_push`, buffered `http_route`); streaming requests return
    the `401` after evicting the cache key so the next call gets a fresh token.

*Amended 2026-12-02, as built (`crates/cap-gateway/src/{secret,outbound,github,net}.rs`):*

- A secret or key file must be a regular file and **not a link**, owned by
  root or the gateway's user.
- `basic_file` holds `user:password` on one line; `header_file` names its
  header.
- A name whose last label is numeric is not a name (`127.1`,
  `2130706433`): resolvers read such forms as addresses.
- A failed TLS handshake ends the attempt; the next address is not tried.
- The mint's answer is checked: `repository_selection`, if present, must
  be `selected`, and `repositories`, if present, exactly the one asked for.
- **Every** call to a `github_app` upstream has its body whole before it
  is sent, so the one retry on `401` applies to all of them; there is no
  streaming request that returns the `401`.
- **A connection a call**: nothing is pooled.

*Acceptance (`R-17`):* unit & mock-server tests verifying RS256 JWT signature
and 540 s lifetime, unmapped-owner refusal, exact `repositories` + `permissions`
downscoping, singleflight deduplication under 16 concurrent calls, cache
isolation across repos and permissions, early refresh, `SIGHUP` key reload +
cache flush, and zero token leakage in logs/errors.

### 6.4 Capability kinds: `http_route`, `backend`, `git_push`, `git_fetch` (`R-18`, `R-19`)

#### `http_route` (`R-18a`)
- Matches canonical `/call/<cap>/<subpath>` 1:1 against `path_template` (e.g.
  `POST /call/github.pr/repos/<owner>/<repo>/pulls`).
- Validates method in `methods`, every placeholder segment (`H-17`), and query
  keys against `allow_query_keys` (empty by default).
- Evaluates grant `scope` (**all present scope constraints are ANDed**):
  - `repos = ["owner/repo", ...]` matches `"{owner}/{repo}"` (ASCII
    case-insensitive for `github_app` upstreams, exact otherwise).
  - Per-placeholder allowlists (`<placeholder> = [...]`) match the named
    placeholder.
  - Every capability using a `github_app` upstream (or declaring
    `github_repo_placeholder`) MUST have a non-empty grant `scope` constraining
    the target repository/owner (fail-closed regardless of placeholder name).
- Checks `Content-Length` and acquires `concurrent` + global body-buffer budget
  before reading the body (`<= min(grant.body_max_bytes, ceiling.body_max_bytes)
  <= 16 MiB`).
- Attaches outbound auth (static header or repository-scoped GitHub App token
  using `github_owner_placeholder` + `github_repo_placeholder`), forwards via
  the `H-15` hardened client, enforces `response_max_bytes` (aborting over-limit
  streams cleanly without emitting `0\r\n\r\n`), and strips hop-by-hop and
  `Set-Cookie` headers from the response.

#### `backend` (`R-18b`)
- Routes canonical `/call/<cap>` or `/call/<cap>/<subpath>` to an upstream of
  `kind = "unix"` or `kind = "http"` (loopback or `allow_private = true`).
- Enforces `H-17` canonical path validation (`%`, `..`, `//`, `\`, control
  bytes rejected), **segment-boundary** `allow_prefixes` matching
  (`subpath == p || subpath.starts_with(&format!("{p}/"))`), `methods`,
  `allow_query` / `allow_query_keys`, `body_max_bytes`, `response_max_bytes`,
  and quotas.
- Strips all guest auth/host/cookie/forwarding/hop-by-hop/`Capability-*`
  headers and stamps trusted principal headers (amending `0004` §7.4 to shorter
  canonical names):
  - `Capability-Agent: <agent>`
  - `Capability-Caller: vm` (or `host`)
  - `Capability-Name: <cap>`
  - `Capability-Sandbox: <sandbox>` *(VM callers)*
  - `Capability-Session: <session>` *(VM callers)*
  - `Capability-Scope: <compact ASCII JSON>` *(whenever `scope` is non-empty;
    already validated `<= 4 KiB` at `set`/`sync`/`--check-config`, never
    silently dropped)*
- Rejects HTTP/1.0 and close-delimited backend responses (matching
  `hostside-gateway-front`), strips hop-by-hop and `Set-Cookie` headers on the response,
  streams back with `Content-Length` or chunked framing, and cancels on revoke.

#### `git_push` and `git_fetch` + `git-remote-cap` fetch support (`R-19`)
- Both strip at most one trailing `.git` from `<repo>` and ASCII-lowercase
  `<owner>/<repo>` before scope matching (`grant.scope.repos`, mandatory
  non-empty allowlist), `installations` lookup, GitHub App token minting, and
  formatting `<git_base>/{owner}/{repo}.git/...`.
- **`git_push`** accepts only:
  1. `GET /call/<cap>/<owner>/<repo>/info/refs?service=git-receive-pack`
  2. `POST /call/<cap>/<owner>/<repo>/git-receive-pack` (`Content-Type: application/x-git-receive-pack-request`, empty query)
  - On `POST`: enforces all `H-18` rules (strict header allowlist, no
    `Content-Encoding`, full pkt-line + `git-check-ref-format` + `branch_prefix`
    + `protected_refs` + `allow_delete` + `allow_update_existing` + `allow_tags`
    + `pack_max_bytes <= 16 MiB` + `PACK` header check) **before** opening the
    upstream connection.
  - Mints a `contents: write` GitHub App token for `<repo>` (or uses configured
    Basic auth) and forwards with `Authorization: Basic base64("x-access-token:"
    + token)`.
- **`git_fetch`** accepts only:
  1. `GET /call/<cap>/<owner>/<repo>/info/refs?service=git-upload-pack`
  2. `POST /call/<cap>/<owner>/<repo>/git-upload-pack` (`Content-Type: application/x-git-upload-pack-request`, empty query)
  - Enforces `body_max_bytes` (default 2 MiB for `want`/`have` negotiation) and
    streaming `response_max_bytes` (default 256 MiB).
  - Mints a `contents: read` GitHub App token for `<repo>` and streams the
    response back chunked.
- **`git-remote-cap` extension (`crates/agent/src/bin/git_remote_cap.rs`):**
  - Strip at most one trailing `.git` from `<repo>` in `parse_github_url` so
    both `cap::github/owner/repo` and `cap::github/owner/repo.git` work
    uniformly.
  - Advertise `fetch`, `push`, and `option` in `capabilities`:
    - Handle `option depth <n>` (positive integer) → `ok`; reply `unsupported`
      for all other options (`dry-run`, `atomic`, `progress`, `verbosity`,
      `force`, etc.) so unhandled flags never silently succeed.
  - Route `list for-push` **strictly** to `/call/git.push/<owner>/<repo>/info/refs?service=git-receive-pack`
    and `list` **strictly** to `/call/git.fetch/<owner>/<repo>/info/refs?service=git-upload-pack`
    (no cross-fallback).
  - In `parse_info_refs_pkt`: extract `symref=HEAD:<target>` from the first
    line's capability list and emit `@<target> HEAD` in `list` output (so
    `git clone` checks out the default branch), and skip peeled tag lines ending
    in `^{}`.
  - Handle `fetch <oid> <name>` batch: build `git-upload-pack` pkt-line
    negotiation (`want <oid> side-band-64k ofs-delta` + optional `deepen <n>` +
    local `have` lines + `done`), POST to `/call/git.fetch/<owner>/<repo>/git-upload-pack`,
    **stream** the HTTP/1.1 response incrementally (removing the 16 MiB
    in-memory response buffer cap for `fetch`):
    - Parse `shallow <oid>` / `unshallow <oid>` pkt-lines and update
      `$GIT_DIR/shallow` when shallow clones are requested.
    - Skip spawning `git index-pack` if the server sends `ACK` / empty pack
      (when local `have` already covers `want`).
    - Demux `side-band-64k` frames (`\x01` → pipe to `git index-pack --stdin
      --fix-thin`, `\x02` → `stderr`, `\x03` → return error) and emit the
      terminating blank line on `stdout`.

*Amended 2026-12-02, as built:*

- **Every header of a Git call is the gateway's own** (`User-Agent`,
  `Accept`, `Content-Type`); none of the caller's goes on, which is
  stricter than `H-18`'s allowlist.
- **`shallow` lines are taken** before a push's commands (a push from a
  shallow clone sends them); a push certificate is refused; capabilities
  are an allowlist; at most 256 commands.
- **The helper emits a tag's peeled line** after the tag (so `git fetch`
  follows new annotated tags), and **fails** a fetch that asks for
  `--deepen`, `--shallow-since` or `--shallow-exclude` rather than fetch
  something else in silence (Git itself carries on after `unsupported`).
  A sha256 repository is refused.
- **The day's count is taken last** (`R-20`), after a push is judged: a
  refused request spends nothing of it (from a review).

*Acceptance (`R-19`):* local end-to-end tests running real `git clone`,
`git clone --depth 1`, `git fetch`, and `git push` (with and without `.git`
suffix) through `git-remote-cap` → `hostside-gateway` → a local bare repo served by
`git http-backend`, covering default-branch checkout via `symref`, shallow
`$GIT_DIR/shallow` integrity, incremental no-op fetch, allowed branch push,
blocked `main`/tag/delete/prefix pushes, `--dry-run` refusal via `unsupported`,
and > 16 MiB fetch streaming.

### 6.5 Quotas, 30-day private audit, and observability (`R-20`)

- **Quota enforcement (stored in `QuotaState`, separate from `SlotRecord` so
  `set`/`sync` never resets active semaphores, with RAII cleanup on `clear`):**
  - `concurrent`: semaphore per `(sandbox, capability)` for VMs and per
    `(agent, capability)` for host callers, plus optional per-agent ceiling
    (`429 concurrency`). Checked and acquired **before** reading request bodies,
    paired with a global gateway body-buffer budget (64 MiB total, a quarter
    at most to one caller).
  - `per_minute`: in-memory sliding 60 s window per `(sandbox, capability)` for
    VMs and `(agent, capability)` for host callers (`429 rate_limit`).
  - `per_day`: UTC day counter per `(agent, capability)` persisted in a
    dedicated **`daily_usage(day_utc, agent, capability, count)`** table inside
    `audit.db` (separate from `cap_audit`), atomically checked and incremented
    via `spawn_blocking` / single DB writer actor **before** outbound dispatch
    (`429 quota`)—zero TOCTOU race and zero blocking of Tokio worker threads.
  - Grants omitting a limit field inherit the menu `ceiling` (`Q-37`); grants
    specifying a limit above `ceiling` are refused (`P-17`).
- **30-day private SQLite audit (`/var/lib/hostside-gateway/audit.db`, mode `0600`):**
  - Schema (`cap_audit`): `id`, `ts_ms`, `caller_kind` (`vm` | `host`), `agent`,
    `sandbox`, `session`, `capability`, `method`, `target` (bounded <= 256
    chars: normalized `owner/repo` or route path without query string—never
    query values, never request/response bodies, never credentials), `outcome`
    (`granted` | `refused:<CAP_WORD>` | `upstream:<status>`), `duration_ms`,
    `req_bytes`, `resp_bytes`.
  - Background sweep prunes `cap_audit` and old `daily_usage` rows past
    `audit.retention_days` (default 30) hourly.
  - CLI subcommand `hostside-gateway audit [--agent ...] [--sandbox ...] [--since ...]`
    escapes control characters on output (matching `crates/broker/src/admin.rs`).
  - **Shared logs (`G-9`):** journald/stderr logs closed words and counts only;
    upstream HTTP client errors are classified into closed error words (never
    logging raw `Display` text containing URLs, placeholders, or query params).
- **Prometheus metrics (`metrics_listen`, loopback only):**
  - `hostside_gateway_requests_total{agent,capability,outcome}`
  - `hostside_gateway_refusals_total{agent,word}`
  - `hostside_gateway_sync_rejected_total`
  - `hostside_gateway_active_slots`
  - `hostside_gateway_inflight_requests`
  - `hostside_gateway_github_token_mints_total{outcome}`
  - `hostside_gateway_register_connected` (`0` or `1`)

*Acceptance (`R-20`):* tests verifying concurrent `per_day` atomicity under 32
parallel requests (never exceeding `per_day`), `concurrent` and `per_minute`
enforcement across `set`/`sync`, SQLite `0600` permissions and 30-day pruning,
`hostside-gateway audit` control-char escaping, and zero sensitive strings in tracing
output.

### 6.6 Systemd unit, tmpfiles, and live KVM proof (`R-21`)

- **Socket directory via `tmpfiles.d` (NOT `RuntimeDirectory=`):**
  Add `deploy/hostside-gateway.tmpfiles.conf`:
  ```text
  d /run/hostside-gateway               0755 hostside-gateway hostside-gateway -
  d /run/hostside-gateway/agents        0755 root   root   -
  # d /run/hostside-gateway/agents/agent-b 2750 hostside-gateway agent-b -
  ```
  Using `tmpfiles.d` preserves `/run/hostside-gateway`'s directory inode across
  `systemctl restart hostside-gateway` so `hostside-runner`'s `ProtectSystem=strict` +
  `ReadWritePaths=... -/run/hostside-gateway` bind-mount never goes stale during hot
  restarts.
- **Systemd unit (`deploy/hostside-gateway.service`):**
  Unprivileged user `hostside-gateway`, `UMask=0007`, `StateDirectory=hostside-gateway` (`0700`),
  `ReadWritePaths=/var/lib/hostside-gateway /run/hostside-gateway` (plus operator-configured
  external backend Unix socket paths, e.g. `-/run/fetcher`),
  `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `ProtectSystem=strict`,
  `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`,
  `ProtectProc=invisible`, `MemoryDenyWriteExecute=true`,
  `SystemCallFilter=@system-service`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (`AF_NETLINK`
  for `hostside_addr::interface_prefixes()`), `Before=hostside-runner.service`.
- **Live KVM proof (`scripts/kvm_proof.sh`):**
  Run the real `hostside-gateway` binary (with `allow_private = true` on a local mock
  GitHub App + `git http-backend` bare repo + local Unix backend) under real
  Firecracker KVM proving end-to-end:
  1. `git clone cap::github/test-org/test-repo` and `git clone --depth 1` (`git.fetch`)
  2. `git push` to allowed `bot/smoke` branch (`git.push` → 200)
  3. `git push` to forbidden `main` branch (`git.push` → 403 before upstream)
  4. `http_route` call with scoped `{owner}/{repo}` + minted GitHub App token
  5. `backend` forwarding with trusted `Capability-Agent` / `Capability-Sandbox`
     / `Capability-Scope` headers and stripped spoofed headers
  6. `GET /_grants`, live `control revoke` cancelling an in-flight streaming
     `backend` call, `broker.db` recording `CAP_WORDS` refusals on `clear`, and
     `hostside-gateway` hot-restart preserving a running VM's grants via `register.sock`
     `sync`.

---

## 7. Implementation plan (phased)

*Amended 2026-12-02, as built: the order of work was Stage 1 (below, as
amended); the address rule's own crate (`crates/addr`); then Stages 2 and 3
together (the outbound client, the secret files and the token minter; the
`http_route`, `git_fetch` and `git_push` kinds; scope enforcement); then
Stage 4 (the helper's fetch, the image, the live proof).*

*Amended 2026-12-02 (review finding `F-4`): the first stage is the core **and**
the `backend` kind over Unix sockets. It is the part that needs no credential
and no network, and the part that carries tools, private ones included. It is
**built**: `crates/cap-gateway`, [docs/cap.md](../cap.md),
`deploy/hostside-gateway.{service,tmpfiles.conf,toml}`, and the live proof. Its unit
denies it every network but loopback. `backend` to an `http` upstream waits
for Stage 2's client. Before Stage 2, `address.rs` and `interfaces.rs` move
out of `hostside-proxy` into a crate of their own, so the process that holds tokens
links the address rule and not the proxy's parsers (review finding `F-10`,
amending `Q-42`).*

1. **Stage 1 — Core gateway skeleton (`crates/cap-gateway`):**
   Config parser + `--check-config`, `SlotTable` + per-connection `register.sock`
   (`sync` per-slot fail-closed, `set` fail-loud, `clear` + `CAP_WORDS` +
   `"(others)"` bucketing), `front.sock` + direct `[agents.*]` sockets +
   `GET /_grants`, `QuotaState` + `daily_usage` SQLite actor, 30-day `cap_audit`
   + `hostside-gateway audit` CLI, and Prometheus metrics.
2. **Stage 2 — Hardened outbound client & auth providers (`static` + `github_app`):**
   `hyper` + `tokio-rustls` client with `name.` lookup → `hostside_addr::judge_lookup`
   → connect-to-judged-IP → TLS SNI/WebPKI, `Policy::none()`, HTTP/1.0 and
   close-delimited rejection, `0600` secret/PEM loader with `SIGHUP` reload,
   `ring` RS256 JWT signer, and singleflight LRU `github_app` token minter
   (`Zeroizing`).
3. **Stage 3 — Capability kinds (`http_route`, `backend`, `git_push`, `git_fetch`):**
   Canonical path/placeholder/prefix enforcement (`H-17`), `Capability-*`
   assertion on `backend`, and full `git-receive-pack` pkt-line +
   `git-check-ref-format` validator (`H-18`) + streaming `git-upload-pack`.
4. **Stage 4 — `git-remote-cap` streaming `fetch` + image rebuild + live KVM proof:**
   Extend `crates/agent/src/bin/git_remote_cap.rs` (`fetch`, `option depth`,
   `symref`, `^{}` filter, streaming `side-band-64k` → `git index-pack --stdin`,
   `$GIT_DIR/shallow`), add `deploy/hostside-gateway.service` + `deploy/hostside-gateway.tmpfiles.conf`,
   rebuild `sandbox-base.ext4`, and verify all flows live in `scripts/kvm_proof.sh`.

---

## 8. Open questions

- **Q-37** — *answered (2026-12-01, review):* Every menu capability in `hostside-gateway`
  MUST declare explicit ceilings (`per_day`, `concurrent`, body/response caps);
  grants in `hostsided` omitting `limits` (matching existing
  `GrantCfg::limits` default `{}`) inherit the menu's `ceiling`, and any grant
  limit above `ceiling` is refused (`P-17`, `R-15`).
- **Q-38** — *answered (2026-12-01, review):* `per_day` is scoped per
  `(agent, capability)` in `daily_usage`; `concurrent` and `per_minute` are
  scoped per `(sandbox, capability)` for VMs and `(agent, capability)` for host
  callers, with an optional per-agent concurrency cap (`R-20`).
- **Q-39** — *answered (2026-12-01, review):* Include `option depth <n>` in
  Stage 4 (with `unsupported` for all unhandled options and explicit
  `$GIT_DIR/shallow` handling, `R-19`).
- **Q-40** — *answered (2026-12-01, review):* Require explicit owner-to-installation
  mapping (`installations = { "<owner_lowercase>" = <id> }`) with **no** default
  fallback for unmapped owners (`H-19`, `R-15`).
- **Q-41 Broker `source.git` for private repos:** Should `POST /v1/sandboxes`
  eventually accept `source.git.url = "cap::github/owner/repo"` (running
  `git clone` via `git-remote-cap` during create when `git.fetch` is granted)?
  *Working position:* defer to a follow-up after Stage 4 so Proposal 0005 leaves
  `hostsided` untouched.
- **Q-42** — *answered (2026-12-01, review):* `hostside-gateway` depends directly on
  `hostside-proxy` for `address::judge_lookup` and `interface_prefixes()` (with
  `AF_NETLINK` in `deploy/hostside-gateway.service` and connect-time IP pinning in `H-15`;
  `hostside-runner` continues to link neither).

- **Q-44 A whole owner in `scope.repos`?** — **answered (2026-12-02, owner:
  "sure"):** yes. A grant may name `example-org/*`, for a bot that works on
  its own forks: that one form and no other pattern (`R-15`). The owner must
  be in `installations` as for any repository (`H-19`), and where the menu
  carries a `repos` ceiling it must hold the same `owner/*`. What it reaches
  is every repository of that owner the App is installed on, so the
  installation is the wall behind it (`K-23`, `K-24`). For Stage 3.

---

## 9. Changelog

| Date | Change | Why |
|---|---|---|
| 2026-12-01 | Initial draft (`0005-capability-gateway.md`) | Specifying `hostside-gateway` (`crates/cap-gateway`) for host-side capability policy enforcement, GitHub App token minting, pluggable backends, and `git.push` + `git.fetch` |
| 2026-12-01 | Folded in independent adversarial review (`F-1`–`F-15`) | Aligned refusal words with `audit::CAP_WORDS` (`F-1`), made `sync` per-slot fail-closed (`F-2`), tightened `backend` segment-boundary prefixes & uniform `H-17` path/header rules (`F-3`), fixed `.git` suffix / case-folding / owner-bound `installations` / mandatory `permissions` (`F-4`), hardened `git-receive-pack` pkt-line & header allowlist (`F-5`), fixed `git-remote-cap` `fetch`/`symref`/`option`/`shallow` design (`F-6`), replaced `RuntimeDirectory=` with `tmpfiles.d` + `AF_NETLINK` (`F-7`), specified connect-to-judged-IP `hyper`+`rustls` client (`F-8`), separated `daily_usage` & `QuotaState` (`F-9`), added `"(others)"` counter bucketing + `GET /_grants` + `valid_cap_name` (`F-10`), made `Capability-Scope` <= 4 KiB fail-closed + global body budget (`F-11`), fixed JWT 540 s TTL / `ring` / `SIGHUP` (`F-12`–`F-15`), and settled `Q-37`–`Q-40`, `Q-42` |
| 2026-12-02 | Stage 1 built and proven (the core and `backend` over Unix sockets), and the proposal read against it (a review). Added §2.3 (what ships here), `K-23` (a push is code execution in CI), `K-24` (the menu is the outer wall), `K-25` (comments as commands), `K-26` (a tool's meaning is its own), `Q-44`; amended `R-15` (`conf_dir`, the menu's owner, `description`, kinds not built are refused, `workflows` refused, a `repos` ceiling), `R-16` (a stranger closed unread, the refusal header, `/_grants`, bodies, the audit's shape), §7 (Stage 1's scope; the address rule's own crate before Stage 2) | owner's request for an assessment and a start on the build: "i am not so fussed about engineering decisions, only really interested in capabilities we build and real honest security boundaries" |
| 2026-12-02 | `Q-44` answered (a whole owner, `owner/*`, is allowed; `R-15` says its one form). `K-23` amended: which repositories is the App's installation's to say, what a push sets running is each repository's. The stand-in `scripts/fake_cap_service.py` removed | owner's answers to the review's open items |
| 2026-12-02 | Stages 2 to 4 built. Amended `R-15`, `R-17`, `R-19` and §7 as built (a `backend` is a Unix socket and nothing else; every header of a Git call is the gateway's own; the day's count is taken last; a push's defaults are the narrow ones; the helper keeps a tag's peeled line and fails the fetch flags it does not honour). Status: built, not yet run against GitHub, not deployed | owner: "complete the work for proposal 005" |
| 2026-12-02 | Stages 2 to 4 reviewed as built (a review) and fixed the same day: `H-19` amended (a token's `permissions` are an allowlist of repository permissions; an `http_route` never holds `contents = "write"`; `allow_delete` needs `allow_update_existing`); the audit bounded and kept for a call whose caller hung up; a call whose caller stops reading cut on revoke and at 300 s; connection limits for host agents and a reserve on `front.sock`; a mint's answer must state its permissions; `ca_file` and the menu's files judged as read; rerouting and method-override headers never reach a tool or an API; `git-remote-cap` keeps server text to one line; a CI workflow runs the tests | owner: "we own the 0005 work"; the three policy calls are his (2026-12-02) |
| 2026-12-02 | Read again as merged (a second read): one caller holds at most a quarter of the room for request bodies read whole (`R-20`'s shared 64 MiB); the metrics listener serves 16 connections at once, each for 5 s at most. docs/cap.md gains a known gap: an `http_route`'s body is not read. `H-19` amended: a `git_push` must name a `branch_prefix` | owner: a fresh read of the merged work; the prefix and the documented gap are his calls (2026-12-02) |
| 2026-12-04 | Deployed on the first host with an empty menu, from `main` (the first run of `deploy/hostside-gateway.service` under systemd). Nothing had talked to GitHub yet; the live check was the next step. |
| 2026-12-04 | Run against GitHub itself, from a real guest on the first host, on one private scratch repository. One thing differed from this text and from `docs/cap.md`: a token that opens a pull request on a private repository needs `contents: read` beside `pull_requests: write` (GitHub answers `422`, "not all refs are readable", without it). §6's example menu is corrected. |

# The capability gateway (`hostside-gateway`)

*This is the design spec of what is built: the capability gateway, `hostside-gateway`
(`crates/cap-gateway`), the one process every guest's capability front
connects to. It is for engineers who configure the gateway's menu or work on
it. The client-facing summary is the [Ways out](../site/docs/src/channels.md)
page's *Capabilities*, and
[capabilities.md](../site/docs/src/capabilities.md) walks through it from
the sandbox's side. *What was proven* says how each part was shown. Where it
and the code disagree, that is a finding.*

By default a guest holds no credential and has no network of its own. What it may do
beyond its own disk is on a **menu**: named operations, each with a ceiling,
each carried out by a **tool** on the host. `hostside-gateway` is the one process
every guest's capability front connects to. For each call it answers three
questions and no others:

- **who is calling**: the kernel's word for the connection, never the
  caller's;
- **may they ask this**: the menu, and the caller's grant;
- **have they asked too much**: in flight, this minute, today.

A call that passes is carried out in one of two ways, by the capability's
**kind**:

- **`backend`**: it goes on to a tool with the caller's identity stamped
  on it. What the call *means* is the tool's to decide, and any credential
  it needs is the tool's own.
- **`http_route`, `http_api`, `git_fetch`, `git_push`**: there is no tool. The gateway
  itself reaches an upstream over the network and attaches a credential
  that only it holds: a static secret, or a GitHub App token minted for
  the one repository the call names. For these the gateway enforces the
  grant's scope itself.

A menu of `backend` capabilities alone holds no secret and reaches no
network. The other kinds are what make the gateway the host's one holder
of upstream credentials (`K-20`): what it will do with them is this
document.

## Who believes whom

```text
 guest: any process        /run/hostside/cap.sock
        │  HTTP/1.1, framed over vsock 1081
 hostside-gateway-front              one per guest, uid cap_uid_base + slot, holds nothing
        │  HTTP/1.1 on front.sock; a connection a request
 hostside-gateway                    one per host, its own uid: the menu, the grants, the counts
        ├─ HTTP/1.1 on the tool's socket, Capability-* headers stamped
        │    a tool        its own uid, its own credentials if it needs any
        └─ HTTPS to an upstream the menu names, the gateway's credential attached
             an API, a code host
```

| | believes | because |
|---|---|---|
| the gateway, of a caller on `front.sock` | nothing but its uid | the kernel reports it (`SO_PEERCRED`); the runner gave each slot a uid of its own and registered it before the front started |
| the gateway, of the runner | which slot is whose, and each slot's grants | `register.sock` admits the runner's uid alone |
| a tool, of the gateway | the `Capability-*` headers | the tool's socket admits the gateway's uid alone, a guest's own headers with `capability` anywhere in the name (any case, any separator: `Capability-Client`, `Capability.Client`, `Capability2-Client`, `X-Capability-Client`) are stripped by its front, one named `Capability-…` or `Capability_…` that reaches the gateway is refused, and a tool is sent none with the word in its name |
| an upstream, of the gateway | the credential | only the gateway holds it; a caller's own `Authorization` never goes on |
| a guest, of anything | nothing it need act on | it asks, and is answered or refused |

Two things follow, and are meant:

- **Everything in a guest holds that guest's grants** (proposal 0004,
  `P-15`). The gateway tells sandboxes apart, never processes inside one.
  Code that must not spend a grant runs in a sandbox that has none.
- **The menu is the outer wall.** A guest's grants reach the gateway from
  the broker's config, by way of the runner. The gateway holds each to the
  menu's ceilings, but it takes the runner's word for which sandbox holds
  which. So nothing belongs on the menu that the host's own services could
  not be trusted to hand out.

## The menu (`/etc/hostside-gateway/config.toml`)

[deploy/hostside-gateway.toml](../deploy/hostside-gateway.toml) is an example. Every table
refuses a key it does not know. `hostside-gateway --check-config PATH` checks every
rule below at once and binds nothing.

| key | |
|---|---|
| `db_path` | the audit and the day's counts; made `0600`, and a wider file is refused |
| `metrics_listen` | optional; loopback only |
| `conf_dir` | optional; a directory of `*.toml` fragments (below) |
| `[listen]` `front_sock`, `register_sock`, `runner_uid` | the two sockets, and the one uid that may register slots (default root) |
| `[audit]` `retention_days` | 30 |
| `[upstreams.<name>]` | where calls go, and the one place a credential is named: *Upstreams*, below |
| `[capabilities."<name>"]` | below |
| `[own]` | a trusted client's own capabilities (*below*): `allow_private`, optional and off by default; `sockets`, optional absolute directory for own Unix upstreams; `ceiling`, optional table of host limits for own capabilities |
| `[host_callers.<name>]` | a caller on the host: `listen = { path, uid }`, and `[host_callers.<name>.grants."<capability>"]`, each grant's `limits` a table of whole numbers as TOML writes them (`nan`, `inf`, a datetime, or an array in its place, refused by `--check-config` naming the key, since 2026-12-15). `[agents.<name>]`, its name until 2026-12-06, is not read: a file with it is refused, `<file>: `agents` is now `host_callers`, and the old name is not read: rename it`, at the check and at the start |

Every capability:

| key | |
|---|---|
| name | `^[a-z0-9][a-z0-9._-]{0,63}$`: the broker's rule for a grant's name, which it must match. Any name by the rule, `own.x` among them (proposal 0016, `R-102`): no prefix says whose a capability is. A trusted client's own capability may carry a menu entry's name; in its sandbox the name is then the client's (*A trusted client's own capabilities*, below) |
| `kind` | `backend`, `http_route`, `http_api`, `git_fetch` or `git_push` |
| `upstream` | one of `[upstreams.*]`, of a kind this capability's kind goes with |
| `description` | optional, 512 bytes: one line for a caller that asks what it holds |
| `ceiling` | optional, and every key of it optional (the owner's decision, 2026-12-06) — **this row and its defaults are a menu capability's rules, the host's; a client's own capability (a definition in a sandbox's own part) takes the own row below the table instead** (*A trusted client's own capabilities*): a key left out is its **kind's default** (the table below), so a capability with no `ceiling` holds its kind's, and `ceiling = { per_day = 50 }` holds 50 a day and the default of the rest. The keys: `per_day`, `per_minute`, `concurrent`, `body_max_bytes` (at most 16 MiB, the front's own cap; `pack_max_bytes` is the same key by a push's name), `response_max_bytes` (at most 1 GiB), `max_secs` (1 to 3600): none zero. `max_secs` is the longest one call may take, from the gateway reading its head to the last byte of its answer; left out it is 600 seconds for every kind of the menu (a client's own capability that leaves it out takes the host's limit (3600 s by default)). An operator may lower or raise any key, one at a time. `--check-config` prints, per capability, the ceiling in force and the keys that took the default. **A config written before that decision keeps its meaning:** a ceiling that gives the four keys that were required then (`per_day`, `concurrent`, `body_max_bytes`, `response_max_bytes`) and leaves `per_minute` out has no minute's limit, as it had none. In any other ceiling, `per_minute` left out is the kind's number — a client's own capability apart again: a `per_minute` its definition leaves out is the host's value (none by default) |

**Each kind's default ceiling.** The owner chose these numbers as the defaults (2026-12-06): strict rates, and sizes a tool can work with. A default is a security limit, never "unlimited", with exceptions since, each its own: HS-159 (proposal 0014, `R-77`), a **trusted** client's sandboxes do not take the kind's `per_day` (*Grants*, *A trusted client's day*, below); and HS-203 (2026-12-18, carried further on 2026-12-19), a capability a **client** supplies takes the host limits where its definition leaves a key out. [deploy/hostside-gateway.toml](../deploy/hostside-gateway.toml) writes each of its ceilings whole; its numbers are its own.

| kind | `per_day` | `per_minute` | `concurrent` | `body_max_bytes` | `response_max_bytes` | `max_secs` |
|---|---|---|---|---|---|---|
| `backend` | 200 | 10 | 2 | 65536 | 1048576 | 600 |
| `http_route` | 50 | 5 | 2 | 65536 | 1048576 | 600 |
| `http_api` | 50 | 5 | 2 | 65536 | 1048576 | 600 |
| `git_push` | 100 | 10 | 2 | 16777216 (`pack_max_bytes`) | 1048576 | 600 |
| `git_fetch` | 200 | 20 | 4 | 2097152 | 268435456 | 600 |
| a client's own capability, any kind | (the kind's, above; never applied) | none | 64 | 16777216 | 1073741824 | 3600 |

The last row gives the built-in defaults for the host's `[own] ceiling`: an optional table whose optional keys are `per_minute`, `concurrent`, `body_max_bytes`, `response_max_bytes`, and `max_secs`. The defaults and maxima are respectively no minute limit, 64, 16777216, 1073741824, and 3600. Each written value must be a positive whole number at or below its maximum; `per_day` and unknown keys are errors. For example, `ceiling = { per_minute = 600, concurrent = 64, max_secs = 3600 }` under `[own]`. `--check-config` prints the values in force. A definition may ask for a lower value; a written value over the host's is refused. Menu capabilities are unaffected. A call of an own capability spends no unit of a day. The front's 16-call bound and the gateway's shared request-body room can also refuse calls independently of these ceilings.

A **menu** ceiling that leaves `per_minute` out, and is not one of those written whole as before, therefore has a minute's limit — of a menu capability. A client's own capability is apart: a `per_minute` its definition leaves out is the host's value (none by default), and the old-ceiling reading never applies there (it needs `per_day`, which an own part refuses). `hostside-gateway --check-config` says it in one line per capability, after its rules hold and before the `ok:` line: `capabilities."<name>": ceiling in force: per_day = 50, per_minute = 5, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the http_route default: per_day, per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs` (a push's key is named `pack_max_bytes`; `none` when nothing took the default, and `per_minute = none` for a ceiling written whole as before 2026-12-06, without it).

**Whose count each limit is.** `per_day` is one number for the client and the capability: every sandbox of the client spends it, so jobs run side by side use up one day together. `concurrent` and `per_minute` are counted for each sandbox by itself, and for each capability: a client's capability and the menu's of the same name are two, with a window each, so one's calls never count against the other's when a name changes supplier at a resume (proposal 0016, `R-88`); each window is kept across a stop and a resume as any is. The table under *Limits* below says where each is kept.

`kind = "backend"` (upstream: `unix`): a call to a tool on this host.

| key | |
|---|---|
| `methods` | of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; at least one |
| `allow_prefixes` | the paths under `/call/<name>` that may be asked for, matched on **whole segments**: `/read` admits `/read` and `/read/x`, never `/readme`. `"/"` is every path |
| `allow_query` / `allow_query_keys` | any query, or these keys alone (as their bytes stand: a key that needs decoding matches nothing; and with a list, no raw `;`, which some servers read as a second `&`). Default: a query is refused |

`kind = "http_route"` (upstream: `http` or `github_app`): **one operation**
of an HTTP API.

| key | |
|---|---|
| `methods` | as above |
| `path_template` | `/repos/{owner}/{repo}/pulls`: a call's path under `/call/<name>` matches it **segment for segment**, a literal by equality, a `{placeholder}` by one segment of `[A-Za-z0-9._-]` (1 to 128 bytes). Nothing shorter, nothing longer |
| `allow_headers` | the caller's headers that go on (lowercase). **No other does.** Never `authorization`, `cookie`, `host`, `user-agent`, `content-length`, anything hop-by-hop, `proxy-*`, `x-forwarded-*`, anything with `capability` in its name, a method override, or a header some servers reroute a request by (`x-original-url`, `x-rewrite-url`, `x-override-url`, `x-original-host`, `x-host`, `x-forwarded`, `via`): `--check-config` refuses them |
| `allow_query_keys` | the query keys a call may carry, and no raw `;`. A key may not be in both `allow_query_keys` and `body_keys`. Default: a query is refused |
| (bodies) | a `GET` or a `HEAD` carries none: one that does is refused |
| `github_owner_placeholder`, `github_repo_placeholder` | on a `github_app` upstream, required: which placeholders name the repository a token is minted for |
| `permissions` | on a `github_app` upstream, required and never empty: the token's permissions, all of them (below). Never `contents = "write"`: a route reads a repository's contents and never changes them, which is a `git_push`'s alone |
| `repos` | on a `github_app` upstream, optional: a ceiling on every grant's `scope.repos` |
| `github_pull_head_prefix` | on a `github_app` upstream, optional: the head branches that are the capability's own (*Pull requests of one's own*, below). What may follow `refs/heads/`, by the rules of a push's `branch_prefix`, and like it **a grant may narrow it and never widen it**. Required by either of the next two, and refused alone: it would hold nothing |
| `github_pull_placeholder` | the ownership rule: which placeholder names a pull request. Taken only where the template begins `/repos/{owner}/{repo}/pulls/{p}` or `/repos/{owner}/{repo}/issues/{p}`, `{owner}` and `{repo}` being the two GitHub placeholders above and `{p}` this one: anywhere else the number is not a pull request's (`…/issues/comments/{id}` is a comment's). The `permissions` must hold `pull_requests`, at either level (the rule asks GitHub with the capability's own token), and **the ceiling in force must have a `per_minute`** (*Limits*): given, or the kind's default. Only a ceiling written whole as before 2026-12-06, with the four keys once required and no `per_minute`, has none, and the check refuses it here (`ceiling.per_minute: required with github_pull_placeholder`), as it always did |
| `github_pull_head_key` | which key of the body names the head of a new pull request: one of `body_keys`. A `POST` route whose template ends `/pulls` on a `github_app` upstream without it lets a caller open a pull request from any branch of the repository: allowed, and `--check-config` and the start both warn |
| `body_keys`, `no_mentions`, `body_values`, `body_require` | optional: the body rules (same section), each off unless set. `body_keys = ["body"]`: the body is a JSON object with these top-level keys and no other, each value a string, a number or a boolean. `no_mentions = ["body"]`: these keys' values hold no `@`. `body_values = { state = ["closed"] }`: the strings this key may be (1 to 32 of them, 256 bytes each at most). `body_require = ["organization"]`: these keys must be in the body. A key is `[A-Za-z0-9_-]{1,64}`, named once; a list is not empty. **`body_keys` is required by the others** (and by `github_pull_head_key`), which name only keys it lists. **Never on a capability whose methods include `GET` or `HEAD`**, which carry no body |

`kind = "http_api"` (upstream: `http`): **every path under a prefix** of an
HTTP API (HS-164, 2026-12-16). A `backend`'s matching of paths and query, and
an `http_route`'s headers and credential, in one entry.

```toml
[upstreams.jira]
kind = "http"
base = "https://jira.example.com"
auth = { kind = "bearer_file", file = "/etc/hostside-gateway/keys/jira.key" }
timeout_secs = 60

[capabilities.jira]
kind = "http_api"
upstream = "jira"
methods = ["GET"]
allow_prefixes = ["/"]
allow_query = true
```

| key | |
|---|---|
| `upstream` | required, of kind `http`. A `github_app` upstream is refused (the gateway mints that token itself, one repository at a time: use an `http_route`), and so is a `unix` one (a tool on this host is a `backend`) |
| `methods` | as above; at least one |
| `allow_prefixes` | required, at least one; exactly a `backend`'s: whole segments, `/read` admits `/read` and `/read/x` and never `/readme`, and `"/"` is every path |
| `allow_query` / `allow_query_keys` | exactly a `backend`'s. Default: a query is refused |
| `allow_headers` | exactly an `http_route`'s: the caller's headers that go on, and no other, none of the names an `http_route` refuses |
| `description`, `ceiling` | as every kind; the default ceiling is an `http_route`'s — the menu's rule: a client's own capability of this kind takes the own row under *Each kind's default ceiling* |

Nothing else: no body rules, no `permissions`, no `repos`, no `github_*` key
(each is an unknown key, refused). A grant of it takes **no `scope`** (a key in
one is `bad_scope`, as for an `http_route` whose template has no placeholder),
and `limits` as any grant does.

A call is `/call/<name>/<rest>`. It is refused unsent when its method is not
listed, when it is a `GET` or a `HEAD` with a body, when `<rest>` is under no
prefix (an empty `<rest>` is `/`), or when its query is not the menu's. It goes
on as an `http_route`'s does: the upstream `base`'s path in front of `<rest>`,
the upstream's `auth` in place of any credential of the caller's, the upstream's
`user-agent` (`hostside-gateway` unless it names one), the listed headers and no other, **no identity stamps**
(those are a `backend`'s alone), and a body on any other method as it comes: its
`content-type` goes on only if `allow_headers` lists it. The answer comes back as
an `http_route`'s, under the same limits.

**What it gives up against an `http_route`.** An `http_route` names one
operation, so a guest can do that and nothing else with the credential. An
`http_api` names a *part of the API*, and what the credential can do within it
is the **key's own scope at the provider**, not the menu's: the gateway does not
know the API's operations, it does not read a body, and it cannot tell a read
from a destructive call on one path. Use it where the API's own token is already
narrow (a read-only key, a key for one project) and one `http_route` per call
would be many entries for no added safety; keep an `http_route`, with body
rules, where the menu must be the boundary. `methods` is the one lever the
menu keeps, and it holds the HTTP method and nothing more: with `["GET"]` no
`POST`, `PUT`, `PATCH` or `DELETE` is sent, whatever the key could do. That
makes a reader only of an API whose `GET`s change nothing. One that acts on a
`GET` (a `/jobs/123/delete`) is still open to the guest, so there the key's own
scope, or an `http_route`, is what holds it.

`kind = "git_fetch"` and `kind = "git_push"` (upstream: `github_app`): Git
over HTTP with one repository (*Git*, below).

| key | |
|---|---|
| `permissions` | required: `contents = "read"` for a fetch, `contents = "write"` for a push |
| `repos` | optional: a ceiling on every grant's `scope.repos` |
| `branch_prefix` (push) | required: the branches a push may write, `refs/heads/<branch_prefix>…`, e.g. `"bot/"`. There is no push to any branch: without a prefix a release branch, `gh-pages` or a default branch of another name would be open to a guest, so `--check-config` refuses a `git_push` that names none |
| `allow_tags`, `tag_prefix` (push) | whether `refs/tags/…` may be written, and under which prefix. Default: no tags |
| `allow_delete` (push) | whether a ref may be deleted. Default: no. Needs `allow_update_existing = true`: a ref deleted can be created again at any commit, so a policy that deletes is one that moves refs, and must say so |
| `allow_update_existing` (push) | whether a ref that exists may be moved, forwards or back: the gateway does not look at history (see below). Default: no, a push may only create |
| `protected_refs` (push) | full ref names never written, whatever else allows them. Default: `refs/heads/main` and `refs/heads/master`. Compared without regard to case |

**Permissions.** A token is minted with exactly the capability's
`permissions` and for exactly one repository. They are **an allowlist**, and
`--check-config` refuses any other name or level:

| permission | levels |
|---|---|
| `contents` | `read`, `write` (`write` on a `git_push` alone) |
| `metadata` | `read` |
| `issues`, `pull_requests` | `read`, `write` |
| `checks`, `statuses`, `actions` | `read` |

Only repository permissions are on it: an `organization_*` permission is
not bounded by the one repository a token is minted for. Nothing on it can
change what CI runs or reads (`workflows`, `actions` write, variables,
environments), reach a secret (`secrets`, `secret_scanning_alerts`), open a
way out (webhooks, deploy keys) or forge a check (`checks`, `statuses`
write). A permission is added to the list in the code, on purpose.

**What GitHub asks for is not always what an operation's name suggests.** To
open a pull request on a private repository a token needs `contents = "read"`
beside `pull_requests = "write"`: with the second alone GitHub answers `422`,
"not all refs are readable" (seen against GitHub, 2026-12-04). The example
menu's `github.pr` holds both.

**A capability is named for what its caller needs.** Reading and writing
are two entries on one upstream, with their own methods, prefixes and
ceilings; a grant of the first is not a grant of the second. There is no
finer grant than a menu entry: to hand out less, write a smaller entry.

**The files' owner.** The config, `conf_dir` and each fragment must be
root's or the gateway's own user's, and not writable by a group or by
others. Whoever writes the menu decides what every guest may ask.

### Upstreams

| `kind` | keys | |
|---|---|---|
| `unix` | `socket`, `timeout_secs` | a tool on this host. Only a `backend` goes here, and a `backend` goes nowhere else: a tool is believed because its socket admits the gateway's uid alone, and nothing reached over TCP can check that |
| `http` | `base`, `auth`, `timeout_secs`, `allow_private`, `ca_file`, `user_agent` | an HTTP API. `base` is `https://host[:port][/prefix]`. `auth`, optional, is one of `{ kind = "bearer_file", file }`, `{ kind = "header_file", header, file }`, `{ kind = "basic_file", file }` (the file's one line being the token, the header's value, or `user:password`). A `header` with `capability` in its name is refused |
| `github_app` | `app_id`, `installations`, `private_key_file`, `api_base`, `git_base`, `timeout_secs`, `allow_private`, `ca_file` | GitHub as an App. `installations = { "<owner>" = <installation id> }` names every owner the gateway acts for, lowercase; an owner not there is refused, and there is no default. An installation is one owner's: the same id named twice is refused. `api_base` and `git_base` default to GitHub's own |

`timeout_secs` (1 to 300, default 60) is the wait for a response's head.

`user_agent`, on an `http` upstream alone, is the `user-agent` of every call
through it, an `http_route`'s and an `http_api`'s alike: for an API that wants
a caller to say who it is, as `user_agent = "example-bot/1.0
(+https://bot.example.com)"`. It is the operator's: not empty, no space at
either end, visible ASCII and spaces only, at most 256 bytes, or the load
refuses it (`upstreams.<name>.user_agent`). Without it the value is
`hostside-gateway`. A caller's own `user-agent` is dropped as ever and
`allow_headers` still refuses the name. The gateway does not tell the guest
the value, but it is no secret: an API that repeats a request's headers in its
answer shows it, so put no key in it. A
Git call keeps its fixed `git/…`, a `github_app` upstream's calls keep
`hostside-gateway`, and a trusted client's own `http` upstream has no such
key (`not_allowed`).

**How an upstream on a network is reached** (`H-15`; `crates/cap-gateway/src/outbound.rs`):

- **`https` and a name**, unless the upstream says `allow_private = true`.
  Plain `http`, or an address in place of a name, is refused by
  `--check-config` without it.
- **The address rule.** The name is looked up as an absolute name, and
  **every** answer must pass the rule the guests' proxy applies
  (`crates/addr`, [runner.md](runner.md), *The address rule*): global
  unicast, and none of this host's own addresses or on-link networks. One
  answer that fails refuses the name. The connection is then made to a
  judged address itself: there is no second lookup, so nothing can change
  between the judgment and the connection.
- **TLS** 1.2 or 1.3 to the configured name, verified against the public
  roots compiled into the binary, or against `ca_file`'s alone.
- **No redirect is followed.** A 3xx goes back to the caller as it is.
  The credential goes to the upstream the menu names and nowhere else.
- **No proxy, and nothing read from the environment.**
- **`allow_private = true`** turns the first two off for that upstream: it
  may be plain `http`, and may be on this host or its network. For a
  service of the operator's own, and for tests. `--check-config` and the
  start both warn.
- **The same rules for a trusted client's own upstreams**, which no table
  of the operator's writes: `https` and a name, the address rule, TLS to
  the configured name, no redirect followed, no proxy, a connection a call.
  The one difference is where `allow_private` comes from: an own upstream
  may not set it (`H-60`), and `[own] allow_private = true` in the
  operator's file lifts the first two rules for **every** own upstream, with
  the same warning (*A trusted client's own capabilities*, below).
- **A connection a call.** Nothing is pooled, so no response can be read
  on a connection another call left behind.

**Credentials** (`crates/cap-gateway/src/net.rs`, `secret.rs`, `github.rs`):

- **Files of the gateway's own.** A secret or a key must be a regular
  file (not a link), owned by root or the gateway's user, with **no
  permission for its group or for others**; otherwise the start and
  `--check-config` refuse it. `--check-config` reads every one, so run it
  as the gateway's user (`sudo -u hostside-gateway hostside-gateway --check-config …`): as root,
  a key owned by `hostside-gateway` is "neither root nor this process's".
- **`ca_file`**, which decides who is sent every credential of its
  upstream, is held to the menu's own rule: a regular file (not a link),
  root's or the gateway's user's, writable by its owner alone.
- **`SIGHUP`** reads every credential file again and forgets every minted
  token. A file that no longer reads leaves what was held in place, and
  is logged by its upstream's name. A token forgotten is not revoked at
  the code host: it stays good there until it expires (an hour at most).
  After a key is rotated because it was taken, revoke the App's tokens at
  GitHub too.
- **A GitHub App token** is minted for **one repository** and the
  capability's `permissions`, and no wider: never an installation-wide
  token (`H-19`). The App's key signs a short-lived assertion (9 minutes),
  which buys a token good for an hour. **The answer must say what the
  token is for**: the one repository asked for, and no permission beyond
  those asked. One that says more, or does not say, is refused and never
  used. Tokens are kept in memory, at most
  128, each used only for the repository and permissions it was minted
  for, and minted again before they expire. Callers that need the same
  token at once cause one mint.
- **A `401` from the upstream** to a minted token that is five seconds
  old or more: the token is forgotten and the call made once more with a
  fresh one, once. The one minted in its place is itself new, so a `401`,
  a `403` or a `404` to it is asked again as the next item says, if the
  call has repeats left; and the `401` that is then the last answer is
  the caller's, with its token forgotten. A call makes at most two
  mints (one after the first).
- **A `401`, a `403` or a `404` from the upstream to a token minted less
  than five seconds ago** is not yet the caller's answer. GitHub does not
  honour a token it has just made everywhere at once, and until it does
  it answers as if there were no such token (`401`) or as if the token
  could not reach its repository (`403`, `404`): a first `git push` to a
  private repository was seen to fail so, with a `404` to the request
  that had caused the mint. The same call is made again **with the same
  token**, after one second and then after two more. The call keeps the
  token in hand through the waits, so nothing that happens to the cache
  meanwhile (another caller's `401`, a reload, the oldest entry pushed
  out) can turn a repeat into a mint; nothing is forgotten and nothing
  minted for it, since a token minted in its place would be newer still.
  The third answer is the caller's, whatever it is, unless the token
  has turned five seconds old by then and the answer is a `401`: that
  takes the path of the item above (the token forgotten, one mint, one
  more request), once. Otherwise, if it is a `401` the token is
  forgotten then (if it is still the one held, not one a quicker caller
  minted since), and the next call mints its own. A token that turns
  five seconds old during the repeats is an old one from then on: a
  `403` or a `404` to it is the caller's answer. A repeat goes out with
  the token the call already holds, so for three seconds at most after a
  reload or an eviction a call that is waiting can still present the
  earlier token. One call is so at most four requests to its upstream (the
  first, two repeats, and the one with a fresh token after a `401` to an
  old token, the repeats being two for the call however they are
  spent), and at most two mints (one after the first); waiting three
  seconds at most. An answer that says the caller asks too much (it carries
  `Retry-After`, or `X-RateLimit-Remaining: 0`, in any of its values) is
  not asked for again, and neither is a `403` or a `404` to an older
  token: each is passed on at once; a `401` that says so is what it was
  before: the token forgotten, a new one minted, the call made once more.
  To its caller a call is one call, however many times it was made: one
  unit of the day, one row of the audit. The times and the count are the
  gateway's own; there is no setting for them. **A `401`, a `403` or a
  `404` that is true is therefore slow in a token's first five seconds**
  (*Known weaknesses*).
- **The gateway puts nothing of a credential** in a refusal, an error, a
  log line, an audit row or a metric. An upstream's own answer is passed
  on as it is (*Known weaknesses*).

**Fragments.** A file in `conf_dir` holds `[upstreams.*]` and
`[capabilities.*]` tables alone, and may add a name but never define one
again. This is how a tool that lives elsewhere ships: its own repository,
its own unit, and one fragment. Nothing of it need be in this repository.

### Registering the GitHub App

GitHub's form for a new App takes its fields from the link's query
string, so this link opens it filled in for the example menu
([deploy/hostside-gateway.toml](../deploy/hostside-gateway.toml): `git.fetch`, `git.push`
and `github.pr`):

<https://github.com/settings/apps/new?name=hostside-gateway&description=Tokens%20for%20the%20hostside%20capability%20gateway&url=https://github.com/storkme/hostside&public=false&webhook_active=false&contents=write&pull_requests=write>

For an organization's App the path is
`https://github.com/organizations/<org>/settings/apps/new`, with the
same query string.

- **What it fills in:** a private App with no webhook; `contents` and
  `pull_requests` read and write. GitHub adds `metadata` read itself.
  Every permission the link does not name is "No access", `workflows`
  among them. Read the form before creating: every field can still be
  changed there. Give the App no more than the menu's capabilities ask
  for, since a token is never wider than the App.
- **The name** must be one no account or App on GitHub already has:
  change `hostside-gateway` in the form.
- **By hand afterwards:**
  1. On the App's page, note the **App ID** (`app_id`) and generate a
     **private key**. Put the downloaded `.pem` where `private_key_file`
     says, as the gateway's user's alone (`0400`), and delete the
     download.
  2. Install the App on **only the repositories** guests should reach
     ("Only select repositories"). Where it is installed is the outer
     wall (*Known weaknesses*).
  3. The **installation id** is the number at the end of the
     installation's settings URL (`…/settings/installations/<id>`): it
     goes in `installations = { "<owner>" = <id> }`, the owner in
     lowercase.
  4. `hostside-gateway --check-config` as the gateway's user, and
     `hostside-check` as root (the broker's grants against this menu), then
     start or restart it.

## Grants

A grant is `{ "scope": {…}, "limits": {…} }`, both optional, for one
capability of the menu.

- **`limits`**: any of `per_day`, `per_minute`, `concurrent`,
  `body_max_bytes`, `response_max_bytes`. One left out is the ceiling's
  (for a trusted client's slot, a `per_day` the ceiling does not write is
  none: *A trusted client's day*, below).
  As the runner registers it, the object is read as serde reads the type: a
  key given as `null` is left out (the ceiling's number), and an array's items
  would be read as the keys in order, `per_day` first — which the config files
  refuse before it comes to that (below and *The menu*), so no such grant
  reaches the runner.
  `max_secs` is a capability ceiling, not a grant limit: a grant that names it is refused.
  `GET /_grants` shows it in each capability's `limits` object, with these five: the number in force for that sandbox's calls (the grant's where it gives one, else the ceiling's). A key with no limit is left out of the object: `per_minute` under a ceiling written whole as before 2026-12-06 without it, `per_day` for a trusted client's sandbox where neither the ceiling nor the grant writes one (below), and `per_minute` for a client's own capability when both its definition and the host leave it out (*A trusted client's own capabilities*: its other limits are the host's `[own] ceiling`).
  One above its ceiling, or zero, or a key the gateway does not know,
  refuses the grant: never clamped, never ignored (`P-17`). In the broker's
  config.toml, a grant's `limits` with a key the gateway does not know, or
  a value that is not a whole number, is refused earlier, by `hostsided
  --check-config` and at its start, naming the client, the grant and the key
  ([config-map.md](config-map.md)); a zero and a value above the ceiling
  are the gateway's alone, when the grant is registered, and
  `hostside-check`'s before that.
- **`scope`**: a JSON object, at most 4 KiB as compact ASCII JSON. What it
  means depends on the kind:
  - **`backend`**: the gateway does not read it. It is handed to the tool
    as it is, in `Capability-Scope`. An empty scope sends no header.
  - **`http_route`**: `repos` (below), and for any placeholder of the
    template a list of the values it may take: `{"number": ["12", "15"]}`.
    Every constraint present must hold. On a `github_app` upstream `repos`
    is required. Where the capability has `github_pull_head_prefix`, the
    grant may carry **`branch_prefix`**, the key a push's grant narrows
    by, and with a push's rule: it must begin with the menu's, so it
    tightens and never widens. One scope then serves a client's push and
    its routes: `{"repos": ["o/r"], "branch_prefix": "bot/agent-a/"}`. On
    a capability with no such prefix the key is one the gateway does not
    know. The body rules are the menu's alone: a grant can set, loosen or
    tighten none of them.
  - **`git_fetch`, `git_push`**: `repos`, required. A push's grant may also
    carry `branch_prefix`, `tag_prefix`, `allow_tags`, `allow_delete`,
    `allow_update_existing` and `protected_refs`, each of which **only
    tightens** the menu's: a prefix must begin with the menu's, a
    permission can be turned off and never on, protected refs are added.
  - For the kinds the gateway enforces, **a key it does not know refuses
    the grant**: a misspelt constraint is an error, never one that is
    silently off. So does `repos` on a route whose upstream is not a
    `github_app`: nothing there would hold a call to it.
- **Narrowed for one sandbox.** A client of the broker may narrow a grant's
  scope per sandbox with `narrow` ([SPEC.md](../SPEC.md), *Narrowing a
  grant's scope*); the broker checks the narrow against the configured
  scope and registers the effective one here, which the gateway judges as
  it judges any scope, against the menu.
- **Limited for one sandbox** (HS-159). A client of the broker may lower a
  grant's `per_minute` and `concurrent` per sandbox with `limits`
  ([SPEC.md](../SPEC.md), *Limits for one sandbox*); the broker checks each
  against the client's grant and registers the grant with those two keys in
  place of the client's. Here it is a grant's `limits` like any other,
  judged against the ceiling (`over_ceiling` above it). Both are counted per
  sandbox (*Limits*), so it holds that sandbox alone.
- **A trusted client's day** (HS-159, proposal 0014 `R-77`). A slot whose
  principal has `"trusted": true` (*`register.sock`*) is judged with no
  kind's default for `per_day`: its `per_day` is the grant's where it gives
  one (not over a ceiling that writes `per_day`), else the ceiling's where
  the menu writes it, else none. A grant's `per_day` over the kind's
  default on a ceiling that writes none is then not `over_ceiling`. With
  none the calls are still counted (`used_today`, the store's
  `daily_usage`) and never refused for the day; a count the store cannot
  take still refuses (`quota`), as for any. Every other key of a menu
  capability keeps the kind's default, `per_minute` among them; a client's
  own capability has no `per_day` at all and takes the host's `[own]
  ceiling` for the rest (*A trusted client's own capabilities*). `--check-config` judges the menu
  alone, with no client in it, so its `ceiling in force` line still names
  the kind's `per_day`: for a trusted client's sandboxes it does not hold.
  Host callers are never trusted.
- **`repos`**: a list of `owner/repo`, or, in that one form, a whole
  owner: `owner/*`. No other pattern. Names are compared lowercased, a
  trailing `.git` taken off. Where the menu's entry has `repos` of its
  own, a grant's must be inside it, and a whole owner is inside only the
  same whole owner. **A whole owner is every repository of that owner the
  App is installed on**: where the App is installed is the wall behind it.

Where they come from:

- **A guest's**: the broker's config (`[clients.<name>.grants]`,
  [SPEC.md](../SPEC.md)). The broker picks which of them a sandbox holds
  and sends them to the runner, which registers them here. A client can
  choose among its own grants by name and can never write one.
- **A host caller's**: `[host_callers.<name>.grants]` here, checked when the
  config is.

## `register.sock`: the runner's side

Mode `0600`, and the peer's uid must be `runner_uid`: any other peer is
closed unread. JSON lines, 256 KiB at most each, one answer a line. The
runner's client is [runner.md](runner.md), *The capability front*.

| line | answer | |
|---|---|---|
| `{"op":"claim","instance":n,"slots":[[slot,generation],…]}` | `{"ok":true}` or `{"ok":false,"error":"…"}` | what the runner holds, each slot with the generation it last set it with, and which runner process it is: `instance` is a random number the runner process picks once when its registry starts and sends in every claim, because a generation is one process's own count from zero (two runner processes on one host, a fault already, can each have slot 0 at generation 1), and the gateway keeps a claimed slot only when the record was set under the claiming process's `instance`, never another's. In one step: the connection becomes the one whose words count; every slot in the table that the list names, by number **and** generation **and** `instance`, is kept exactly as it is (its grants, so a call in flight under them goes on, and its counters) and becomes this connection's; every other slot, unlisted, listed with another generation or set by another runner process, is removed and every call under it ends. An empty list is valid and clears the table. A list that is not `[slot, generation]` pairs, names a slot twice, or comes without `instance` or with one that is not an unsigned integer, is refused whole (`claim: slots: not [slot, generation] pairs`, `claim: a slot twice`, `claim: instance: not an unsigned integer`) and changes nothing. So is a claim under an `instance` other than the one the connection holding the registration claimed with, while that connection has not ended (`claim: another runner holds the registration`: *One runner at a time*, below). The runner's `set` for each claimed slot follows (*A reconnect*, below) |
| `{"op":"set","slot":n,"uid":n,"generation":n,"principal":{"client","sandbox","session"[,"trusted":true]},"grants":{"<capability>":{…}},"own_grants":[…],"own":{…}\|null[,"renew":true]}` | `{"ok":true}` or `{"ok":false,"error":"…"}` | one slot registered or changed. Refused **whole** if any part does not pass, and then nothing changes. A refused grant's `error` is `grant <name>: <word>`: the name as the runner sent it, and why in one closed word (`unknown_capability`, not on the menu; `bad_grant`, `bad_scope`, `scope_too_large`, `bad_limits`, `over_ceiling`: *Grants* above). A refused `own` part's is `own: <where>: <word>`, from a closed list that quotes nothing of the part (*A trusted client's own capabilities*, below). `grants` is the menu's alone; `own_grants` (required, `[]` when none) names the part's capabilities the slot is granted, each of them in that line's part (HS-206; *One name, one capability*, below). A line without `own_grants`, or without `own`, is refused. The runner answers a create with the two ([runner.md](runner.md), *A client's own capabilities*); the broker hands both to the client (SPEC.md, *Capabilities*); the gateway's log records the word and, for an over-limit refusal, the key and the two numbers |
| `{"op":"clear","slot":n}` | `{"ok":true,"caps":{…}}` | the slot's end; `caps` is its counters (*Counters*) |
| `{"op":"counts","slot":n}` | `{"ok":true,"caps":{…}}` | the slot's counters so far, the same shape as `clear`'s; `{}` for a slot not held. It reads and changes nothing (HS-59: a running session's counts for its own client, SPEC.md *The network counts*). A connection that is not the latest is refused, as for `clear`. Not logged |

- **A connection owns what it wrote.** Its end removes the slots it wrote,
  and those a `claim` handed to it, and ends their calls: a runner that
  died holds no grants, and no own capabilities. A connection that is no
  longer the latest to have claimed is refused its `set` and `clear`, and
  its end takes nothing of the newer one's (`H-16`).
- **A uid is one slot's.** A `set` naming a uid another slot holds is
  refused. Uid 0 is refused. A principal's fields are 1 to 128 printable
  ASCII bytes with no space.
- **A change ends what it touches.** A grant that is removed, or whose
  scope or limits change, ends every call in flight under it; so does its
  slot's `clear` and its connection's end. A grant that comes through a
  `set` unchanged is not touched, and its calls go on; a slot a `claim`
  names keeps its grants, its counters and its calls as they are, and the
  runner's unchanged `set` after the claim keeps them too. The slot's own
  capabilities are kept, replaced and ended by the same rule, by the
  `own` part of the `set` (*below*). The gateway is the one that ends a
  call for a grants change: the runner does not reset the guest's front for
  one (proposal 0016 stage 4), so a call under another capability, on
  another tunnel or on the same one, goes on. The front is reset, every
  tunnel ending whatever it carried, for a revoke of the sandbox and at the
  session's end, and for nothing else. A grant's time limit (SPEC.md, *A
  grant with a time limit*) is the broker's alone: when it passes, the
  runner and the gateway see an ordinary grants change without that grant.
- **A new session is a new holder.** A `set` whose principal differs from
  the slot's record starts its counters again, ends the old one's calls,
  and drops its own capabilities: they were that session's.
- **One runner at a time.** The gateway keeps, for each connection that
  has made a successful `claim` and has not ended, the `instance` of that
  claim; and while one such connection stands, a `claim` under another
  `instance` is refused whole, changing nothing:
  `{"ok":false,"error":"claim: another runner holds the registration"}`.
  The holder's slots stay as they are, calls and counters included, and
  its `set` and `clear` are still taken; the refused connection's words
  count for nothing, and its end takes nothing. A claim under the
  **same** `instance` as the holder's, on a second connection, is taken
  as it always was: that is the runner reconnecting before the old
  connection's end has been seen, the newer connection is the one whose
  words count (`H-16`), and the gateway cannot tell it from a second
  process that guessed the number, which is why `instance` is random.
  What frees the registration is the holder's connection ending: the
  next claim, under whichever `instance`, is taken. **A restart of the
  runner** therefore looks like a claim or two refused: the new process
  picks a new `instance`, and its first `claim` can reach the gateway
  before the old process's connection has ended, and is answered with
  the refusal above. The runner takes it as any refused `claim`: one
  line in its log (below, under *Metrics*), nothing registered, and the
  next try a tenth of a second later; the first claim after the old
  connection's end is taken, and every slot is set as after any
  reconnect. A create that arrives in that moment fails as a create
  during any reconnect does, `boot_failed`, its cause in the runner's
  log alone ([runner.md](runner.md), *The API*). The gateway's own log has
  the refusal too, at `WARN` (`claim refused`): the connection's number,
  how many slots the claim named, and `reason`, the closed phrase, as the
  answer worded it.
  **What this does not do.** It holds while the holder's connection is
  open, and no longer. The gateway knows a caller by its uid, and a
  guest's front runs as its slot's uid whichever runner started it; so if
  an operator runs two runner processes over one range of uids and one
  gateway, and the first one's connection ends while its guests live on
  (or the gateway restarts and both reconnect), the second can register
  under uids the first one's guests still run as, and such a guest is then
  served the second runner's grants. No registration can close that: the
  gateway cannot see which runner a front belongs to. It was as true of
  the single `sync` line this sequence replaced. What holds the line is
  the runner's own lock (HS-194): from its start — before it registers
  anything, before it cleans up what a dead runner left, before any
  guest — to its exit, the runner holds an exclusive lock on one byte per
  uid of its range (`[cap_uid_base, cap_uid_base + slots)`) in
  `runner-uids.lock` in the directory of `register.sock`, and a second
  runner over a range that overlaps refuses to start with one line
  naming the range, the file and that another runner holds it; ranges
  apart both run. Every runner also locks all its ranges, the guests', the
  proxies' and these, in `host-uids.lock`, one file for the host, whatever
  its gateway and with capabilities off too ([runner.md](runner.md), *Where it runs, and as
  whom*, *One runner for its uids*). Two things stay open. Runners in
  different mount namespaces (one in a container, one on the host) do not
  see each other's host file; they meet only in a gateway directory they
  share. And the gateway's own uid owns that directory and can remove its
  file: a lock is of the file's inode, and a file made after it locks
  nothing. The rule an operator must keep is still **one runner for one
  range of uids**.

**A reconnect** (*proposal 0013*, stage 1). The runner keeps one connection
open; when the gateway restarts or the connection drops, the runner
connects again and, on that connection, sends `claim` with its `instance`
and the `(slot, generation)` of every sandbox it is running, then one `set`
for each, in slot order, each the line it sends at a create and each a round
trip. The `instance` is the runner process's own, picked at random once at
its start and the same on every connection: the gateway keeps a claimed slot
only if this process set it, so a claim never carries over a record that
another runner process set (the same slot and generation by chance): that
record is removed. (That is all it does; *One runner at a time*, above,
says what two runners over one range of uids can still do — and the
runner's `runner-uids.lock` refuses the second at its start, before any
claim of it reaches the gateway.) The connection counts as established only when the
claim and every `set` have been answered: a connection error, a timeout or
a refused `claim` at any point fails the whole sequence, and the runner
drops the connection and starts again from the `claim` (every tenth of a
second until one succeeds; a refused `claim` is one line in its log, under
*Metrics* below, with the gateway's words); a prefix is never taken for a
finished one.
The sequence has no bound of its own: it is `1 + slots` round trips, each
under the reply timeout (5 s), and a `clear` more for each `set` the
gateway refuses, so a gateway that answers every line in time is let
finish however many slots there are, and a slow one holds a reconnect for
as long as it is slow. A `set` the gateway refuses in the sequence is that
slot's affair alone: the runner logs one error line (below, under
*Metrics*, the line an operator matches on) naming the slot and the
gateway's word, sends `clear` for the slot so nothing stale stays
registered under it, keeps the slot in its own map (it is claimed and
asked for again at the next reconnect), and goes on with the next slot, so
one stale guest after the menu tightened does not take the others' grants
with it. The entry's generation is the one it was set with, so a slot the
gateway still holds as it was, set by this process, is kept, not made
anew, and its calls and counters survive the reconnect.

**A reply lost to the timeout** (HS-207). When an ordinary round trip on a
standing connection — a `set`, a `clear` or a `counts` — gets no reply
within the reply timeout, the connection itself stands: the line may have
gone and the reply may only be late. The runner retires the connection
rather than closing it: it never writes to it or reads from it again (its
late reply would be taken for another line's), and it holds it open across
the immediate reconnect's `claim` alone, so the gateway keeps the slots
that connection still holds — the calls of every other running sandbox
with them — until the claim has moved the slots it names to the new
connection. The retired connection is closed the moment the claim is
answered, or as soon as that one attempt fails, whichever is first; with
no active slot to reconnect for, at once. What closed
the connection before (it dropped, a reply that does not read, a refused
`clear`) closes it at once still. The slot whose reply
was lost behaves as it does today: a narrowing `set`, a revoke or a
`clear` has left the runner's map, so the claim does not name it and the
gateway ends it; a keys-only renewal keeps the keys it sent. The call
fails, and its answer comes before any reconnect, so what its caller waits
for and when are unchanged.

**The line limit.** Both sides take a line of at most 256 KiB. The gateway,
on a longer one, ends the connection and answers nothing. The runner bounds
what it writes: a line over the limit is not sent. A `set` of the sequence
over it is treated as a refused one (logged, cleared, the next slot goes
on); an ordinary `set` over it is refused to the caller, so the create or
the grants change fails and the connection stands; a `claim` cannot reach
the limit in practice (some 20 bytes a sandbox), and if one ever did the
sequence would fail with a clear error. Before this, the runner sent the
whole table in one `sync` line, unbounded: with a slot near 48 KiB (a
feature coming) six running sandboxes were enough for the gateway to close
the connection on every attempt, and nothing on the host was registered.

**The version mismatch.** The broker, the runner and the gateway are one
release and are installed together; a mixed install is not supported. What
one does is refuse to register capabilities rather than serve them (it fails
closed). The pairs a test pins: this gateway answers a runner's `sync`
`unknown op` (`crates/cap-gateway/src/register.rs`) and refuses a `set`
without `own_grants` (`crates/cap-gateway/tests/own.rs`); a runner refuses a broker's create,
start or change of grants that names no `own_grants`
(`crates/runner/tests/api.rs`); the broker answers a runner that refuses
`own_grants` `broker_upstream` (502), and on a change of grants stops its
guest (`crates/broker/tests/own_held.rs`).
- **`trusted`** (HS-159). The principal may carry `"trusted": true`, which
  the broker sets for a client with `trusted = true` in its config and the
  runner passes on as it passes on the client's name. It is sent only when
  true; `false` and absent are the same, not trusted. It changes one thing:
  the slot's grants are judged with no kind's default `per_day` (*Grants*,
  *A trusted client's day*). It is part of the principal, so a change of it
  is a new holder as above.
- **`generation` is the runner's own count**, kept and not judged. What
  orders two writers is the registration connection (above), not a number
  either could send.

## A trusted client's own capabilities

*Proposal 0013, stages 1–3: own HTTP routes, APIs, Git and socket tools.*

A **trusted** client (`"trusted": true` in the principal, above) may send,
beside a sandbox's grants, capabilities **of its own**: HTTP APIs the client
holds the keys of, Git capabilities over its own GitHub App, and backend tools on its host. The
gateway applies the menu's rules to each. They are the
client's, not the operator's: the operator names none in a table and
judges none, and each is held for one sandbox's session alone. An
own capability is not one of the menu's grants (`NG-70`): no scope narrows
one, and the menu's ceilings are not applied to one; it is bounded by the
host's `[own] ceiling`: a key its definition writes holds if it is at or
under the host's, and is refused over it. A slot **holds** every capability
of its part, and is **granted** one only where the `set`'s `own_grants` array
names it. The `grants` map contains menu grants alone.

**The part.** A `set` carries it as `own`, beside `grants`:

```json
{"op":"set","slot":n,"uid":n,"generation":n,"principal":{…,"trusted":true},"grants":{…},"own_grants":["search.query"],
 "own":{
   "upstreams":{"search":{"kind":"http","base":"https://search.example.com/v1",
                          "auth":{"kind":"bearer"},"timeout_secs":30}},
   "capabilities":{"search.query":{"kind":"http_route","upstream":"search","methods":["GET"],
                                        "path_template":"/items/{id}","allow_query_keys":["q"],
                                        "ceiling":{"per_minute":20,"concurrent":2}}},
   "keys":{"search":"<the client's key>"}}}
```

| | |
|---|---|
| `upstreams` | At most 8 in all. An `http` upstream takes `kind`, `base`, optional `auth` (`bearer` or `header` with `header`), and optional `timeout_secs`. A `github_app` takes exactly `kind`, `app_id`, `installations`, and optionally `api_base`, `git_base`, `timeout_secs`: the menu's defaults and checks apply. Both bases follow the same address rule as an own HTTP `base`. No `private_key_file`, `allow_private`, `ca_file`, or other key is accepted. A `unix` upstream takes `kind`, `socket` (a name of 1–64 ASCII letters, digits, `.`, `_` or `-`, not beginning with `.`) and optional `timeout_secs`; it takes no key or auth. The operator's `[own] allow_private` alone can lift the address rule. |
| `capabilities` | At most 8. `http_route` and `http_api` use own `http` upstreams. `backend` uses an own `unix` upstream; `git_fetch` and `git_push` use own `github_app` upstreams, with the menu's keys and checks, including permissions, repositories, branch prefix and protected refs. Each name follows the menu's rule for a capability's name, with no prefix required (proposal 0016, `R-86`); it may be a menu capability's name (*One name, one capability*, below). Each upstream must be in the same part. `ceiling.per_day` is refused. Other keys take the host's `[own] ceiling` where left out. A written key over the host's limit is refused with its `over_` word. GitHub route keys, including pull request keys, are refused on own routes. |
| `keys` | For each authenticated HTTP upstream, a header value of 1 to 4096 bytes. For each GitHub App, required PEM text of 1 to 8192 bytes, an RSA private key in PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`) form. The gateway parses the same bytes as the menu's key loader; no host file is named or read. A key for an unknown upstream is `no_upstream`; a key for an HTTP upstream with no auth is `key`. |

An own `git_fetch` takes `kind`, `description`, `upstream`, `permissions`,
`repos` and `ceiling`; an own `git_push` also takes `branch_prefix`,
`allow_tags`, `tag_prefix`, `allow_delete`, `allow_update_existing` and
`protected_refs`. The menu's Git rules above define each key. A missing
`repos` allows repositories under the owners in `installations`.

An own `http_api` takes exactly `kind`, `upstream`, `description`, `methods`,
`allow_prefixes`, `allow_query`, `allow_query_keys`, `allow_headers`, and
`ceiling`. At least one prefix is required; `/` allows every path. Prefixes
are whole paths without a trailing slash, and match whole segments.

MCP needs no separate kind: use a route or API with `content-type`, `accept`,
`mcp-session-id`, and `mcp-protocol-version` in `allow_headers`. See the
[MCP servers example](capabilities-file.md#mcp-servers).

**Judged as the menu is.** Each upstream goes through the gateway's own
check for its kind, including the GitHub App installations and the address rule, and each capability through its menu check for an
`http_route`, `http_api`, `backend`, `git_fetch` or `git_push` (`config::check_capability`, with `check_header_not_credential`:
the path form, the six methods, a template's placeholders, the body rules,
a credential's header) (`crates/cap-gateway/src/own.rs`), so a rule the
menu holds an own definition to holds it too, and a rule added to the menu's
cannot miss an own one. The one menu a capability is checked against is the
part's own upstreams. **A closed set** (`H-57`): a capability's upstream,
and a key's, is resolved in the part alone, never against the host's menu,
the host's upstreams or another slot, whatever the names. A name that is a
host upstream's is the client's own upstream here, with the client's key.

**One refusal refuses the whole `set`**, grants included, and changes
nothing: the slot keeps what it held. The answer is `own: <where>: <word>`.
`<where>` is `part`, or `upstream <name>`, `capability <name>` or `key <name>`
with the name **as the menu's rule takes it** (so a sender's string is
never echoed as it came: where the name is off the rule, the literal
`(name)` stands in its place, as `own: upstream (name): bad_definition`,
`own: capability (name): …` and `own: key (name): …`).
`<word>` is one of a closed list, and nothing of a definition is in it:

| word | |
|---|---|
| `untrusted` | the principal is not `trusted: true` (`NG-66`, `H-62`): the part is refused whole and read no further |
| `not_a_part` | `own` is not an object; a key other than `upstreams`, `capabilities` and `keys`; one of the three that is not an object (`null` and absent are the same, none); a definition (an upstream's, an `auth`'s, a capability's, a `ceiling`'s) that is not an object |
| `too_many` | more than 8 upstreams, or more than 8 capabilities |
| `bad_definition` | a name off the menu's rule (an upstream's `^[a-z0-9][a-z0-9_-]{0,63}$`, a capability's `^[a-z0-9][a-z0-9._-]{0,63}$`); a `base` that does not parse; an `auth` of another shape; a `timeout_secs` out of 1 to 300; and anything the menu's own check refuses, in its words: a key missing, `methods` empty or not one of the six, a `path_template` that does not parse, a `description` over 512 bytes or with a control character, a ceiling's key out of its range, an `allow_headers` entry that is not a lowercase header a caller may send on, an `allow_query_keys` entry off its form, body rules on a method that carries no body |
| `kind` | an unsupported upstream or capability kind; an own HTTP route or API on a GitHub App; or an own Git capability on an HTTP upstream |
| `not_allowed` | a key a definition does not take, including `allow_private`, `ca_file`, `private_key_file`, and GitHub route keys on an own route; or the credential header in `allow_headers`; or an `own_grants` name absent from the part |
| `address` | a `base` that is not `https` and a name, while `[own] allow_private` is off |
| `socket` | `[own] sockets` is unset; the client name is not a plain segment; its directory is absent, a symlink, not a directory, or owned by root or the gateway's user; or the socket root is no longer safe at a later `set` (a symlink, owned by neither root nor the gateway's user, or writable by group or others) |
| `per_day` | `ceiling.per_day`, written |
| `over_per_minute` | the written minute limit exceeds the host limit |
| `over_concurrent` | the written concurrency limit exceeds the host limit |
| `over_body_max_bytes` | the written request body limit exceeds the host limit |
| `over_response_max_bytes` | the written response limit exceeds the host limit |
| `over_max_secs` | the written time limit exceeds the host limit |
| `upstream` | a capability whose `upstream` the part does not hold |
| `no_key` | an authenticated HTTP upstream or GitHub App without a key in `keys` |
| `key` | an HTTP key outside 1 to 4096 bytes or not a header value; an App key outside 1 to 8192 bytes or not a supported PEM key; or a key for an HTTP upstream without `auth` |
| `no_upstream` | a key for an upstream the part does not name |
| `changed` | a renewal (`"renew": true`, below) whose `upstreams` or `capabilities` are not the ones the slot holds, exactly: `<where>` names the first upstream that differs, is gone or is new, by name, else the first such capability; `part` where the slot holds no part |

Those nineteen are every word a refusal of a part ends with (`own::WORDS`;
a test holds the list to the gateway's). The gateway's log keeps the word in the `set refused` line; for an over-limit refusal it also logs the key, the requested number and the host number (*Logs*).

**What a `set` does to the part.** Judged before anything is touched:

- **No `own_grants` key**: refused with `a set names the slot's own grants, or []`; the slot is unchanged.
- **No `own` key**: refused with `a set names the slot's own part, or null`; the slot is unchanged.
- **`own` the same as what the slot holds (absent and null upstreams or capabilities compare alike)**: the same set, kept;
  calls under it go on, and its counters and windows are kept.
- **Only `keys` differ**, with identical `upstreams` and `capabilities`:
  a new set is built with the new keys and a fresh token cache. Calls already
  in flight finish with their old set; new calls use the new keys. The
  capability's concurrency and per-minute limits continue across the swap.
- **Definitions differ**: the old set is ended (every call in flight under it is
  cut, `revoked`) and the new one held. A `set` after a reconnect, or a
  change of grants, that sends the same part again disturbs nothing.
- **A renewal** (proposal 0016, `R-112`): a `set` with `"renew": true`
  beside its part. The part is judged as any is; then, if its `upstreams`
  and `capabilities` are not exactly the ones the slot holds, it is refused
  `changed` and the slot keeps what it held, its keys included. With the
  same definitions it is the keys-only swap above. The runner sends
  `renew` for `PUT /v1/vms/{id}/own/keys` alone, with the slot's
  `own_grants` as they are, so a key renewal never sends a key to a host
  the sandbox's definitions do not name. The runner refuses `changed`
  itself first, sending nothing (*runner.md*), so the part it holds after
  a renewal whose answer was lost has the definitions it had; a later line
  (a reconnect's, a change's) states that part without `renew`. A renewal
  whose `own` is `null` is `own: part: not_a_part`.
- **`own: null`**: removed, and its calls end.
- **The slot's `clear`, its connection's end, a `claim` that does not name
  the slot**: removed, and its calls end. A `claim` that names the slot
  keeps it, as it keeps the grants (`K-146`).
- **A new holder** (a principal with another client or session): dropped,
  with the old one's calls.

**One name, one capability** (proposal 0016, `R-88`). In one slot a name
is one capability. Where the slot's own set has a name, that name in that
slot is the client's: nothing the menu says of a capability of the same
name (its definition, its grant, its scope, its ceilings, its daily count)
attaches to it. **A granted name carries its supplier** (HS-206): a `set`
names the client's capabilities it grants in `own_grants`, an array required
on every line (`[]` when none), and the menu's in `grants`. Every name of
`own_grants` must be in the part the same line sends, or the whole set is
refused as `own: capability <name>: not_allowed` (a slot with `own: null`
can be granted none). Every key of `grants` is the menu's capability; a key
the part also has is refused whole as `grant <name>: bad_grant`. Neither
field is read as the other supplier's, and a name in neither is granted by
neither. Each grant the table holds records its supplier, and every reader
of a slot (a call, `GET /_grants`, the counters, the audit) takes it from
there, never from where else the name appears. A capability of the part that `own_grants` does not name is held and not granted: a call to it is `not_granted`, as for any name not granted,
and `GET /_grants` does not list it. A `set` that leaves one ungranted ends
its calls in flight; one that keeps it granted, with the same part or new
keys for the same definitions, keeps them. The supplier, and never the
name's spelling, says whose a capability is: `host` for the menu's,
`client` for an own one.

**A call.** The caller's grant of the name says whose capability it is.
A grant from `own_grants` is the client's: the capability is looked up in
the slot's own set alone (`H-58`) and never in the menu. A grant from
`grants` is the menu's, looked up and judged as any call is, and never in
the part. A name the slot is not granted is `not_granted`, counted against
the part's capability where the part has the name (held and not granted)
and the menu's otherwise; a name neither has is `not_granted` too. A client
on the host has no own set, so every name it calls is the menu's. Another sandbox, of the same client or of another, holding the same
name with another key reaches its own upstream: **one sandbox's own
capabilities cannot be called from another** (`H-59`), as its grants
cannot. The call is made as the menu's capability of its kind: an
`http_route` follows its method, template, query, header and body rules; an
`http_api` follows its method, prefix, query and header rules, with no body
rules. For those two kinds the gateway
attaches **the client's key** in the `auth`'s header (`Authorization: Bearer
…` or the header's own), and **a caller's `Authorization`, its own header
of that name, and every header the gateway strips are never sent on**
(`H-61`): the guest is given no key, and cannot stop an upstream that
echoes a request's headers from answering with one, as on the menu today.
The upstream is reached by *How an upstream on a network is reached*
(*Upstreams*): `https`, a name, the address rule at the call (every answer
judged, the connection to a judged address), TLS to the configured name,
no redirect followed, no proxy, nothing from the environment, a connection
a call. A base refused by the first rule is refused at the `set` (`address`);
a name that passes it and then fails the address rule, or does not resolve,
is the caller's `502` `upstream_error`, as for any menu upstream, with the
reason in the log alone (`address_refused`, `lookup_failed`).

An own Git call uses the menu's smart HTTP exchange and push ref policy. Its token is minted for one repository with the capability's permissions. Each own set has its own App objects and token cache, separate from the host's and every other sandbox's. Replacing the part or clearing the slot cancels its calls and drops that set and its cached tokens. If a token request is already in flight, the gateway stops waiting for it; the upstream may still finish that request, but its answer cannot be used by the cancelled call. When `repos` is absent, the capability covers repositories under the App's installed owners. The shared pull-request memo cannot be reached by an own capability: own routes refuse the GitHub pull keys, and Git calls do not use it.

**Counts.** `per_minute` and `concurrent` are kept as the menu's are: in
memory, per sandbox and name (*Limits*); a slot's `clear` and `counts`
answer an own name's counters under its name, with `"supplier": "client"`
(a menu name's say `"host"`). **No unit
of a day** (`NG-71`, `K-150`): `per_day` is refused in a definition, and
for a key its `ceiling` leaves out, every own kind takes the host's
`[own] ceiling` value for that key — the
built-in maximum when the operator wrote none (no minute's limit,
`concurrent` 64, a request body of 16 MiB, a response of 1 GiB, a call of
3600 s). A call to an own name never
reads or raises the daily store, so a name a client invents is no row
there. Both counts start again when the gateway restarts, as the menu's do.

**`GET /_grants`** lists a granted own capability beside the menu's (one held and not granted is not listed, by name or by anything of its definition), by the same
words (`K-151`): its `kind`, `description`, `call`, `methods`, `headers`,
`query`, `scope` and `limits` with no `per_day`. An `http_route`
shows `path` and the body rules it sets; an `http_api` shows `paths`; a git
entry shows its remote, repository scope and push policy as a menu entry
does. There is no `used_today`, since nothing is counted. Every entry has
`supplier`: `client` for an own capability, `host` for the menu's. A menu
grant the slot holds under a name its own set has is not listed: in that
slot the name is the client's. The
upstream's name, bases, App id, installation ids and key are in nothing a caller reads.

**The audit and the metrics.** A call to an own name is a row as any
call's: who, the capability's **name**, the method, the path under it, the
outcome, the sizes (*Counters, the audit, metrics, logs*); the row's
`supplier` says whose it is (`client`), and no upstream's name, base or key
is in any row. In the metrics every own capability is **one label**,
`capability="own.*"`, in `hostside_gateway_requests_total` and
`hostside_gateway_refusals_total`, chosen by its supplier and never by its
name (`R-103`): a client's own names are not the
operator's words, and unbounded in number, so none of them is a label a
caller could grow the series by. A menu capability named `own.x` is
labelled `own.x`, as any menu name is.

**The operator's setting `[own] allow_private`** (the owner's
decision, 2026-12-18). Off, the default: every own upstream is `https`, to a name,
at public addresses only, as the menu's are without their own
`allow_private` (`H-60`, `NG-69`). On: every own upstream may be plain
`http`, and on this host or its network: for a service of the operator's
own, and for tests. `--check-config` and the start both warn, in the words
of an upstream's own `allow_private`:
`own.allow_private sets allow_private: every own upstream is reached without the address rule, and may be reached without TLS`.
No environment variable and no build feature turns it on. The key is read
from the operator's file alone, never from a part: a definition that sets
`allow_private` is refused (`not_allowed`).

**Socket tools.** Set `[own] sockets = "/run/hostside-own"` to an absolute
root directory distinct from listener paths and directories. Without it, own
Unix upstreams are refused. The root is a directory owned by root (or by the
gateway's user) that group and others cannot write; a root that is a symlink,
is not so owned, or is writable by group or others makes the gateway configuration
fail to load: `--check-config` reports the fault and exits non-zero, and the
gateway does not start. If the root becomes unsafe while the gateway runs, a
part using an own Unix upstream is refused at its `set` with `socket`. The operator
creates one directory per client, owned by that client's user (never root,
never the gateway's user) and traversable by the gateway, for example:

```text
d /run/hostside-own 0755 root root -
d /run/hostside-own/dev 2750 dev hostside-gateway -
```

The setgid bit gives sockets created there the gateway group; the tool makes
its socket group writable. At registration the directory must exist, must
not be a symlink, and must be owned as above. On each call the gateway opens
and pins the root, the directory and then the socket itself, following no
symlink at any of the three; what is at the socket's name must be a socket (a
symlink, a file or a FIFO there is refused); it connects through that pinned
socket and compares the peer's UID to the directory's owner before writing. A mismatch or unreachable tool is refused
as `upstream_error`; the warning includes both UIDs on a mismatch. The exchange,
headers, stripping, limits and streaming follow the menu's backend contract
([Writing a tool](#writing-a-tool)); no credential is attached.

**What this gives up** is the proposal's `K-143` and `K-144`: the gateway
parses definitions a client wrote and connects where they say, and own keys
sit in the same process as the host's keys and other clients'. That is what
*trusted* means (proposal 0014); a client that is not trusted, or one the
operator has held (`profiles`, `widen`), sends nothing here (`untrusted`).

## A call

`front.sock` is mode `0666`: the file's mode is not the control, the
peer's uid is. A peer whose uid no slot is registered under is **closed
unread**: nothing of a stranger's is parsed by the process that holds the
grants. A registered uid may hold 64 connections, and all of them together
1024, of which 256 are kept back for a uid that holds fewer than 4: a few
guests at their 64 cannot shut the others out. A connection carries one
request.

A host caller has a socket of its own (`0660`), its peer's uid
checked at the accept, and keeps its connection alive. It may hold 64
connections, and all host callers together 256.

Each request is judged in this order, and each step refuses before the
next is looked at:

1. **Who**: the connection's uid, looked up in the slot table **for this
   request**. (The uid is the connection's for its life: the kernel fixes
   it at `connect`. What is looked up again each time is what that uid
   holds.)
2. **No claim to be the gateway.** A header named `Capability-…`, in any
   case and with `_` for `-`, is refused: `500` from a guest's front
   (which should have stripped it), `400` from a host caller. Any other header
   with `capability` in its name (`Capability.Client`, `Capability2-Client`,
   `X-Capability-Client`) is not a claim the gateway refuses: the front strips
   it, and for a tool the gateway does too (*Writing a tool*, step 2).
3. **The path**, in one plain form: `/` and whole segments of the bytes a
   URI leaves unreserved or uses as sub-delimiters. So **no `%`** (nothing
   is percent-encoded, and so nothing can be encoded twice), no `\`, no
   empty segment (`//`, a trailing `/`), no `.` or `..` (nor a segment that
   is one of them up to a `;`, such as `..;`, which some servers read as
   `..`), nothing outside
   ASCII. It is never decoded, joined or cleaned: it is plain, or it is
   refused. Only the path is read of a request's target: a host named in
   it is ignored.
4. **The menu, then the grant.** `/call/<capability>` or
   `/call/<capability>/<rest>`. A name the caller's slot's own set has is
   looked up there alone, and is never the menu's (*A trusted client's own
   capabilities*, *One name, one capability*).
5. **What this kind takes**: the method; the path (a `backend`'s
   prefixes, a route's template, a Git service's two paths); the query;
   and for the kinds whose scope the gateway enforces, the scope. Then the
   size.
6. **In flight, and this minute** (below).
7. **The body**, where it is read whole (*Bodies and answers*). A push is
   judged here, ref by ref, and a route's body against its body rules.
8. **Today's count**, which a call to an own capability has none of.
9. **Whose pull request**, for a route under the ownership rule: the
   gateway asks GitHub for the pull request's head branch, unless it has
   in the last hour, and judges it against the caller's own prefix
   (*Pull requests of one's own*). A read judged on a head branch the
   gateway remembers is judged here too, after the day's count, though
   nobody is asked.
10. Only then what is behind the capability, with the gateway's
    credential where it has one.

Everything up to step 9 touches no network: a refusal costs an upstream
nothing, and no token is minted for a call that is refused. Step 9 is the
one question the gateway asks of an upstream on its own account, which is
why it comes after the day's count: a call that makes the gateway speak
to GitHub is a counted call, whether it is then sent on or not. A read
refused on what is remembered is counted as well. If it cost nothing, the
day's count (which `GET /_grants` shows) would tell a pull request of the
repository's own, made from another branch, from a fork's or a number
that names nothing, and which of those it was is not the caller's to
learn.

`GET /_grants` answers what the caller holds, and is not counted. An
`http_route` shows its `methods`, `path`, `headers` and `query`, and each
of `github_pull_head_prefix`, `github_pull_placeholder`,
`github_pull_head_key`, `body_keys`, `no_mentions`, `body_values` and
`body_require` that is set, by those names: a caller can read why a pull request is not its
own, and what a body may say. The prefix shown is **this grant's**: the
menu's, or the narrower one the grant carries. A Git capability shows its `remote` and, for a push, the
policy in force.

```json
{"caller":"vm","client":"agent-b","sandbox":"agent-b-17","session":"s-91",
 "capabilities":{"notes.read":{"kind":"backend","description":"…","call":"/call/notes.read",
   "methods":["GET"],"paths":["/notes"],"query":["q"],
   "limits":{"per_day":2000,"per_minute":60,"concurrent":4,"body_max_bytes":1024,"response_max_bytes":1048576,"max_secs":600},
   "used_today":12,"scope":{}}}}
```

### Refusals

Every refusal the gateway makes itself carries `Capability-Refusal:
<word>` and the body `{"error":"<word>","message":"…"}`. A tool's own
`Capability-*` response headers are stripped, so a caller can tell the
gateway's no from a tool's answer. The gateway's own refusals (an HTTP/1.0
request's `400`, a body over the limit's `413`) reach the guest as the gateway
made them.

**The front's own failures are answered in the same shape.** A guest's own
front answers its own failures with the same JSON body, `Content-Type:
application/json` and `Capability-Refusal` header, and the status it always
had (the owner's decision, 2026-12-19; these were plain text with no header
before). The words are `too_large` (a request body over the front's own 16 MiB,
413), `upstream_timeout` (a request past the front's whole-exchange time limit,
504), `revoked` (a revoked tunnel, 503) and `gateway_unavailable` (502 no
gateway to reach or a handshake that failed; 503 the front shutting down; 502 a
connection to the gateway that ended or broke before a whole answer), which is
the front's word alone. Its two `gateway_unavailable` sentences say what is
known: where the call was certainly not sent on (no gateway to reach, a failed
handshake, the front shutting down) the sentence says the call did not reach
the tool and may be tried again shortly; where the exchange had begun (a
connection that ended or broke before a whole answer) it says the call may or
may not have reached the tool. Every sentence is fixed; a program reads the
word and the sentence, and nothing else of the host. These are failures of the
path, not refusals: none of them is counted per capability (`GET
…/network`, the audit — the front's counters are transport-level, `G-9`), and
the words the front uses that the gateway also has are not counted by the front
under any capability. Once an answer's head has been sent on, a failure can
carry no header and no word: the body then breaks where it is (the front's
deadline past mid-answer, an upstream body that fails mid-transfer, a write to
the guest that fails).

The one refusal the front makes in the gateway's own words beside them is a
guest's request cut short of its `Content-Length`: `400` `bad_request`,
`Capability-Refusal: bad_request`, "the request body did not arrive whole". It
is said of any failure of the guest's request body (a body cut short, or a
chunked body that is not well formed): the same sentence the gateway uses for a
push's body that failed. It is not said for a body streamed to a backend tool
that fails there, which is the tool's own answer.

| word | status | |
|---|---|---|
| `not_granted` | 403 | the capability is neither in the caller's slot's own set nor on the menu, or the caller does not hold the menu's |
| `scope` | 403 | a path outside the capability's prefixes or its template; a repository or a placeholder's value outside the grant; an owner the gateway acts for no installation of; a push that names a ref it may not write; under the ownership rule, a pull request that is not one made from the grant's own branches (or a number that is not a number); under `github_pull_head_key`, a new pull request whose head is a branch outside them |
| `content` | 422 | under the body rules: a body that is not one JSON object with each key once; a key the capability does not take; a value that is an array, an object or `null`; an `@` where `no_mentions` takes none; a value `body_values` does not list; a key `body_require` names that is not there; a head that is missing or is not a plain branch name. "Change what you sent", where `scope` says "this is not yours to touch" |
| `bad_request` | 400, 404, 405, 408, 415 | a path not in the plain form; not `/call/…`; a method or a query the entry does not take; HTTP/1.0; a body that did not arrive; for Git, a path that is not a service's, a wrong `Content-Type`, a `Content-Encoding`, a `Git-Protocol`, or a push whose bytes are not a push this gateway reads |
| `too_large` | 413, 502 | `the request body is over this capability's limit (N bytes: SOURCE)` (413); `the tool's answer is over this capability's limit (N bytes: SOURCE)` (502). The front's own 413 for a body over the front's 16 MiB answers the same word in the same shape, its own sentence (`the request body is over the front's limit`) |
| `concurrency` | 429 | `too many of this capability's calls are in flight (N at once: SOURCE)`; or no room to hold another request body, with a separate sentence |
| `rate_limit` | 429 | `this capability's calls per minute are used up (N a minute: SOURCE)` |
| `quota` | 429 | the day is used up |
| `revoked` | 403 | the grant went while the call was being sent. The front's revoked tunnel (503) answers the same word in the same shape, its own sentence (`the capability tunnel was revoked`); a failure of the path, counted by no capability |
| `upstream_error` | 502 | no tool answering; an upstream that could not be connected to (its name refused by the address rule, TLS that did not verify; an own upstream the same); an answer the gateway cannot frame; under the ownership rule, GitHub answering the gateway's question with anything but a `200` or a `404`. A token that could not be minted is `key_failed` now |
| `key_failed` | 502 | the key behind the capability could not be used: the GitHub App token that stands for it could not be minted or signed, whichever way that failed. The sentence says so and that retrying will not help; which way it failed (GitHub refusing the mint, an answer that cannot be read, a key that cannot sign) is the gateway's log alone. Only the key's holder can mend it; a tool that answers `401` or `403` itself is the tool's answer, relayed as it is, never this word |
| `upstream_timeout` | 504 | no response head within the upstream's `timeout_secs` (the gateway's own question included); a ceiling deadline before the head says `no answer within the exchange's time (N seconds: SOURCE)`. The front's whole-exchange limit (504) answers the same word in the same shape, its own sentence; a failure of the path, counted by no capability |
| `gateway_unavailable` | 502, 503 | the front's own, new (2026-12-19): no gateway to reach, a handshake that failed (502); the front shutting down (503); a connection to the gateway that ended or broke before a whole answer (502). Two sentences, by what is known: the call was not sent on (retry it), or it may or may not have reached the tool. A failure of the path, counted by no capability |
| `other` | 500 | a `Capability-*` header from a guest's front |

These are the broker's own closed words for a session's capability
counters (`crates/broker/src/audit.rs`, `CAP_WORDS`), and a test holds the
two lists together. (`budget` is the broker's too; nothing says it yet.)
`key_failed` is counted like any other word. The front's own answers
(`gateway_unavailable` and the rest of its shape) are failures of the path and
are counted by no capability: the front's counters are transport-level, and no
capability's session counters, audit row or metric moves for one.

Ceiling refusals append the number and its source to the existing sentence: `(N a minute: SOURCE)`, `(N at once: SOURCE)`, `(N bytes: SOURCE)`, or `(N seconds: SOURCE)`. SOURCE is `this capability's ceiling on the host's menu`, `the limit its definition asks for`, or `this host's limit for a client's own capabilities`; a sandbox's lowered grant says `this sandbox's own limit` and a host caller's says `this caller's own limit`. The sentences are `this capability's calls per minute are used up`, `too many of this capability's calls are in flight`, `the request body is over this capability's limit`, `the tool's answer is over this capability's limit`, `the request body did not arrive in time`, and `no answer within the exchange's time`. Body-room refusals keep their existing sentences. When a response is cut mid-stream no sentence can be sent: the gateway logs the limit and its source with the cut, and `GET /_grants` shows the limit in force.

### Bodies and answers

- **A request body that says its length** is checked against the limit
  before anything, and passed on as it arrives.
- **One that does not** (chunked) is read whole first, then sent with a
  length, so a body over the limit is refused before a tool has seen a
  byte of it.
- **Every body that leaves with the gateway's credential** (`http_route`,
  Git) is read whole first too: so that a push, and a route's body under
  body rules, is judged before its upstream hears of it, and a call can be
  made again with a fresh token.
- **Bodies held whole share 64 MiB.** One that says its length takes that
  much; one that does not takes its limit while it is read and gives back
  what it did not need; and the room is free again once the request has
  been sent. One caller (a sandbox, or a host caller) holds at most
  a quarter of it at once: 16 MiB, one body of the largest size. With no
  room left, its own or the gateway's, the call is refused (`concurrency`).
- **The gateway writes the framing a tool sees**: one `Content-Length`,
  its own. A caller's `Content-Length` and `Transfer-Encoding` go no
  further.
- **An answer must be framed**: a `Content-Length`, or a
  `Transfer-Encoding` that is the one coding `chunked`, HTTP/1.1.
  One that would end with its connection is refused (`upstream_error`),
  because one cut short would read as whole. That includes every other
  `Transfer-Encoding` (`chunked, x`, `gzip, chunked`, the header twice),
  with a `Content-Length` or without: an HTTP client reads such a body
  to the connection's end. Nothing is ever upgraded.
- **An answer is cut** at `response_max_bytes`, when its grant goes, and at
  its capability ceiling's `max_secs` after the request began (600 s when
  left out of a menu capability's ceiling; a client's own capability that
  leaves it out takes the host's limit (3600 s by default)), whether or not its caller is still reading
  it: a caller that stops reading is cut by the connection's end, not by the
  next byte it asks for. The wait for an answer's head (and for a second one
  after a `401`, and the waits and answers for a token minted a moment ago,
  *Upstreams*) is inside that call time. A cut breaks the connection: the
  caller sees a broken response, never a short one that looks finished.
- **`response_max_bytes` is the answer's size, head and body.** The
  headers that go back to the caller are counted first, by the bytes of
  their names and values, and the body has what is left. A head over the
  limit by itself, or a `Content-Length` over what is left, is refused
  before a byte of it is passed on (`too_large`, `502`); a body that does
  not say its length is cut where the room ends. So a capability whose
  upstream sends a few KiB of headers (GitHub's API does) needs a limit
  with room for them. The audit's `resp_bytes` is the body's alone.

## Limits

| | counted per | kept in | |
|---|---|---|---|
| `concurrent` | sandbox (by name) and capability; host caller and capability | memory | taken before a request body is read |
| `per_minute` | the same | memory | a sliding 60 s. A call these two limits refuse is not counted, nor one refused before them (a body whose `Content-Length` is over its limit); one that passes them and is refused later (a chunked body over its limit, a push that names a ref it may not write) is. Keyed by the sandbox's name, not its session: stopping and resuming does not start a new minute |
| `per_day` | **client** and capability | `daily_usage` in the database | the UTC day. Read and raised in one step by the store's one thread, last of all before the call is sent on; a store that cannot answer refuses, with the same `quota` answer, and says so in the log (*A day's count that could not be taken*, below). A trusted client's slot with no `per_day` (*Grants*) is counted the same and never refused for the day. **An own capability has none** (*A trusted client's own capabilities*): `per_day` is refused in its definition and its calls never touch the store |

A restart of the gateway forgets the first two and keeps the third
(`K-22`). **The day counts calls the gateway set out to send**: a request
it refused spends nothing of it, so one sandbox's refused requests cannot
use up what its client's other sandboxes share. The count is taken just
before the gateway reaches out, so a call whose tool or upstream then
failed (or could not be reached, or whose token could not be minted) has
spent a unit. A caller that hangs up while the count is being taken has
spent none: nothing was sent, and the unit is given back, unless the
store cannot take the giving back just then (its queue is full, or the
database refuses the write), in which case the unit stays spent and an
error line says so (`a unit of a day's count ... was not given back`). A call that the
ownership rule refused has spent a unit, whether GitHub was asked or the
head branch was remembered: where GitHub was asked it was on the call's
account, and a guest must not be able to spend GitHub's quota for nothing
but its own minute's rate; where it was not, a refusal that cost nothing
would tell the caller which kind of pull request it was (*A call*). One
counted call is at most eight requests to GitHub (the question and the
call, each at most four: once, twice more for a token minted less than
five seconds ago, and once more with a fresh token after a `401` to an
older one) and at most four mints in all (two for each, since the cache
can be emptied between the question and the call), and may wait six
seconds (three for each), which is why a capability with
the ownership rule must have a `per_minute` that is a number (written, or
the kind's default; only a ceiling written whole as before 2026-12-06, with
the four keys once required and no `per_minute`, has none, and the check
refuses such a route), for without it one
sandbox could spend a day's count in one burst against a quota that every
client of the installation shares. **With it, a client still can, across
sandboxes**: `per_minute` and `concurrent` are counted per sandbox, so
each sandbox a client makes has a minute and an in-flight count of its
own, and only `per_day` is the client's (*Known weaknesses*). A host
caller is counted as `host:<name>`: it is another namespace than the
broker's clients, and may share a name with one.

## Git

`git_fetch` and `git_push` carry Git's smart HTTP (protocol v0) for one
repository, and nothing else of the code host. In a guest, Git reaches
them through its remote helper: `git clone cap::github/<owner>/<repo>`
([engine.md](engine.md); `crates/agent/src/bin/git_remote_cap.rs`). For a pair named `<stem>.fetch` and `<stem>.push`, whoever supplies them, use `git clone cap::<stem>/<owner>/<repo>` (proposal 0016, `R-89`): `<stem>` is any name by the capability rule whose `<stem>.push` is within 64 bytes (the `.fetch` name of a stem one byte longer than that allows is refused when a fetch needs it), other than `github`, whose form stays the pair `git.fetch` and `git.push`. `cap::own.<stem>/…` is no form of its own: it is the stem `own.<stem>`. A fetch capability alone permits cloning; a push without the matching capability is `not_granted`. The helper never falls back from one pair to another.

**The creator's hint.** When the gateway refuses a call of `git.fetch` or
`git.push` with `scope` or `not_granted` (403; not `revoked`, a rate limit, an
upstream error or any other refusal), the helper prints its usual line and
then, if the git config key `cap.<capability>.hint` is set
(`cap.git.push.hint`: section `cap`, subsection `git.push`), one more:
`git-remote-cap: hint: <text>`. It reads git's effective configuration
(`git config --get`: of several values the last wins, so the checkout's own
config beats the user's, which beats the system's), shows at most 512 bytes,
and blanks every control character (including LF, CR, DEL and the C1
controls), the zero-width and direction marks U+200B-U+200F, the embeddings and
overrides U+202A-U+202E, U+2060-U+2069 (word joiner to the isolates) and U+FEFF;
invalid UTF-8 becomes U+FFFD. The same blanking applies to every text from the
gateway the helper prints. It is the sandbox creator's text for what only the
creator knows ("commit and finish: the bot pushes and opens the pull
request"). Whoever controls the workspace sets it (`git config` in the
checkout, the user's or the system's config); a cloned repository cannot, since
config does not travel with a clone. It is advice shown to the caller, not a
rule: it changes no decision and is sent nowhere. One refusal word carries the
helper's own hint of the same shape, without any git config and whatever the
status: `key_failed` (the key's holder must renew it; for a capability of
the client's own, `hostside renew BOX`). `gateway_unavailable` has none: its
sentence already says whether the call was sent on to the tool.

| | takes | and nothing else |
|---|---|---|
| `git_fetch` | `GET /call/<cap>/<owner>/<repo>/info/refs?service=git-upload-pack`, `POST /call/<cap>/<owner>/<repo>/git-upload-pack` | a fetch capability cannot reach `git-receive-pack` |
| `git_push` | `GET /call/<cap>/<owner>/<repo>/info/refs?service=git-receive-pack`, `POST /call/<cap>/<owner>/<repo>/git-receive-pack` | a push capability cannot reach `git-upload-pack` |

- `<repo>` may end in one `.git`; owner and repository are compared and
  sent on lowercased. The grant's `repos` must reach them.
- The query is the service's exactly, and a `POST` has none. A `POST`'s
  `Content-Type` is the service's request type exactly; a `GET` has no
  body. A `Content-Encoding`, a `Git-Protocol` header (so: no protocol
  v2) or a method override is refused.
- **Every header that goes on is the gateway's own.** None of the caller's does.
- The token is minted for that one repository, with the capability's
  permissions.

**A push is judged before anything is connected to** (`H-18`;
`crates/cap-gateway/src/gitpkt.rs`). Its body is read whole (at most
`pack_max_bytes`), and its command section parsed as strictly as the
format allows: lowercase hex lengths, ids of one length, one NUL and it on
the first line, capabilities from a short list (`push-options` is refused:
it would put a second section before the pack that nothing here reads),
no push certificate, at most 256 commands, and a pack or nothing after the
flush. Then every ref update it asks for must be allowed:

- under `refs/heads/` (or `refs/tags/` with `allow_tags`), and under the
  prefix in force;
- a well-formed ref name by Git's own rules, and not twice in one push;
- not a protected ref;
- a delete only with `allow_delete`; a move of a ref that exists only
  with `allow_update_existing`.

**What a move of a ref does not check is its history.** The helper
(`git-remote-cap`) refuses an unforced update that is not a fast-forward of
the code host's ref, as Git's own push does (`! [rejected] ... (fetch first)`
when the old commit is not in the clone, `(non-fast-forward)` when it is and
the new one does not descend from it, `already exists` for a tag), and it
sends nothing to the gateway for that ref. That is a courtesy of an honest
client, not a wall: the gateway judges where a ref may move, not what history
it had, so a forced push (`+`, `--force`), or a client that is not this helper,
still moves a ref wherever `allow_update_existing` allows. An operator who
needs a branch that cannot be rewound sets that at the code host, with a
branch rule that blocks force pushes.

`--force-with-lease`, `--force-if-includes` and `--atomic` are not supported,
and nothing is sent. With `--force-with-lease`, Git's own check comes first:
whenever its remote-tracking ref does not match what the remote advertises
(missing, behind or ahead), Git rejects the ref itself (`stale info`) and the
helper is not reached. Only when that check passes does the helper see the
push, and it refuses each ref, bare or with a value
(`! [remote rejected] HEAD -> trunk (--force-with-lease is not supported)`;
observed with Git 2.43, where the tracking ref matched);
`--force-if-includes` (alone or with a lease) and `--atomic` stop Git itself
(`fatal: helper cap does not support --force-if-includes`, `... --atomic`). A
helper that was ever told `option atomic true` fails the push itself.
Known differences from Git's own check: an existing tag whose old object this
clone lacks is `already exists` (Git may say `fetch first`); a new ref at a tree
or blob is sent, and the code host refuses it; in a shallow clone an old object
reachable only across the shallow boundary reads as `non-fast-forward`; a check
that cannot be made (the object, or what a tag points at, cannot be read) is
reported as `cannot check history` (git shows it as `[remote rejected]`), never
as `needs force`; the helper says `needs force` only for an update whose old or
new object is read and is a tree or blob, or a tag that peels to one. An annotated tag as the new value of an existing branch is sent
as Git sends it (Git has no client-side check for it either), and the code host
refuses it (`[remote rejected] ... (failed to update ref)`).

**One update that is not allowed refuses the whole push** (`403`,
`scope`), and no byte of it reaches the code host.

A refused push says what to do instead where the gateway knows. The sentence
begins with the rule's old phrase (`the ref is outside the allowed prefix`,
`the ref is protected`, `tags may not be pushed`, `deleting a ref is not
allowed`, `moving an existing ref is not allowed`, ...), so a program can still
tell the rule, and goes on with the advice: a ref outside the prefix is
answered with the prefix of this grant (the narrowed one `GET /_grants`
shows, not the menu's) and an example such as `HEAD:refs/heads/<prefix>my-change`;
a protected ref, with a branch under the prefix and a pull request; a move of an
existing ref, with a new branch (or tag) name; a tag or a delete, that nothing
else will allow it. The sentence is built from the grant's own policy, never
from a ref the caller sent; a prefix that is not plain is not written into it.
The words (`scope`, `not_granted`) and the statuses are the same as before.
`not_granted` names the capability when its name is plain, says that the
sandbox (or, to a host caller, the caller) does not hold it now, that a
sandbox's grants are set by whoever made it, that they are listed at
`GET /_grants`, and that retrying will not help unless its grants change: the
gateway does not know what the creator intends, so it offers no alternative.

When the gateway cannot read a push because a ref name in it is not one it
takes (any name `check_ref_format` refuses: not starting with `refs/`, so
`HEAD` too; a byte outside printable ASCII; a space or `~ ^ : ? * [ \\`; `..`
or `@{`; an empty part, a part starting with a dot or ending in `.lock`; a
trailing dot) or is too long, the `bad_request` 400 sentence says what the
gateway takes ("a full ref name such as refs/heads/<prefix>my-change: starting
with refs/, printable ASCII only, ...") and to push the other refs separately,
and never repeats the name. It does
not say which ref, and the rule is the gateway's: a name Git accepts with a
non-ASCII letter (a branch called with accents, say) is refused here. A push the
gateway cannot read for another reason keeps the bare sentence `the push is not
one this gateway takes`. A call refused with a status says so to each ref of a
push: `HTTP 403 scope`, `HTTP 429 quota` (the gateway's closed word after the
status), never one of the words Git itself maps. The day a `quota` refusal
counts is the UTC day; the sentence says the count starts again at 00:00 UTC, and
that the call may instead not have been countable just now (the count is
refused when the store cannot answer, and the code cannot tell the two apart).
The sentences for a path, a repository, a pull request head or an owner that
the grant does not reach say that nothing else will work, and where to look
(`GET /_grants`); an owner the gateway has no installation for says that the
caller cannot change that and the operator must install the App there (the
sentence is returned only for an owner the grant does reach: an owner or
repository outside the grant is answered first, as outside what the grant
reaches).

A server that advertises `no-thin` in its receive-pack capabilities is sent a
pack that is not thin. Git's `gitprotocol-capabilities(5)` (THIN-PACK, lines
111-114 of the installed page, git 2.43) says receive-pack "is assumed by
default to be able to handle thin packs, but can ask the client not to use the
feature by advertising the no-thin capability. A client MUST NOT send a thin
pack if the server advertises the no-thin capability": a thin pack is the
default, with no capability to wait for.

What this does **not** judge is in *Known weaknesses*: what the pushed
commits contain, and whether a ref the push says is new really is.

## Pull requests of one's own

Two rules an `http_route` may set (proposal 0006;
`crates/cap-gateway/src/pull.rs`, `body.rs`). **Each is off unless a menu
entry asks for it**, key by key. Both are the gateway's own to hold:
nothing here rests on what a guest does or does not do.

### Whose branches

Both rules stand on one prefix: `github_pull_head_prefix = "bot/"` says
which head branches are the capability's own, as `branch_prefix` says
which a `git_push` may write. A grant may narrow it, by the same key and
the same rule as a push's (*Grants*): `bot/agent-a/` under `bot/`. So two
clients on one menu are held apart by their grants, as their pushes are.
The prefix a call is judged by is always **its own grant's**. A branch is
under a prefix when it begins with it and goes on, on the bytes as they
are, as a push's ref is read.

Where a `git_push` on the same menu names a prefix, giving its routes the
same one is the operator's to do: the gateway does not tie the two.

### The ownership rule

A token is scoped by repository and by permission. GitHub has no scope
for "the pull requests made from this client's branches": a route
`PATCH /repos/{owner}/{repo}/pulls/{number}` with nothing more closes
anyone's. A capability with `github_pull_placeholder` is never sent on
for a pull request whose head is not a branch under the grant's prefix
**in the same repository** (`H-20`):

1. **The number's form** is judged with the path (step 5 of *A call*):
   decimal, 1 to 10 digits, no leading zero. Anything else is refused
   `scope`, and nothing is asked of anyone.
2. **The question.** Once the call has passed everything else, the day's
   count included, the gateway asks GitHub for
   `GET /repos/{owner}/{repo}/pulls/{number}`, the owner and repository
   lowercased, with the token the call itself would carry (the
   capability's own, for the call's one repository). It carries the
   gateway's own headers and none of the caller's, and no query. No
   second permission set is minted.
3. **The answer.** The pull request is **the repository's own** if the
   answer is `200`, describes that number, has `head.repo.id` and
   `base.repo.id` both numbers and equal, has a `base.repo.full_name`
   that is a string equal, ignoring ASCII case, to the `owner/repo` that
   was asked for, and has a `head.ref` that is a plain branch name (the
   check a new pull request's head is held to: not `owner:branch`, no
   `..`, no space, and the rest of Git's rules for a ref). The call is
   sent on if and only if it is the repository's own and its `head.ref`
   is under the calling grant's prefix. A `404`,
   another branch, a fork's branch of the same name, a fork that is gone
   (`head.repo` is `null`; two `null`s are not equal ids): refused
   `scope`, with one message for all of them. **A `200` the gateway
   cannot judge is not "not yours" but `upstream_error`**: not JSON, not
   an object, a `number` or `head` or `base` or `head.ref` missing or of
   another type, a `repo` that is neither `null` nor an object with an
   unsigned-integer `id`, a `number` other than the one asked, a
   `base.repo.full_name` that is missing, not a string or another
   repository's (GitHub answered about something the gateway did not ask
   about), a `head.ref` that is no branch name of an otherwise own pull
   request, invalid UTF-8, an answer over 1 MiB. So are any other status and no answer
   (`upstream_timeout` for none within the upstream's `timeout_secs`).
   None of these is remembered. **A redirect is among them: none is
   followed.** A `401` is treated as a call's is: to a token five
   seconds old or more, the token is forgotten and the question asked
   once more with a fresh one. That one is new, and a `401`, a `403` or a
   `404` to it is asked again in its turn if the question has repeats
   left (two for a question, however spent). A `401`, a `403` or a `404`
   to a token minted less than five seconds ago (*Upstreams*) is asked
   again with the same token, twice at most, and the last answer is
   judged as above (a `404` refused `scope`, a `403` `upstream_error`,
   and a `401` `upstream_error` with its token forgotten). A question is
   at most four requests and two mints (one after the first).
4. **What is remembered is the fact, not the verdict**: for one of the
   repository's own pull requests, its head branch, kept in memory by
   upstream, repository and number for at most an hour (4096 of them at
   most, the oldest forgotten first). A pull request's head branch and
   head repository do not change while it exists (`A-18`: GitHub's API
   has no way to change either, and renaming a head branch closes the
   pull request), so one question in an hour serves every **read** (`GET`
   or `HEAD`) of every capability of the upstream. **A call that is not
   a read always asks**: a comment or a close is judged on GitHub's
   answer to a question made for it, never on what is remembered, and
   what it learns replaces what was remembered (or, if the pull request
   is no longer the repository's own, is forgotten). **Every call,
   asked or remembered, is judged against its own grant's prefix**: that
   one grant was sent on for a pull request says nothing of another's.
   What is not the repository's own (a fork's, a number that names
   nothing) is not remembered, and is asked about each time. A restart
   forgets all of it, and so does `SIGHUP`.

A **read** of a pull request whose remembered head is not the caller's
is refused with nobody asked, and **spends a unit of the day all the
same**, as a read that had to ask does and as a refused write does (a
write for such a pull request asks anyway). Every call that names a pull
request and passes the steps before the ownership rule costs one unit,
admitted or refused, asked or remembered. Were the remembered refusal
free, a caller could read the difference in `used_today` and sort a
repository's numbers into "a pull request of this repository, from
another branch" and "a fork's, a plain issue, or nothing", and see
whether another grant had asked about a number in the last hour. With
the day used up, every one of them is refused `quota` and told nothing
of the pull request. **What still differs is the time a refusal takes**:
one made on what is remembered asks nobody and comes back sooner than
one that waited for GitHub. A caller that times its refusals can still
tell the two; nothing here hides that.

The question is part of its call and no call of its own. It has no row in
the audit and no count; it is inside the capability's `max_secs` (600 seconds
when left out); a revoke ends
a call that is waiting on it; and what GitHub answers to it goes no
further than the gateway: not to the caller, the audit or a log.

**"Its own" is "made from a branch under the prefix", not "opened by this
client".** A pull request does not say which App opened it, a bot's login
would have to be looked up and can change, and the branch is what a
`git_push` already holds the client to. So a pull request a person opens
from the client's branch is within reach, and whoever can create a branch
under the prefix in the repository is trusted as the client is (`A-19`).

Because the question is always `…/pulls/{number}`, a route under
`…/issues/{number}/…` reaches a pull request and never a plain issue.
`--check-config` takes the placeholder only on those two shapes of path,
so the number asked about is the number acted on.

### Body rules

Without `body_keys` a route's body is not read (*Known weaknesses*). With
it the body is judged from its own bytes once it is read whole, before
the day's count and before anything is connected to, as a push is.
`Content-Type` is not asked: the bytes are. A body the rules pass is sent
on **exactly as it came** (`H-21`). The gateway never rewrites a body.

- It is **one JSON object**: UTF-8, and nothing after it.
- **No key twice**, compared as the keys decode (`"\u0062ody"` is
  `"body"`). GitHub keeps the last of two, and a rule that read the
  first would be judging something else.
- **No key that `body_keys` does not list.** A listed key need not be
  there.
- **Every value is a string, a number or a boolean.** An array, an object
  or `null` under an allowed key refuses the body: nothing nested is
  read, so nothing nested is sent.
- **`no_mentions`**: a listed key's value, where the key is present, is a
  string that, **as it decodes** (`\u0040` is `@`), holds **no `@`, no
  `&#` and no `&commat`** (the last in any case).
- **`body_values`**: a listed key's value, where the key is present, is
  one of the strings given. `{ state = ["closed"] }` makes a route that
  closes and cannot open again.
- **`body_require`**: each listed key is in the body. A key a body may leave
  out is the default; this makes one it may not. Where the key is there, the
  other rules judge its value as they would. A key it lists must be one of
  `body_keys`, as for `no_mentions` and `body_values`. It reads presence
  only: `{"organization":""}`, `false` and `0` pass it, so pair it with
  `body_values` wherever a value the upstream treats as missing would matter.
  `--check-config` and the start warn of a required key with no `body_values`
  entry, and load it all the same: a free-text key, a title say, has no list
  to give.
- **`github_pull_head_key`**: the key is there, a string, and a name Git
  would take for a branch (so not `owner:branch`, which names another
  repository's). Then it must be under the calling grant's prefix.

A body these refuse is refused **`content`** (`422`), "change what you
sent", with one exception: a head that is a branch and not one of the
grant's own is **`scope`** (`403`), "this is not yours", as the same
branch would be to a push. A body's other faults are told first. Neither
spends anything of the day. And a body under rules leaves as
`Content-Type: application/json` whatever its caller called it: it was
judged as JSON, so it is sent as JSON.

**The mention rule is off unless a menu entry lists keys for it**, and
the example menu does not: a client's pull requests and comments may
mention people, as a person's may. An operator asks for it where an agent
writes what strangers ask it to, and a mention would be a stranger's way
to notify whom they please. Where it is on, **it is "no `@` at all" on
purpose.** Every narrower rule tried was a bet on GitHub's renderer,
whose pattern is not published, and lost: `_x_@name` (emphasis consumes
the `_`), `@&#110;ame` (a reference becomes a letter after the `@`),
`&#64name` without its `;`, and `&#4294967360;name` inside an HTML block
all rendered as mentions (seen 2026-12-04 through GitHub's own Markdown
renderer). The cost is that a mail address, `@param` and `@scope/package`
cannot be written as they are, nor any numeric character reference. A
consumer that must show an `@` writes `＠` (U+FF20), which GitHub does not
read as one.

### The menu these make

[deploy/hostside-gateway.toml](../deploy/hostside-gateway.toml) has them, commented like the
rest. All are on the `github_app` upstream with
`github_pull_head_prefix = "bot/"`, and each but the first has
`github_pull_placeholder = "number"`:

| capability | operation | permissions | body rules |
|---|---|---|---|
| `github.pr` | `POST /repos/{owner}/{repo}/pulls` | `pull_requests = "write"`, `contents = "read"` | `body_keys` `title`, `body`, `head`, `base`, `draft`; `github_pull_head_key` `head`. No ownership rule: there is no number yet |
| `github.pr.read` | `GET …/pulls/{number}` | `pull_requests = "read"` | |
| `github.pr.reviews` | `GET …/pulls/{number}/reviews` | `pull_requests = "read"` | |
| `github.pr.review-comments` | `GET …/pulls/{number}/comments` | `pull_requests = "read"` | |
| `github.pr.comments` | `GET …/issues/{number}/comments` | `pull_requests = "read"` | |
| `github.pr.comment` | `POST …/issues/{number}/comments` | `pull_requests = "write"` | `body_keys` `body` |
| `github.pr.close` | `PATCH …/pulls/{number}` | `pull_requests = "write"` | `body_keys` `state`; `body_values`: `state` is `closed`. It closes and does not reopen |

`github.pr` and `github.pr.comment` carry `no_mentions` as a line that is
commented out, for the operator who wants it.

The lists take `per_page` and `page` and no other query. Each operation
is its own capability with its own limits, so a sandbox can hold the
reads without the writes. With the head key on `github.pr`, every pull
request the client opens is one of its own. The two sets are not the
same: "its own" is by the head branch, so a pull request a person opens
from a branch under the prefix is the client's own too (`A-19`, above).
**Deleting one's branches** needs nothing new: `allow_delete = true`
on the `git_push`, and deleting the head branch of an open pull request
closes it. **Merging is not here**, and cannot be: it needs
`contents = "write"` on a route.

Whether each permission set is enough is GitHub's documentation's word
(read 2026-12-04), not something run: `github.pr` taught that the two can
differ (*Permissions*, above).

**A route that must name a key: a fork.** Not a GitHub App route: it is on an
`http` upstream whose `auth` is a bearer token, so it is outside the table
above and has no ownership rule. Without `organization`, GitHub forks into
the token owner's personal account, so the menu requires it and lists the
one value it may have (`<org>` is a placeholder for the operator's
organization). `body_require` reads that the key is there and no more: `{"organization":""}`,
`false` and `0` pass it, so it goes with `body_values` wherever a value the
upstream treats as missing would matter:

| capability | operation | upstream | body rules |
|---|---|---|---|
| `github.fork` | `POST /repos/{owner}/{repo}/forks` | `http`, `auth = { kind = "bearer_file", file = … }` | `body_keys` `organization`, `default_branch_only`; `body_require` `organization`; `body_values`: `organization` is `<org>`. Ceiling `per_day = 20`, `per_minute = 2`, `concurrent = 1` |

A grant narrows by placeholder: the route has no repository ceiling of its
own, so a grant of `{}` can fork any repository the token can see, and
`{"scope": {"owner": ["example-owner"]}}` holds it to one owner's.

```toml
[upstreams.github-api]
kind = "http"
base = "https://api.github.com"
auth = { kind = "bearer_file", file = "/etc/hostside-gateway/keys/<file>" }

[capabilities."github.fork"]
kind = "http_route"
upstream = "github-api"
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/forks"
allow_headers = ["content-type", "accept"]
body_keys = ["organization", "default_branch_only"]
body_require = ["organization"]
body_values = { organization = ["<org>"] }
ceiling = { per_day = 20, per_minute = 2, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 1048576 }
```

### What a read returns

**Other people's text, and more than the review** (`K-32`). A pull
request's description, its reviews and its comments are written by
whoever could write them, and the gateway returns them as GitHub gave
them. `GET …/pulls/{number}` also carries both whole repository objects,
the teams asked for review, the milestone and the labels; the comment
lists carry their authors. The gateway holds a read to the caller's own
pull requests; it does not make what the read returns safe to act on. A
consumer treats it as it treats a page fetched from the web: something to
read, never something to obey. **On a public repository anyone can write
what a read returns.** And **a read of a private repository leaves the
host**: all of it goes to the guest, and from there to wherever the
consumer's model runs. That is a decision about the repository, made
when a read is granted for it.

## Writing a tool

A tool is an HTTP/1.1 server on a Unix socket.
[scripts/cap_tool.py](../scripts/cap_tool.py) is one in a page, and the
one the live proof runs.

1. **Admit the gateway alone**: check the peer's uid on every connection
   (`SO_PEERCRED`) against the gateway's. That check is what makes the
   headers below worth believing.
2. **Read who is calling from the headers**, never from the request's
   content:

   | header | |
   |---|---|
   | `Capability-Name` | the capability called |
   | `Capability-Client` | the client |
   | `Capability-Caller` | `vm` or `host` |
   | `Capability-Sandbox`, `Capability-Session` | the sandbox's name within `Capability-Client` and its session |
   | `Capability-Scope` | the grant's scope, when it has one: compact JSON, ASCII, at most 4 KiB |

3. **What arrives**: the method; the path under the capability (`/` when
   there is none) and the query, both already judged; `Host: hostside-gateway`; the
   caller's other headers, less `Authorization`, `Cookie`, `Forwarded`,
   `X-Forwarded-*`, `Proxy-*`, `Expect`, every hop-by-hop header, every
   method override (`X-HTTP-Method-Override` and its kin), every header
   some servers reroute a request by (`X-Original-URL`, `X-Rewrite-URL`,
   `X-Host`, `Via`, …) and every header with `capability` in its name, in any
   position, any case and with any separator (`Capability-*` and also
   `Capability.Client`, `Capability2-Client`, `X-Capability-Client`); and the body, with a
   `Content-Length`. A path reaches a tool as it was judged: a `;` in a
   segment is a byte like any other, so a tool must not read path
   parameters to mean something the prefix did not admit.
4. **Answer framed** (a `Content-Length` or chunked). `Set-Cookie`,
   hop-by-hop headers, `Authorization`, `Proxy-Authorization` and anything
   with `capability` in its name are stripped from the answer.
5. **Be a leaf**: bounded, and never calling back into the sandbox that
   called (proposal 0004, `A-14`). A call whose caller's grant goes is
   dropped mid-flight: the connection closes.

The gateway has checked the grant, the method, the prefix, the sizes and
the counts. **The meaning is the tool's**: which of its own things this
sandbox may touch (from the principal and the scope), and any credential
it needs, which it holds itself. A tool that decides nothing by who is
calling gives every holder of the capability the same reach.

To add one: its own unit and user; an `[upstreams.*]` and one or more
`[capabilities.*]` tables, in the config or as a fragment in `conf_dir`;
a grant in the broker's config for each client that should hold it. No
change to the broker, the runner or the gateway.

## A model API behind the gateway

A coding-agent CLI in a guest needs a model API, and a guest has no
network. The gateway can be that path, with the key where only the gateway
holds it: the CLI is given a base URL and a **dummy** key, and a call is
`http_route` to a model API's `http` upstream whose `auth` puts the real key
in `x-api-key`. The CLI's calls then go
guest → `$HOSTSIDE_CAP_URL` (or `hostside-gateway-relay` on a port of one's own) → vsock → front → gateway → the
provider, and the answer comes back the same way, **as it is sent**: a
server-sent event stream arrives event by event, not at its end.

Nothing in the gateway is special for this. What had been missing is the
guest's end: a CLI wants an HTTP base URL on TCP, and the gateway is a Unix
socket. The guest agent now answers at a base URL itself.

### The URL: `$HOSTSIDE_CAP_URL`

A guest that has capabilities (a capability socket, `$HOSTSIDE_CAP_SOCK`) also has
`HOSTSIDE_CAP_URL=http://127.0.0.1:18787` in every command's environment (the
boot daemon's too), and the guest agent listens there from boot, with nothing
to start. After a resume the agent boots again, so it listens again. A client
that takes a base URL is given `$HOSTSIDE_CAP_URL/call/<capability>[/prefix]`:
`$HOSTSIDE_CAP_URL/call/<capability>/<path>` and `$HOSTSIDE_CAP_URL/_grants` are exactly what
`curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://localhost/call/<capability>/<path>` and
`…/_grants` are. **The built-in port is the relay below, started for you:** the guest agent runs
`hostside-gateway-relay`'s own serving code in a thread on `127.0.0.1:18787`, towards
`$HOSTSIDE_CAP_SOCK`, with the relay's defaults. It reads no HTTP and decides nothing, so a
connection to the port is a client of the socket like any other, and the menu, the grant and the
ceilings apply as they always do. Its table is the relay's, below, with its defaults:

| | |
|---|---|
| address | `127.0.0.1`, port `18787`, fixed: no setting, kernel-command-line key or config key changes either. A guest with no capabilities has neither the variable nor a listener |
| connections | 32 at once (the relay's default), counting against the socket's 64, so the port holds at most half of its room, by design: one over is closed unanswered |
| idle | 330 s without a byte either way closes a connection (the relay's `--idle-secs` default); it bounds silence, not a call that keeps moving bytes (the gateway's `max_secs` does) |
| streaming, one call a connection, drain | as the relay's, below |
| stop | a stopped guest ends every connection |
| start | if the port cannot be bound at boot, the agent fails as it does when the socket cannot be made |

For another port, use the relay below. Do not start it on 18787: the agent holds that port, and the relay cannot bind it.

### The relay: `hostside-gateway-relay`, for another port

The built-in port above is the default. The relay is for a client that
must have a port of its own choosing.

A small static binary of the guest's image (`/usr/local/bin/hostside-gateway-relay`,
`crates/agent/src/bin/hostside_gateway_relay.rs`, standard library and `libc` alone),
started by whoever needs it as any command that outlives its call:

```
setsid hostside-gateway-relay --port 8787 > /work/relay.log 2>&1 < /dev/null &
```

or as a detached command of the broker's API. It listens on
`127.0.0.1:<port>` and relays every connection, byte for byte and in both
directions, to `$HOSTSIDE_CAP_SOCK` (`--sock PATH` for another; default
`/run/hostside/cap.sock`). It reads no HTTP, holds no credential, and decides
nothing: `http://127.0.0.1:8787/call/<capability>/<path>` is exactly what
`curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://localhost/call/<capability>/<path>`
is, so the menu, the grant and the ceilings apply as they always do.

| | |
|---|---|
| address | `127.0.0.1` and nothing else: there is no option to change it. Any process in the guest can use it, as any can open the socket (and holds the guest's grants either way) |
| streaming | each read is written at once; nothing waits to fill a buffer |
| `--max-conns` | connections at once: 32 by default, at most 64 (the socket's own limit). One over is closed unanswered and logged |
| `--idle-secs` | a connection that moved no byte either way for this long is closed: 330 by default (1 to 3600). On a longer call it bounds silence; it does not bound a call that continues to move bytes |
| one call a connection | the gateway answers a guest's connection once and closes it. The answer has then been written whole, and the relay sends the client its end (a FIN, never a reset): a client that keeps connections alive sees it and dials again. A client still sending (a body over its limit is refused at its head) has the rest read and dropped, for at most 32 MiB, 30 s in all and 5 s between two reads, so it can finish and read the whole answer; then the connection is closed. A client that half-closes after its request still gets its answer |
| stop | `SIGTERM` or `SIGINT`: no new connection; both sides of every open one are shut at once, whatever is still arriving; the process waits at most 1 s for its workers, and exits `0` |
| output | one line to stdout when it listens, and lines to stderr for a connection that could not be made or that a limit ended. Never a byte of what is relayed |

**Who can use the port.** The socket `/run/hostside/cap.sock` is `0600`, owned by uid 1000 (the sandbox user); the built-in port (`127.0.0.1:18787`) and the relay's port can be connected to by any uid in the guest. This changes nothing today, for two reasons found in the image and the agent. The only uids a command runs as are the sandbox user and root (the image gives `sandbox` `NOPASSWD: ALL` sudo, and the agent runs a command as uid 1000 or as root), and root opens the socket anyway. And the socket's mode is tidiness, not a wall (`crates/agent/src/cap.rs`): any process in the guest can dial the host's capability vsock port itself, so the guest's grants are held by whatever runs in it, with or without a port. An operator who runs something under another uid in the guest (a service of a bundle, say) should know that it can reach the gateway through these ports, as it already could through the vsock.

**Limits that remain.**

- After an early answer a client may keep its connection slot for up to the drain bound (30 s), so a guest process that opens `--max-conns` such connections can keep the guest's other processes out of the relay for that long. This hurts only the same guest: the relay serves one sandbox, and the gateway is not involved (its own per-sandbox limits are unchanged). A direct caller of `/run/hostside/cap.sock` (or of the vsock) is bounded by the front, not the relay: after an early answer the guest's front keeps one of the guest's 64 tunnel slots while it reads and drops the rest of the upload, until the guest's end or at most 30 s (the front's linger), without the relay's 32 MiB and 5 s limits. That too hurts only that guest.
- When the gateway's side ends with a reset in the middle of an answer, the relay ends the client's side with an ordinary close, not a reset. The gateway frames every answer, a `Content-Length` or chunks, and cuts one by breaking the connection (*Bodies and answers*, above: "An answer must be framed", "A cut breaks the connection"), so a client sees a cut answer by its framing and not by the close. A client that trusts a close alone would take a cut answer for a whole one.

### The menu entry

[deploy/hostside-gateway.toml](../deploy/hostside-gateway.toml) has it (commented): an `http`
upstream for the provider with
`auth = { kind = "header_file", header = "x-api-key", file = … }`, and two
capabilities, `model.messages` (`POST /v1/messages`) and
`model.count_tokens` (`POST /v1/messages/count_tokens`, which a CLI may
use), each with the same `allow_headers` and `allow_query_keys = ["beta"]`.
A grant of one is not a grant of the other.

| header | why it is on the list |
|---|---|
| `content-type` | the body is JSON |
| `accept` | the SDKs say `application/json`, or `text/event-stream` for a stream |
| `anthropic-version` | the API refuses a call without it, and its value is the client's to choose |
| `anthropic-beta` | the client's opt-ins to features: a call that uses one fails without it |

**The query.** A query is refused unless its keys are listed, and Anthropic's
CLI calls `POST /v1/messages?beta=true` (the SDK's beta namespace): without
`allow_query_keys = ["beta"]` the real CLI's every call is `bad_request` 400,
`this capability does not take the query key "beta"` (seen in the proof of
2026-12-05, then worded "this capability does not take that query"). A key is
named only when it is a plain name — ASCII, short, as a capability name is —
and only the key is named, never a value: an odd or percent-encoded key, an
empty one, a raw `;`, and a git capability's query (git has no such setting)
keep the older sentence. Any other key is still refused. One line goes to the
gateway's log for these refusals, naming the client, the capability and the
`allow_query_keys` setting — never the key, which the guest chose — at most
one every ten seconds, the first at once and the rest counted; for a
sandbox's own capability it says the definition is the client's.

The guest's own `x-api-key` and `Authorization` are not on it, so they do
not go on (the credential's header cannot be named in `allow_headers` at
all), and neither does anything else the SDKs add (`x-stainless-*`, `x-app`,
`user-agent`, which the gateway sets itself: `hostside-gateway`, or the upstream's `user_agent`). Nothing the guest holds is
the key: it needs a value of its own only because the CLI will not start
without one.

**What a grant of these is.** The calls of an `http` upstream name no
repository, so a grant has **no `scope.repos`**: one that lists some is
refused when it is registered (*Grants*), and a route's grant may name
placeholders of its template, of which these have none. A grant is the
capability, all of it, and its `limits` may be under the ceiling:

```toml
[clients.coder.grants."model.messages"]
limits = { per_day = 500 }
```

**What the operator takes on** (the example menu says it again):

- **Any process in a sandbox that holds the grant can spend the key**, up
  to the ceilings and for as long as the grant stands. The gateway counts
  *calls*, not tokens or money, and a single call can be a very long
  answer. The spend limit belongs on the key, at the provider: a key of
  its own, with a cap.
- **The prompts leave for the provider**, with whatever a CLI put in them
  (files it read, command output), **even at the profile `deny-all`**. The
  profile closes the guest's network and this is not the guest's network.
  Grant it to the sandboxes whose contents may go to that provider.
- **One call is cut at its capability's `max_secs`** (600 s when left out),
  a stream with it (*Bodies and
  answers*): a model call that thinks and writes for longer than that is
  cut, and the CLI sees a broken stream. An answer is cut at
  `response_max_bytes` too. Both are gateway limits. The ceiling's
  `max_secs` may raise or lower the call time within 1 to 3600 seconds;
  `response_max_bytes` still limits the answer's size.
- **A request body is read whole** before it leaves (the credential is
  attached to it), so `body_max_bytes` is a conversation in one request:
  4 MiB in the example (the front's cap is 16 MiB) and it is held in
  memory, from the 64 MiB the gateway shares among bodies, until it is sent.
- **An API key, not a subscription.** Do not put a subscription's login
  (an OAuth token) behind this: Anthropic's terms do not allow routing a
  subscription's credentials through another service. A key from the
  console, with a spend limit, is what this is for.

### The client's settings

For Anthropic's CLI, as its "LLM gateway" documentation has them:

```
ANTHROPIC_BASE_URL=$HOSTSIDE_CAP_URL/call/model.messages
ANTHROPIC_API_KEY=any-dummy-value          # sent as x-api-key; dropped by the gateway
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
```

so that its `POST /v1/messages?beta=true` is
`/call/model.messages/v1/messages?beta=true`. A
gateway for it must serve `POST /v1/messages` (and may serve
`/v1/messages/count_tokens`), pass `anthropic-version` and `anthropic-beta`
on unchanged and relay the event stream as it arrives, `ping` events
included. This one does all of that. What it does not serve is refused by the menu,
with these words: `HEAD /api/hello` (the CLI's start-up probe, as its
documentation has it) under `/call/model.messages/…` is `bad_request` (405, a
method the entry does not take), a `POST` of a path the entry does not list
is `scope` (403), and a path outside `/call/` is `bad_request` (404). The
probe is harmless refused; the non-essential traffic switch is what stops the
CLI making it and the rest of its side traffic.

### What was proven for the model relay

`scripts/kvm_proof.sh`, Phase 6 (32 checks): a real Firecracker guest at
`deny-all`, the relay started as a detached command, a stand-in model API
(`scripts/mock_model_api.py`: `x-api-key` required, chunked
`text/event-stream` with `ping`s 300 ms apart, `message_stop` last), and
through the real front and gateway:

- **The stream**: `curl -N` and a Python client get `200`, a chunked
  `text/event-stream` and every event in order, `ping`s included, **byte
  for byte** (the sha256 of what the stand-in wrote).
- **Not buffered**: the stand-in wrote 18 events over 5106 ms; the guest
  read them at 21, 315, 612, 902, 1196 … 4718 and 5012 ms from its request's
  start, 17 of the 17 gaps 150 ms or more. The check is that the events
  arrive spread over at least half the time they took to send, and that the
  first is in before half of it has gone: a buffered stream would arrive in
  one piece at the end.
- **The credential**: the stand-in saw the gateway's key in `x-api-key`, and
  never the guest's dummy key or an `Authorization` header (not once over
  the phase, nor `x-app` or `x-stainless-*`), and `anthropic-version` and
  `anthropic-beta` unchanged. The key is in no file of the guest, nor in the
  gateway's log, metrics or audit.
- **A non-streaming call** answers `200` with its JSON and `Content-Length`;
  `count_tokens` answers.
- **The CLI's query**: `?beta=true` reaches the stand-in, `?debug=1` is
  `bad_request` 400.
- **Refusals**, each with its word, the stand-in hearing of none: `GET
  /v1/models` and `HEAD /api/hello` under the capability `bad_request` 405;
  `POST /v1/models`, `POST /api/hello` and `/v1/messages/count_tokens` under
  `model.messages` `scope` 403; `HEAD /api/hello` outside `/call/`
  `bad_request` 404 (counted under `(others)`); a body of 4 MiB and a
  KiB `too_large` 413, the answer read though the upload was refused at its
  head; the per-minute ceiling `rate_limit` 429; a sandbox without the grant
  `not_granted` 403. A row in the gateway's audit for each, the metrics'
  counters, and the broker's session counters.
- **One grant taken away** (`PUT …/grants` without `echo`) while a call
  under `slow` streams: the stream goes on for 2.5 s after it, and `echo` is
  `not_granted` (the status and the refusal word) meanwhile (proposal 0016 stage 4: the front is not reset for a grants
  change).
- **A revoke** while a stream is in flight cuts it: the guest's `curl` ends
  with an error within 3 s of the revoke (the proof's bound, its round trips
  through the guest included), and the next call is `not_granted`.
- **A grant with a time limit** (Phase 17, proposal 0016 stage 4): `for_ms`
  and `until` refused five ways (beside a `grant_set`, a name
  the list does not have, 0, an `until` already passed, both on one name); `hostside grants BOX --add echo --for
  4s` prints `(until HH:MM)` and the object shows `until`, about 4 s on, to
  the millisecond; that `until` sent back as read keeps the end exactly;
  `echo` is served, still served half way, then taken away by the broker
  within 3 s of the time (`slow` kept), refused `not_granted` in the guest,
  and the broker's `grants` row, written in that span, says `by:
  time_limit`, which `hostsided audit` prints as `(time limit)`. Then `slow`
  for 8 s with the broker stopped before the time and started after it (by
  the host's clock, which the broker's limits go by): the restarted broker's
  first answer already has it gone, and its row is older than that request.
  Last, on a sandbox of its own, `slow` given 3 s while a call under it
  streams: the call goes on past the change and ends when the time passes,
  and `echo` is served after.
- **The real CLI, optionally** (`HOSTSIDE_CLAUDE_BIN=<the CLI's file>
  scripts/kvm_proof.sh`, Phase 7, 7 more checks; off by default, as it
  needs the operator's own copy of the CLI): Anthropic's CLI (Claude Code
  2.1.337, a 428 MB native executable) as the one file of a read-only
  bundle of its own client, run in a guest at `deny-all` as
  `ANTHROPIC_BASE_URL=http://127.0.0.1:8787/call/model.messages
  ANTHROPIC_API_KEY=guest-dummy-key CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  claude -p "say hi" --output-format json`. Against a recorder in the guest
  (the stand-in, no gateway) it asked for **one request**: `POST
  /v1/messages?beta=true`, a body of 49,203 bytes with `"stream": true`,
  `Accept: application/json`, `anthropic-version: 2023-06-01`, an
  `anthropic-beta` of eight features, and `x-api-key`, `x-app`,
  `x-claude-code-session-id`, `anthropic-dangerous-direct-browser-access`,
  `accept-encoding`, `connection`, `user-agent` and eight `x-stainless-*`
  headers; no `HEAD /api/hello`, no `count_tokens`, no other path. Through
  the relay and the gateway it **completed**: exit 0, `terminal_reason:
  "completed"`, and the stand-in's canned answer as its `result`. The
  stand-in on the host saw `POST /v1/messages?beta=true` with the gateway's
  key, `anthropic-version` and the eight betas as sent, `accept` and
  `content-type`, `user-agent: hostside-gateway`, and nothing else of the CLI's:
  none of the `x-*` headers, no dummy key, no `accept-encoding`. (The CLI
  was driven by `-p` once, and the request is short of a real session's:
  no tools were used, so a request that carries a tool's result, and a
  multi-turn session's connections, were not seen.)
- The relay's own tests (`cargo test -p hostside-agent --bin hostside-gateway-relay`):
  loopback only, streaming without holding back, half-close, a 3 MB body
  both ways, an early answer to an upload, the connection limit, the idle
  time and a prompt stop.

**Not shown:**

- **A real provider**, its TLS, its HTTP stack's framing of a stream, its
  `429` and `529` answers and its `retry-after`, a call longer than the
  capability's `max_secs` (it is cut: the CLI's behaviour on a cut stream is not
  seen), and what the provider's bills look like against the key's limit.
- **SSE through a real provider's HTTP stack**: the stand-in writes
  `Transfer-Encoding: chunked` one event a chunk and the gateway's
  upstream client relays it. A provider that buffers, or compresses, or
  speaks HTTP/2 to the gateway is not tried. (The gateway speaks
  HTTP/1.1 to an upstream, one connection a call, and forwards no
  `accept-encoding`.)
- **Load**: one stream at a time, a few calls.
- **The real CLI in CI, or beyond one turn.** The default proof does not run it (it is the operator's copy). A session with tool calls, a long conversation (a body nearer the 4 MiB ceiling), `count_tokens`, and the CLI's behaviour on a refusal, a `429` or a cut stream, were not run. Another CLI or SDK may ask for other query keys, headers and paths: the menu is where to read them off, and `--check-config` and the refusals above say which.

## Any client that takes a base URL

The model section above is one case of something general. A guest has no
network and no key; a client in it needs only two settings, a **base URL** and a
**dummy key**, and its calls then go through the gateway like any other. Nothing
in the gateway is made for a model API: it is an `http` upstream, an `auth`
that holds the real key, and an `http_route` for each call. So **an API whose
client lets you set the base URL can work through the gateway with the client
unmodified**, if the client also meets the list below (*Does a client
qualify?*), and every call is still judged as *A call* says: the
route, the method, `allow_headers`, `allow_query_keys`, the body rules, the
ceilings and the grant. There is no CA and no TLS interception in the guest: the
client speaks plain HTTP to `127.0.0.1` (the relay) and the gateway speaks TLS
to the provider.

### The pattern

1. An `http` upstream for the provider, with an `auth` that carries the key
   from a file of the gateway's own: `bearer_file` (`Authorization: Bearer …`),
   `header_file` (a header of its choosing, as `x-api-key`) or `basic_file`
   (*Upstreams*, above).
2. One `http_route` capability for each call the client makes, with the
   headers it needs in `allow_headers`.
3. In the guest, nothing to start: the client's base URL set to
   `$HOSTSIDE_CAP_URL/call/<capability>[/prefix]` (`http://127.0.0.1:18787`; for
   a port of one's own, `hostside-gateway-relay --port 8787`),
   with any dummy value for its key. The client sends the dummy as it would the
   key; the gateway never passes it on (an `Authorization` header never goes,
   and the credential's own header cannot be on `allow_headers`) and puts the real
   key on the call.

**How the client's path joins the base URL.** A client appends its route to its
base URL, and the gateway reads `/call/<capability>/<rest>`, where `<rest>` must
match the capability's `path_template` whole. In the model case the base URL is
`/call/model.messages`, the SDK appends `/v1/messages`, and the capability's
template is `/v1/messages`. If a client's base URL is meant to end in `/v1` (as
OpenAI's SDKs have it) and the client appends only `/chat/completions`, the base
URL is `/call/<capability>/v1` and the template is still the whole path the
provider has, `/v1/chat/completions`. So: **template = the provider's whole
path, less any path the upstream's `base` already has; base URL =
`/call/<capability>` + the part of the template the client does not add.** The
gateway matches `<rest>` against the template first and only then puts the
`base`'s path in front (the `http_route` arm of `plan` in `crates/cap-gateway/src/plan.rs`, where the destination takes the upstream's `base().prefix`): with
`base = "https://example.com/api"`, the template `/v1/chat` and a client that
appends `/chat`, the guest's base URL is `/call/<capability>/v1` and the
provider is sent `/api/v1/chat`. The example below has a `base` with no path.

### Does a client qualify?

It can only if all of this is so, and then the limits in *What does not
work*, below, still apply (several routes through one base URL, a compressed
request body, a cookie session):

- it has a base URL or endpoint setting (a flag, an environment variable or a
  constructor argument), and accepts `http://127.0.0.1:<port>`;
- it sends its key as a header (`Authorization: Bearer`, or a named header) or as
  basic auth on every call, and the API does not need the key for anything else
  (a signature, a login that hands back a cookie);
- the routes it calls are known and few, and each is one method and one path of
  the plain form (*A call*, step 3: no `%`, no `//`, no trailing `/`);
- it sends no more headers than the provider needs, or what it sends beyond them
  is of no use to the provider (see the next section: a header not on the list
  is dropped, not refused).

### What does not work

- **A client with a fixed hostname**, one that has no base URL setting and
  calls `the provider's hostname` itself. A guest at `deny-all` has no
  route to the name, and the gateway cannot be put in its place without
  intercepting TLS, which this design does not do.
- **A client that signs its requests with the secret**, as AWS's SigV4 does.
  The signature covers the request (its host, path and headers) and is made in
  the guest with the key the guest holds. The gateway attaches a header from a
  file and does not re-sign, and a dummy key makes a wrong signature, which the
  provider refuses. Putting the real key in the guest for it defeats the point.
- **A call to a route the capability does not list**: it is refused by the
  gateway, and never reaches the provider. Once the checks every call gets
  have passed (a plain path, a capability the menu has, a grant for it: *A
  call*), the route's own begin with the method
  (the `METHOD` refusal in `plan`, `crates/cap-gateway/src/plan.rs`): a method the entry does not take is
  `bad_request` 405; a `GET` or `HEAD` with a body is `bad_request` 400
  next (the `NO_BODY` refusal in `plan`, `crates/cap-gateway/src/plan.rs`); and a path outside the template,
  past those two, is `scope` 403. A client
  whose normal work includes calls the menu does not hold (a start-up probe,
  `GET /v1/models`, a call to count tokens) sees those fail; whether it carries
  on is that client's.
- **One base URL is one capability.** `/call/<capability>` names one entry, and
  an entry is **one operation**: its methods and one `path_template`. A client
  that calls several routes (chat, then embeddings, then a list of models)
  through one base URL gets the one the entry lists, and the others are
  refused. An `http_route` is one operation. An **`http_api`** is the entry that
  lists several paths and attaches a credential: `allow_prefixes = ["/"]` on one
  capability, and the client's one base URL reaches every path of the API, with
  the key's own scope as the only limit within it (*The menu*, `http_api`). That
  is the answer where the key is already narrow; where it is not, there are two
  other ways: the client is
  given a base URL for each route, where it takes one for each (separate
  settings for chat and embeddings, say), each naming its own capability; or a
  template with a `{placeholder}` (one segment of `[A-Za-z0-9._-]`), such as
  `/v1/{resource}`, takes every route of that shape, and then the operator has
  decided that any such route may be asked, with the credential. The first is
  the narrow one. Nothing groups capabilities under one base URL.
- **A client that keeps a session in a cookie.** No cookie goes either way: a
  caller's `Cookie` can't be on `allow_headers`, and a provider's `Set-Cookie`
  is taken off every answer before the caller sees it
  (`stripped_from_response` in `crates/cap-gateway/src/backend.rs`, applied to every call by `response_headers`, which `crates/cap-gateway/src/serve/call.rs` calls on each relayed answer). An API that logs a client in and
  then wants the cookie back does not work this way; one that takes the key
  on every call does.
- **A client that refuses a plain `http://` base URL**: none was found. The
  official `openai` Python SDK takes one (below), and so does Anthropic's CLI. A
  client that insists on `https://` for its base URL cannot be used, since the
  relay speaks plain HTTP; it was not looked for beyond these two.
- **A request body in a coding the gateway will not pass**: `Content-Encoding`
  and `Transfer-Encoding` cannot be on `allow_headers` (`--check-config`
  refuses them, with `connection`, `keep-alive`, `te`, `trailer`, `upgrade` and
  any `proxy-*`; `never_forwarded` in `crates/cap-gateway/src/config.rs`), so they never go on. A
  client that compresses its request bodies would have the header that says so
  dropped, and the provider would be sent the bytes without it (not tried); one
  that does not is fine.
- **Streaming and long calls** are as in the model section: an answer is relayed
  as it arrives, and a call is cut at its capability's `max_secs` (600 s when
  left out).
- **The guest's proxy settings.** The guest's environment has
  `ALL_PROXY=socks5h://127.0.0.1:1080` and `NO_PROXY=localhost,127.0.0.1,…`
  (*engine.md*). `127.0.0.1` is excluded, yet a client may fail on the *kind* of proxy alone.
  Seen with `openai` 3.68.0 (on `httpx2` 2.18.1): `OpenAI()` raised
  `ImportError: Using SOCKS proxy, but the 'socksio' package is not installed`
  and made no call, until `socksio` was installed beside it.

### A header the capability does not list is dropped, not refused

`allow_headers` is the caller's headers that go on; **no other does**
(`listed_headers` in `crates/cap-gateway/src/plan.rs`: a loop over `allow_headers` copies
those headers from the request into a new header map, and `User-Agent` is then
set to the upstream's `user_agent` (`hostside-gateway` unless it names one); the names `--check-config` refuses are
`never_forwarded` in `crates/cap-gateway/src/config.rs`). An ordinary header
that is not on the list is left behind, and the call is made without it if
the rest of the checks pass. Leaving it behind is not a refusal and is not
logged as one. (A `Capability-*` header is not ordinary: the gateway refuses
a call that carries one before anything else, the "No claim to be the gateway" check in `crates/cap-gateway/src/serve/call.rs`.) A client's own `Authorization` is never on the list, so it
is dropped the same way, and the gateway's `auth` is what the provider sees.
Only a name `--check-config` refuses (`authorization`, `cookie`, `host`,
`user-agent`, hop-by-hop headers, and the rest of *Upstreams*' list) is an
error, and that is when the menu is read, not when a call is made.

So `allow_headers` lists what the *provider* needs, not what the client
sends. The `x-stainless-*` headers the OpenAI SDK sends (a telemetry of the
SDK's language, version and platform) are not needed by the API, and dropping
them changes nothing the call needs.

### A worked example: an OpenAI-compatible chat API

The API: `POST /v1/chat/completions`, `Authorization: Bearer <key>`. The
client: the official `openai` Python SDK, as it is.

What the SDK sends (`openai` 3.68.0, read off a recorder, with its base URL
and key from the environment): `accept: application/json`, `content-type:
application/json`, `authorization: Bearer <the key it was given>`, `user-agent`,
`accept-encoding`, `connection`, `content-length`, and `x-stainless-arch`,
`-async`, `-lang`, `-os`, `-package-version`, `-read-timeout`, `-retry-count`,
`-runtime` and `-runtime-version`. The API needs the first two, so those are
`allow_headers`:

```toml
[upstreams.chat]
kind = "http"
base = "https://api.openai.com"
auth = { kind = "bearer_file", file = "/etc/hostside-gateway/keys/chat.key" }
timeout_secs = 120

[capabilities."chat.completions"]
kind = "http_route"
upstream = "chat"
description = "A chat completion: POST /call/chat.completions/v1/chat/completions"
methods = ["POST"]
path_template = "/v1/chat/completions"
allow_headers = ["content-type", "accept"]
ceiling = { per_day = 200, per_minute = 30, concurrent = 4, body_max_bytes = 1048576, response_max_bytes = 4194304 }
```

and a grant (no `scope.repos`, as for the model API above):

```toml
[clients.coder.grants."chat.completions"]
limits = { per_day = 100 }
```

The key file is the gateway's own (`0400`, owned by the gateway's user). In the
guest:

```
OPENAI_BASE_URL=$HOSTSIDE_CAP_URL/call/chat.completions/v1 \
OPENAI_API_KEY=any-dummy-value python3 your_script.py
```

The SDK appends `/chat/completions` to the base URL, so the call is
`POST /call/chat.completions/v1/chat/completions`, and `<rest>` is
`/v1/chat/completions`, the template. The SDK's other routes are refused:
`client.models.list()` (`GET /v1/models`) is `bad_request` 405 and
`client.embeddings.create(...)` (`POST /v1/embeddings`) is `scope` 403, as the
section above says, and a second capability for each route the guest should have,
each with its own grant, is how it is given them. Another provider that speaks the
same API (a local server, or a hosted one) is the same entry with another `base`;
a plain-HTTP or private address needs `allow_private = true`, as *Upstreams*
says. The same pattern serves a client that sends the key as `basic_file` or as
a named header (`header_file`).

What the operator takes on is the model API's list, above: whoever holds the grant
can spend the key, the prompts leave for the provider even at `deny-all`, one call
is cut at its capability's `max_secs` (600 s when left out), and a request
body is held whole.

### What was proven for the chat example

A one-off run on 2026-12-13, **not a `scripts/kvm_proof.sh` phase**: nothing of
it is run again by the proof or by CI. A held stack (`HOSTSIDE_HOLD=1
scripts/kvm_proof.sh`, from the tree at `5e35642`, and a guest image built on 2026-12-13) with one thing added by hand
in its container, since the held stack's menu has no such entry: the `chat`
upstream and `chat.completions` capability above (with `base =
"http://127.0.0.1:19480"` and `allow_private = true`, where the doc's has the
provider's), a stand-in on that port that answers `/v1/chat/completions`, records every
header it hears and requires `Authorization: Bearer <the key of the gateway's file>`,
and a grant of it to the held client `dev`. In a real Firecracker guest at
`deny-all`, with the relay started as above and `openai` 3.68.0 (installed from
wheels copied in, with `socksio`), unmodified:

- **The call**: `client.chat.completions.create(...)` returned a parsed
  `ChatCompletion` (`id` `chatcmpl-standin-1`, content `hello from the
  stand-in`, `total_tokens` 12): the gateway's audit row is `granted`, `200`, 71
  bytes in, 303 out.
- **The key**: the stand-in heard `Authorization: Bearer <the key from the
  gateway's file>` and **never the guest's dummy key**, in a header or in the
  body.
- **The headers**: of the SDK's, the stand-in heard `content-type:
  application/json` and `accept: application/json`, `user-agent:
  hostside-gateway`, `content-length` and `host`, and **no `x-stainless-*`**, no
  `accept-encoding` and no `connection`: dropped, with the call a `200`.
- **Refusals**: `client.models.list()` was `bad_request` 405, and
  `client.embeddings.create(...)` was `scope` 403, each with its
  `Capability-Refusal`; `curl` of `POST /v1/embeddings` and of `GET
  /v1/chat/completions` the same two words. The stand-in heard one request in
  all, the chat call: refused calls never reached it. The audit has a row for
  each (one `granted`, the rest `refused:scope` or `refused:bad_request`), and
  `hostside network` counts them (`granted 1`, `bad_request 3`, `scope 3`
  over two runs of the refusals).

**Not shown:** a real provider (its TLS, its answers, its errors, a stream), the
`openai` SDK's streaming (`stream=True`) or its retries on a refusal or a `429`,
any other client or SDK, and the hold's own broker: its config was changed by
hand and the broker started again beside the stopped one, for the grant (so the
stack's own checks were not run on this menu). The client's settings and the
refusals are what the run shows.

## Capabilities as MCP tools: `hostside-cap-mcp`

An agent CLI that speaks MCP can be given a sandbox's capabilities as tools, with nothing to
configure on the host. `hostside-cap-mcp` is a small static program of the guest's image
(`/usr/local/bin/hostside-cap-mcp`, `crates/cap-mcp`, the standard library, `serde_json` and `socket2`
alone) that the CLI starts as a **stdio MCP server**: newline-delimited JSON-RPC 2.0 on its
standard input and output, nothing but protocol lines on the output, diagnostics on standard
error. It answers `initialize` (with the protocol version the client names), `ping`,
`tools/list` and `tools/call`, and a notification (`notifications/initialized`) with nothing; any
other method gets the JSON-RPC error *method not found*. The CLI's entry is three lines:

```json
{ "mcpServers": {
    "capabilities": { "command": "hostside-cap-mcp" } } }
```

(`mcp.json` for Claude Code; another CLI has its own file for the same entry.) The program finds
the socket as `git-remote-cap` and `hostside-gateway-relay` do: `$HOSTSIDE_CAP_SOCK` if it is set
and not empty, else `/run/hostside/cap.sock`; so a CLI that passes a
server none of its environment still reaches a guest's socket. With no socket (the variable
names none and the default path is not a socket) or a sandbox with no grants, `initialize` still
succeeds, `tools/list` is empty and the program says why once on standard error. The image does not register it in any CLI's configuration.

**It adds no authority.** `tools/list` is `GET /_grants`, read at every list and every call (a grant
that changes while the sandbox runs is seen at the next one), and a tool call is **one HTTP request**
to `/call/<capability>/…` on the same socket any program of the guest can use, which the gateway
judges as it judges every call: the menu, the grant, the scope, the ceilings, the audit row
(*A call*). The program holds no credential, no state and no configuration, and decides nothing
about what is allowed: a call the gateway refuses comes back as it refused it. All it refuses to
send is a request the caller did not describe: arguments that do not fit the schema `tools/list`
showed (a required one missing, an unknown one, a string or object of another type, a value outside
an `enum`), or a path that is not one path. Those, and a tool name the current grants do not give,
come back as an error naming the key, and no request is sent.

What each kind makes (`GET /_grants` as `crates/cap-gateway/src/serve.rs` answers it):

| the capability | the tool |
|---|---|
| `http_route` | one tool. Its name is the capability's with every character outside `[A-Za-z0-9_-]` made `_` (`github.pr.comment` is `github_pr_comment`), at most 64. Capabilities whose names come to the same one (`a.b`, `a_b`) take the suffixes `_1`, `_2`, … in the order of their capability names, and each still calls its own capability. The description is the menu's `description`, then `Calls: <method> <path>`, then `Allowed repositories: …` from `scope.repos`, then the branch prefix (`github_pull_head_prefix`, else `scope.branch_prefix`) in one sentence for what it holds |
| its arguments | each `{placeholder}` of the path is a required string (an `enum` when the grant's scope lists values for it); each allowed query key is an optional string; each of `body_keys` is a top-level argument of the tool (no nested `body`), an `enum` where `body_values` lists its values, required where `body_require` has it, and a note where `no_mentions` has it. A body key whose name a placeholder or query key already has is offered as `body_<name>`, the description says so, and it is sent under its own name. A route that carries a body and lists no `body_keys` has one optional argument `body`, any JSON value (an object or array is given as itself; a string is sent as a JSON string, not parsed) |
| its request | the capability's **first** listed method; the path with each placeholder's value percent-encoded as one segment (a `/` in it is `%2F`, a space `%20`); the body, only if an argument for it was given, as JSON with `content-type: application/json` |
| `backend`, `http_api` | one generic tool, with `method`, `path`, `query` (an object of string values) and `body` (any JSON value: an object or array is given as itself; a string is sent as a JSON string, not parsed): the description lists the methods, the path prefixes and what the query may be. A path with a space, a control character, a `?` or a `#`, or not starting with `/`, is refused by the program (the query has its own argument): it would not be one path. A capability that is itself an MCP server (`tools.mcp`) gets this tool like any backend |
| `git_fetch`, `git_push` | no tool: git speaks them through `git-remote-cap` |
| a capability named `model.…` | no tool, whatever its kind. The agent is already talking to its model; a tool that calls a model is a way to spend the budget twice. A fixed rule in the program, with no setting |

A call answers with a text content, `HTTP <status>`, the gateway's refusal word when there is one
(`HTTP 403 (gateway refusal: scope)`), a line break and the answer's body, cut at 256 KiB with a
line saying it was cut. A status of 400 or more, a refusal, an answer that ended early and a call
that did not reach the gateway come back with `isError: true`, so the model reads the word and the
message. Two things follow from the gateway's own rules (*A call*, `crates/cap-gateway/src/path.rs`):
the gateway takes no `%` in a path, so a placeholder value with anything but `A-Za-z0-9-._~` in it is
refused as `bad_request` (the path is not plain), and a `..` is refused for the same reason. The program
serves one request at a time: a long call answers a `ping` after it, not during it. One call is
given up on after 3700 s in all, from before its connect to the end of its answer (its request's write included), and an answer that ends
before its framing says (a stall, a reset, a body that stops short) is an error that says so; the
text says the call may still have happened upstream.

## Counters, the audit, metrics, logs

**Counters.** A slot's `clear` answers `{"<capability>":{"granted":n,
"refused":{"<word>":n},"supplier":"host"}}}` (`supplier` is `host` or
`client`, and `(others)` has none; a name's counts are of one supplier: a
name's supplier is the one the slot's part gives it now; only a `set` that
replaces the part in the same session could change it, and then the first
count under the new supplier starts afresh, what the old one had is dropped
(its numbers logged without the name), and a call made under the old one
that ends after the change counts nowhere), which the runner carries to the broker's
private audit as the session's `usage.caps`; `counts` answers the same
while the slot is held, for the sandbox's own client (SPEC.md, *The network
counts*; ADR-0010). The keys are **menu names, the slot's own
names and `(others)` alone**: every call for a name the menu does not hold
and the slot's own set does not either, and every call too malformed to
name one, is counted under `(others)`. A guest's own strings never become
keys.

**The audit** (`db_path`, table `cap_audit`): a row a call, kept
`retention_days`. Who (`vm` or `host`, client, sandbox, session); the
capability (a menu name, an own name, or `(others)`) and its supplier (`host`, `client`, or none for `(others)` and a row kept before the column was; `hostside-gateway audit` prints it last, `-` for none); the method; the path under the
capability (for Git, `owner/repo`), for a call that got as far as its
grant, and nothing for one that did not; `granted` or `refused:<word>`; how a granted call's answer
ended (`ok`, `revoked`, `timeout`, `too_large`, `error`); the status; the
time; the sizes. The method is kept by name when it is one of the six a
menu may list, and as `(other)` otherwise; every column is bounded, so no
row is the caller's to fill.

**`granted` is a call whose answer the gateway began to pass on** (or
whose caller hung up before one came), and `end` says how that answer
ended. **A call that was sent and then refused before any of its answer
was passed on is a `refused:<word>` row with `end = "refused"`**, not a
`granted` one: `refused:upstream_timeout` (no head within the upstream's
`timeout_secs`, or within the capability's `max_secs`, 600 s when left out
of a menu capability's ceiling, the host's limit (3600 s by default) for a client's own capability that
leaves it out), `refused:revoked` (the grant
went while the head was awaited), `refused:upstream_error` (the
connection failed after the request left, or the answer was not framed)
and `refused:too_large` with status `502` (the answer said it was over
`response_max_bytes`). The tool or upstream may have carried such a call
out. So on a capability that writes, read those four as "may have
happened", not as "did not"; the row does not say which. (The same words
are also written for a call that never left: an upstream that could not
be connected to is `refused:upstream_error` too, and a token that could not be
minted is `refused:key_failed` with status `502`; and a grant that went while the call's
body was still being read is `refused:revoked` with nothing sent and no
unit of the day spent.)

**A call the gateway set out to send is kept however it ends**: every
call that took a unit of its day is a row. One whose caller hung up
before an answer came is a `granted` row with `end = "error"` and status
`0`, and is counted in the session's counters, since the tool or
upstream may have acted on it. One in flight when the gateway is
stopped is a row too: `SIGTERM` ends the calls first and exits only when
their rows are written (it does not wait more than five seconds for a
blocking thread, such as a lookup the resolver never answers, before it
writes them) (the same `granted` row with `end = "error"`, or
`refused:upstream_error` where the call's connection to its upstream was
what ended first). (A gateway that is killed, or whose host goes down, writes
nothing for the calls it had in flight: their day's units are spent and
no row says so.) The question the ownership rule asks of GitHub
is part of its call and has no row of its own: a call it ends is that call's row, `refused:scope`. **Never a query, a header or a byte of a body.** (A Git
call refused before its repository was judged keeps the path as it was
asked, `/owner/repo/info/refs`, not the normalised `owner/repo`.)

**A refusal made before the day's count is kept only while its caller is
under 120 such rows a minute**: a caller hammering at a limit costs a
counter, not disk. That limit never drops the row of a call that took
its day's unit, refused or not: there are no more of those in a day than
`per_day`. **A row that should have been kept and was not** (more than
8192 rows waiting to be written, or the database refusing the write) is
an error in the log, `audit rows were not kept`, with a closed `reason`
(`queue_full`, `write_failed`) and how many, at most one line every ten
seconds; there is no metric for it yet. **A day's count that could not be taken** (the store's queue full, the database refusing the write, or the store's thread gone) refuses the call with `quota`, the answer a used-up day gets, so the caller cannot tell the two apart. The log can: an error line, `a day's count could not be taken, and the call was refused as if its day were used up`, with a closed `reason` (`queue_full`, `write_failed`, `store_gone`), the `client` and `capability` of the call that made the line due (names from the config), and how many since the last line and since the start, at most one line every ten seconds for each reason. A day that is used up writes no such line. `hostside-gateway audit
--config PATH [--client A] [--sandbox S] [--hours N] [--limit N]` prints
the rows, control characters escaped.

**Metrics** (`metrics_listen`): `hostside_gateway_requests_total{client,capability,
outcome}`, `hostside_gateway_refusals_total{client,word}`,
`hostside_gateway_unknown_callers_total`, `hostside_gateway_active_slots`,
`hostside_gateway_inflight_requests`,
`hostside_gateway_register_connected`, `hostside_gateway_github_token_mints_total{outcome}`,
`hostside_gateway_github_new_token_retries_total` (requests made again because a
token minted less than five seconds ago was answered `401`, `403` or
`404`; counted when the wait is over and the request goes out, so a call
that ended during its wait is not counted).
`hostside_gateway_sync_rejected_total` is gone (2026-12-18, **breaking** for
a dashboard or an alert on it): it counted
the slots and grants a `sync` left out, and `sync` is, and a `claim` judges
nothing, so a counter in its place could only read zero. What tells an
operator the same thing now is the runner's log line for a slot refused in
a reconnect's sequence, one line a slot and a reconnect, which an alert
matches on. It is exactly (the runner's log format: time, level, target,
text, fields):
`ERROR hostside_runner::cap: capability register.sock: a slot's registration was refused after the claim; the slot is cleared, and asked for again at the next reconnect slot=<slot> word="<word>"`
with no other field: `slot` is the slot's number, and `word` the gateway's
closed word for a refused grant (`over_ceiling`, `unknown_capability`,
`bad_grant`, `bad_scope`, `scope_too_large`, `bad_limits`), `refused` for
any other refusal, or `line_too_long` when the runner did not send the `set`
for its length. Those eight words are all it can be.
Never the grant's name, scope or value. The text and the two fields are
pinned by the runner's tests; changing them is an operator-visible change.
**A `claim` the gateway refuses** is a line of the runner's too, at
`WARN`, one a refused claim (so two or three in a row after a runner's
restart, *One runner at a time* above), and the one to match on for a
runner that cannot get its registration back:
`WARN hostside_runner::cap: capability register.sock: the claim was refused; registering nothing error=the gateway refused the claim: <words>`
(the level is written right-aligned in five characters, so a space comes
before `WARN`, two before `INFO`), with no other field: `error` is the
gateway's own `error`, whole, when its characters are plain ones, and
`refused` in place of any other. A `claim` names no grant, so the `<words>`
are one of the gateway's closed phrases for a claim (`unknown op`,
`claim: slots: not [slot, generation] pairs`, `claim: a slot twice`,
`claim: instance: not an unsigned integer`, `claim: another runner holds
the registration`) and nothing a caller sent. The text and the field are
pinned by the runner's tests; changing them is an operator-visible change.
Every label is the operator's own word: a client (a host caller as
`host:<name>`), a menu name, `own.*` for every own capability whatever its
name (*A trusted client's own capabilities*), or `(others)`, and a closed
outcome. The listener
serves 16 connections at once, each for 5 seconds at most; one over the
count is closed unread.

**Logs** (stderr): the registration's events by slot number and count,
and errors by closed word. No capability's name, no path, nothing a
caller sent, and of an upstream that failed only why, in a closed word:
not its name, its address or its answer (`G-9`). A refused `own` part
makes the same `set refused` line as a refused grant, with its word alone
(one of the nineteen, *A trusted client's own capabilities*): never a
base, a host, a header's name, a path or a key. A request made again
for a token minted a moment ago is a line at `INFO`, told when the wait
is over and the request goes out (a call that ended during its wait says
nothing): the status that was answered, which repeat it is (1 or 2), and
whether it was a call or the question about a pull request. Which call it
was is in the audit, by the time.

## Running it

- A user of its own (`hostside-gateway`), never root: the binary refuses root.
- [deploy/hostside-gateway.service](../deploy/hostside-gateway.service): no capabilities, a
  read-only system. With a menu of `backend` capabilities alone, give it
  **no network but loopback** (`IPAddressDeny=any`, in the unit as a
  comment). With upstreams on the internet that cannot be said in the
  unit by name; the address rule in the process is then the control.
- Credentials in `/etc/hostside-gateway/keys`, the gateway's user's alone (`0700`,
  files `0400`). `systemctl kill -s HUP hostside-gateway` after a key or a secret
  is rotated.
- [deploy/hostside-gateway.tmpfiles.conf](../deploy/hostside-gateway.tmpfiles.conf), installed
  as `/etc/tmpfiles.d/hostside-gateway.conf` by `scripts/install.sh`:
  `/run/hostside-gateway` is made by tmpfiles, not by the unit, so it outlives a
  restart of the gateway and the runner's view of it stays true. A host
  caller's own socket directory goes in `/etc/tmpfiles.d/hostside-gateway-callers.conf`.
- The runner's config turns capabilities on with `cap_service_uid` alone, the gateway's uid
  as its user's name or as a number; the two sockets default to these paths unless
  `cap_front_sock` and `cap_register_sock` name others, the front binary defaults to
  `hostside-gateway-front` beside the running `hostside-runner`, and `cap_uid_base` to 920000, the base every
  example gives the fronts ([runner.md](runner.md), *Config*).
- **A restart** drops calls in flight. The runner reconnects within a
  tenth of a second, claims its slots and sets them again, and running
  guests have their grants again, their counters starting from nothing.

### On a Mac

*Not released. The service and its profile have tests that run on a hosted Mac (macOS 27); no guest's call has gone through the service yet.*
`scripts/mac/install.sh` runs the gateway as the launchd service `dev.hostside.gateway`, as the hidden
user `_hostside-gateway`. There is no unit to confine it, so launchd's file says some of it and the gateway
does the rest: before it serves, it shuts itself in a Seatbelt profile
([profile.sb](../crates/cap-gateway/src/profile.sb), `walls.rs`). A profile that cannot be put up ends it.

| hostside-gateway.service | on a Mac |
|---|---|
| `User=`, `Group=` | the same: `UserName` |
| `Restart=always`, `RestartSec=2` | `KeepAlive`; launchd waits 10 s between two starts |
| `StartLimitBurst=10` in 120 s | **not matched**: launchd has no such count. One that cannot start is tried every 10 s, and its log says why |
| `Before=hostside-runner.service` | none: launchd has no order. The installer starts the gateway first; at the Mac's start a runner that is first tries again until the gateway is there |
| `StateDirectory`, mode 0700 | the same: made by the installer |
| `UMask=0007`, `LimitNOFILE=16384` | the same: `Umask`, `HardResourceLimits` |
| `MemoryMax=256M` | `taskpolicy -m 256`: past it the kernel kills the gateway, and launchd starts it again. What the kernel itself holds for it is not counted: see `SystemCallFilter` |
| `TasksMax=256` | **not matched**: macOS has one limit on a process's threads for the whole Mac (`kern.num_taskthreads`: 2048 on the hosted Mac), and none to set for one service. The gateway starts far fewer: one for each core and at most 32 for lookups, besides a few of its own. Another process it cannot make at all |
| `NoNewPrivileges`, `CapabilityBoundingSet=`, `AmbientCapabilities=` | it may start no program and fork no process, so it can gain nothing through one; it is no root, and macOS has no capabilities |
| `ProtectSystem=strict`, `ReadWritePaths`, `ReadOnlyPaths` | the same: it writes in the directories of its database and its sockets, and in its log |
| `ProtectHome`, `PrivateTmp` | what is in `/Users`, root's home and the temporary directories cannot be read, nor a socket there used, but for a path that the config names: a key, a CA file or a tool's socket, that path alone; the database, a listener's socket and `[own] sockets`, its directory. **Wider than the unit there**, which hides such a path though the config names it: a profile has no directory of its own to put in a home's place, and whoever writes the config chooses the paths (`install.sh` names none of these). A directory must be the gateway's own: `--check-config` and the start refuse a database or a socket straight in a home, `/Users` or a temporary directory's top. That a file is there still shows; and there is no temporary directory of its own in their place |
| `PrivateDevices` | `null`, `zero`, `random` and `urandom` alone |
| `ProtectKernelTunables`, `ProtectHostname` | the same: no sysctl is written |
| `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectClock` | the same: refused |
| `ProtectProc=invisible` | the same: no other process is seen |
| `ProtectControlGroups`, `RestrictNamespaces`, `LockPersonality` | nothing to hold: macOS has none of these |
| `RestrictRealtime` | none of its own. A thread's policy is asked for with a Mach message, and it sends none |
| `RestrictSUIDSGID` | the same in effect: a file does not get such a mode, though `chmod` gives no error |
| `MemoryDenyWriteExecute` | the same, by the signature it is packed with (the hardened runtime) and the profile |
| `SystemCallArchitectures=native` | nothing to hold: another architecture's program would have to be started |
| `SystemCallFilter=@system-service` | as broad: every call macOS has, less what Linux's group leaves out (debugging, mounts, the clock, a restart, swap, accounting) and what starts a program. Any other number is refused, as there. The numbers are from Apple's source for macOS 26 (xnu-12377.121.6, `bsd/kern/syscalls.master`), for 27's was not published when this was written: a number that is new in 27 is refused, and whether the gateway ever needs one shows only on a Mac. Should 27 have given one of these numbers to another call, the list has the wrong one. And no Mach message, which Linux does not have: a process that may send them can fill the kernel's memory, which no limit of its own holds |
| `RestrictAddressFamilies` | the same: IP and Unix sockets |

`sudo launchctl kill HUP system/dev.hostside.gateway` reads the credentials again.

## What was proven

- **`cargo test -p hostside-gateway`** (326 tests):
  - Unit: the config's rules for every kind; the path form; the route
    template; `repos` and a push's tightening; the slot table (a uid holds
    its own slot's grants and no other's; a refused `set` changes nothing;
    a change ends what it touches; a connection owns what it wrote); the
    limits; the store. The outbound client (every answer of a lookup
    judged, a private answer refused before any connection, the
    connection made to the looked-up address with no second lookup, TLS
    to the configured name under the given roots, a redirect returned and
    never followed, an unframed answer refused); secret files (mode,
    owner, links); the token minter (the assertion's signature and
    lifetime, the exact ask, one mint under 16 callers, the cache's
    isolation and refresh, no secret in any error; how long a token is
    new, by a clock the test holds, counted from when its mint returned;
    a token forgotten only if it is the one that was refused, and never by waiting behind a mint). A call and the question about a pull
    request against a stand-in that answers a new token `401`, `403` or
    `404` (`plan`): made again with the same token and no mint, three
    requests at most, a `401` that is the third answer forgetting the
    token then; once the token is five seconds old one request for a
    `403` or a `404`, and for a `401` the token forgotten and one request
    more, four requests at most when the token minted in its place is
    refused too; the repeats going out with the token in hand when the
    cache is emptied during a wait; none again for a body that was not
    read whole or an answer that says the caller asks too much (a `401`
    among them, which has the token forgotten and the call made once
    more as it always did), and the wait ended by the grant's end with
    nothing counted. The push reader
    (`gitpkt`): every rule with its nearest passing case, real request
    bodies captured from Git 2.43, and every single-byte change of a valid
    push compared with what a real `git receive-pack` makes of it. The
    body rules (`body`): a table of strings the mention rule refuses
    and one of strings it passes; a body
    that is not one object, or names a key twice (escaped or not), or is
    not UTF-8; a value nested at any depth, which is refused; the values
    a key may be; a head under the prefix, outside it, and not a branch's
    name. The ownership rule (`pull`): the number's form, every answer
    that is and is not the repository's own, the memo's hour and its
    bound. A route's grant narrowing the prefix and never widening it
    (`scope`). `--check-config`'s refusals for both.
  - End to end with the runner's own registration client
    (`tests/gateway.rs`, tools): what a tool is sent and what it is not;
    every refusal's word, and that the counters are ones the broker's
    audit keeps whole; the limits, and the day across a restart; a
    revoke, a clear and the runner's end each cutting a call in flight; a
    tool that misbehaves; a host caller's socket; the audit's rows.
  - End to end against a stand-in code host (`tests/credentials.rs`, with
    `git http-backend` behind it): only the menu's headers and the
    gateway's credential reach an API, and for Git only the gateway's own
    headers; a static credential in each form; a token minted for one
    repository with the capability's permissions and held for those
    alone; a `401` retried once with a fresh token; a `401`, a `403` and
    a `404` to a new token asked again with the same one, a push's first
    request among them, each one call to its caller in the day's count,
    the audit and the log; a redirect handed
    back; a failed mint; the whole path over TLS; **no token, assertion
    or secret in any response, audit row, metric or log line**; `repos`,
    `owner/*`, the menu's ceiling, placeholder lists; every path and
    query that is not the menu's refused unsent; a fetch, and a push
    landing in the repository; **every push the policy forbids costing
    the code host no connection and no mint**; a grant's tightening; a
    revoke cutting a streaming fetch; an over-large answer broken, not
    short; a refused push not spending the day.
  - A trusted client's own capabilities (`tests/own.rs`, a `set` with an
    `own` part written by the test itself, two fronts' uids and a host
    caller on this host, three stand-in engines): two guests and the host
    caller reaching three engines of the same upstream name by three
    keys, forty rounds at once, **each key, header and path at its engine
    alone**; `/_grants` showing a route as the menu's and no upstream,
    base or key, and no `per_day`; a menu grant under an own name refused
    `unknown_capability`; every refusal word of the list refusing the
    whole `set` with the slot keeping what it held, from an untrusted
    sender (`untrusted`) to a key with no upstream (`no_upstream`), and
    the log's reasons all in the list; **nothing of a definition in any
    answer, audit row, metric, log line or byte of the database**, and
    the slot table's own `Debug` printing nothing; the address rule for an
    own upstream by a resolver the test supplies, `502 upstream_error`
    with the reason in the log alone, and `[own] allow_private` reaching
    loopback; a `set` without the part refused with the set and calls unchanged, a
    byte-equal part the same set, a replaced one and `null` ending its
    calls (`revoked`); a claim keeping it and the runner's end clearing
    it; sixty own calls leaving the day's store untouched, with
    `concurrency` and `rate_limit` a sandbox's own and a `clear` answering
    their counters; a header's name the client's own and its credential's
    header refused among `allow_headers`; the menu taking a name `own.x` at
    the load and at `--check-config` (proposal 0016); an own capability
    named as a menu capability is the client's in its sandbox alone, a `set`
    granting both refused `bad_grant`, its rows, counts and `_grants` entry
    saying `client` and the menu's `host`; the setting's warning once at the check
    and once at the start.
  - The two rules against the same stand-in (`tests/pulls.rs`): each of
    the six routes reaching a pull request of its own, and refused
    `scope` for one from another branch, one from a fork with a branch
    of the same name, one whose fork is gone, one that does not exist
    and a number that is not a number, **the code host seeing the
    question (or nothing) and never the call**; the question carrying
    the capability's own token and no header of the caller's, and its
    answer reaching no response, audit row, metric or log line; one
    question for a pull request's head branch across capabilities, and
    a new one each time for what is not the repository's own; **two
    capabilities of two prefixes and one pull request, and two grants of
    one capability with one narrowed: the second refused though the
    first was sent on**, with nothing more asked; a grant that would
    widen the prefix refused; the day counting a question that refused,
    and a refusal on what is already known the same; a `401` to the question;
    a `404` to the question with a new token, asked again before it means
    "not the caller's own";
    answers that are not a yes (a `500`, a redirect, which is not
    followed, a `200` that is not JSON or whose repository ids are
    missing or not numbers, one over the bound, none in time); a revoke
    ending a call that waits on it; a body the rules refuse never
    arriving and costing no mint, no question and no unit of the day,
    and one they pass arriving byte for byte, with its mention where the
    capability asks for no mention rule; a close that will not reopen; a
    head outside the prefix refused `scope`; `/_grants`.
  - Every token in those two files is new when it is used. So their
    gateway asks nothing again for a new token, except in the tests of
    that, which set the waits to milliseconds: what the others show of a
    `401`, a `403` or a `404` is what a call is once its token is five
    seconds old.
- **`cargo test -p hostside-agent`**: the guest's helper against real Git
  (`tests/git_remote_cap_e2e.rs`): clone by the default branch's symref,
  shallow clone and deepening (its `shallow` file byte for byte what Git's
  own transport writes), incremental fetch, tags, an empty repository, a
  response cut short moving no ref, a 20 MiB clone as a stream.
- **`scripts/kvm_proof.sh`**, under Firecracker (every check passing; on 2026-12-05 that was
  136 of 136, the last 32 of them *A model API behind the gateway*, above, and 143 with the
  optional real CLI; the count grows with the proof, and a run's `Summary:` line has it): everything
  from a real guest, through the vsock, the front, the gateway and a
  stand-in code host (`scripts/mock_github.py`, which verifies each
  assertion's signature). For tools: a guest's `curl` to `$HOSTSIDE_CAP_SOCK`
  reaching the tool as its own sandbox, its spoofed `Capability-*`
  headers gone; `/_grants`; refusals by scope, path form and query; a
  restart of the gateway under the running guest; a live `control revoke`
  cutting an open stream. For the credential kinds: `git clone` (default
  branch, shallow, 32 MiB, empty), `git fetch`, `git push` to an allowed
  branch; pushes to `main`, outside the prefix, of a tag, of a delete,
  and of an allowed with a forbidden ref, each refused with nothing sent;
  a repository and an owner outside the grant, refused with no request
  and no mint; the API route with the guest's own `Authorization` and
  `Cookie` replaced by the gateway's token; a revoke cutting two clones
  in flight within seconds (the proof allows 8 s; uncut, they last half a minute); **no token anywhere in the
  guest's files or processes afterwards**; and none in the gateway's log,
  metrics or audit. For pull requests of one's own (the stand-in holding
  pull requests, reviews and comments the proof puts there): `/_grants`
  showing each capability's rules; a pull request opened with a mention
  in its body, byte for byte; a head outside the prefix refused `scope`
  and each other fault of a body `content`, the code host hearing of
  none; each of the six routes reaching the guest's own pull request,
  **the gateway's question first, with its own headers and no query**,
  and one question for the six; a capability with `no_mentions`
  refusing an `@` and passing the same comment without it, byte for
  byte; **a grant narrowed to `bot/quiet/` refused for a pull request
  from `bot/own` that the gateway had already sent six capabilities'
  calls on for**; a close that will not reopen; the six routes refused
  for a pull request from another branch (asked about once), from a
  fork's branch of the same name, from a fork that is gone and for none
  (asked about every time), the code host seeing no call; a number that
  is not one costing it nothing; the day's count; the tokens minted; a
  row in the gateway's audit for each of the guest's 65 calls and none
  for a question; the broker's audit keeping `content`.

**Not shown by a test:**

- **A trusted client's own capabilities from a real guest.** The runner
  passes the part through, and its own tests show that
  ([runner.md](runner.md), *A client's own capabilities*); `tests/own.rs` writes
  the `set` itself: what the guest's front does with an own call is what it
  does with any `http_route`'s, shown above for the menu's.

- **That GitHub knows a new token within the three seconds the gateway
  waits.** The request made again is shown against stand-ins that answer
  a new token `401`, `403` or `404` a set number of times. How long GitHub
  itself takes has not been measured here: the fault was seen once, and
  the same request was answered minutes later.
- **The two rules of *Pull requests of one's own* against GitHub.** That
  GitHub's answer for a pull request reads as the stand-ins' does, that
  each permission set of that section's menu is enough, and what GitHub
  makes of a body the mention rule passes: none of it has been run
  against GitHub. The live check below does not cover it yet.
- **Anything against GitHub itself.** Every upstream in a test is a
  stand-in on loopback, and nothing in CI talks to GitHub. It was shown
  once by hand, on 2026-12-04, with [the live check](#the-live-check)
  below. What that run did not show: that GitHub holds
  a token to its one repository (the gateway refuses first), a `401` and
  the mint after it, a token's expiry, and any size or load.
- **A connection that passes the address rule**: that needs a public
  address. The rule's refusals, and the connection going to the judged
  address, are shown with a resolver the tests supply. (The live check's
  calls reached GitHub through the rule.)
- **Two real uids against one gateway** (every connection a test makes is
  the test's own uid; the table's unit tests and the live proof's real
  slot uid stand for it).
- `SIGHUP` as a signal (the reload it causes is tested), and the unit
  under systemd.

## The live check

[scripts/cap_live_check.py](../scripts/cap_live_check.py) is the checks of
the first live run, against GitHub itself. It is the proof's last phase again, from a real guest through the
whole chain, with one difference: it cannot look inside the code host.
What it learns of GitHub it learns through the guest (`git ls-remote`
through the capability) and from the gateway's own metrics, journal and
audit. It ran against GitHub on 2026-12-04, 52 checks and none failed.
**The checks of
*Pull requests of one's own* and of the branch delete, below, were added
after that run: they have been run against the stand-in only (the dry run),
and not against GitHub. What they show of GitHub is nothing until an
operator has run them there and kept the record.**

It is one file and needs Python's standard library alone. On the host that
runs the sandboxes it needs:

- the broker, the runner and the gateway deployed, the gateway with a
  `github_app` upstream and `git.fetch`, `git.push` and the pull request
  route on its menu ([deploy/hostside-gateway.toml](../deploy/hostside-gateway.toml));
- one test client in the broker's config that holds the three, each with
  `scope = { repos = ["<owner>/<scratch repository>"] }`, and, to run the
  checks of *Pull requests of one's own*, the six routes of its menu
  (`github.pr.read`, `.reviews`, `.review-comments`, `.comments`, `.comment`
  and `.close`; their names are `--pr-cap` and the suffix). A route the
  client is not configured for, or the sandbox's `/_grants` does not list,
  is `SKIPPED` ("not granted on this host"), not failed: a menu that lags
  the script is the operator's to bring up;
- a scratch repository the App is installed on, with a commit in it and an
  uppercase letter in its name; and the names of another repository of
  that owner which is not granted, and of a repository of an owner the
  gateway acts for no installation of. Neither of those two is reached;
- root. It reads the gateway's audit and journal, and makes its calls on
  the client's socket as the client's user (`--as-user`): for each
  connection it takes that user's effective uid, gid and groups, connects,
  and takes root's back.

```sh
sudo systemctl kill -s HUP hostside-gateway    # forget every minted token, so that the run sees a token's first use
sudo scripts/cap_live_check.py \
    --client-sock /run/hostside/<client>/api.sock --as-user <the client's user> \
    --control-sock /run/hostside/control/api.sock \
    --repo example-org/Example-Repo \
    --other-repo example-org/another-repo \
    --other-owner-repo another-org/some-repo \
    --metrics http://127.0.0.1:9474/metrics \
    --gateway-unit hostside-gateway --gateway-audit /var/lib/hostside-gateway/audit.db \
    --broker-db /var/lib/hostside/broker.db \
    --report live-check.md
```

Two options are for what only the operator can say. `--foreign-pull N` names
a pull request of the scratch repository whose head branch is **not** under
the grant's prefix (one a person opened, say): the run asks to read it and
to comment on it, and both must be refused `scope`. If the read is answered,
the run makes no comment and fails the check. `--delete-branches` makes the
run delete the branches it left, by a push of a delete, where the grant's
push scope allows deletes (`allow_delete`, which it learns from the guest's
`/_grants`; the menu's `git.push` must set it, and `allow_update_existing`).

What it checks, in the order it runs:

- **Allowed, and it works**: a clone, whole and with `--depth 1`; a push
  of a new branch under the prefix and of an update of it; a fetch that
  sees the new commit; a pull request, opened as the App whatever
  `Authorization` the guest sent.
- **Allowed by the gateway, and refused by GitHub**: a push to a branch
  under the prefix whose commit adds a file under `.github/workflows/`.
  The gateway reads a push's refs and never what a commit holds, so it
  sends this one on; the wall is GitHub's, which lets no App without the
  `workflows` permission create or change such a file. It is `ok` only if
  Git reports the ref rejected by the remote and no such branch is listed
  afterwards. A push that GitHub takes is a `FAIL`.
- **Refused, with nothing sent to GitHub**: a push to `main`, to a branch
  outside the prefix, of a tag, of a delete, and of an allowed ref with a
  forbidden one; a clone of a repository outside the grant and of another
  owner's. Each time the guest sees the refusal, the refs are as they
  were, and the mint counter has not moved.
- **Pull requests of one's own**: on the pull request it just opened,
  from the guest through the gateway's socket, each held to the status the
  guest was given **and** to the audit's row for that capability. The read
  (`github.pr.read`) answers `200` and says the pull request's own `number`
  and `head.ref`; the three lists (`.reviews`, `.review-comments`,
  `.comments`) answer `200` with a JSON array; a comment (`.comment`) with
  one fixed harmless sentence naming the run is `201`, and the comments
  list then shows it, by a bot. Then what is refused before anything is
  sent, `content` (`422`) with a `refused:content` row and no `granted`
  one: a comment with a key that is not listed, a close with
  `{"state": "open"}`; and what is refused as not the client's, `scope`
  (`403`): a number no pull request has (987654321), and, with
  `--foreign-pull`, a read and a comment on that pull request. Last the
  close (`.close`, `{"state": "closed"}`): `200`, `state` closed, and a
  second read shows it. After a revoke, a call of `.read` is refused
  `not_granted`.
- **The two unknowns**: a repository spelled in another case than its own,
  and what a token's first use costs.
- **Deleting the run's branches**, with `--delete-branches` and a grant
  that allows deletes: a push of a delete for each branch the run left, each
  held to the audit's `granted` row, and afterwards none is listed. Then
  nothing is left to remove: the report says so, and that the pull request
  is closed and stays as a closed record. Without the flag, or without the
  scope, this is `SKIPPED` and the branches are listed as before.
- **Also**: the refs each push reports changed are the ones that changed;
  a revoke on the control socket cuts a clone in flight; and afterwards no
  token is in the guest, the gateway's journal, its metrics or either
  audit.

- **Every check is `ok`, `FAIL` or `SKIPPED`**, and the run exits 0 only
  if none failed. `SKIPPED` is a check that could not be made, counted
  apart and never a pass: an argument left out (`--control-sock`,
  `--metrics`, `--gateway-unit`, `--gateway-audit` and `--broker-db` are
  each optional), a repository whose name has no uppercase letter, a run
  in which the gateway minted no token, a clone too short for the revoke
  to catch (`--revoke-repo` names a larger one), a route the sandbox does
  not hold on this host, and the two checks of a foreign pull request when
  `--foreign-pull` is not given. That last is also a note in the report:
  not shown.
- **It measures the mints**: `hostside_gateway_github_token_mints_total` before and
  after every step. A step that cost more mints than it needed tokens is
  flagged, not failed: that is what a `401` on a fresh token looks like
  from outside.
- **It paces itself** to the grants' `per_minute`, so a run under the
  example menu's limits takes a few minutes.
- **It never prints a token.** A finding says where, not what. Text from
  a guest, the gateway or GitHub is redacted whole before it is cut to a
  length, and the run begins by trying that on a made-up token.
- **It deletes its sandbox, interrupted or not**: Ctrl-C, `SIGTERM` and
  the `SIGHUP` of a dropped ssh all end the run through the same teardown.
  It deletes the one sandbox the broker named to it and no other. If that
  delete fails, or the answer to the create was lost so that no name is
  known, the last thing it writes, on stderr and at the head of the
  report, is that a sandbox may be running, with its grants, and how to
  find and delete it.
- **It leaves behind**, without `--delete-branches` and a grant that allows
  deletes, the branches `bot/live-<run id>-…`, which the gateway cannot
  delete; and the pull request, closed if `github.pr.close` is held and
  open if not (a pull request cannot be deleted at all). (The branch with
  the workflow file is among the branches only if GitHub took it.) If a push that was to be refused
  was not, what it changed is listed with them as `git ls-remote` showed
  it: the commit now on `main` and the one before it, the tag, the branch
  that is gone and where it was. `--report` writes the run as Markdown,
  those included, for a note to keep with the run; it names the
  repositories as they were given.

`HOSTSIDE_LIVE_CHECK=1 scripts/kvm_proof.sh` is its dry run: the same script
against the proof's own stack once the smoke test has passed, with the
stand-in in GitHub's place (`--stand-in`). It shows that the script runs,
and nothing about GitHub: there the pull request's answer names no user,
the repository's name has no uppercase letter, and the stand-in takes the
push with the workflow file as it takes any other. The script says
`SKIPPED` to all three. The proof's menu holds the six routes and the
dry run's client holds them; the stand-in's own hand makes the foreign pull
request (`--foreign-pull`). `HOSTSIDE_LIVE_CHECK_ARGS=--delete-branches` makes the
dry run start the gateway again on a menu whose `git.push` allows deletes,
which skips the script's own check that a delete is refused: without it
the branch delete is `SKIPPED` and that check is made. The 2026-12-04
run was of the script before these additions.

### A local stack to develop a consumer against

`HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_DIR=<a directory of yours> scripts/kvm_proof.sh` sets the proof's stack up
(a real broker, runner, front, gateway and Firecracker guests, with `scripts/mock_github.py` as
the code host) and, in place of the smoke test, stays up for a process on the host to use. It
defines one more client, `dev`, whose API socket is `$HOSTSIDE_HOLD_DIR/dev/api.sock` and whose caller
is the uid that ran the script (the broker's usual `SO_PEERCRED` check; Docker here maps no
uids, so the host's uid is the container's). `dev` may keep 2 persistent sandboxes of 4, runs 2
at a time, and holds the proof's menu on `test-org/test-repo` with branch prefix `bot/`:
`git.fetch`, `git.push`, `github.pr`, `github.pr.update` and Proposal 0006's six, in two grant sets, `read`
(`git.fetch` and the four reads) and `work` (`read`, `git.push`, `github.pr`,
`github.pr.comment`, `github.pr.close`, `github.pr.update`), a third, `tools`, of the MCP capability below, and no `default_grant_set`: a create names its set.
A session of `dev` is the time from a create or a resume to a stop or to its deadline, and the broker's ceiling on
it is 30 minutes (`timeout_max_ms`), measured from the latest start; a persistent sandbox keeps its workspace across a
stop, and a resume of a stopped sandbox starts a new session (a resume of a running one keeps its own). `HOSTSIDE_HOLD_SESSION_MAX_SECS`, whole seconds from 60 to 86400 (set but empty is
refused), sets that ceiling and nothing else. A create that names no `timeout_ms` gets 5 minutes whatever the ceiling,
so a client asks for the time it wants; a `timeout_ms` above the ceiling is clamped, and the sandbox object's
`expires_at` shows the effective expiry. `extend_max_ms` stays 300000: a client keeps a long session alive with
extends of at most five minutes, which is the heartbeat that ends a sandbox whose owner died, and an extend never goes
past the ceiling. Separately, the runner refuses any deadline later than its `max_lifetime_secs` after the session's start,
a resume's as much as a create's (`docs/runner.md`, *Deadlines*): a backstop on one session, never a bound on how late a
kept workspace is resumed. It has to be at least the longest session the knob allows (86400 s), which the default (86400)
is exactly; the held stack pins it to 691200 (8 days), well over that, in the stack only, and a plain proof's runner keeps
the default.
It stops when `$HOSTSIDE_HOLD_DIR/stop` exists, on SIGTERM, or by itself after `HOSTSIDE_HOLD_MAX_SECS`
(default 43200), and tears down as a run does; started detached, its log is whatever the start
redirected stdout to. If the client that started it is killed with `-9`, the container goes on,
and the stop file still stops it; its block prints one command that finds it by the label
`hostside-hold=<dir>` and removes it. `scripts/dev_stack_check.py` is a check of it from the host
with `curl`: a persistent sandbox's life (clone, stop, resume, commit), `PUT …/grants` to
`work`, a push, a pull request from the guest, which it reads, comments on and closes, then
`PUT …/grants` to `read`, where the read still works and a comment and a push are refused,
and the delete. The stand-in answers a pull request's create with the same object its
`GET …/pulls/<n>` gives, GitHub's shape in the fields that matter (`number`, `html_url` as
GitHub forms it, `https://github.com/<owner>/<repo>/pull/<n>`, though the stand-in has no such
page, `state`, `draft`, `title`, `body`, `head` and `base` with `ref`, `sha` and `repo`,
`user`), though not all its fields. The held stack
holds no lock and its container has no name, so a proof run (`flock /tmp/hostside-proof.lock`)
runs beside it: a stock run was seen to pass every check with a guest running in the held stack
(136 of 136 on 2026-12-05, 157 of 157 on 2026-12-06). Each stack has a runner of its own, which
counts its guests' vsock CIDs from 3 by itself (`docs/runner.md`, *State, and the jail*), so guests of
two stacks have the same CIDs. A guest's vsock is a Unix socket in its own jail (`uds_path`), and
that was seen to do no harm: in the second of those runs the held
stack's guest and the proof's guests were each at CID 3, at the same time.

#### Bigger sandboxes in the held stack

`dev` has the broker's own ceilings, 1024 MB of memory and 4096 MB of disk a sandbox, and 2 vCPUs (its group's).
`HOSTSIDE_HOLD_MEM_MB_MAX` (whole MB, 1024 to 8192) and `HOSTSIDE_HOLD_DISK_MB_MAX` (4096 to 32768) set `dev`'s `mem_mib_max` and
`disk_mib_max` (the broker's keys since 2026-12-06; the generated config is written with the new names alone, so the broker
says no warning); each is optional and set but empty is refused, and unset leaves the generated configs as they were. The
bounds are a proposal: 8192 MB because two running guests then cost 2 x (8192 + 224) MB of the runner's memory budget, and
32768 MB because four kept sandboxes of it are 128 GiB of sparse files. A create still asks for the size it wants: its
defaults stay 512 MB and 1024 MB. What the runner needs to follow is written when a variable is set, and only then:

| set | the runner's `[limits]` |
|---|---|
| `HOSTSIDE_HOLD_MEM_MB_MAX` | `mem_mib_max` = it, if over 2048 (the default); `mem_budget_mib` = 2 x (it + 128 vmm + 64 proxy + 32 cap front), if over 3072 (the stack's value), because `dev` runs two guests at once |
| `HOSTSIDE_HOLD_DISK_MB_MAX` | `disk_mib_max` = it, if over 16384 (the default); `disks_max_bytes` = (4 x it + 10240 MiB), if over the 100 GiB default, because `dev` keeps four sandboxes |

`HOSTSIDE_HOLD_RUNNING_MAX` (2 to 4: the runner here has four slots) and `HOSTSIDE_HOLD_KEPT_MAX` (2 to 16) set how many of `dev`'s
sandboxes run at once (its group's `max_running`) and how many it keeps as persistent workspaces, stopped or running
(`max_persistent`); `workspaces_max` is the two summed. Each is optional, set but empty is refused, and unset leaves 2 and 2.
When one is set the two rows above use it in place of their 2 and their 4: `mem_budget_mib` = running x (the memory
ceiling, or 1024, + 224), never under 3072, and `disks_max_bytes` = ((kept + running) x the disk ceiling, or 4096, + 10240
MiB), if over 100 GiB. Memory is real: four running guests of 4096 MB are about 17 GB of the machine.

`HOSTSIDE_HOLD_ENVIRONMENTS_MAX` (1 to 16) sets how many environments `dev` may keep (its `environments_max`; an environment is
the disk of a stopped kept sandbox, saved by `PUT /v1/environments/{name}` as a starting point a create can name). `dev` is
`persistent_allowed` already, which keeping one needs. It is optional; set but empty is refused, and so is 0 (leave it unset
for none); unset leaves the generated configs exactly as they were, with no `environments_max`, so `dev` may keep none. What
has to follow is written only when it is set: `dev`'s `workspaces_max` is kept + running + environments (an environment's
disk counts in it, so a smaller figure would leave room for fewer sandboxes), and `disks_max_bytes` counts those disks too:
((kept + running + environments) x the disk ceiling, or 4096, + 10240 MiB), if over 100 GiB. The start check asserts the
key (or its absence) and the sum.

`state_reserve_bytes` (512 MiB of the state filesystem's free space) is not changed. The proof's other clients share the
runner's budget but run when `dev` does not. A guest's disk is a sparse file that grows in the container's filesystem as
the guest writes: its real limit is the disk under it, not what `df` says in the container.
The start check asserts `dev`'s two ceilings (or their absence) and the four runner lines (or their absence).

#### Network profiles in the held stack

Without more, `dev` has the one profile `deny-all` (a guest has no network device: every connection goes by name through
its proxy, which holds the profile's list, and `deny-all` allows nothing, DNS included). `HOSTSIDE_HOLD_PROFILES`, a comma
list of names from a **closed set**, defines those profiles once as top-level
`[profiles.<name>]` tables and lists their names for `[clients.dev]` and for
no other client, with the host lists of `deploy/config.toml`'s example and
SPEC.md's table of the profiles agreed so far:

| name | allows |
|---|---|
| `github` | `github.com` |
| `deps-npm` | `registry.npmjs.org` |
| `deps-rust` | `index.crates.io`, `static.crates.io` |
| `deps-py` | `pypi.org`, `files.pythonhosted.org` |

No host name comes from the environment. A host list comes only from the closed set above or from the file named by
`HOSTSIDE_HOLD_PROFILES_FILE` (below), which is the operator's own decision, a file they keep. The value is checked on
the host before Docker: its whole characters first, then each name against the set (and the file's profiles), no
duplicate, no empty element, at most the four of the set, or twenty with a file (its sixteen profiles and the four);
unset is none, as ever, and **set but empty is refused**. The broker's
config loader validates every top-level profile, including unused ones; it
allows an unused definition without a load error, `--check-config` warning or
startup log, and refuses the former per-client table and map forms with
`client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name).
In the generated broker config, a client with no selected names has `deny-all`
alone; it may not select `deny-all`, an unknown name, or a name twice. `dev`
has `widen = "own-profiles"` (`switch` before
2026-12-06), so a client puts a
sandbox on one of them, and back to `deny-all`, with `PUT /v1/sandboxes/<name>/profile` `{"profile": "github"}` (or
names it in a create, which a create's `source.git` needs: its host must be on the create profile); `GET /v1/status`
lists `deny-all` and the names. The start reads the generated broker config and refuses to go on unless `dev` has exactly
the asked profiles with exactly those hosts.

What a profile is **not**: a closed network. An allowlist with the workspace present is *mitigated, not closed*
(SPEC.md): anything that can reach an allowed host could carry the tree out to it, for example a push to `github.com`
with a token someone else supplies. A sandbox that stays off `deny-all` is cut back to it by the sweep: `[sweep] network_open_secs` (900 s by default; a
profile may set its own `open_secs`) after the network last left `deny-all`, at the sweep's next pass (every 120 s, so up
to two minutes later), whatever the sandbox is doing. A switch between open profiles, or to the same one again, does not
restart that count, so a client cannot renew a window: it can cut (switch to `deny-all`, which closes the tunnels that are
open) and open again. `HOSTSIDE_HOLD_PROFILE_OPEN_SECS` (whole seconds, 301 to 86400, only with a `deps-*` name; set but empty
is refused) writes `open_secs` on the `deps-*` profiles alone, for a run that lasts longer than 900 s under one; the
broker's config refuses an `open_secs` that is not more than the 300 s warning, hence 301. The sweep says so in
`GET /v1/notices` (the sandbox object shows only the profile, back to `deny-all` after a cut): a warning
`{"type":"warning","action":"cut_network","sandbox","profile","open_min","in_min"}` once the open time is within
`network_warn_secs` (300 s) of the limit, then `{"type":"done","action":"cut_network","sandbox","profile":"deny-all","open_min"}`
at the cut; a command that is running is not stopped (it keeps running and finds the network gone), and a running
command does not make the sandbox look idle. The pattern is fetch under the allowlist, tighten to `deny-all`, then
run. One honest sentence for the other pattern, a profile open while an agent runs: whatever runs in the guest (the agent,
a package's install script) can connect to that profile's hosts and to no other name or address, and a registry that also accepts uploads on
the same host (npm's does) is a way out for the workspace if the guest is given a publish token: mitigated, not closed.
"That profile's hosts" is what the proxy judges, the name asked for and the addresses it resolves to, and, where the runner's
`tls_name_check` is `enforce`, the TLS server name of the first record. Without it the proxy does not
read what goes through the tunnel, so the TLS server name and the `Host` inside are the guest's to choose. Where a listed
name is served from an edge it shares with other sites (a CDN), the guest can therefore reach those other
sites through it, one of its own among them, which reads back what it is sent: for such a name the allowlist is the edge,
not the host, unless the runner's `tls_name_check` is `enforce`: then the first TLS record of each connection must name the host the profile allows (tested on one real edge, 2026-12-11; docs/runner.md, *One connection*, step 8).
The image has `curl`, `git`, `npm`, `pnpm` and `node`, `cargo` and `rustc`, `pip3`, `python3` and its CA certificates, so
`npm view`, `cargo fetch` and `pip3 download` work through the proxy variables the guest's `hostside-agent` sets for each command (`crates/agent/src/exec.rs`).
`scripts/dev_stack_profiles_check.py` is a check by hand of `github` (it makes real requests to one public repository, and with `--deps` a handful more to the registries' hosts, so
it is in no proof and no CI): a clone fails on `deny-all`, works on `github`, another host fails on `github` (the proxy
refuses; the guest has no DNS), and the clone fails again after the switch back.

#### Three optional settings for a consumer of the held stack

A tool that runs agent CLIs in the guests needs more than the closed set gives. These three settings, each optional and
each only with `HOSTSIDE_HOLD=1`, are checked on the host before Docker, and a wrong value is a one-line
`kvm_proof.sh: ...` and exit 1. What the consumer's own settings name (its vendors' host lists, its token names, its CLI
files) stays in the consumer's repository.

`HOSTSIDE_HOLD_PROFILES_FILE=PATH`, an absolute path of a TOML file of the host, holds `[profiles.<name>]` tables, each
`allow = ["host", ...]` and optionally `open_secs = N`, and nothing else. Its names may then stand in
`HOSTSIDE_HOLD_PROFILES` beside the closed set. A name is the broker's profile-name rule (`A-Z a-z 0-9 _ -`, 1 to 128),
is not `deny-all` or one of the four, and at most sixteen are defined. Each host is a lowercase DNS name of two or more
labels (`a-z 0-9 -`, a label at most 63, the name at most 253), none twice, because it is written into TOML and into the
proxy's list. `open_secs` is a whole number, 301 to 86400 (more than the sweep's 300 s warning, as for
`HOSTSIDE_HOLD_PROFILE_OPEN_SECS`, which keeps applying to the `deps-*` profiles of the set and never to the file's). The file is refused
if it does nothing: `HOSTSIDE_HOLD_PROFILES` must name at least one of its profiles, and a name that is neither in the set nor
in the file is refused, as an unknown name always was. The file is read once, on the host, where it is checked: the container
is handed the listed profiles as that check passed them (JSON in `HOSTSIDE_HOLD_FILE_PROFILES`), never the file. The start then
checks that each file profile is a top-level definition with exactly the
file's `allow` and `open_secs`, and nothing else in it, and that `dev` lists
exactly the selected names.

`HOSTSIDE_HOLD_SECRET_ENV_ALLOW=NAME,NAME` writes `secret_env_allow = ["NAME", ...]` on `[clients.dev]`: the names a
command's `env` may carry a secret under. The broker's rules hold on the host: 1 to 16 names, each
`^[A-Za-z_][A-Za-z0-9_]{0,63}$`, case-sensitive, none twice; set but empty is refused. Unset, `dev` has no
`secret_env_allow` and the start checks that it has none; set, the start checks that it is exactly the list, in its order.

`HOSTSIDE_HOLD_BUNDLE_DIR=PATH`, an absolute path of a directory of the host, with `HOSTSIDE_CLAUDE_BIN` (refused without it:
the bundle is made only with it), puts the directory's contents on the bundle disk beside `claude`, at the same relative paths
(`/opt/bundle/<path>` in a guest). It is mounted read-only at `/host/bundle-extra`. A top-level entry named `claude` is refused
(it would shadow the CLI), and the CLI is copied last, over anything of that name. Symlinks are copied as symlinks and never
followed, so nothing outside the directory is read: each is followed on the host as a guest will follow it, step by step and link by link,
and must never leave the directory on the way, so that in a guest it points where it did on the host; an absolute one, one
that climbs out (even to come back in), one that passes through a file or points to nothing, an unreadable entry, and anything that is
not a file, a directory or a symlink are refused with the path. The files
are owned by root, as the CLI is, with their modes. The disk is sized from the contents: (the CLI and the contents, each
file rounded up to 4 KiB, and 16 KiB more for each entry, which keeps ext4's inodes ahead of a tree of many small files; a tree that grows past the disk after the check makes the disk's build fail, and the stack does not start) x 1.25 + 64 MiB, rounded up, never under 640, at most 16384; without the directory it is the 640M
it always was.

#### MCP through the held stack

The held stack also carries MCP (the streamable-HTTP transport) both ways, with
[scripts/mock_mcp.py](../scripts/mock_mcp.py) standing in for the server. **The capability names
here, `jira.mcp` and `tools.mcp`, are this stack's own and not a recommended interface**: a
deployment names its own.

| | the host leg | the guest leg |
|---|---|---|
| who calls | the caller on the host, holding no token of the upstream's | a guest |
| socket | `$HOSTSIDE_HOLD_DIR/dev/cap.sock`, the gateway's, for the host caller `dev` (the same uid as the broker's) | `$HOSTSIDE_CAP_SOCK` in the guest (and `$HOSTSIDE_CAP_URL`, `hostside-gateway-relay`) |
| capability | `jira.mcp`: an `http_route`, `POST` and `DELETE`, one path (`/v2/mcp` by default) | `tools.mcp`: a `backend`, `GET`, `POST` and `DELETE`, paths under `/mcp` (the server answers a `GET`, with its 405 if it likes) |
| URL | `http://localhost/call/jira.mcp/v2/mcp` over the socket | `http://localhost/call/tools.mcp/mcp` over `$HOSTSIDE_CAP_SOCK`, or `$HOSTSIDE_CAP_URL/call/tools.mcp/mcp` (or `http://127.0.0.1:<port>/call/tools.mcp/mcp` through `hostside-gateway-relay --port <port>`) |
| goes to | an `http` upstream whose `auth` is `bearer_file`: the gateway adds `Authorization: Bearer …`. By default the stand-in, on loopback in the container, with a token made at run time | a `unix` upstream, `$HOSTSIDE_HOLD_DIR/dev/tool.sock`: a server **the caller runs on the host**, as the invoking user |
| grant | `[host_callers.dev.grants."jira.mcp"]` in the gateway's menu: `GET /_grants` shows it (with `HOSTSIDE_HOLD_HOST_PR=1` the host caller also holds `github.pr`, below) | the broker's client `dev` holds `tools.mcp`, in the grant set **`tools`** (`{"grant_set": "tools"}` in a create). `read` and `work` are as they were, because this check and these docs name their exact lists; a guest that needs both writes the names out, `{"grants": ["git.fetch", …, "tools.mcp"]}`, since a create takes a set or a list and not both |

*The host leg.* The stand-in answers as a hosted MCP service was seen to: every request gets `200 text/event-stream` with one `event: message` (JSON-RPC and tool errors too), a notification `202`, `Accept` must name both `application/json` and `text/event-stream` (else `406`), `initialize` issues `Mcp-Session-Id` and a later request needs one but it is not judged, `DELETE` is `200` empty, no or a wrong bearer is `401` with `WWW-Authenticate` (the gateway passes both on as the upstream's own, with no `Capability-Refusal`), and `tools/list` is over 40 KB. A `GET`, which that service answers with an event stream held open, is not on the route: the gateway refuses it, `405 bad_request`. The headers that go on are `content-type`, `accept`, `mcp-session-id` and
`mcp-protocol-version`, and **no other** (*The menu*): a caller's `Authorization` is not refused, it
is not sent, and the upstream sees the gateway's bearer alone. A `DELETE` carries no body here,
which a route allows (only `GET` and `HEAD` are refused one). `GET`, which an MCP client would use
to open a stream of the server's own, is not on the route: it would be cut at the capability's
`max_secs` (600 s when left out) in any case.
The stand-in has a `mock_log` tool (`tools/call`, not listed by `tools/list`) so that a caller who
reaches it only through the gateway can read its log of what it was sent.

*The host caller's pull request, and its switch.* By default the host caller `dev` holds `jira.mcp` and nothing
else. **`HOSTSIDE_HOLD_HOST_PR=1`** (the one value it takes; anything else is refused at the start) also gives it
`github.pr`, in the gateway's own config (`[host_callers.dev.grants."github.pr"]`, *Where they come from*), so that the
caller on the host can open a pull request itself, holding no token of the code host's:
`POST http://localhost/call/github.pr/repos/<owner>/<repo>/pulls` over `cap.sock`. The grant's scope is the one the
broker's `dev` gives a sandbox for `github.pr`: the same `repos` and the same `branch_prefix` for the head
(`test-org/test-repo` and `bot/` on the stand-in; with `HOSTSIDE_HOLD_GH_*`, that list and prefix, and the pull request is
then a real one). It is that one capability and no other of the code host: no `git.push`, no `github.pr.comment` or
`.close`, no read. **The push stays a sandbox's**: a sandbox on `work` pushes the branch, and the host may then open
the pull request for it. The HOSTSIDE_HOLD block says so when the switch is set, `GET /_grants` over `cap.sock` shows the
grant with its scope, and a head outside the prefix is refused `scope` (403), as a sandbox's is. Unset, the generated
configs are what they were.

*The guest leg and the uid rule.* The listener is a process on the host, as the invoking user; the
gateway connects to its socket from inside the container, as its own uid (930000, which the stack's
block prints, as `gateway uid`). Three things follow, and the stack makes them so:

- The directory `$HOSTSIDE_HOLD_DIR/dev` is the invoking user's, **group 930000, mode 0770** (`api.sock`
  and `cap.sock` are 0600, the invoking user's). The gateway needs to search it, to make `cap.sock`
  and to reach `tool.sock`. Exactly who can open it: the invoking user (the owner); a host process
  in group 930000, if one existed (the stack makes none, and the gid is a number that no account
  of the host need have); and the container's root, which has `DAC_OVERRIDE`. Nobody else. The
  sockets are not open to those either before the stack gives `api.sock` and `cap.sock` to the
  invoking user: each listener admits one uid alone by `SO_PEERCRED` on every accept (the
  broker's `accept` and the gateway's host-caller loop), and a connect that the file's mode allows
  is closed unread for any other uid.
- `tool.sock` must be **mode 0666**, for the gateway to connect: the invoking user cannot hand a
  socket to group 930000 (a user may only `chgrp` to a group of their own). That a socket open to
  every uid is sound here rests on **both** the directory above (nobody outside it can reach the
  socket) **and** the listener's own check of the peer's uid. It is this stack's arrangement and
  not a pattern to copy: a deployed tool puts its socket in a directory of its own and admits the
  gateway's uid by its file's owner or group as well as by `SO_PEERCRED`.
- The listener must therefore **check the peer's uid** on every connection (`SO_PEERCRED`) against
  930000 and close any other: that check, and nothing in the file's mode, is what makes the
  `Capability-Client`, `Capability-Caller` (`vm`), `Capability-Sandbox`, `Capability-Session` and
  `Capability-Name` it is sent worth believing (*Writing a tool*). `scripts/mock_mcp.py --unix PATH
  --allow-uid 930000` does.

The stack starts when nothing listens on `tool.sock`: the upstream is only connected to by a call, which
is then `upstream_error` (502). A gateway that is started again would bind `cap.sock` anew, owned by the
gateway, and nothing in the stack gives it back to the caller (not exercised: the stack never
restarts it); stop the stack and start it again instead. `uid = 0` is refused for a host caller, so the stack is not started as root.

*Three variables* point the host leg at another service **without editing the script**; with none
of them set the stand-in is used, and a path or a token file without a base is an error, not
ignored:

| variable | |
|---|---|
| `HOSTSIDE_HOLD_MCP_BASE` | an `https://host[:port][/prefix]` base URL: plain `http` is refused on the host; an address in place of a name, as for any `http` upstream without `allow_private`, is refused by `hostside-gateway --check-config` in the container, which is the judge of what this host check lets through; no credentials, query or fragment |
| `HOSTSIDE_HOLD_MCP_PATH` | the route's `path_template`, default `/v2/mcp`: the caller then calls `/call/jira.mcp<path>` |
| `HOSTSIDE_HOLD_MCP_TOKEN_FILE` | an absolute path of a file on the host holding the bearer token, one line. A regular file, not a link, its path of the characters `A-Z a-z 0-9 . _ / + -` only (no spaces, no `.` or `..` component). Its content is held to the gateway's rule for a secret: printable ASCII, the whole file at most 64 KiB (`secret.rs`'s own limit), at most one line ending, at its end. **The stack mounts your file read-only into the container**, so the container's root can read it, and installs a 0400 copy for the gateway's uid; a file open to group or other on the host is warned of, not refused. It is never printed and never copied into `$HOSTSIDE_HOLD_DIR` |

*What a consumer meets of the gateway* (each is *A call*, *Bodies and answers* and *Upstreams*,
above, made concrete): a call is **cut at its capability's `max_secs`** (600 s when left out of a menu capability's ceiling; a client's own capability, the host's limit (3600 s by default)), a stream that is still going included; an answer
must say its length or be chunked, and one that ends with its connection is `upstream_error`;
a request body is **read whole** before it is sent on (a route's always, a backend's when it is
chunked), and a route's is at most 4 MiB here, an answer at most 8 MiB; a call's connection to
the upstream is **HTTP/1.1**, one a call, and nothing is upgraded; the wait for an answer's head
is 120 s here. An event stream does arrive event by event.

*What is the stand-in's own and not the gateway's*: its answer to a `GET` with an event stream is
held open 3 s and ended; it takes a body of 8 MiB at most (the route's 4 MiB, above, is the
gateway's and is the smaller), 32 connections at a time, 16 KiB of headers, 30 s to be sent a
request, and keeps 1000 sessions; its `tools/list` is padded to 40 KB and `slow_echo` pauses
300 ms between events. A real service has limits of its own, which are not these.

*Grant sets, and the switch.* By default the sets are as above: `read`, `work` and the new `tools`.
**`HOSTSIDE_HOLD_TOOLS_IN_SETS=1`** (the one value it takes; anything else is refused at the start) adds
`tools.mcp` to `read` and to `work`, so that a consumer that names its usual set gets git and the
host's MCP server in one sandbox; `tools` stays. The HOSTSIDE_HOLD block prints the sets as they are, and
`scripts/dev_stack_check.py` asserts the lists the mode implies, reading the mode from the sets
(both hold `tools.mcp` or neither). Either way a create may name the grants out,
`{"grants": [<the read set's names>, "tools.mcp"]}`, which the MCP check proves.

*A real code host.* By default `dev`'s git and pull-request grants are on the stand-in
(`test-org/test-repo`, `scripts/mock_github.py`, a key made at run time). Five variables put
GitHub itself in its place, all of the first four or none, checked on the host before Docker (a quick refusal by the rules this script mirrors, each named in a comment there; it is not the gateway's parser, and `hostside-gateway --check-config` in the container is the judge of the rest, so a value that passes here may still stop the start there):

| variable | |
|---|---|
| `HOSTSIDE_HOLD_GH_APP_ID` | digits: the App's id (for example `4242`) |
| `HOSTSIDE_HOLD_GH_INSTALLATION` | `<owner>=<digits>`, the owner in lowercase (for example `example-org=11`) |
| `HOSTSIDE_HOLD_GH_REPO` | `<owner>/<name>` (for example `example-org/example-repo`): the repository `dev` is granted, in the installation's owner: **one, or up to four** separated by commas (no spaces, no duplicates in any case, no empty element), each by the same rule |
| `HOSTSIDE_HOLD_GH_KEY_FILE` | an absolute path of the App's private key, PEM, on the host: a regular file, not a link, its path of `A-Z a-z 0-9 . _ / + -` only with no `.` or `..` component, its first line a PEM private key's. **Mounted read-only into the container** (so its root can read it; a mode open to group or other is warned of, not refused) and installed 0400 for the gateway's uid at the path the gateway reads; never printed, never copied into `$HOSTSIDE_HOLD_DIR` |
| `HOSTSIDE_HOLD_GH_BRANCH_PREFIX` | optional, default `bot/`: what a push and a pull request's head may begin with after `refs/heads/`, by the gateway's own rule for a prefix |

One more variable is about the code host's refs, whichever the code host is, so it needs none of the five and
works on the stand-in too:

| variable | |
|---|---|
| `HOSTSIDE_HOLD_PROTECTED_REFS` | optional: full ref names that **no sandbox may write, whatever the prefix allows**, separated by commas (for example `refs/heads/bot/shared`). It exists for a repository whose default or shared branch lies under the pushable prefix: without it any sandbox holding `git.push` could move that branch. Each name begins `refs/heads/` or `refs/tags/` and is `A-Z a-z 0-9 . _ - /` only, with no `//` or `..`, no component beginning `.` or ending `.lock`, not ending `/` or `.`; at most 8 names of at most 200 bytes, no spaces, no empty element, no duplicates in any case. This alphabet is narrower than Git's and than the gateway's own rule for a ref name, so that the value needs no escaping; a branch whose name holds another character cannot be listed here. The stack's menu allows no tag push at all (`tags may not be pushed`), so a `refs/tags/` name adds nothing to it today |

**`main` and `master` stay protected; these are added.** Set, the menu's `git.push` carries
`protected_refs = ["refs/heads/main", "refs/heads/master", <the names given, in that order>]` (a key of a
push capability, in the menu's table of keys above; compared without regard to case). A list in the menu takes the
place of the gateway's default, which is those two, so the stack writes them first itself and the switch never
drops a protection; naming either of them in the variable, in any case, is refused at the start as a duplicate. The
HOSTSIDE_HOLD block prints the whole list under the code host's lines. A push that names one of them is refused whole, the other refs of the same push with it, and
`git push` in a guest exits 1 with

```
git-remote-cap: git.push git-receive-pack: HTTP 403: refused by the capability gateway: scope: the ref is protected: that ref is never written from this sandbox; push to a branch under bot/ and open a pull request instead
 ! [remote rejected] HEAD -> bot/shared (HTTP 403 scope)
```

`GET /_grants` from a guest lists the names as `git.push`'s `push.protected_refs`; the description of `git.push`
does not name them. The key refuses a push through this gateway and is not a branch rule of the
code host: whoever else may write the repository still may. Unset, the menu has no such key and
the generated configs are what they were.

The menu's one `gh` upstream is rewritten in place (the proof's other clients share it, and are not
run in a held stack, so a second upstream would have bought nothing): that app, installation and
key, GitHub's own `api_base` and `git_base` (the defaults) and **no `allow_private` and no
`ca_file`**, so the address rule, TLS and the public roots apply as to any real upstream. The
permissions lists are the proof's, which are the example menu's (`github.pr` holds
`pull_requests = "write"` and `contents = "read"`: a private repository answers 422 to a token
without the second). `git.fetch`, `git.push` and `github.pr*` are granted on that repository (or on each of the list, in that order, the
same prefix for all) and prefix. A limit of the list: a grant has one scope per capability and client, and a guest's git
helper addresses `git.fetch` and `git.push` by those names alone, so every repository of the list is pushable under
the prefix by any sandbox holding `git.push` (no prefix of its own for one of them, and no second push capability). The descriptions of `git.fetch` and `github.pr` end `Code host: the stack's stand-in.` or
`Repositories: a/b, c/d. Code host: GitHub (HOSTSIDE_HOLD_GH_*).`, and the HOSTSIDE_HOLD block says which (the `git.push` description names the prefix in force, not the code host). **A push by the consumer is
then a real push, and a pull request a real one: the CI of the repository, of each of them, runs.**
`scripts/dev_stack_check.py` writes branches and pull requests, so it refuses (exit 2) a stack
whose code host the gateway does not say is the stand-in; `scripts/dev_stack_mcp_check.py` skips the
clone of its mixed-grant steps, and the push of its `think` step, where the gateway says GitHub itself (as
`--no-code-host` does anywhere), and records a failed step, without the clone or the push, where the gateway
does not say. The stand-in still starts
in the container, unused.

*The CLI as an MCP client in a guest.* With `HOSTSIDE_CLAUDE_BIN=<the CLI's file>` (resolve a symlink
first; the file is mounted read-only and made the one file of a bundle, as the proof's phase 7
does), client `dev` also has that bundle (`/opt/bundle/claude` in its guests), the grants
`model.messages` and `model.count_tokens`, and one more grant set, **`agent`** = `work` +
`tools.mcp` + the two model grants, so that one name gives a guest the CLI's way to the model, the
host's server and git. A further set, **`think`** = `read` + `tools.mcp` + the two model grants, has
no `git.push` and none of the writing `github.pr` grants (`github.pr`, `.comment`, `.close`; the reads of
`read` stay): a workspace for the time the agent works, widened to `agent` for the push. Without
`HOSTSIDE_CLAUDE_BIN` neither set exists; `HOSTSIDE_HOLD_TOOLS_IN_SETS` does not change `think`. The MCP check
proves it: a sandbox on `think` is refused a pull request (`not_granted`) and a push, and `tools.mcp` answers.
The model stand-in then also scripts a `tool_use` for a tool whose name
ends in `whoami` and, given the `tool_result`, a text that repeats it
(`scripts/mock_model_api.py --script-tool-use`; off in the plain proof). What the CLI (2.1.x)
needed, found by trying it in a guest, all in `scripts/dev_stack_mcp_check.py`'s last part:

```
cp /opt/bundle/claude /work/sandbox/claude            # the bundle is read-only
# mcp.json: {"mcpServers": {"bot": {"type": "http", "url": "http://127.0.0.1:18787/call/tools.mcp/mcp"}}}   # $HOSTSIDE_CAP_URL
export HOME=/home/sandbox CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
       ANTHROPIC_API_KEY=guest-dummy-key NO_COLOR=1 ENABLE_TOOL_SEARCH=false \
       ANTHROPIC_BASE_URL=http://127.0.0.1:18787/call/model.messages
timeout -k 5 170 ./claude -p '<prompt>' --mcp-config mcp.json --strict-mcp-config \
       --allowedTools mcp__bot__whoami --output-format json < /dev/null
```

`ENABLE_TOOL_SEARCH=false` is needed: without it the CLI defers MCP tools behind a tool-search
tool, and the model is offered no `mcp__bot__*` tool in its request. `--allowedTools` is needed
for the tool to be callable in `-p` mode: without it the CLI says it "requested permissions" and
the tool is not run. `--strict-mcp-config` is not needed; it only keeps other configured servers
out. What the CLI did besides: before `initialize` it POSTs a `server/discover` request (the
stand-in answers 400), and after `initialize` it opens a `GET` on the MCP path (a 405 from the
stand-in; the route here is a `backend` that lists GET, so the server answers it); the model
route saw two `POST /v1/messages` (the second carrying the `tool_result`) and no
`count_tokens`; the run took 4 to 5 s.

*A real model API.* By default the `model` upstream is the stand-in (`scripts/mock_model_api.py`,
loopback, a key made at run time). Two variables put a service in its place, both or neither,
checked on the host before Docker (by the rules this script mirrors, not the gateway's parser: `hostside-gateway --check-config` in the container judges the rest), and a third lowers or raises the day's ceiling:

| variable | |
|---|---|
| `HOSTSIDE_HOLD_MODEL_BASE` | an https base URL, `https://host[:port][/prefix]` (the example is `https://api.anthropic.com`, a public endpoint), by the same host check as `HOSTSIDE_HOLD_MCP_BASE` (characters and shape; an address in place of a name, a bad port and the like are caught by `hostside-gateway --check-config` in the container, which stops the start) |
| `HOSTSIDE_HOLD_MODEL_KEY_FILE` | an absolute path of a file on the host holding an **API key**, one line: checked as the MCP token file is (one shared function: path characters, no `.` or `..` component, a regular file and not a link, the gateway's rule for a secret, and a warning, not a refusal, if group or other can read it). Mounted read-only into the container (its root can read it), a `0400` copy for the gateway's uid at the key's path in the menu, never printed, never copied into `$HOSTSIDE_HOLD_DIR` |
| `HOSTSIDE_HOLD_MODEL_PER_DAY` | optional, digits 1 to 10000, default 300: the day's ceiling of calls for each of the two model capabilities |

**This takes an API key, sent as `x-api-key`: never a subscription login or an OAuth token.
The gateway counts calls, not tokens or money, so the spend limit belongs on the key, at the
provider.** The menu's `model` upstream is rewritten in place (that base; `auth` stays
`header_file` with header `x-api-key`; `timeout_secs = 120`, a real model's first byte being slower than the stand-in's 30; **no `allow_private`**, so the address rule and the
public roots apply). In this mode the ceilings of `model.messages` and `model.count_tokens` are
`per_day` as above, `per_minute = 20` and `concurrent = 2` (what a mistake cannot run away
with); `dev`'s grants default to the ceilings. The descriptions of the two end `Model: the
stack's stand-in.` or `Model: a service (HOSTSIDE_HOLD_MODEL_BASE).`, and the HOSTSIDE_HOLD block says
which. `dev` has model grants only with `HOSTSIDE_CLAUDE_BIN`, so without it the variables rewrite
the menu and no guest can use it. The stand-in model still starts in the container, unused by
`dev`. `scripts/dev_stack_mcp_check.py` skips its CLI leg (printing `SKIP  cli: ...`) when the
gateway says the model is the service: that leg asserts the scripted stand-in's echo and
would spend money. If the gateway does not say which it is (`GET /_grants` failed, the grant is
absent, the description ends with neither sentence), that is a failed step, and the CLI is not run.
After the rewrite the start itself reads the generated files as TOML (`scripts/hold_menu_check.py`) and
refuses to go on unless they are as the variables say: the `gh` upstream (app, installation, no `api_base`,
`git_base`, `allow_private` or `ca_file`), the `model` upstream (base, `timeout_secs`, no `allow_private`), the
key paths of the three upstreams, every capability on the `model` upstream (ceilings, body and response
limits, descriptions), the nine prefixes, the descriptions, no `repos`, `tag_prefix`, `allow_tags`,
`allow_delete` or `protected_refs` on a `gh` capability (with `HOSTSIDE_HOLD_PROTECTED_REFS`: `protected_refs` on `git.push` and on no other, exactly `refs/heads/main`, `refs/heads/master` and then the names given, in that order), `dev`'s repository grants, exactly the list given and in its order, in the broker's grants, `dev`'s `timeout_max_ms` (what
`HOSTSIDE_HOLD_SESSION_MAX_SECS` asked, and no more than the runner's pinned `max_lifetime_secs`) and `extend_max_ms` (300000), that
pin itself in the runner's config, the
`dev`'s listed profiles (exactly the names of `HOSTSIDE_HOLD_PROFILES`, each
with exactly its top-level hosts, those of a file profile as the file says,
and no other), `dev`'s `secret_env_allow` (exactly
`HOSTSIDE_HOLD_SECRET_ENV_ALLOW`, or absent), the
sets `read` (which must be there) and `think` free of `git.push` and the writing `github.pr` grants and `think` there if and only
if `agent` is, and the gateway's one host caller holding `jira.mcp` alone (with `HOSTSIDE_HOLD_HOST_PR=1`: `jira.mcp` and
`github.pr` and no other, the second a scope alone, with exactly the repository list and the prefix, and equal to the
broker's `dev`'s own `github.pr` grant). For `jira.mcp` it checks the words
of its description (the stand-in's or the service's) and, with `HOSTSIDE_HOLD_MCP_BASE`, that the `mcp` upstream has
that base and no `allow_private` or `ca_file`; the rest of that block is written whole, not rewritten. An
operator's key file, once installed, is compared byte for byte with the file given, and the model and App keys
are also found to differ from the stand-in's generated ones, or the start fails naming the variable. A `sed`
that matched nothing would otherwise leave the stand-in's settings under the service's name.

`scripts/dev_stack_mcp_check.py --dir "$HOSTSIDE_HOLD_DIR"` proves both legs from the host
(with `--real-upstream`, for a stack whose host leg points at a service: only what any MCP server
must satisfy and what the gateway decides, with no `tools/call` and no body printed; without it
such a stack is refused the stand-in's host leg) (it starts
`mock_mcp.py` on `tool.sock` for its guest leg, as the invoking user, and stops it; it will not run
that leg if something already listens there). Every sandbox it makes has a per-run nonce at the end of its task name (`mcp-check-<8 hex>`);
after a SIGTERM or SIGINT it cleans up as an exit does, and deletes by that nonce any sandbox whose create was still
in flight, and no one else's. Where `GET /_grants` over `cap.sock` lists `github.pr` (`HOSTSIDE_HOLD_HOST_PR=1`), and only there,
it also proves the host caller's pull request, with the host leg: the host caller holds the two capabilities and no other, a
`POST /call/github.pr/repos/test-org/test-repo/pulls` from the host socket with a head under the prefix is answered 201,
and one with a head outside it is refused (403, `scope`). That step runs on the stand-in code host alone: it is skipped
with a line where the gateway says GitHub itself and with `--no-code-host`, and is a failed step, with no call made,
where the gateway does not say. The pull request stays open on the stand-in (the host caller holds nothing that closes one). `scripts/dev_stack_check.py` asserts the grant sets (which now have `tools`, and `agent` and `think` with
`HOSTSIDE_CLAUDE_BIN`) and refuses (exit 2) a stack whose code host is GitHub itself or is not said.

## Known weaknesses

- **Everything in a guest can spend its grants**, and a capability with a
  side effect or free text in it is a way out for data (proposal 0004,
  `K-14`, `K-18`).
- **The gateway takes the runner's word** for which sandbox holds what,
  and the runner takes the broker's. The ceilings hold whatever they say;
  the scopes are theirs.
- **A tool is trusted with its own meaning.** The gateway cannot tell a
  tool that checks the principal from one that does not.
- **The minute and the in-flight counts reset with the gateway.**
- **The day is the client's**, shared by its sandboxes: one of them can
  spend it for the others.
- **One slow tool** holds its callers' `concurrent` places until its
  upstream's timeout; it holds no other capability's.
- **`per_minute` and `concurrent` are a sandbox's, not a client's.** Both
  are counted by sandbox name (*Limits*), and only `per_day` by client. A
  client that may create sandboxes has a fresh minute and a fresh in-flight
  count in each, so it can spend a capability's whole day in one burst:
  with `per_day = 50, per_minute = 5`, ten sandboxes make fifty counted
  calls (up to four hundred requests to GitHub under the ownership rule)
  inside a minute. `per_minute` bounds what one sandbox, and so one
  guest, can do; it does not bound the client that holds the key to the
  broker. **Nothing here holds that**: size `per_day` as the burst.
  A sandbox's own `limits` (HS-159) lower that one sandbox's minute and
  in-flight count; they bound nothing across a client's sandboxes either.
- **A trusted client may have no day at all** (proposal 0014, `K-129`).
  Where neither the ceiling nor its grant writes `per_day`, nothing in
  hostside bounds what a trusted client's sandboxes together spend of a
  key: with `per_minute` a sandbox's, a client with many sandboxes can
  spend without end. The bound is then the key's own cap at its provider,
  or a `per_day` the operator writes on the capability's ceiling or on the
  client's grant for a key the host holds.

Of the kinds that carry a credential:

- **A push is code execution wherever the repository's CI runs on it**
  (proposal 0005, `K-23`). The gateway judges which ref a push names,
  never what the commits hold. If a workflow runs on a branch a guest may
  write, the guest's code runs there with what that workflow is given. No
  capability's token can change a workflow's definition (`workflows` is
  refused); what a workflow runs is the repository's own files. **The
  branch's name is the guest's too**, and it reaches a workflow that
  never checks the branch out: after the prefix a ref name, and the
  `head` of a pull request, may hold any printable ASCII byte Git allows
  in a ref (`$`, `` ` ``, `;`, `|`, quotes and braces among them). A
  workflow that writes the branch name into a command line or a template
  runs what the name says. Which
  repositories a guest can push to at all is where the App is installed:
  install it only where a pushed branch runs nothing that holds a secret,
  and where no workflow puts a branch name where a shell or a template
  engine reads it.
- **Whether a ref is new is the caller's claim** (`K-19`). A push that
  says a branch does not exist yet, when it does, passes the gateway's
  `allow_update_existing = false` and is refused by the code host, which
  checks the claim against the ref. The gateway cannot see the remote ref.
- **A comment is a command where a repository runs chat-ops** (`K-25`): a
  route that posts text as the App can say whatever the repository's bots
  obey. Free text is also a way out for data. `no_mentions`, where a
  menu entry asks for it, holds mentions and nothing else of what a
  comment says.
- **The gateway is one place for every upstream credential** (`K-20`). A
  gateway that was taken holds the App's key, and with it everything the
  App is installed on, at the App's own permissions. So the App's
  installation and permissions are the outer wall, not the menu.
- **What a token can really do is the code host's word.** The gateway
  asks narrowly and refuses an answer that claims more than it asked; it
  cannot test the token.
- **A `401`, a `403` or a `404` that is true is slow in a token's first
  five seconds.** The gateway cannot tell a token GitHub does not know
  yet from one that cannot reach what was asked (a path there is nothing
  at, a pull request there is none of), or from one GitHub has taken
  back. So it asks three times, over three seconds, before the caller
  hears either, and GitHub is asked three times for the one call
  (*Upstreams*); a call under the ownership rule can wait six seconds,
  three for the question and three for the call. A token is new once an
  hour for each repository and set of permissions, and also after a
  reload, when the cache's oldest entry is pushed out, and after a `401`
  to an older one. A capability on a GitHub App upstream can cost up to
  four requests to GitHub per counted call in a token's first seconds,
  whatever its `per_minute` (every ceiling has one, written or the kind's
  default; only one written whole as before 2026-12-06, without it, has
  none, and only a capability without the ownership rule may be written
  so). **The
  token's age is the gateway's wall clock in whole seconds**, so a clock
  step can misjudge "new" for a few seconds either way: a token taken
  for old is refused for what it says, and one taken for new is asked
  for three times.
- **An upstream that echoes its credential in a body hands it to the
  caller.** An answer's body goes back as it is, and nothing scans it.
  The head goes back less `Set-Cookie`, hop-by-hop headers,
  `Authorization`, `Proxy-Authorization`, the header the gateway's own
  credential went out under (whatever `header_file` names) and any header
  with `capability` in its name. GitHub does not send a token back. An
  `http` upstream that reflects its credential in an answer's body (a
  debugging endpoint does) must not be on the menu.
- **Git's protocol v0 only**, through the guest's helper. Stock Git's own
  HTTP transport is not a client of this: among other things it probes
  with an empty push first, which is refused.
- **A push capability can read ref names.** `git_push` serves the
  receive-pack advertisement, which lists every ref of the repository and
  what it points at, to a holder that has no `git_fetch`.
- **A whole-owner grant (`owner/*`) can ask for tokens by name.** Each
  repository name it tries is a mint at the code host, within the
  grant's own limits; enough of them push other callers' tokens out of
  the 128 kept, which costs those callers a mint and nothing else.
- **`content-type` in `allow_headers` lets the caller say how its body is
  read.** The menu cannot pin a value. List it only for an API that reads
  one type. (Under body rules the gateway writes `application/json`
  itself, whatever the caller said.)
- **Bodies held whole share one 64 MiB**, all callers together, and one
  caller holds a quarter at most. A caller can keep its quarter for as
  long as its bodies take to arrive (the capability's `max_secs`, 600 s
  when left out, the host's limit for a client's own capability, 3600 s by default, at most). Four callers doing
  that together leave no room, and others are then refused
  (`concurrency`) until one frees.
- **An `http_route`'s body is not read unless its entry sets body
  rules**, and then only at the top level. Without them the gateway
  judges a route's method, path and query; what the body asks for is the
  upstream's to read. So such a route is every operation its upstream
  serves at that method and path: one that posts a pull request's review
  can approve it (`"event": "APPROVE"`), and where a branch's rules count
  an App's approval, that is a guest approving a change. Put a route on
  the menu only if every body it could carry is acceptable, or say with
  `body_keys` which it may.
- **A fetch's request is not parsed.** It is bounded in size and goes to
  the one repository's `git-upload-pack`; what it asks of that repository
  is between it and the code host.
- **An `http_route`'s query is passed on as its bytes stand** once its
  keys are allowed: the values are the upstream's to read.
- **Not wiped from memory:** the copy of a credential inside the HTTP
  library's buffers; a static secret's header value, which is built as a
  plain string and kept for the life of the process; and a key that was
  replaced on `SIGHUP`. What is wiped when dropped: the key and secret
  files' buffers, the App's assertion, and minted tokens.
- **A push is judged on the names it sends.** A symbolic ref on the code
  host under the allowed prefix (`refs/heads/bot/x` pointing at `main`)
  would be written through to its target. GitHub does not let one be made
  other than `HEAD`; a code host that does would make this a way to
  `main`.

Of the ownership rule and the body rules (proposal 0006):

- **An agent may mention anyone unless the menu says otherwise.** The
  mention rule is off by default and the example menu leaves it off: a
  comment or a description can notify any person or team the repository
  lets an App mention. Turn `no_mentions` on for an agent that writes
  what strangers ask it to.
- **Where it is on, the mention rule refuses harmless text** (`K-27`):
  every `@` (a mail address, `@param` in code) and every numeric
  character reference (`&#39;`). It is the price of not guessing at a
  renderer whose pattern is not published.
- **Other things a body can set off are not held** (`K-28`), with or
  without the mention rule:
  - *Closing keywords.* `Fixes #12`, or the same with another
    repository's issue, in a pull request's description closes that
    issue when a person merges the pull request to the default branch.
    The client cannot merge, and the person who does is shown the link;
    it still reaches past the client's own pull requests.
  - *References.* `#123`, or a link to an issue anywhere on GitHub, puts
    a line on that issue's timeline.
  - *Review requests.* Opening a pull request asks the owners of the
    paths it touches for review (`CODEOWNERS`): what a branch changes
    chooses who is told.
  - *Subscribers.* A comment notifies everyone subscribed to the pull
    request. The limits bound how often.
- **An image in a body is a way out of a closed network** (`K-29`). A
  guest that can read a private repository and write a comment or a
  description can put an image in it whose address, on a host of its
  choosing, carries what it read. GitHub fetches the image through its
  proxy when someone views the page or opens the mail, and the proxy's
  request carries the whole address: the proxy hides the viewer, not the
  data. For a sandbox whose network profile is `deny-all` this is the one
  route to a host the guest picks. **Nothing here holds it.**
- **One more request for the first call to each pull request in an hour**
  (`K-30`), and so one more thing that can be slow or fail. It is inside
  the call's own time limit, and it is a unit of the day whether it
  admits or not.
- **"Its own" is by the branch, not by who opened it** (`K-31`, `A-19`).
  Two clients whose grants carry the same prefix reach each other's pull
  requests, and can open pull requests from each other's branches.
  Narrow each grant's `branch_prefix`, as their pushes' are.
- **A read returns more than the review, to wherever the consumer's model
  runs** (`K-32`), and all of it is text other people wrote or chose
  (*What a read returns*).
- **What is remembered is remembered by name, for up to an hour**
  (`K-33`). If a repository is deleted, or renamed away, and another is
  made under its old name with the App installed on it, its numbers
  start over, and a remembered number then names a different pull
  request: a call is judged by the old one's head branch until the hour
  is out. Send the gateway `SIGHUP` when a repository it serves is
  replaced.
- **A read believes what was remembered, for up to an hour** (`K-54`).
  A pull request's head branch is fixed while it exists, but the
  remembered one can outlive it: a head branch that is deleted and made
  again, a repository renamed away or deleted and made again under its
  name, a pull request that stops being the repository's own. A read
  within the hour is judged on the old fact and may be admitted; a write
  is not, because it always asks, and what it learns replaces the old
  fact for the reads after it. A lookup that does not end in "its own" (not its own, unreadable,
  failed, timed out) forgets the pull request, and of two lookups the one
  that started last wins (by the memo's own count, not the clock), and a
  `SIGHUP` fences off the lookups in flight, which learn nothing. A read
  that already took the remembered head is not held against a write that
  is asking meanwhile: that is this staleness. Forgotten pull requests
  leave tombstones that share the bound with the remembered ones, so a
  caller that makes many distinct failed lookups can push remembered
  entries out and cause more lookups; it cannot make a write use a
  remembered head.
- **A pull request's state is not part of the rule.** One that is closed
  or merged is still the caller's own: it can be read and commented on.
- **Own keys sit in the gateway beside the host's** (`K-143`, `K-144`,
  proposal 0013). The gateway parses definitions a trusted client wrote and
  connects where they say, so a flaw in that judging, in the address rule or
  in keeping one slot's set apart from another's is reachable by a trusted
  client, and through it by whatever steers that client; and a gateway that
  is taken has every key, the host's and every client's. A harness taken
  over can write any route over any key it can read, to any public host:
  nothing here holds against the client itself, which is what *trusted*
  means (proposal 0014). `[own] allow_private` is one switch for every
  client's upstreams at once.
- **`body_keys` says which keys, and little of what they hold.** A value
  is a string, a number or a boolean; beyond that only `no_mentions`,
  `body_values` and `github_pull_head_key` read one; `body_require` reads
  whether a key is there, and not what it holds (`""`, `false` and `0` are
  there), so it goes with `body_values` where such a value would matter. `github.pr`'s
  `base` may name any branch, and its `title` and `body` say what the
  agent writes.
- **Only what the rules can read is sent**, so a route whose upstream
  wants an array or an object in its body (a review with its comments)
  cannot have body rules at all, and is then not read at all.

## History

*As of 2026-12-04: [proposal 0005](proposals/0005-capability-gateway.md)
(one of the numbered proposals, the design records under
`docs/proposals/`), and the two rules of
[proposal 0006](proposals/0006-pull-requests-of-ones-own.md)
(*Pull requests of one's own*). As of 2026-12-18: the gateway's part of
[proposal 0013](proposals/0013-a-trusted-clients-own-capabilities.md),
stages 1–3 (*A trusted client's own capabilities*): own `http_route`,
`http_api`, `git_fetch`, `git_push` and `backend` capabilities are built.*

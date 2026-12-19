# Project capabilities

A project can give a sandbox narrow routes to its own services without putting keys in the sandbox. Put `.hostside/capabilities.toml` at the checkout root, alongside `.hostside/env/`. `hostside up` reads it before building; `hostside new --own FILE` and `hostside resume BOX --own FILE` read a file explicitly. Resume must send the definitions and keys again. A resume of a running sandbox cannot change them.

The `[upstreams.NAME]` and `[capabilities.NAME]` tables use the HTTP, GitHub App and Unix upstream, HTTP route, HTTP API, git and backend capability keys in [the gateway reference](cap.md#a-trusted-clients-own-capabilities). A capability's name is any name by the capability rule (`a-z`, `0-9`, `.`, `_` and `-`, up to 64 bytes, the first a letter or a digit); no prefix is needed, and `own.` is a part of a name like any other. It may be the name of a capability on the host's menu: in that sandbox the name is then yours, and the menu's capability of that name is not granted with it, nor may a `narrow`, a `limits` or a grant set name it. Each capability names an upstream in this file, and every upstream must be used. There can be at most eight of each. HTTP routes, APIs, git and socket tools are supported; `per_day` is not. A capability whose `ceiling` is left out, or leaves a key out, has no limit unless its definition writes one: the gateway's host maxima, not the menu's ([the gateway reference](cap.md#the-menu-etchostside-gatewayconfigtoml)) — a `backend`, an `http_route` or an `http_api` has no minute's limit, 64 calls in flight (the host's interim bound), 16 MiB a request body, 1 GiB a response and 3600 s a call; the Git kinds keep the menu's numbers; a key you write wins. HTTP upstreams must use HTTPS to public names unless the operator set `[own] allow_private`. Only a trusted client with neither `profiles` nor `widen` configured can send these capabilities. `hostside` grants every capability of the file it sends, but those `--hold NAME` names, which the sandbox holds and cannot call until `hostside grants BOX --add NAME` grants them ([the command line](cli.md)).

An upstream may omit `auth`, or specify `kind = "bearer"` or `kind = "header"` (the latter also needs `header`) and exactly one key source:

- `env = "VARIABLE"` reads a nonempty environment variable.
- `file = "/absolute/path"` or `file = "~/path"` reads a file on the client's machine, expanding `~/` from `HOME`. The opened file must be regular and owned by the caller, with no group or other permissions. Use `chmod 600 FILE`; `--allow-open-key-file` relaxes only the group-or-others permission refusal for one command and prints a warning: a key file that is not a regular file or is not the caller's is still refused.
- `helper = "NAME"` names a helper you defined in `$XDG_CONFIG_HOME/hostside/helpers.toml`, or `~/.config/hostside/helpers.toml` when `XDG_CONFIG_HOME` is unset. For example:

  ```toml
  [helpers.token]
  command = ["/usr/local/bin/my-token-helper", "search"]
  ```

  The project can only name a helper you defined; it cannot supply its command. The helper's stdout supplies the key, and its own stderr is the helper's business. The config must be owned by you and not writable by group or others. Run `hostside renew BOX --own FILE` to resolve the sources again and send fresh keys to a running sandbox. Hostside does not refresh them automatically.

Renewal replaces all of the sandbox's keys, so the file must provide every key its running upstreams need. Its definitions are not sent: the keys go to the hosts the sandbox was started with, even if the file now names different hosts. Check the sending table and the running sandbox's original definitions before renewing. The usual digest approval, `--trust DIGEST` and `--allow-open-key-file` apply. A stopped sandbox gets its own capabilities and keys from the next resume's `--own` instead.

HTTP keys must be 1–4096 UTF-8 bytes without control bytes; one trailing newline from a file or helper is removed. Keys travel through the broker and runner to the gateway and are held in memory by the host's programs while the sandbox runs. They are not wiped when it ends: they go when the process's memory is reused. They are never written to disk or a log.

## A tool of your own on this host

The operator must enable `[own] sockets` and make your client directory,
owned by your user and accessible to the gateway's group. Run your tool as
that user. It creates the socket there and makes it group writable, for example
`chmod 660 notes.sock`; the directory's setgid bit gives the socket the gateway
group. The socket is a name, not a path, and no key or auth is supplied.

```toml
[upstreams.notes]
kind = "unix"
socket = "notes.sock"

[capabilities."notes"]
kind = "backend"
upstream = "notes"
methods = ["GET"]
allow_prefixes = ["/notes"]
```

The gateway checks that the tool's peer UID matches the directory owner before
sending a request. Your tool must check the gateway's peer UID and the stamped
`Capability-*` identity headers, and follow the full [tool contract](cap.md#writing-a-tool),
including its request and response rules.

## GitHub Apps

```toml
[upstreams.gh]
kind = "github_app"
app_id = 123456
installations = { "example-org" = 7654321 }
private_key = { file = "~/.config/keys/example-app.private-key.pem" }

[capabilities."repo.fetch"]
kind = "git_fetch"
upstream = "gh"
permissions = { contents = "read" }
repos = ["example-org/example-repo"]

[capabilities."repo.push"]
kind = "git_push"
upstream = "gh"
permissions = { contents = "write" }
repos = ["example-org/example-repo"]
branch_prefix = "bot/"
```

`private_key` is required and has exactly one of `env`, `file`, or `helper`, with the same source and file permission rules above. It is not part of the upstream definition sent to the host. The PEM must be 1–8192 UTF-8 bytes, with no control bytes except line feeds and carriage returns, and a line beginning `-----BEGIN `. It is sent as read, including trailing newlines. The gateway parses one RSA PEM block and tolerates surrounding whitespace and CRLF.

Omitting `repos` permits every repository of every owner in `installations`; the approval and sending tables show those owners as `all repos of …`. An empty `repos` list is shown as `(empty: the host refuses it)`; omit the key to grant all installed owners. Anything outside printable ASCII is shown escaped, so two different values never look alike. The tables also show fetch or push, push branch prefix and enabled tag, delete and update permissions, and the key source, App ID and installed owners. The host column shows `api_base` (default `https://api.github.com`) because the key signs a token request sent there; it also shows `git_base` when supplied. Inspect both before approving. A push requires a nonempty branch prefix; tags, deletes and updates default to false.

The App key can do everything its installation permits; the sandbox gets only what its capabilities allow. The host's programs hold the key in memory while the sandbox runs and write it nowhere. The gateway mints short-lived tokens that never enter the guest. Name a pair `<stem>.fetch` and `<stem>.push`, then clone with `git clone cap::<stem>/<owner>/<repo>` (any stem but `github`, whose form is the host's `git.fetch` and `git.push`). A fetch capability alone is fine; a push without its matching capability is `not_granted`. See the [git capability guide](cap.md#git).

## Approval and refusals

A project can choose both a key and the host to receive it. Before approving, check the capability names, methods, hosts, key sources and helper commands shown. In the table a path ending `*` means every path under that prefix by whole segments (`/v1*` is `/v1` and `/v1/…`, not `/v10`); `(any path)` means the whole API. The first time, or when the bytes change, the CLI shows the file, SHA-256 digest and table and asks; only `yes` approves. With no terminal it sends nothing and prints `--trust DIGEST` for scripts. `--trust` must match the current bytes. Approvals are remembered in `$XDG_STATE_HOME/hostside/trusted-capabilities`, or `~/.local/state/hostside/trusted-capabilities`; a changed file asks again. The directory must be owned by you and not writable by group or others, and the file must be owned by you and not writable by group or others. Fix their ownership and permissions if refused.

A malformed TOML file, unknown top-level table, too many tables, missing or unused upstream, invalid auth source or relative file path is refused: fix the named part. An unset or empty variable, unset `HOME`, missing or unreadable key file, invalid key, missing helper, invalid helper configuration, failed or timed-out helper also stops the command: set or repair the named source. If a file's digest differs from `--trust`, inspect the new contents and use its new digest. If approval is declined or unavailable, inspect the table and approve interactively or use the printed digest. If the broker or gateway refuses the client or definition, check the client policy and the named rule in [the gateway reference](cap.md#a-trusted-clients-own-capabilities). These failures stop `up` before its build or create.

The following refusals have these remedies:

- `--own FILE` where `FILE` is missing or unreadable: provide a readable capabilities file.
- `--trust` or `--allow-open-key-file` without `--own` (on `new` or `resume`): this is a usage error; supply `--own FILE` or remove the option.
- `up` with either option and no `.hostside/capabilities.toml`: `hostside: no .hostside/capabilities.toml to apply these options to`, exit 2; add that file or remove the option.
- An upstream with no capability uses: add a capability using it or remove the upstream.
- A trust directory or helpers file with loose permissions: fix its ownership and permissions so it is owned by you and not writable by group or others.
- The trust file itself is a symlink (`cannot open …/trusted-capabilities`): hostside does not follow a link there. Remove the link and let hostside create the file.
- A path with a newline is stored escaped in the trust file; no action is needed.

A helper has 30 seconds; if its own process has not exited by then, hostside ends it and every process in its group, and the command fails. A helper that exits and leaves a process running has left it running: hostside takes everything in the helper's output pipe at the moment it sees the helper exit, and does not follow what the helper started. (So a process the helper left running should not write to the output it inherited: bytes it writes in that instant would be taken as part of the key.) A helper's output over 8 KiB is refused.

## Example

```toml
# .hostside/capabilities.toml
[upstreams.search]
kind = "http"
base = "https://search.example.com"
auth = { kind = "bearer", env = "SEARCH_KEY" }

[upstreams.tracker]
kind = "http"
base = "https://tracker.example.com"
auth = { kind = "bearer", file = "~/.config/keys/tracker" }

[capabilities."search.query"]
kind = "http_route"
upstream = "search"
methods = ["GET"]
path_template = "/v1/search"
allow_query_keys = ["q"]
ceiling = { per_minute = 20, concurrent = 2 }

[capabilities."tracker.list"]
kind = "http_route"
upstream = "tracker"
methods = ["GET"]
path_template = "/v1/issues"
ceiling = { per_minute = 20, concurrent = 2 }

[capabilities."tracker.api"]
kind = "http_api"
upstream = "tracker"
methods = ["GET"]
allow_prefixes = ["/v1/issues"]
```

On first use, `hostside up` prints the following to stderr (paths and digest depend on the file):

```text
hostside: /project/.hostside/capabilities.toml asks for capabilities of this project's own:

  search.query  GET  /v1/search   https://search.example.com   key: env SEARCH_KEY
  tracker.api   GET  /v1/issues*  https://tracker.example.com  key: file ~/.config/keys/tracker
  tracker.list  GET  /v1/issues   https://tracker.example.com  key: file ~/.config/keys/tracker

A sandbox made here can call those hosts through these routes, with the keys named. The keys are read
from your environment and files, sent to this host's hostside for the sandbox's life, and stored nowhere.
file: /project/.hostside/capabilities.toml
digest: sha256:<digest>
Send them? Only "yes" approves this file as it is now: yes
hostside: sending this project's own capabilities:
  search.query  GET  /v1/search   https://search.example.com   key: env SEARCH_KEY
  tracker.api   GET  /v1/issues*  https://tracker.example.com  key: file ~/.config/keys/tracker
  tracker.list  GET  /v1/issues   https://tracker.example.com  key: file ~/.config/keys/tracker
```

The build and create follow. Inside the sandbox, call the route and inspect available grants:

```sh
curl --unix-socket "$HOSTSIDE_CAP_SOCK" 'http://localhost/call/search.query?q=example'
curl --unix-socket "$HOSTSIDE_CAP_SOCK" 'http://localhost/_grants'
```

## MCP servers

MCP needs no separate capability kind. For a streamable HTTP server, add its
upstream and a route such as:

```toml
[upstreams.mcp]
kind = "http"
base = "https://mcp.example.com"
auth = { kind = "bearer", env = "MCP_KEY" }

[capabilities."mcp"]
kind = "http_route"
upstream = "mcp"
methods = ["POST", "GET", "DELETE"]
path_template = "/mcp"
allow_headers = ["content-type", "accept", "mcp-session-id", "mcp-protocol-version"]
```

Point the guest's MCP client at `http://localhost/call/mcp/mcp` over
`$HOSTSIDE_CAP_SOCK`, or at `$HOSTSIDE_CAP_URL/call/mcp/mcp` (or use
`hostside-gateway-relay --port <port>` and
`http://127.0.0.1:<port>/call/mcp/mcp`). The server must use HTTPS at a
public name unless the operator set `[own] allow_private`.

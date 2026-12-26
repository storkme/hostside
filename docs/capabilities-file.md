# Your own capabilities

You can give a sandbox narrow routes to your own services without putting keys in the sandbox. Define them in your own capabilities file: `$XDG_CONFIG_HOME/hostside/capabilities.toml`, or `~/.config/hostside/capabilities.toml` when `XDG_CONFIG_HOME` is unset. It must be a regular file owned by you and not writable by group or others, as `helpers.toml` must. `hostside capabilities` prints what it has. No start reads a capabilities file from a checkout, and no flag names one: a project names the capabilities it needs (a recipe's `grants` and `wants`, see [recipes](recipes.md)), and `hostside` looks each name up, first in your file, then in the host's menu (the grants your client has). The first that has the name supplies it, and the list a start prints says which, for every name. A definition someone else wrote enters your file only by `hostside capabilities import FILE` (below).

The `[upstreams.NAME]` and `[capabilities.NAME]` tables use the HTTP, GitHub App and Unix upstream, HTTP route, HTTP API, git and backend capability keys in [the gateway reference](cap.md#a-trusted-clients-own-capabilities). A capability's name is any name by the capability rule (`a-z`, `0-9`, `.`, `_` and `-`, up to 64 bytes, the first a letter or a digit), and an upstream's the same without `.`; a file with a name off its rule is refused when it is read, naming the table. No prefix is needed, and `own.` is a part of a name like any other. It may be the name of a capability on the host's menu: your file is looked in first, so in that sandbox the name is then yours, and the menu's capability of that name is not granted with it, nor may a `narrow`, a `limits` or a grant set name it. Each capability names an upstream in the file, and every upstream must be used. The file may define any number; one start sends only the capabilities its names ask for, with their upstreams, and at most eight of each: a start that would need more is refused with the count. Only what is asked for is read: a capability no name asks for is not sent, and its key source is not run. HTTP routes, APIs, git and socket tools are supported; `per_day` is not. HTTP upstreams must use HTTPS to public names unless the operator set `[own] allow_private`. A `ceiling` in a definition asks for a limit at or under the host's `[own] ceiling`; an over-limit request is refused. A key left out takes the host's limit. Only a trusted client with neither `profiles` nor `widen` configured can send these capabilities.

An upstream may omit `auth`, or specify `kind = "bearer"` or `kind = "header"` (the latter also needs `header`) and exactly one key source:

- `env = "VARIABLE"` reads a nonempty environment variable.
- `file = "/absolute/path"` or `file = "~/path"` reads a file on the client's machine, expanding `~/` from `HOME`. The opened file must be regular and owned by the caller, with no group or other permissions. Use `chmod 600 FILE`; `--allow-open-key-file` relaxes only the group-or-others permission refusal for one command and prints a warning: a key file that is not a regular file or is not the caller's is still refused.
- `helper = "NAME"` names a helper you defined in `$XDG_CONFIG_HOME/hostside/helpers.toml`, or `~/.config/hostside/helpers.toml` when `XDG_CONFIG_HOME` is unset. For example:

  ```toml
  [helpers.token]
  command = ["/usr/local/bin/my-token-helper", "search"]
  ```

  A file you import can only name a helper; it cannot supply its command. The helper's stdout supplies the key, and its own stderr is the helper's business. The config must be owned by you and not writable by group or others. Run `hostside renew BOX` to send fresh keys to a running sandbox. Hostside does not refresh them automatically.

`hostside renew BOX` looks up the names the running sandbox holds from you in your file, runs their key sources again, and sends them with the definitions as your file has them now; it asks nothing. Your file must still define every one of them: a name it no longer has is refused by name before any key source runs (`NAME: BOX holds it from you, and your capabilities file (…) no longer has it`). The host takes the keys only if the definitions it is sent are the ones the sandbox holds, so a key never goes to a host the sandbox was not started with. If one has changed (a host, a path, a method, an upstream added or taken away), nothing is renewed and the sandbox keeps the keys it had: `upstream NAME in your capabilities file is not the one BOX holds, so its keys were not renewed`, and the way on is `hostside stop BOX`, then `hostside resume BOX`. A client the host does not let send capabilities of its own renews nothing, and is refused before your file is read. `--allow-open-key-file` applies. A stopped sandbox gets its capabilities and keys again at its next resume.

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

## The list, and its approval

Each start that asks for names prints a table on stderr: each name, what gets it (the build or the sandbox), why (`needed`, `wanted`, `held`, or your own `--grant`, `--grant-set` or `--hold`), its description, and who supplies it (`you`, `the host`, or nobody). A resume of a stopped sandbox that holds nothing of yours, with neither `--grant` nor `--hold`, reads no file and prints its list, every name the host's. For names from your file, a start prints one row a capability with its methods, paths, hosts and key source, including a helper's command. When the base has a path or a capability has multiple prefixes, the row also names the base and paths separately so their boundary is clear. A path ending `*` means every path under that prefix by whole segments (`/v1*` is `/v1` and `/v1/…`, not `/v10`); `(any path)` means the whole API.

`hostside capabilities` prints every field of each capability of your file, its upstream's included, below its row. Fields are one per line in a fixed order: `field: value`, a table's fields as `a.b` (`ceiling.concurrent: 2`, `upstream.auth.header: X-Key`), a list as `[a, b]`, and a value that could be read as another as JSON. A field the definition does not write is not listed, and a key never is. Inspect this full view before approving a start: the start's rows summarise the definitions, while its digest covers every field.

Where a project's list (a recipe's, an environment's, or a stopped sandbox's names) draws on your file, the start asks once: it prints a digest, a line saying where they go (`They go to the host. Keys stay on the host and are never put in a sandbox.`) and `Send them? Only "yes" approves this list as it is now:`. The digest covers the complete definitions and what would be sent, target by target: each name with its description and its supplier, and for each of yours its definition as it would be sent and its key source (a helper's name and its command; never a key). Any change to any of those asks again: a name added to a recipe, a name moved from the sandbox's list to the build's, a host or a path changed in your file, a helper's command changed. A list the host's menu supplies whole asks nothing. What you name yourself with `--grant` or `--hold` is printed and not asked about, and is not in the digest. With no terminal nothing is sent and the start prints `approve this list with --trust DIGEST`, for a script; `--trust` must be the list's digest now, and `--trust` where nothing is asked is a usage error (exit 2). The digest also takes in whose list it is: for `hostside up` and `hostside environment build`, the checkout's top directory (its full path, links resolved); for a start from an environment, the environment's name; for a resume, the sandbox's name. It takes in the host too: the broker socket as `hostside` resolved it (`--sock`, `HOSTSIDE_SOCK` or the default, links resolved, so the default socket and a `--sock` naming it are one host). So the same lists in another checkout, in a checkout that moved, in another environment, or on another host ask again, and an approval given on one host never sends your keys to another. One yes approves one project: `hostside up`'s yes covers the sandbox that run makes, and is remembered for the checkout alone (if what that sandbox would be sent changed during the build, your file or the environment's stored list, nothing is sent: `the sandbox's list changed during the build (...); nothing was sent; run hostside up again`); a later `hostside new --environment NAME` asks for the environment's own approval, with its own digest. `hostside environment build --if-changed --trust DIGEST` on a recipe that has not changed still judges `--trust` against the list. Approvals are remembered in `$XDG_STATE_HOME/hostside/trusted-capabilities`, or `~/.local/state/hostside/trusted-capabilities`, with a label (whose list it is) and the date, only once the host has accepted a call carrying the list (a build's create, a sandbox's create, or a resume): a refusal or an unanswered call remembers nothing and asks again, while a build whose create succeeded keeps the approval even if its setup script fails. If remembering fails after the host accepted, the start still succeeds and prints a warning to stderr. The directory must be owned by you and not writable by group or others, and so must the file (checked before anything is sent). Nothing of yours is sent, and no key source is run, before the approval.

A malformed TOML file, unknown top-level table, missing or unused upstream, invalid auth source or relative file path in your file is refused: fix the named part. An unset or empty variable, unset `HOME`, missing or unreadable key file, invalid key, missing helper, invalid helper configuration, failed or timed-out helper also stops the command: a broken entry in your file is an error, and is not a reason to use the host's capability of that name. If approval is declined or unavailable, inspect the list and approve interactively or use the printed digest. If the broker or gateway refuses the client or definition, check the client policy and the named rule in [the gateway reference](cap.md#a-trusted-clients-own-capabilities). The approval of `up` covers the build's names and the sandbox's together, before the build; a failure to read a key stops it before the create that would send that key.

The following refusals have these remedies:

- A needed name that neither your file nor the host's menu has: `… needs NAME (its line) for the sandbox, and nobody supplies it`; define it in your file, or ask the operator for the grant.
- `--hold NAME` for a name your file does not define: only a capability of yours is held.
- A name your file supplies, on a client the host does not let send capabilities of its own (`NAME: your capabilities file (…) supplies it, and this client may not send capabilities of its own`, and, where the host's menu has a capability of that name too, `take it out of your file to be granted the host's`): refused before any key source runs. Ask the operator, or take the name out of your file.
- An upstream with no capability uses: add a capability using it or remove the upstream.
- A trust directory, helpers file or capabilities file with loose permissions: fix its ownership and permissions so it is owned by you and not writable by group or others.
- The trust file itself is a symlink (`cannot open …/trusted-capabilities`): hostside does not follow a link there. Remove the link and let hostside create the file.

## Import and review

`hostside capabilities import FILE` reads FILE by the grammar of your file (with no limit on how many it defines), prints each capability with its methods, paths, host and key source and, under it, every field its definition writes (as `hostside capabilities` does), and asks `Add them? Only "yes" adds them as they are now:`; `--trust DIGEST`, the SHA-256 digest of FILE's bytes, approves it for a script. FILE's tables are added, as they are, at the end of your file, which is replaced in one step after the whole is parsed and checked; it is made (mode 0600, in a 0700 directory) if you have none. A capability or an upstream whose name your file has already is refused, and nothing is added: edit your file, it is yours. A key source in FILE is a name only (a helper you must define, a variable, a path); the import defines nothing.

`hostside capabilities review FILE` prints the same table and changes nothing: for each capability it says whether your file has none of that name, has the same one (the same upstream, capability and key source), or a different one, and then shows both rows and, under `fields, yours -> FILE:`, each field that differs, the key source among them, as `field: YOURS -> THEIRS` (`(not written)` for a field one of them does not write). An import is a copy: when a team changes the file it ships, you have the old definitions until you remove yours and import again. Review shows the difference. Both take `--json`, and `import --json` never asks: it adds only with `--trust DIGEST` ([cli.md](cli.md#your-own-capabilities)).

A helper has 30 seconds; if its own process has not exited by then, hostside ends it and every process in its group, and the command fails. A helper that exits and leaves a process running has left it running: hostside takes everything in the helper's output pipe at the moment it sees the helper exit, and does not follow what the helper started. (So a process the helper left running should not write to the output it inherited: bytes it writes in that instant would be taken as part of the key.) A helper's output over 8 KiB is refused.

## Example

```toml
# ~/.config/hostside/capabilities.toml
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

[capabilities."tracker.api"]
kind = "http_api"
upstream = "tracker"
methods = ["GET"]
allow_prefixes = ["/v1/issues"]
```

Ask for one by name at a start, and call it from inside at
`/call/NAME` and then the route's own path:

```sh
box=$(hostside new --grant search.query)
hostside run "$box" -- sh -c 'curl --unix-socket "$HOSTSIDE_CAP_SOCK" "http://cap/call/search.query/v1/search?q=hostside"'
hostside run "$box" -- sh -c 'curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://cap/_grants'   # what it holds, and how to call each
```

`/call/search.query` alone is refused: a path is part of what the route allows.

A recipe that asks for them by name:

```toml
# .hostside/env/recipe.toml
setup = "setup.sh"
profile = "deps-npm"

[sandbox]
profile = "deps-npm"
grants = ["search.query"]
wants = ["tracker.api"]

[describe]
"search.query" = "looks up the docs"
```

On first use, `hostside up` prints the following to stderr (paths and digest depend on your file):

```text
CAPABILITY    FOR          STATE   FROM  WHAT
search.query  the sandbox  needed  you   looks up the docs
tracker.api   the sandbox  wanted  you

FROM YOUR FILE  /home/you/.config/hostside/capabilities.toml
search.query  GET  https://search.example.com/v1/search    key: env SEARCH_KEY
tracker.api   GET  https://tracker.example.com/v1/issues*  key: file ~/.config/keys/tracker
digest: sha256:<digest>  (every field: hostside capabilities)
They go to the host. Keys stay on the host and are never put in a sandbox.
Send them? Only "yes" approves this list as it is now: yes
```

The build and create follow. Inside the sandbox, call the route and inspect available grants:

```sh
curl --unix-socket "$HOSTSIDE_CAP_SOCK" 'http://localhost/call/search.query/v1/search?q=example'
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

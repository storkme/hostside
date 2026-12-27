# The three ways out

A sandbox is a virtual machine with a disk and no network device. It has exactly three links to the world, and each is a process on the host that you configure.

## Which one do I use?

| way out | use it to | what holds it in |
|---|---|---|
| **1 · Control** (on the landing page: you drive it)<br>your tooling → sandbox | Create a sandbox, run commands, move files, talk to a server inside it, stop it. | Each client has a socket of its own and sees only its own sandboxes. The sandbox cannot call this API at all. |
| **2 · Network** (on the landing page: it can fetch)<br>sandbox → internet | Fetch public things that need no credential: packages, a public repository. | A list of hostnames per sandbox, empty by default. Public addresses only, port 443 only. |
| **3 · Capabilities** (on the landing page: it can ask)<br>sandbox → host | Anything that needs a credential or touches your own systems: a private repository, an API, a tool of yours. | A menu, a grant per client, and limits on every entry. The credential stays on the host. |

> **A rule of thumb.** If the far end would accept the request from anyone, it is network. If it needs to know who is asking, it is a capability. A token should never be the reason a hostname is on a list.

## 1 · The control API

The broker serves a small HTTP API, `/v1`, with JSON in and JSON out. This is what your agent's tooling calls. The full reference is [SPEC.md](../../../SPEC.md).

### The socket is the identity

Each client has one Unix socket, fixed in the broker's config, and only the configured user may connect to it. There is no API key and no `Authorization` header: the kernel says who is on the other end.

Nothing in a request can move a caller to another client's sandboxes. Another client's sandbox answers `404`, the same as one that does not exist.

```toml
# the broker's config
[cap_groups.bots]

[clients.mybot]
cap_group = "bots"
listen = { kind = "unix", path = "/run/hostside/mybot/api.sock", uid = "mybot" }
```

```sh
# your tooling
SOCK=/run/hostside/mybot/api.sock
b() { curl -s --unix-socket "$SOCK" "$@"; }
b http://broker/v1/status
```

### The calls

| call | what it does |
|---|---|
| `POST /v1/sandboxes` | Create and boot one. Choose an exact `name` or get a number after the environment or client name. Optional: a network profile, grants, CPUs, memory, disk, a lifetime, `persistent`, and a `source`: a public Git URL to clone, an environment, or another of your sandboxes to copy. |
| `GET /v1/sandboxes`<br>`GET /v1/sandboxes/{name}` | Your sandboxes, or one: status, profile, grants, sizes, free disk and memory, when it expires. |
| `POST …/{name}/commands` | Run a command. The answer streams its output, or with `detach` returns an id at once. |
| `GET …/commands/{id}`<br>`GET …/commands/{id}/logs`<br>`POST …/commands/{id}/kill` | A command's status (optionally waiting for its end), its output from the start or the tail, and a signal. |
| `PUT …/{name}/files`<br>`GET …/{name}/files` | Unpack a `tar.gz` into the sandbox (32 MiB at most), or read one file out. |
| `POST …/{name}/stream` | Upgrade to a raw two-way byte stream to a port or a Unix socket inside the sandbox. |
| `PUT …/{name}/profile`<br>`PUT …/{name}/grants` | Change the network profile or the capability grants of a running sandbox. |
| `POST …/{name}/stop`<br>`POST …/{name}/resume`<br>`POST …/{name}/extend`<br>`DELETE …/{name}` | Stop it (the answer carries the session's CPU time and bytes), boot it again on its kept disk, push its deadline out, or remove it and its disk. |
| `GET /v1/notices` | Long-poll for things that happened without you: a detached command ended, a sandbox was stopped for idling, its network was cut. |

### Commands

A command's output streams back as one JSON object per line. The last line is always the exit code or an error; a stream that ends without one broke.

**A command outlives its caller.** If your tooling times out or crashes, the command runs on and can be listed, read, waited on and killed by its id. With `detach`, the broker sends a notice when it ends.

Commands run as an ordinary user. `"sudo": true` runs one as root, which is root in the guest and nothing more.

```sh
b -X POST http://broker/v1/sandboxes/mybot-1/commands \
  -d '{"command": "npm", "args": ["test"], "timeout_ms": 600000}'
{"stream": "stdout", "data": "…"}
{"stream": "stderr", "data": "…"}
{"exit_code": 0, "duration_ms": 48213}

b -X POST http://broker/v1/sandboxes/mybot-1/commands \
  -d '{"command": "cargo", "args": ["build"], "detach": true}'
{"id": "c-2", "status": "running"}

b 'http://broker/v1/sandboxes/mybot-1/commands/c-2?wait=20'
b 'http://broker/v1/sandboxes/mybot-1/commands/c-2/logs?tail_bytes=4096'
```

### A stream into the sandbox

If the agent starts a server in its sandbox, such as a dev server, a language server or an MCP server, your tooling can open a byte stream straight to its port or its Unix socket. Nothing is exposed on any network to do it.

```http
POST /v1/sandboxes/mybot-1/stream?port=3000 HTTP/1.1
Connection: Upgrade
Upgrade: hostside-stream

HTTP/1.1 101 Switching Protocols
… raw bytes, both ways …
```

### Lifetimes, and what is cleaned up for you

Every session has a deadline, and you can extend it up to a maximum set per client. A sandbox that sits idle is stopped. One that is not `persistent` is deleted when it stops; a persistent one keeps its disk until you delete it, and can be resumed.

A sweep runs every two minutes and settles whatever a crash or a lost reply left behind, so a caller that retries cannot pile up orphans.

### Budgets

Clients belong to a cap group. A group can cap how many sandboxes run at once and how much CPU time they use per day and per month. Each client has ceilings on CPUs, memory, disk and the number of kept workspaces.

Sizes and budgets over the cap are refused with `broker_quota` and say which cap. Durations are clamped, and the answer shows the value in force.

### Errors you can branch on

Every refusal has the same shape and a code from a closed list: `broker_not_running`, `broker_quota`, `broker_widen`, `broker_too_large` and so on. The internals behind the API never leak through it.

```http
HTTP/1.1 409 Conflict
{"error": {"code": "broker_not_running",
           "message": "…"}}
```

## 2 · Network by hostname

There is no network card in the guest. Programs in it use the usual proxy settings, which point at a small bridge on the guest's loopback. The bridge forwards each connection, by name, to a proxy process on the host that belongs to this one sandbox. Whether the name is allowed is the host's decision alone.

### Profiles

A profile is a named list of hostnames, defined once at the top of the broker's config as `[profiles.<name>]`. A client names the profiles it may use with `profiles = ["<name>", ...]`. `deny-all` always exists and allows nothing, DNS included. A sandbox is created under one profile and can be moved to another while it runs. No key or an empty list gives the client `deny-all` alone; an unknown or duplicate name, or `deny-all` in the list, is a load error. A top-level profile that no client lists is allowed silently. The old per-client table and map forms are refused with `client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name).

When a profile changes, **open connections the new list does not allow are closed**, not left to drain.

```toml
[profiles.github]
allow = ["github.com"]

[profiles.deps-npm]
allow = ["registry.npmjs.org"]

[profiles.deps-py]
allow = ["pypi.org", "files.pythonhosted.org"]

[profiles.deps-rust]
allow = ["index.crates.io", "static.crates.io"]

[clients.mybot]
widen = "own-profiles"
profiles = ["github", "deps-npm", "deps-py", "deps-rust"]
```

### What the proxy enforces

| rule | meaning |
|---|---|
| By name | A connection is asked for by hostname and matched against the profile. The guest never resolves a name itself. |
| Public addresses only | Every address a name resolves to is checked. A name that points at your LAN, the host itself or any private range is refused, even if it is on the list. |
| Port 443 only | Plain HTTP is not carried. The bridge answers it `405`. |
| Which way it may change | Per client. `tighten-only`: a sandbox's list can only shrink. `own-profiles`: it may switch among the client's named profiles, in either direction. Neither can move a running sandbox to a profile that allows every name. |
| Not left open | A sandbox that has been off `deny-all` for about 15 minutes (the cut lands on the sweep's next pass, every 120 seconds) is switched back, with a notice five minutes before. A profile may set its own limit, `open_secs`: 60 seconds to 24 hours. |

### The pattern: fetch, tighten, run

Dependencies need the network and untrusted code should not have it. So do them in that order, in the same sandbox.

The proxy counts bytes in and out per session, and which names were asked for, for the private audit. It does not throttle: there is no bandwidth limit yet.

```sh
b -X POST http://broker/v1/sandboxes -d '{"profile": "deps-npm"}'
# … npm ci …
b -X PUT http://broker/v1/sandboxes/mybot-1/profile \
  -d '{"profile": "deny-all"}'
# … now run what the model wrote …
```

> **A list reduces the risk; it does not close it.** Anything that can reach an allowed host can send data to it. Package registries and code hosts are poor places to send stolen data, but not impossible ones. That is why secrets go through capabilities, and why the pattern ends in `deny-all`.

## 3 · Capabilities

A sandbox with grants has a second socket, `$HOSTSIDE_CAP_SOCK`. Through it the code in the sandbox asks the host to do a named thing: clone a private repository, push a branch under a prefix, call one route of an API, or call a tool you wrote. The host checks the request, applies its limits, and carries it out with a credential the sandbox never sees.

```sh
curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://cap/_grants
git clone cap::github/acme/web
git push origin HEAD:bot/fix-123
```

This is the way out that makes a sandbox useful for real work, and it has [a page of its own](capabilities.md).

## Inside the sandbox

### The machine

Ubuntu 24.04 with git, Node, Python and Rust. CPUs, memory and disk are what the create asked for, within the client's ceilings.

### The workspace

A disk of its own, mounted at `/work`; the working directory is `/work/sandbox`. Packages the agent installs and the caches of cargo, npm and pip live on it, so they last as long as the workspace does.

### No walls inside

The sandbox user has passwordless `sudo`. That is deliberate: the boundary is the virtual machine, not anything in it. Do not rely on file permissions inside a sandbox to keep two things apart.

### What goes in is checked

By default, command arguments and environment variables that contain something shaped like a well-known credential are refused, so a token is not placed in a sandbox by mistake. An operator can list environment variable names per client, `secret_env_allow`, whose values a command may carry. Everything in that sandbox can read such a value and it can leave by any open profile, so its protection is the key's own spend limit and revocation. Uploads are scanned for the same shapes and taken as sent: a repository's test fixtures and documentation often hold made-up credentials, which the check cannot tell from real ones. The first shape found is written into the upload's audit row, and an operator can have one client's uploads refused instead, `uploads_secret_check = true`.

### What is kept about it

Each command's arguments, each file moved and each profile change go to a private audit on the host. Command output and file contents do not. Nothing of a sandbox's content is written to the host's logs.

### Your own process at boot

A client can be configured with a read-only bundle and an entry point that is started in every one of its sandboxes at boot: a place for your harness's in-sandbox half.

---

Specifications: [SPEC.md](../../../SPEC.md) (the API, limits, budgets, the sweep), [docs/runner.md](../../../docs/runner.md) (the proxy) and [docs/engine.md](../../../docs/engine.md) (the guest).

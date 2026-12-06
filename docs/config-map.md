# The config map

*What must agree across the example files in [deploy/](../deploy/), and what
happens when it does not. Each row was checked against the config structs,
the validators and the code that uses the value, not against the other
docs. Where the code does not show the symptom, the row says "not
established". The lines common setups add to these files are in
[config-cookbook.md](config-cookbook.md).*

Three programs run on the host, each with a file of its own:

| program | runs as | its file | what its `--check-config` reads |
|---|---|---|---|
| `sandbox-broker`, the broker | `sandbox-broker` | `/etc/sandbox-broker/config.toml` (the default path) | the file, its rules, and every listener's uid against the host's users. It binds nothing, opens no database and dials no runner. |
| `sb-runner`, the runner | root | `/etc/sandbox-broker/runner.toml` (the default path) | the file, its rules, the files a jail is built from (root's and not writable by group or others; the programs executable), the kernel and image on the state directory's filesystem, the state filesystem's size, and `listen.uid` against the host's users. It starts nothing. |
| `sb-cap`, the capability gateway | `sb-cap` | `/etc/sb-cap/config.toml` and the fragments in its `conf_dir` (no default path) | the file and every fragment, their owners and modes, every rule of the menu and of its host agents (their uids against the host's users), and every credential file the upstreams name. It binds nothing. |

Each `--check-config` reads its own file alone. None of them reads another
program's file, a unit or a tmpfiles snippet, and none checks that a value
agrees with one in another file: a broker that names the wrong runner
socket, or a runner that expects the wrong gateway uid, passes its check.
The units and the tmpfiles snippets are read by systemd. This page is the
list of those agreements.

The gateway's check judges ownership against the uid that runs it: a file
owned by `sb-cap` is "owned by neither root nor the user this process runs
as" to a check run as root. Run it as the gateway's user:
`sudo -u sb-cap sb-cap --check-config /etc/sb-cap/config.toml`.

## The map

In each table, the first column is a key or a line of that file; the second
is what it must equal, or fit, elsewhere; the third is what the code does
when it does not. A refusal's code and status are the client's (SPEC.md,
*Refusals*); a quoted log line is the program's own.

### `deploy/config.toml` (the broker)

| key or line | must equal | if it does not |
|---|---|---|
| `[runners.main] socket = "/run/sb-runner/api.sock"` | runner.toml `listen.path`. Its directory is sb-runner.service's `RuntimeDirectory=sb-runner`. | The broker starts and serves its agents; every call to the runner fails to connect. A create is `broker_upstream` (502), "the runner did not answer a create", and the broker logs "the runner did not answer" with the socket's path and the kind of error (`entity not found`, `permission denied`). `--check-config` prints the path (`runner main: …`) and does not dial it. |
| `[agents.<name>] listen.path` (`/run/sandbox-broker/<name>/api.sock`) | a `d` line in sandbox-broker.tmpfiles.conf for its directory: owner `sandbox-broker`, the client's group, mode 2750. | The broker makes a missing directory itself, which fails under the root-owned `/run/sandbox-broker`: the start stops with `agent <name>: <path>: Permission denied (os error 13)`. A directory with another group gives the socket that group, and a client outside it gets `EACCES` from `connect`. |
| `[agents.<name>] listen.uid` (`assistant-watch`, `chatbot`) | the uid the client runs as. That uid must also be in the group of its directory's tmpfiles line. | A name that is not a user: `--check-config` and the start stop with `agent <name>: no such user "<user>"`. A peer of another uid is closed before a byte is read; the log says "refused a peer with the wrong uid". A client not in the directory's group gets `EACCES` from `connect`. |
| `[control] listen` (commented out) | the `control` line of sandbox-broker.tmpfiles.conf (commented out); `uid` the operator's, never an agent's. | The path of an agent's listener: `--check-config` refuses it, "control: listener reused (…)". A missing directory stops the start as for an agent: `control: <path>: …`. |
| `db_path = "/var/lib/sandbox-broker/broker.db"` | a path under sandbox-broker.service's `StateDirectory=sandbox-broker`. | Anywhere else the unit's `ProtectSystem=strict` leaves it read-only: the start stops with `opening <path>: …`. |
| `metrics_listen = "127.0.0.1:9473"` | a loopback address, which the unit's `IPAddressAllow=localhost` and `RestrictAddressFamilies=AF_UNIX AF_INET` also assume; a port no other listener holds (sb-cap.toml's `metrics_listen` is 9474). | Not loopback: `--check-config` refuses it, "metrics_listen must be a loopback address". A port already taken: the start stops with `metrics 127.0.0.1:9473: Address already in use (os error 98)`. An IPv6 loopback passes the check and is outside the unit's address families: not established. |
| `[agents.<name>] mem_mb_max` and `mem_mb_default` (chatbot-a: 1536, 512) | at most runner.toml `limits.mem_mib_max` (1536). | A create within the broker's maximum and over the runner's is refused by the runner (`limit`). The broker answers it as it answers a full host: `broker_quota` (403), `cap: "capacity"`, "the host has no room for a create now (the runner's limit); wait for a sandbox to end". Waiting does not help. The runner's own message is not passed on. |
| `[agents.<name>] disk_mb_max` and `disk_mb_default` | at most runner.toml `limits.disk_mib_max` (16384). | The same: `broker_quota`, `cap: "capacity"`. |
| `[cap_groups.<name>] max_vcpus` (the broker allows 1 or 2) | at most runner.toml `limits.vcpus_max` (2). | The same: `broker_quota`, `cap: "capacity"`. |
| `[cap_groups.shared] max_running = 6`, and the agents' sizes | nothing to equal. The comment on this line sizes it against runner.toml's budget: 8 guests of 512 MiB, or 9 of 384, one fewer of 512 with capabilities on (*Capacity*, below). | When the runner's budget or its `slots` run out before a group's cap, a create is `broker_quota`, `cap: "capacity"`. |
| `[agents.<name>] timeout_max_ms`, `[sweep] persistent_unused_secs`, `[limits] snapshot_expiration_max_ms` | within runner.toml `limits.max_lifetime_secs` (691200), which the runner counts from the sandbox's create. A stop and a resume do not reset it. | A start or a deadline change whose deadline falls more than `max_lifetime_secs` after the create is refused by the runner (`bad_request`, "no deadline further than 691200 s after the session's start"). The broker answers `broker_internal` (500, "internal error; see the broker's log") and logs "the broker made a call the runner refused". So a kept workspace cannot be resumed once its create is more than `max_lifetime_secs`, less the new session's timeout, in the past, however recently it was used. |
| any `[agents.<name>.grants."<cap>"]` | all five of runner.toml's `cap_front`, `cap_uid_base`, `cap_front_sock`, `cap_register_sock`, `cap_service_uid`. An agent with one grant creates every one of its sandboxes with capabilities on. | The runner refuses the create (`bad_request`, "capabilities are not configured on this runner"). The client sees `broker_internal` (500); the runner's words are in the broker's log, under "the broker made a call the runner refused". |
| `[agents.<name>.grants."<cap>"]`: the name | a `[capabilities."<cap>"]` on the gateway's menu (sb-cap.toml or a `conf_dir` fragment). | Neither check sees it. At a create, a resume or a change of grants, the gateway refuses the registration and logs "set refused" with the reason's last word (`unknown_capability`). The runner answers `boot_failed` ("capability registration failed"; `internal` for a change of grants); the broker answers `broker_upstream` (502), "the runner failed a create (502, boot_failed)". |
| the grant's `limits` | each under that capability's `ceiling` in sb-cap.toml. | The same path, reason `over_ceiling` (`bad_limits` for a key that is not a limit). |
| the grant's `scope` | the shape its capability's kind takes: `repos` (and optionally `branch_prefix`) for the `github_app` kinds, no `repos` for an `http` upstream, any table for `backend`. | The same path, reason `bad_scope` (`scope_too_large` past the gateway's size). |
| `[agents.<name>] bundle` (not in the example) | a key of runner.toml's `bundles`. | The runner refuses the create (`bad_request`, `unknown bundle "<name>"`); the client sees `broker_internal` (500). |
| `[agents.<name>] daemon_entrypoint` (not in the example) | an executable path in the guest's image or bundle. | The guest's agent writes "boot failed: daemon <path>: <error>; ending the guest in 10 s" to the guest's console and ends the guest. What the broker answers: not established. |

### `deploy/runner.toml` (the runner)

| key or line | must equal | if it does not |
|---|---|---|
| `listen.path = "/run/sb-runner/api.sock"` | config.toml `[runners.main] socket`. | As that row: `broker_upstream` (502). The runner makes the directory itself and sets it 0755. |
| `listen.uid = "sandbox-broker"` | sandbox-broker.service's `User=`. | The socket is that uid's, mode 0600, so another uid's `connect` fails with `EACCES`, and a connection from another uid that got through is closed unread ("a connection from another uid: closed unread"). The broker answers `broker_upstream` (502). A name that is not a user: `--check-config` says `listen.uid: sandbox-broker: …`. |
| `state_dir = "/var/lib/sb-runner"`; `kernel` and `image` under it | sb-runner.service's `StateDirectory=sb-runner` (also in its `ReadWritePaths=`). The kernel and the image on the state directory's filesystem. | A kernel or image elsewhere: `--check-config` refuses it, "kernel: … and the state directory are not on one filesystem: the jail's hard links need it". A state directory outside the unit's writable paths: not established. |
| `cap_front_sock = "/run/sb-cap/front.sock"` | sb-cap.toml `[listen] front_sock`. | Nothing checks it, and the guest boots. Each of its capability calls is answered 502 by its `sb-cap-front`, in plain text: "capability front unreachable". |
| `cap_register_sock = "/run/sb-cap/register.sock"` | sb-cap.toml `[listen] register_sock`. | Every create or resume of an agent with grants fails: the runner answers `boot_failed` ("capability registration failed"), the broker `broker_upstream` (502). The runner does not log why. |
| `cap_service_uid = 950` | the uid of sb-cap.service's `User=sb-cap`, as a number (`id -u sb-cap`). | The same as a wrong `cap_register_sock`. The reason ("register.sock peer uid N does not match expected 950") is not logged. |
| `cap_front`, `cap_uid_base` | set with the three above: all five or none. | `--check-config` refuses a partial set: "cap_front, cap_uid_base, cap_front_sock, cap_register_sock, and cap_service_uid: all five must be set together or all omitted". With none, an agent with grants fails as in config.toml's row. |
| `[limits] mem_budget_mib = 5632` | with what the runner itself needs, within sb-runner.service's `MemoryMax=6G`. | Nothing checks it. When the subtree reaches `MemoryMax` the kernel's OOM killer acts inside the unit's cgroup; which process it ends: not established. |
| `[limits] mem_mib_max`, `disk_mib_max`, `vcpus_max` | at least the broker's per-agent and per-group maxima. | config.toml's rows: `broker_quota`, `cap: "capacity"`. |
| `[limits] max_lifetime_secs = 691200` | config.toml's lifetimes, counted from the create. | config.toml's row: `broker_internal` (500). |

### `deploy/sb-cap.toml` (the gateway)

| key or line | must equal | if it does not |
|---|---|---|
| `[listen] front_sock = "/run/sb-cap/front.sock"` | runner.toml `cap_front_sock`. Its directory is sb-cap.tmpfiles.conf's `/run/sb-cap`. | runner.toml's row: "capability front unreachable" (502) to the guest. With no directory the gateway does not start: the log says "could not start" with `/run/sb-cap/front.sock: No such file or directory (os error 2)`; the gateway does not make it. |
| `[listen] register_sock = "/run/sb-cap/register.sock"` | runner.toml `cap_register_sock`. | runner.toml's row: `boot_failed`, then `broker_upstream` (502). |
| `[listen] runner_uid = "root"` | the uid sb-runner.service runs as (it has no `User=`: root). | The gateway closes the runner's connection unread ("register.sock: a peer that is not the runner, closed unread"); every create of an agent with grants fails as for a wrong `cap_register_sock`. |
| `db_path = "/var/lib/sb-cap/audit.db"` | a path under sb-cap.service's `StateDirectory=sb-cap`. | Elsewhere the unit leaves it read-only and the start fails. The gateway makes the file 0600 and refuses a wider one: "…: readable or writable by others (mode …); it must be 0600". |
| `metrics_listen = "127.0.0.1:9474"` | loopback (checked); a port no other listener holds (the broker's is 9473). | Not loopback: "metrics_listen: loopback only". A port already taken: "could not start" with `Address already in use (os error 98)`. |
| this file, `conf_dir = "/etc/sb-cap/conf.d"` and each fragment | owned by root or by sb-cap.service's `User=sb-cap`, writable by the owner alone. | `<path>: owned by uid N, neither root nor the gateway's own`, or `<path>: writable by its group or by others (mode …)`, at the check and at the start. |
| `private_key_file`, `auth.file` (`/etc/sb-cap/keys/…`) | owned by root or `sb-cap`, mode 0600 or 0400, under sb-cap.service's `ReadOnlyPaths=-/etc/sb-cap`. | At the check and the start: `<path>: readable or writable by group or other (its mode must be 0600 or 0400)`, or `<path>: owned by neither root nor the user this process runs as (…)`. |
| `[upstreams.notes] socket = "/run/example-tool/cap.sock"` | the tool's own socket, which admits the gateway's uid. | A call is refused `upstream_error` (502, "the tool behind this capability failed"); a connect that times out is `upstream_timeout` (504). |
| `[capabilities."<cap>"]` | the names the broker's grants use (config.toml's rows). | A grant naming a capability that is gone or whose ceiling is now lower: a new registration is refused (config.toml's rows). Grants already registered are judged again when the runner reconnects after a restart of the gateway; those that fail are left out, logged "sync: slots or grants the menu does not allow were left out". |
| `[agents.agent-b] listen.path` (commented out) | a `d` line of sb-cap.tmpfiles.conf for its directory: owner `sb-cap`, the caller's group, mode 2750 (commented out). | A missing directory stops the start ("could not start", `<path>: No such file or directory (os error 2)`). |
| `[agents.agent-b] listen.uid` | the host caller's uid, which must be in its directory's group. | Not a user, root, or another host agent's uid: `--check-config` refuses it (`agents.agent-b.listen.uid: …`). A peer of another uid is closed unread, counted in the metrics and not logged. |
| `[agents.agent-b.grants."<cap>"]` | a capability of this menu, its `limits` under the ceiling. | `--check-config` refuses it: `agents.agent-b.grants."<cap>": not on the menu`, or the reason's word. |

### `deploy/sandbox-broker.tmpfiles.conf`

| line | must equal | if it does not |
|---|---|---|
| `d /run/sandbox-broker 0755 root root -` | sandbox-broker.service's `ReadWritePaths=/run/sandbox-broker`, which has no `-` and so needs it. | Not established from the code. systemd documents that a `ReadWritePaths=` entry without `-` that does not exist fails the unit's start. |
| `d /run/sandbox-broker/<agent> 2750 sandbox-broker <group> -` | the directory of config.toml `[agents.<agent>] listen.path`; the owner is the broker's `User=`; the group is one its client's uid is in. | config.toml's rows: the start stops with `Permission denied`, or the client gets `EACCES`. |
| `#d /run/sandbox-broker/control 0750 sandbox-broker root -` | the directory of config.toml's `[control] listen.path`. | config.toml's row. |

### `deploy/sb-cap.tmpfiles.conf`

| line | must equal | if it does not |
|---|---|---|
| `d /run/sb-cap 0755 sb-cap sb-cap -` | the directory of sb-cap.toml's `front_sock` and `register_sock`; sb-cap.service's `ReadWritePaths=/run/sb-cap`; sb-runner.service's `ReadWritePaths=-/run/sb-cap`. Made here, not by a `RuntimeDirectory=`. | Missing: the gateway does not start (sb-cap.toml's row, or systemd's refusal of the `ReadWritePaths=` entry, which is not established from the code). Made by a `RuntimeDirectory=` instead: sb-cap.service's comment says the runner would keep the old, empty directory after a restart of the gateway; not established. |
| `#d /run/sb-cap/agents 0755 root root -` and `#d /run/sb-cap/agents/agent-b 2750 sb-cap agent-b -` | the directory of sb-cap.toml's `[agents.agent-b] listen.path`; the group, one the caller's uid is in. | sb-cap.toml's row: the start stops. |

### `deploy/sandbox-broker.service`

| line | must equal | if it does not |
|---|---|---|
| `User=sandbox-broker` | runner.toml `listen.uid`; the owner in sandbox-broker.tmpfiles.conf's agent lines. | runner.toml's row: `broker_upstream` (502). |
| `ExecStart=… --config /etc/sandbox-broker/config.toml` | where config.toml is. | The start stops with `<path>: No such file or directory (os error 2)`. |
| `StateDirectory=sandbox-broker` | config.toml `db_path`'s directory. | config.toml's row. |
| `ReadWritePaths=/run/sandbox-broker` | sandbox-broker.tmpfiles.conf's first line. | That line's row. |
| `IPAddressAllow=localhost`, `RestrictAddressFamilies=AF_UNIX AF_INET` | config.toml `metrics_listen`, an IPv4 loopback address. | config.toml's row. |
| `After=sb-runner.service`, `Wants=sb-runner.service` | ordering alone. | A broker up before the runner serves; each call dials the runner anew, and until it answers a create is `broker_upstream` (502). |

### `deploy/sb-runner.service`

| line | must equal | if it does not |
|---|---|---|
| no `User=` (root) | sb-cap.toml `[listen] runner_uid = "root"`. | sb-cap.toml's row. |
| `ExecStart=… --config /etc/sandbox-broker/runner.toml` | where runner.toml is. | The start stops. |
| `StateDirectory=sb-runner` | runner.toml `state_dir`. | runner.toml's row. |
| `RuntimeDirectory=sb-runner` | the directory of runner.toml `listen.path` and of config.toml's `[runners.main] socket`. | config.toml's row. |
| `ReadWritePaths=… -/run/sb-cap` | sb-cap.tmpfiles.conf's `/run/sb-cap`. | sb-cap.tmpfiles.conf's row. |
| `MemoryMax=6G` | runner.toml `limits.mem_budget_mib` (5632) plus the runner's own (512 MiB left here). | runner.toml's row. |
| `Before=sandbox-broker.service` | ordering alone. | sandbox-broker.service's row. |

### `deploy/sb-cap.service`

| line | must equal | if it does not |
|---|---|---|
| `User=sb-cap` | runner.toml `cap_service_uid` (as its number); the owner the gateway accepts besides root for its files and keys; the user that runs its `--check-config`. | runner.toml's and sb-cap.toml's rows. The gateway refuses to run as root: "refusing to run as root". |
| `ExecStart=… --config /etc/sb-cap/config.toml` | where sb-cap.toml is. | The start stops. |
| `StateDirectory=sb-cap` | sb-cap.toml `db_path`'s directory. | sb-cap.toml's row. |
| `ReadWritePaths=/run/sb-cap` | sb-cap.tmpfiles.conf's `/run/sb-cap`. | That line's row. |
| `ReadOnlyPaths=-/etc/sb-cap` | where the config, `conf_dir` and the key files are. | Not established. |
| `Before=sb-runner.service` | ordering alone. | A runner up first reconnects to `register.sock` every 100 ms; until the gateway answers, a create of an agent with grants fails as for a wrong `cap_register_sock`. |

## Capacity, worked through

One guest of 512 MiB, chatbot-a's default, with deploy/'s numbers:

1. **The broker.** chatbot-a's create without `mem_mb` gets `mem_mb_default = 512`. One over `mem_mb_max = 1536` is refused by the broker itself: `broker_quota`, `cap: "mem"`, "2048 MiB of memory is over chatbot-a's mem_mb_max (1536)". The broker knows no memory budget: its only count of guests is the group's `max_running = 6`, which chatbot-a and chatbot-b share. It sends the 512 to the runner as `mem_mib`, unchanged.
2. **The runner's per-guest limit.** `mem_mib_max = 1536`: 512 passes.
3. **Its cost in the runner's budget.** The guest's memory, its Firecracker's headroom and its proxy's ceiling: 512 + `vmm_overhead_mib` 128 + `proxy_mem_mib` 64 = 704 MiB. With capabilities on, which is every guest of an agent that has a grant in config.toml, its `sb-cap-front` adds `cap_front_mem_mib` 32: 736 MiB.
4. **The budget.** A create or a start is admitted while the sum over every guest holding a slot, itself included, stays within `mem_budget_mib = 5632`:

   | guests of | each, without capabilities | fit | each, with capabilities | fit |
   |---|---|---|---|---|
   | 384 MiB | 576 | 9 (5184) | 608 | 9 (5472) |
   | 512 MiB | 704 | 8 (5632 exactly) | 736 | 7 (5152) |
   | 1536 MiB | 1728 | 3 (5184) | 1760 | 3 (5280) |

   The next one is the runner's `limit`, "no memory budget: a guest of 512 MiB takes 704 MiB with its overheads, 0 of 5632 MiB are free", which the client sees as `broker_quota`, `cap: "capacity"`. `slots = 12` is a second limit, reached after the budget at these sizes.
5. **The broker's caps against it.** deploy/config.toml gives no agent a grant, so as written no guest has capabilities on. The shared group at its cap of 6 guests of 512 holds 4224 MiB; the 1408 left take two of the assistant's guests of 512 (the assistant's group has no `max_running`), and the host is full at 8. Were chatbot-a and chatbot-b given grants, their 6 would hold 4416 MiB and leave room for one guest of 512 more.
6. **The unit.** sb-runner.service's `MemoryMax=6G` (6144 MiB) bounds the whole subtree: every guest's Firecracker (its cgroup's `memory.max` is `mem_mib + vmm_overhead_mib`, 640 here), every proxy (64), every capability front (32) and the runner itself. 6144 − 5632 leaves 512 MiB for the runner and a `copy_of`'s copy. Nothing checks this sum; change the budget with `MemoryMax`, not `slots`.

The runner's check enforces one rule of its own here: `mem_budget_mib` must hold one guest of `mem_mib_max` with its overheads (1536 + 128 + 64, and + 32 when `cap_front` is set: 1760 ≤ 5632).

## Words with more than one meaning

**cap.** (1) A limit on use, in the broker: config.toml's `[cap_groups.<name>]` (`max_running`, `max_vcpus`, `cpu_ms_day`, `cpu_ms_month`), shared by the agents that name the group; and the closed word in a `broker_quota` refusal's `cap` field (`running`, `mem`, `disk`, `capacity`, …), which names the limit reached whichever file holds it (`capacity` is the runner's). `/v1/status` lists an agent's under `caps`, with its own spellings (`running`, `vcpus_per_sandbox`). (2) A capability: `sb-cap`, the five `cap_*` keys and `cap_front_mem_mib` in runner.toml, `sb-cap-front`, `cap_enabled` on the runner's API, and in the guest `$SB_CAP_SOCK` and the `cap::` git remotes. The gateway's word for a capability's limit is `ceiling`.

**agent.** (1) A client of the broker: config.toml's `[agents.<name>]`, a socket and a uid. This is SPEC.md's sense, and the name the gateway sees as `principal.agent` for that client's guests. (2) A caller of the gateway on the host: sb-cap.toml's `[agents.<name>]`, a socket, a uid and grants of its own, with no guest. (3) `sb-agent`, the program inside every guest that the broker speaks to through the runner's `open` (docs/engine.md); runner.md's "the agent". (4) A coding agent: a model-driven CLI that a client runs, often inside a guest (sb-cap.toml's model API entries).

**`[limits]`.** Three tables. config.toml's `[limits]` is the broker's, for every agent: sizes of a response and an upload, a kept workspace's expiry, a clone's time. runner.toml's `[limits]` is the host's: per guest (`vcpus_max`, `mem_mib_max`, `disk_mib_max`), for all guests (`mem_budget_mib`, `disks_max_bytes`), lifetimes and halts. A grant's `limits` (in either file's `[agents.<name>.grants."<cap>"]`) are that grant's counts under its capability's `ceiling`: the broker forwards them unread, the gateway judges them. The broker's per-agent sizes are not in its `[limits]` but in `[agents.<name>]`.

**`_mb` and `_mib`.** The broker's `mem_mb_*` and `disk_mb_*` (config.toml), and `mem_mb` and `disk_mb` on its API, are MiB despite the name: the broker hands them to the runner unchanged as `mem_mib` and `new_mib`. The runner's `_mib` keys are MiB. A count of bytes is spelled `_bytes` in all three, with one exception: the broker's `stream_byte_cap`.

**switch.** config.toml's per-agent `switch`: which network profile a running sandbox may change to. `tighten-only` (the default): a new allow list within the current one. `own-profiles`: any of the agent's own profiles, either way, never `allow-all`. A change the rule refuses is `broker_widen`. Unrelated to the sweep's cut to `deny-all` and to the control socket's `stop`.

**profile.** A broker agent's named network allowlist, config.toml's `profiles.<name> = { allow = [...], open_secs = … }`, or `mode = "allow-all"`. `deny-all` is built in and is what a create gets when it names none. The runner's proxy receives only the names; the gateway has no profiles.

**grant.** A capability given to someone. In config.toml, `[agents.<name>.grants."<cap>"]` (`scope`, `limits`, and `egress`, which stays in the broker) is for that agent's guests: the runner registers it for each guest, and the gateway judges it then. In sb-cap.toml, `[agents.<name>.grants."<cap>"]` (`scope`, `limits`) is for a host caller, judged when the file is loaded. Either way it names a capability on the menu.

**grant set.** config.toml only: an agent's `grant_sets = { <set> = [grant names] }` and `default_grant_set`. A create chooses with `grant_set` or `grants`; with neither it gets the default set, or no grants. The gateway sees only the grants that result.

**scope.** (1) A grant's `scope`: opaque to the broker, judged by the gateway by the capability's kind (`repos` and `branch_prefix` for the GitHub kinds; for `backend`, handed to the tool as it is, in `Capability-Scope`). (2) The gateway's refusal word `scope` (403): a call outside its grant. (3) A `broker_quota` refusal's `scope`: `agent` or `group`, whose cap was reached.

**menu.** The gateway's capabilities: sb-cap.toml's `[capabilities."<name>"]` and those of its `conf_dir` fragments, each with a `ceiling`. A capability not on it does not exist. The broker does not know the menu: its `/v1/status` lists the agent's grant names alone.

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
| `hostsided`, the broker | `hostside` | `/etc/hostside/config.toml` (the default path) | the file, its rules, and every listener's uid against the host's users. It binds nothing, opens no database and dials no runner. It also says one line per old key name (the renames of 2026-12-06, still taken), on stderr as a warning behind the program's name (`hostsided: WARNING: ` and then the line the start logs), and, per client with grants, one line saying which it has (a grant that takes a named scope, `[clients.<name>.scopes.<scope>]`, says so: `git.fetch (scope repo)`) and that none reaches a sandbox unless a create names it or its `default_grant_set` gives it. A named scope no grant uses is a warning on that stream, not an error (`<file>: client <name>: scope <scope> is not used by any grant`). |
| `hostside-runner`, the runner | root | `/etc/hostside/runner.toml` (the default path) | the file, its rules, the files a jail is built from (root's and not writable by group or others; the programs executable), the kernel and image on the state directory's filesystem (by trying the jail's hard link of each into the state directory, removed at once, where the caller may write it, and by the device numbers where not; on an overlay filesystem the link copies a lower layer's file up, as the jail's would), the state filesystem's size, and `listen.uid` against the host's users. It starts nothing. |
| `hostside-gateway`, the capability gateway | `hostside-gateway` | `/etc/hostside-gateway/config.toml` and the fragments in its `conf_dir` (no default path) | the file and every fragment, their owners and modes, every rule of the menu and of its host callers (their uids against the host's users), and every credential file the upstreams name. It binds nothing. Then `own.ceiling: per_minute = …, concurrent = …, body_max_bytes = …, response_max_bytes = …, max_secs = …` for the host's own ceiling, per capability the ceiling in force and which of its keys took the kind's default (a `ceiling` may be left out whole or key by key), and one warning for an old key it used. |
| `hostside-check` (crates/check, HS-8) | root (the three files have three owners) | the three files above (`--broker`, `--runner`, `--gateway` name others) | each file's own rules through its program's own loader: the broker's and the runner's as their `--check-config` run them; the gateway's without its credential files (as root that would be the wrong user's answer: its own check, as its user, stays) and with the owners judged by the gateway's uid (`--gateway-user`, `hostside-gateway` by default, a name or a number: a file, a `conf_dir` or a fragment of that user's or root's is taken, as the gateway takes it; a user that is not there: a note says so, and only root's files are taken). Then the three against each other, the rows marked **hostside-check** below, the runner's uid and gid ranges against `/etc/subuid` and `/etc/subgid` when those are there (warnings only, in the runner's rows below), and every service uid against the runner's slot pools (an error, in the same rows). One line per problem, `error: <file>: <key>: <sentence>`, then `hostside-check: N errors, N warnings`: exit 0 with no error, 1 with one, 2 for a file that cannot be read or is not TOML. `hostside-check --off-host` does the same on a machine that is not the host, as any user: the questions only the host can answer are not asked (whether a user exists, whether a kernel, image, binary, bundle or state directory is there, its owner, mode and filesystem, `/etc/subuid` and `/etc/subgid`; a user's name stands for itself, so two names are two users; with a `conf_dir` in the gateway's file its fragments are not read, so the gateway's file is not checked at all, its own rules and every comparison that needs it included: one note, counted on the last line; `--gateway-conf-dir DIR` reads the fragments from `DIR` on this machine in place of that `conf_dir`, folds them in as the gateway does, looks at no owner or mode, says so in a note, and the file is then checked whole), each kind is a `note: off-host: …` with its count, and the last line says `partial (--off-host)` and that the host's own run is still owed; every rule inside a file and the whole comparison hold, and a mistake is an error, exit 1; `--off-host` is refused with `--tmpfiles` and `--gateway-user`, and `--gateway-conf-dir` without `--off-host` or with `--tmpfiles`. A path the runner's check cannot read says which uid tried and that the runner reads it as root. `hostside-check --tmpfiles [--broker PATH] [--broker-user NAME]` is a mode of its own: it reads the broker's file alone and prints the `d` lines `/etc/tmpfiles.d/hostside-clients.conf` needs, and nothing else, on stdout (problems are `error: …` on stderr, exit 1; the flags of the other mode are refused with it). A runner or gateway file that is not there is no error: a note says which checks were skipped. `scripts/install.sh --check` runs it last, and an install ends with it. |

Each `--check-config` reads its own file alone. None of them reads another
program's file, a unit or a tmpfiles snippet, and none checks that a value
agrees with one in another file: a broker that names the wrong runner
socket, or a runner that expects the wrong gateway uid, passes its check.
The units and the tmpfiles snippets are read by systemd. This page is the
list of those agreements.

`hostside-check` is the program that reads the three files together, and the
rows whose last column says **hostside-check** are the agreements it
reports, by file and key, before anything starts. It judges a grant by the
gateway's own function (a registration's `unknown_capability`, `bad_scope`,
`scope_too_large`, `bad_limits` and `over_ceiling`), matches the runner file
to one of the broker's runners by its socket, and reads the broker's numbers
by its own rules (a create's default timeout, a budget's vCPUs). The rows it
does not mark are outside the three files (a unit's, a tmpfiles line's, a
user's, a credential's), or ones it cannot see (`listen.uid` against the
unit's `User=`, the gateway's `runner_uid` against the runner's, which the
runner's file does not say).

The gateway's check judges ownership against the uid that runs it: a file
owned by `hostside-gateway` is "owned by neither root nor the user this process runs
as" to a check run as root. Run it as the gateway's user:
`sudo -u hostside-gateway hostside-gateway --check-config /etc/hostside-gateway/config.toml`.
`hostside-check`, run as root, names that user instead (`--gateway-user`,
`hostside-gateway` by default), so it takes the file as the gateway does.

## The map

In each table, the first column is a key or a line of that file; the second
is what it must equal, or fit, elsewhere; the third is what the code does
when it does not. A refusal's code and status are the client's (SPEC.md,
*Refusals*); a quoted log line is the program's own.

### `deploy/config.toml` (the broker)

| key or line | must equal | if it does not |
|---|---|---|
| `[runners.main] socket = "/run/hostside-runner/api.sock"` | runner.toml `listen.path`. Its directory is hostside-runner.service's `RuntimeDirectory=hostside-runner`. | The broker starts and serves its clients; every call to the runner fails to connect. A create is `broker_upstream` (502), "the runner did not answer a create", and the broker logs "the runner did not answer" with the socket's path and the kind of error (`entity not found`, `permission denied`). `--check-config` prints the path (`runner main: …`) and does not dial it. **hostside-check** reports it. |
| `[clients.<name>] listen.path` (`/run/hostside/<name>/api.sock`) | a `d` line in `/etc/tmpfiles.d/hostside-clients.conf` (the operator's) for its directory: owner `hostside`, the client's group, mode 2750. | The broker makes a missing directory itself, which fails under the root-owned `/run/hostside`: the start stops with `client <name>: <path>: Permission denied (os error 13)`. A directory with another group gives the socket that group, and a client outside it gets `EACCES` from `connect`. |
| `[clients.<name>] listen.path` left out | `/run/hostside/<name>/api.sock`, in the same directory line as above. | As a written path. A path another listener has, derived or written, is refused: `client <name>: listener reused (client <other> has <path>)`. |
| `[clients.<name>] listen.uid` (`assistant-watch`, `chatbot`) | the uid the client runs as. That uid must also be in the group of its directory's tmpfiles line. | A name that is not a user: `--check-config` and the start stop with `client <name>: no such user "<user>"`. A peer of another uid is closed before a byte is read; the log says "refused a peer with the wrong uid". A client not in the directory's group gets `EACCES` from `connect`. |
| `[control] listen` (commented out) | a `d` line in `/etc/tmpfiles.d/hostside-clients.conf` for its directory (the line `deploy/hostside.tmpfiles.conf` shows, commented out); `uid` the operator's, never a client's. | The path of a client's listener: `--check-config` refuses it, "control: listener reused (…)". A client's uid: refused too, "control: uid N is also the uid of client …", unless `share_client_uid = true`. A missing directory stops the start as for a client: `control: <path>: …`. |
| `db_path = "/var/lib/hostside/broker.db"` | a path under hostsided.service's `StateDirectory=hostside`. | Anywhere else the unit's `ProtectSystem=strict` leaves it read-only: the start stops with `opening <path>: …`. |
| `metrics_listen = "127.0.0.1:9473"` | a loopback address, which the unit's `IPAddressAllow=localhost` and `RestrictAddressFamilies=AF_UNIX AF_INET` also assume; a port no other listener holds (hostside-gateway.toml's `metrics_listen` is 9474). | Not loopback: `--check-config` refuses it, "metrics_listen must be a loopback address". A port already taken: the start stops with `metrics 127.0.0.1:9473: Address already in use (os error 98)`. An IPv6 loopback passes the check and is outside the unit's address families: not established. |
| `[clients.<name>] trusted = true` (HS-152; commented out in the example) | nothing to equal. It changes what a left-out limit means for that client (SPEC.md, *Trusted clients*): the runner's `limits.mem_mib_max`, `disk_mib_max`, `vcpus_max` and `max_lifetime_secs` become its only caps on a size and a session, and its counts are bounded by the runner's `disks_max_bytes` and `state_reserve_bytes` alone. Size those to the machine before trusting a client. On the gateway (HS-159), its sandboxes take no kind's default `per_day`: a capability whose hostside-gateway.toml `ceiling` writes no `per_day`, granted with none in the client's grant `limits`, has no daily limit for it (docs/cap.md, *A trusted client's day*). Write `per_day` on the ceiling or the grant where a key the host holds needs a daily bound. | A broker from before HS-152 refuses the key (`unknown field`): add it with the new broker, take it out before a rollback. `secret_env_allow` written beside it: `--check-config` and the start refuse it (`client <name>: secret_env_allow does nothing on a trusted client: its secret-shape check records and does not refuse; leave it out`). `widen` written beside it holds as for any client; left out, the client's changes are not judged. The runner's limits that become its own are read in runner.toml's `[limits]` (the rows below); the broker does not show them. `--check-config` prints the client's limits and their sources (`client <name>: trusted: vcpus the runner's vcpus_max, …`). With `profiles` left out it may also name hosts of its own for a sandbox (`allow`, SPEC.md, *A client's own hosts*; `--check-config`'s `own hosts yes`); with `profiles` written it may not (`own hosts no (profiles written)`). |
| `[clients.<name>] mem_mib_max` and `mem_mib_default` (`mem_mb_*` before 2026-12-06; chatbot-a: 1536, 512) | at most runner.toml `limits.mem_mib_max` (1536 in deploy/; 2048 when the runner's file leaves it out). | A create within the broker's maximum and over the runner's is `too_big`: `broker_bad_request` (400), naming the host's `mem_mib_max`. Waiting does not help. The runner's own message is not passed on. **hostside-check** reports it. A trusted client with `mem_mib_max` left out has the runner's as its own, so there is nothing to compare; its written `mem_mib_default` over the runner's is still reported, as every create that asks for no size fails. |
| `[clients.<name>] disk_mib_max` and `disk_mib_default` (`disk_mb_*` before 2026-12-06) | at most runner.toml `limits.disk_mib_max` (16384). | A create or resume growth over the runner's maximum is `too_big`: `broker_bad_request`, naming `disk_mib_max`. A resume growth over the client's own maximum is still refused by the broker as `broker_quota`, `cap: "disk"`. **hostside-check** reports it, and for a trusted client as the row above. |
| `[budgets.<name>] max_vcpus` (`[cap_groups.<name>]` before 2026-12-06; the broker allows 1 to 16, and 2 when unset) | at most runner.toml `limits.vcpus_max` (2 in deploy/; the runner allows 1 to 16). A budget may go up to that setting, and no higher than 16. | A create asking for more than the runner's `vcpus_max` is `too_big`: `broker_bad_request`, naming `vcpus_max`. **hostside-check** reports a budget above it. For a trusted client a budget that states no `max_vcpus`, or no budget, means the runner's `vcpus_max` (not 2), and its creates are not clamped: one over it is that same refusal. hostside-check has nothing to compare for it. `max_vcpus` is one sandbox's vCPUs, not the budget's total: the broker clamps each create's `vcpus` to it (`rules::opt_vcpus`), and the sandboxes of the clients sharing the budget are not added up against it. No setting bounds the CPUs across all the guests of a host: `slots` and `mem_budget_mib` bound how many guests there can be, `max_vcpus` and `vcpus_max` how large each is, and a budget's `cpu_ms_day` and `cpu_ms_month` bound CPU time, not cores. |
| `[budgets.shared] max_running = 6` (`[cap_groups.shared]` before 2026-12-06), and the clients' sizes | nothing to equal. The comment on this line sizes it against runner.toml's budget: 8 guests of 512 MiB, or 9 of 384, one fewer of 512 with capabilities on (*Capacity*, below). | When the runner's budget or its `slots` run out before a group's cap, a create is `broker_quota`, `cap: "capacity"`. |
| `[clients.<name>] timeout_max_ms` (45 min at most in config.toml) | at most runner.toml `limits.max_lifetime_secs` (691200), better a minute or more under it: the runner counts it from each session's start, a create's or a resume's. The keep times (`[sweep] persistent_unused_secs`, `[limits] snapshot_expiration_max_ms`) have nothing to match: a stop and a resume spend none of the limit, so a kept workspace is resumed however old its create is. | A create, a resume or an extend whose deadline falls more than `max_lifetime_secs` after the session's start is refused by the runner (`too_long`, "no deadline further than 691200 s after the session's start"). The broker answers `broker_bad_request` (400), "this host allows at most 11520 min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less", and logs "the runner refused a deadline past its max_lifetime_secs". For a trusted client with `timeout_max_ms` left out this refusal is the session's limit, by design: the broker neither clamps its timeout nor refuses its extend, and hostside-check has nothing to compare (it still reports a written `timeout_default_ms` above `max_lifetime_secs`). For any other client, with `max_lifetime_secs` no smaller than the largest `timeout_max_ms`, no session the broker starts meets it: the broker takes a session's start before its call to the runner, clamps a session to `timeout_max_ms` and refuses an extend past that itself (`broker_quota`, `cap: "lifetime"`). A minute or more to spare also covers a backward step of the host's wall clock between the two readings, and a sandbox from before the broker kept a session's start, whose extends it counts from the boot's end. **hostside-check** reports a `timeout_max_ms` above `max_lifetime_secs`. |
| any `[clients.<name>.grants."<cap>"]` | capabilities on at the runner: runner.toml's `cap_service_uid` set (the other four `cap_*` keys default). A client with one grant creates every one of its sandboxes with capabilities on. | The runner refuses the create (`no_capabilities`, 400, "capabilities are not configured on this runner"). A create that names a grant is `broker_grant_refused` (409) with that grant and `word: "unavailable"`; one that names none (a client with grants still has capabilities on, so that grants can be added while it runs) is `broker_upstream` (502), "the runner failed a create (400, no_capabilities)". The broker's log names the runner and its missing `cap_*` keys. A resume is `broker_internal` (500) as before. **hostside-check** reports it. |
| `[clients.<name>.grants."<cap>"]`: the name | a `[capabilities."<cap>"]` on the gateway's menu (hostside-gateway.toml or a `conf_dir` fragment). | Neither check sees it. At a create, a resume or a change of grants, the gateway refuses the registration and logs "set refused" with the reason's last word (`unknown_capability`). A create is `broker_grant_refused` (409) with the `grant` and the `word`: the client learns which of its own grants to ask the operator about. A resume is `broker_upstream` (502), "the runner failed a resume (502, boot_failed)", as before (the word is a create's alone); a change of grants stops the guest and is `broker_upstream` (502). **hostside-check** reports it. |
| the grant's `limits` | its keys are `per_day`, `per_minute`, `concurrent`, `body_max_bytes` and `response_max_bytes`, each a whole number, as the gateway takes a grant's ([cap.md](cap.md), *Grants*); each under that capability's `ceiling` in hostside-gateway.toml: written, or the kind's default for a key the menu leaves out (a ceiling that gives the four keys once required and no `per_minute` has none, as before). | A `limits` that is not a table (an array among them: its items would be read as the keys in order), another key, or a value that is not a whole number (a float, `nan` and `inf` included; a datetime): `--check-config` refuses it, one line per key, and the start stops on the same lines: `client <name>: grant "<cap>" limits: unknown key "per_week": the gateway takes per_day, per_minute, concurrent, body_max_bytes, response_max_bytes alone`, or `client <name>: grant "<cap>" limits: per_day = "5": a limit is a whole number`. A value the broker does not judge, as it does not read the menu (0, or over the ceiling): the same path at a create, the word `bad_limits` for one below 1 and `over_ceiling` for one over. **hostside-check** reports both of those. For a trusted client (HS-159) a `per_day` on a capability whose ceiling writes none has no ceiling to be over: neither the gateway nor hostside-check refuses it. A sandbox's own `limits` in a request (SPEC.md, *Limits for one sandbox*) is not config: it is held under this table's `per_minute` and `concurrent`. |
| the grant's `scope`: a table on the grant, or the name of one of the client's `[clients.<name>.scopes.<scope>]` tables, which the broker puts in its place when the config is loaded (a named scope, 2026-12-06) | the shape its capability's kind takes: `repos` (and optionally `branch_prefix`) for the `github_app` kinds, no `repos` for an `http` upstream, any table for `backend`. | The same path, the word `bad_scope` (`scope_too_large` past the gateway's size). The gateway never sees a scope's name: the table arrives as though written on the grant. **hostside-check** reports it. |
| `[clients.<name>.scopes.<scope>]` | a table, its name under the grant's rule (`^[a-z0-9][a-z0-9._-]{0,63}$`); its keys are the capability kind's, as a grant's `scope`'s are, and nothing elsewhere needs to equal them. | `--check-config` refuses, one line each, and the start stops: a name under no rule (`client <name>: scope "<scope>" must match ^[a-z0-9][a-z0-9._-]{0,63}$`), a scope that is not a table (`client <name>: scope "<scope>" must be a table/object`), and a grant's `scope = "<name>"` that is not one of its own client's (`client <name>: grant "<cap>" names scope "<name>", which is not one of this client's scopes (it has: …)`, or `(it has none)`); another client's scope of that name does not count. One no grant uses is the broker's warning (the first row). |
| `[clients.<name>] bundle` (not in the example) | a key of runner.toml's `bundles`. | The runner refuses the create (`bad_request`, `unknown bundle "<name>"`); the client sees `broker_internal` (500). **hostside-check** reports it. |
| `[clients.<name>] daemon_entrypoint` (not in the example) | an executable path in the guest's image or bundle. | The guest's agent writes "boot failed: daemon <path>: <error>; ending the guest in 10 s" to the guest's console and ends the guest. What the broker answers: not established. What the daemon prints is kept: `GET …/commands/daemon/logs`, and its end is a line on the console (HS-58). |
| `[logs] retention_secs = 86400` (HS-57) | over 0, a runner.toml `limits.consoles_kept_max_bytes` over 0, with room for the consoles the broker's deletes ask it to keep for that long. | With 0 at the runner, every console read of a deleted sandbox is `broker_logs_gone` (410), though the notice's `logs_until` said it was kept. With a pool too small for what is deleted within the retention, the oldest are dropped early: the same 410 for those. **hostside-check** reports a retention over 0 with a pool of 0. |

### `deploy/runner.toml` (the runner)

| key or line | must equal | if it does not |
|---|---|---|
| `listen.path = "/run/hostside-runner/api.sock"` | config.toml `[runners.main] socket`. | As that row: `broker_upstream` (502). The runner makes the directory itself and sets it 0755. **hostside-check** reports it. |
| `listen.uid = "hostside"` | hostsided.service's `User=`. | The socket is that uid's, mode 0600, so another uid's `connect` fails with `EACCES`, and a connection from another uid that got through is closed unread ("a connection from another uid: closed unread"). The broker answers `broker_upstream` (502). A name that is not a user: `--check-config` says `listen.uid: hostside: …`. |
| `state_dir = "/var/lib/hostside-runner"`; `kernel` and `image` under it | hostside-runner.service's `StateDirectory=hostside-runner` (also in its `ReadWritePaths=`). The kernel and the image on the state directory's filesystem. | A kernel or image elsewhere: `--check-config` refuses it, "kernel: … and the state directory are not on one filesystem: the jail's hard links need it". A state directory outside the unit's writable paths: not established. |
| `cap_service_uid = "hostside-gateway"` (the default is none: capabilities off) | the uid of hostside-gateway.service's `User=hostside-gateway`, as its user's name or as a number (`id -u hostside-gateway`). Set, it turns capabilities on. | A name that is no user: `--check-config` and the start stop with `cap_service_uid: hostside-gateway: no user named hostside-gateway`. A wrong uid: the same as a wrong `cap_register_sock`. The reason ("register.sock peer uid N does not match expected 950") is not logged. |
| `cap_uid_base = 920000` | `slots` uids that overlap neither `vm_uid_base`'s nor `proxy_uid_base`'s range, and no other user's. Left out with `cap_service_uid` set, it is 920000: a fixed number, since every example lays the ranges out as guests 900000, proxies 910000, fronts 920000, and a fixed number keeps the fronts' uids where they are when `slots` changes. `--check-config` marks it `default`. | The default over a range: `--check-config` refuses it, "cap_uid_base and vm_uid_base: the two ranges of slots overlap (920000 is the default: set cap_uid_base to …)". Given and overlapping, or 0: "cap_uid_base and vm_uid_base: the two ranges of slots overlap", as before. |
| `vm_uid_base`, `proxy_uid_base` and `cap_uid_base` (the uid and the gid of each slot's guest, proxy and front, with `slots`) | `/etc/subuid` and `/etc/subgid`, when they are there: no `name:start:count` line in either covers one of those ids. No service identity may fall inside a pool either: the broker's clients' and `[control]`'s `listen.uid`, the runner's `listen.uid` and `cap_service_uid`, and the gateway's `listen.runner_uid` and every `host_callers.<name>.listen.uid` are to be outside every pool of the runner they are checked with. | A user with a covering subuid/subgid line can map that range into a user namespace, and a process of it holds the guest's, proxy's or front's uid, as the sockets see it (the gateway's `front.sock` is 0666, and its control is the peer's uid). **hostside-check** warns, naming the file and line, the user, the range and which of the runner's ranges it reaches; a warning does not change its exit. A malformed line (a count of 0 included) is a warning too, and is not read. **hostside-check** refuses a service uid inside a pool — any of the identities above against this runner's `[vm_uid_base, vm_uid_base + slots)`, `proxy_uid_base`'s and `cap_uid_base`'s — as an error, exit 1, naming the role, the uid, the runner and the range (`uid 910002 collides with runner "main" proxy_uid_base slot pool [910000, 910012); assign a UID outside this range`): a service running as a slot's uid would be mistaken for that slot's guest, proxy or front, by the sockets' uid checks and the runner's own bookkeeping alike. The runner's own check, and its start, refuse the uids of its own two keys and of the host's accounts (*Values a config may not have*, below). |
| `cap_front`, `cap_front_sock = "/run/hostside-gateway/front.sock"`, `cap_register_sock = "/run/hostside-gateway/register.sock"` (all three default when `cap_service_uid` is set: `hostside-gateway-front` beside the running `hostside-runner`, and the two paths here) | hostside-gateway.toml `[listen] front_sock` and `register_sock`; the binary installed beside `hostside-runner`. `--check-config` marks each `given` or `default`. | Any of the four (`cap_front`, `cap_uid_base`, `cap_front_sock`, `cap_register_sock`) given without `cap_service_uid`: `--check-config` refuses it, "cap_front: set without cap_service_uid, which alone turns capabilities on (the gateway's uid: a number or a user's name); set it too, or omit cap_front". The default `cap_front` missing or not root's: its check's line, then "cap_front is not set: its default is `hostside-gateway-front` in the runner's directory (/opt/hostside-runner); set cap_front to name another file". With none, a client with grants fails as in config.toml's row. **hostside-check** reports it. |
| `cap_front_sock = "/run/hostside-gateway/front.sock"` | hostside-gateway.toml `[listen] front_sock`. | Nothing checks it, and the guest boots. Each of its capability calls is answered 502 by its `hostside-gateway-front`, `gateway_unavailable` with its sentence. **hostside-check** reports it. |
| `cap_register_sock = "/run/hostside-gateway/register.sock"` | hostside-gateway.toml `[listen] register_sock`. | Every create or resume of a client with grants fails: the runner answers `boot_failed` ("capability registration failed"), the broker `broker_upstream` (502). The runner does not log why. (A refused grant is the other row: 409, with the word.) **hostside-check** reports it. |
| `[limits] mem_budget_mib = 5632` | with what the runner itself needs, within hostside-runner.service's `MemoryMax=6G`: *Capacity, worked through*, step 6, below, adds the two up (`MemoryMax` less this budget is what is left for the runner itself). | Nothing checks it. When the subtree reaches `MemoryMax` the kernel's OOM killer acts inside the unit's cgroup. The runner is at `OOMScoreAdjust=-500` and its children at 0, so a guest goes first; that guest ends as `out_of_memory`. |
| `[limits] mem_mib_max`, `disk_mib_max`, `vcpus_max` | at least the broker's per-client and per-group maxima. | config.toml's rows: `broker_bad_request`, naming the host maximum. **hostside-check** reports it. |
| `[limits] disks_max_bytes = 107374182400`, `state_reserve_bytes = 10737418240` | together no more than `state_dir`'s filesystem holds (110 GiB). The disks are sparse and admitted by their sizes, and nothing bounds what a guest writes into the disk it was admitted with: the two protect the host only where the filesystem holds both. | Nothing refuses. Where it holds less (a 40 GB system disk), `--check-config` ends with `warning: limits.disks_max_bytes (107374182400) and limits.state_reserve_bytes (10737418240) are 118111600640 bytes together, more than the state filesystem holds (N bytes): guests writing the disks they were admitted with can fill it; lower disks_max_bytes or give the state directory a larger filesystem`, and the start logs the same line at every start. The runner runs; a create, a copy or a growth is `too_big` (`broker_bad_request`) if one disk is over `disks_max_bytes`; aggregate disk bytes over that maximum or free space below `state_reserve_bytes` is `limit` (`broker_quota`, `cap: "capacity"`). Lower `disks_max_bytes` to fit the filesystem (docs/runner.md, *The disks and the state filesystem*; docs/install.md §1). |
| `[limits] max_lifetime_secs = 691200` | at least the broker's largest `timeout_max_ms` (45 min), a whole session with its extends, better a minute or more above it: a backstop on one session, counted from each session's start. | config.toml's row: `broker_bad_request` (400). **hostside-check** reports it. |
| `[limits] consoles_kept_max_bytes = 268435456` (HS-57) | over 0 where config.toml's `[logs] retention_secs` is; at least `console_keep_bytes` (1048576) and 4096, an entry's own cost, better many times it: each deleted guest's console is up to that. | 0: as config.toml's row. Over 0 and under that one entry: a console the guest filled is dropped as soon as it is kept (its read is `broker_logs_gone`); `--check-config` says so as a `warning:` line. The pool is on the state filesystem, outside `disks_max_bytes`. |

### `deploy/hostside-gateway.toml` (the gateway)

| key or line | must equal | if it does not |
|---|---|---|
| `[listen] front_sock = "/run/hostside-gateway/front.sock"` | runner.toml `cap_front_sock`. Its directory is hostside-gateway.tmpfiles.conf's `/run/hostside-gateway`. | runner.toml's row: the front's `gateway_unavailable` (502) to the guest. With no directory the gateway does not start: the log says "could not start" with `/run/hostside-gateway/front.sock: No such file or directory (os error 2)`; the gateway does not make it. **hostside-check** reports it. |
| `[listen] register_sock = "/run/hostside-gateway/register.sock"` | runner.toml `cap_register_sock`. | runner.toml's row: `boot_failed`, then `broker_upstream` (502). **hostside-check** reports it. |
| `[listen] runner_uid = "root"` | the uid hostside-runner.service runs as (it has no `User=`: root). | The gateway closes the runner's connection unread ("register.sock: a peer that is not the runner, closed unread"); every create of a client with grants fails as for a wrong `cap_register_sock`. |
| `db_path = "/var/lib/hostside-gateway/audit.db"` | a path under hostside-gateway.service's `StateDirectory=hostside-gateway`. | Elsewhere the unit leaves it read-only and the start fails. The gateway makes the file 0600 and refuses a wider one: "…: readable or writable by others (mode …); it must be 0600". |
| `metrics_listen = "127.0.0.1:9474"` | loopback (checked); a port no other listener holds (the broker's is 9473). | Not loopback: "metrics_listen: loopback only". A port already taken: "could not start" with `Address already in use (os error 98)`. |
| this file, `conf_dir = "/etc/hostside-gateway/conf.d"` and each fragment | owned by root or by hostside-gateway.service's `User=hostside-gateway`, writable by the owner alone. | `<path>: owned by uid N, neither root nor the gateway's own`, or `<path>: writable by its group or by others (mode …)`, at the check and at the start. |
| `private_key_file`, `auth.file` (`/etc/hostside-gateway/keys/…`) | owned by root or `hostside-gateway`, mode 0600 or 0400, under hostside-gateway.service's `ReadOnlyPaths=-/etc/hostside-gateway`. | At the check and the start: `<path>: readable or writable by group or other (its mode must be 0600 or 0400)`, or `<path>: owned by neither root nor the user this process runs as (…)`. |
| `[upstreams.notes] socket = "/run/example-tool/cap.sock"` | the tool's own socket, which admits the gateway's uid. | A call is refused `upstream_error` (502, "the tool behind this capability failed"); a connect that times out is `upstream_timeout` (504). |
| `[capabilities."<cap>"]` | the names the broker's grants use (config.toml's rows). | A grant naming a capability that is gone or whose ceiling is now lower: a new registration is refused (config.toml's rows). Grants already registered are judged again when the runner reconnects after a restart of the gateway: the runner claims its slots and sets each again, and a set that fails is refused; the runner logs the slot and the word (`the gateway refused a slot's registration after the claim: …`), clears the slot, and the sandbox has no grants until a change of grants or a new session. **hostside-check** reports the row. |
| `[own] allow_private = true` (proposal 0013, stage 1; the owner's decision, 2026-12-18) | nothing to equal. Off (the default): every HTTP or GitHub App upstream a trusted client sends with its sandbox's registration (`own` on `register.sock`, [cap.md](cap.md), *A trusted client's own capabilities*) is `https`, to a name, at public addresses only, by the same address rule as the menu's upstreams. On: those upstreams may be plain `http` and on this host or its network. | `--check-config` and the start warn (`own.allow_private sets allow_private: every own upstream is reached without the address rule, and may be reached without TLS`), as for an upstream's own `allow_private`. A key in `[own]` other than `allow_private`, `sockets` or `ceiling` is refused. The key is the operator's alone: an own upstream that sets `allow_private` or `ca_file` itself has its whole `set` refused (`own: upstream <name>: not_allowed`). |
| `[own] ceiling` | An optional table of `per_minute`, `concurrent`, `body_max_bytes`, `response_max_bytes` and `max_secs`: each key left out takes its built-in maximum ([cap.md](cap.md), *A trusted client's own capabilities*). | A definition asking for more than the host allows is refused at registration with `over_<key>`. After a gateway restart every part is judged again against the ceiling in force. |
| `[own] sockets = "/run/hostside-own"` | Optional absolute root directory for trusted clients' own Unix socket upstreams ([cap.md](cap.md), *Socket tools*). It must be a directory, not a symlink, owned by root or the gateway's user and not writable by group or others. The operator creates each client's directory owned by that client's user (never root or the gateway's user), mode `2750`, group `hostside-gateway`. Example tmpfiles lines: `d /run/hostside-own 0755 root root -` and `d /run/hostside-own/dev 2750 dev hostside-gateway -`. | Absent by default: an own Unix upstream is refused `socket`. An unsafe or symlinked root makes the gateway configuration fail to load. |
| `[host_callers.agent-b] listen.path` (commented out) | a `d` line in `/etc/tmpfiles.d/hostside-gateway-callers.conf` (the operator's) for its directory: owner `hostside-gateway`, the caller's group, mode 2750 (the install's template shows it, commented out). | A missing directory stops the start ("could not start", `<path>: No such file or directory (os error 2)`). |
| `[host_callers.agent-b] listen.uid` | the host caller's uid, which must be in its directory's group. | Not a user, root, or another host caller's uid: `--check-config` refuses it (`host_callers.agent-b.listen.uid: …`). A peer of another uid is closed unread, counted in the metrics and not logged. |
| `[host_callers.agent-b.grants."<cap>"]` | a capability of this menu, its `limits` a table of whole numbers, under the ceiling. | `--check-config` refuses it: `host_callers.agent-b.grants."<cap>": not on the menu`, or the reason's word; a `limits` that is not a table, or a limit that is not a whole number (a float, `nan` and `inf` included; a datetime), is refused naming the key: `host_callers.agent-b.grants."<cap>".limits: a table, as TOML writes one: an array is not taken, its items would be read as the keys in order`, or `...limits.per_day: a limit is a whole number, ...`. |
| `[host_callers.<name>]` | the table of the host callers. `[agents.<name>]` is not read. | A file with `[agents.<name>]`: `--check-config` prints `<file>: `agents` is now `host_callers`, and the old name is not read: rename it` (stderr, exit 1), and the start stops. |

### `deploy/hostside.tmpfiles.conf` (installed as `/etc/tmpfiles.d/hostside.conf`, replaced on every install)

| line | must equal | if it does not |
|---|---|---|
| `d /run/hostside 0755 root root -` | hostsided.service's `ReadWritePaths=/run/hostside`, which has no `-` and so needs it. | Not established from the code. systemd documents that a `ReadWritePaths=` entry without `-` that does not exist fails the unit's start. |

### `/etc/tmpfiles.d/hostside-clients.conf` (the operator's; `scripts/install.sh` writes a commented template once and never replaces it)

| line | must equal | if it does not |
|---|---|---|
| `d /run/hostside/<client> 2750 hostside <group> -` | the directory of config.toml `[clients.<client>] listen.path`, which is `/run/hostside/<client>/api.sock` when the entry leaves it out (`listen = { uid = "…" }`); the owner is the broker's `User=`; the group is one its client's uid is in. A listener may not sit directly in `/run/hostside` (that directory is `deploy/hostside.tmpfiles.conf`'s, root's, 0755): `hostside-check --tmpfiles` says so. `hostside-check --tmpfiles` prints these lines, and the control line below, for the broker's file: it reads that file alone, takes the owner from `--broker-user` (`hostside` by default) and each group as the primary group of the client's `listen.uid`. | config.toml's rows: the start stops with `Permission denied`, or the client gets `EACCES`. |
| `d /run/hostside/control 0750 hostside root -` (the line `deploy/hostside.tmpfiles.conf` shows, commented out; `hostside-check --tmpfiles` prints it when `[control]` is there) | the directory of config.toml's `[control] listen.path`, which has no derived form: it is required. | config.toml's row. |

### `deploy/hostside-gateway.tmpfiles.conf` (installed as `/etc/tmpfiles.d/hostside-gateway.conf`, replaced on every install)

| line | must equal | if it does not |
|---|---|---|
| `d /run/hostside-gateway 0755 hostside-gateway hostside-gateway -` | the directory of hostside-gateway.toml's `front_sock` and `register_sock`; hostside-gateway.service's `ReadWritePaths=/run/hostside-gateway`; hostside-runner.service's `ReadWritePaths=-/run/hostside-gateway`. Made here, not by a `RuntimeDirectory=`. | Missing: the gateway does not start (hostside-gateway.toml's row, or systemd's refusal of the `ReadWritePaths=` entry, which is not established from the code). Made by a `RuntimeDirectory=` instead: hostside-gateway.service's comment says the runner would keep the old, empty directory after a restart of the gateway; not established. |

### `/etc/tmpfiles.d/hostside-gateway-callers.conf` (the operator's; a commented template once)

| line | must equal | if it does not |
|---|---|---|
| `d /run/hostside-gateway/agents 0755 root root -` and `d /run/hostside-gateway/agents/agent-b 2750 hostside-gateway agent-b -` (shown, commented out, in the template) | the directory of hostside-gateway.toml's `[host_callers.agent-b] listen.path`; the group, one the caller's uid is in. | hostside-gateway.toml's row: the start stops. |

### `deploy/hostsided.service`

| line | must equal | if it does not |
|---|---|---|
| `User=hostside` | runner.toml `listen.uid`; the owner in `/etc/tmpfiles.d/hostside-clients.conf`'s client lines. | runner.toml's row: `broker_upstream` (502). |
| `ExecStart=… --config /etc/hostside/config.toml` | where config.toml is. | The start stops with `<path>: No such file or directory (os error 2)`. |
| `StateDirectory=hostside` | config.toml `db_path`'s directory. | config.toml's row. |
| `ReadWritePaths=/run/hostside` | hostside.tmpfiles.conf's `/run/hostside` line. | That line's row. |
| `IPAddressAllow=localhost`, `RestrictAddressFamilies=AF_UNIX AF_INET` | config.toml `metrics_listen`, an IPv4 loopback address. | config.toml's row. |
| `After=hostside-runner.service`, `Wants=hostside-runner.service` | ordering alone. | A broker up before the runner serves; each call dials the runner anew, and until it answers a create is `broker_upstream` (502). |

### `deploy/hostside-runner.service`

| line | must equal | if it does not |
|---|---|---|
| no `User=` (root) | hostside-gateway.toml `[listen] runner_uid = "root"`. | hostside-gateway.toml's row. |
| `ExecStart=… --config /etc/hostside/runner.toml` | where runner.toml is. | The start stops. |
| `StateDirectory=hostside-runner` | runner.toml `state_dir`. | runner.toml's row. |
| `RuntimeDirectory=hostside-runner` | the directory of runner.toml `listen.path` and of config.toml's `[runners.main] socket`. | config.toml's row. |
| `ReadWritePaths=… -/run/hostside-gateway` | hostside-gateway.tmpfiles.conf's `/run/hostside-gateway`. | hostside-gateway.tmpfiles.conf's row. |
| `MemoryMax=6G` | runner.toml `limits.mem_budget_mib` (5632) plus the runner's own (512 MiB left here). | runner.toml's row. |
| `OOMScoreAdjust=-500` | below 0, above -1000: the runner's children set themselves to 0 (docs/runner.md, *out_of_memory*). | The OOM killer may take the runner before a guest. |
| `Before=hostsided.service` | ordering alone. | hostsided.service's row. |

### `deploy/hostside-gateway.service`

| line | must equal | if it does not |
|---|---|---|
| `User=hostside-gateway` | runner.toml `cap_service_uid`, as its number or as its name (`"hostside-gateway"`, resolved when runner.toml is loaded); the owner the gateway accepts besides root for its files and keys; the user that runs its `--check-config`. | runner.toml's and hostside-gateway.toml's rows. The gateway refuses to run as root: "refusing to run as root". |
| `ExecStart=… --config /etc/hostside-gateway/config.toml` | where hostside-gateway.toml is. | The start stops. |
| `StateDirectory=hostside-gateway` | hostside-gateway.toml `db_path`'s directory. | hostside-gateway.toml's row. |
| `ReadWritePaths=/run/hostside-gateway` | hostside-gateway.tmpfiles.conf's `/run/hostside-gateway`. | That line's row. |
| `ReadOnlyPaths=-/etc/hostside-gateway` | where the config, `conf_dir` and the key files are. | Not established. |
| `Before=hostside-runner.service` | ordering alone. | A runner up first reconnects to `register.sock` every 100 ms; until the gateway answers, a create of a client with grants fails as for a wrong `cap_register_sock`. |

## Values a config may not have

A value that cannot work is refused by `--check-config` and at the start, by its key and, for a client's, the
client's name. Every such line of a file is said at once. Before 2026-12-25 most of the rows below were taken, and showed later: a create
that always failed, a cap that held nothing, a kept sandbox deleted at once. A value that works and may
surprise (a cap of 0, say) is taken, and `--check-config` says a `warning:` line for it.

| key | taken | 0 means |
|---|---|---|
| `[clients.<name>] timeout_max_ms` | 1 or more | refused |
| `mem_mib_max`, `disk_mib_max`, `workspaces_max` | 1 or more | refused |
| `max_persistent`, `protected_max`, `environments_max` | 0 or more | it keeps, protects or holds none |
| `idle_secs` | 0 or more | idleness stops nothing |
| `persistent_unused_secs`, the client's and `[sweep]`'s | 0 to 9223362036854775807 | idle time alone never deletes |
| `long_calls_max` | 1 to 64 | refused |
| `[budgets.<name>] max_running`, `cpu_ms_day`, `cpu_ms_month` | 0 or more | nothing may run; leave the key out for no cap |
| `max_vcpus` | 1 to 16 | refused |
| `[limits] clone_secs` | 1 to 9223362036854775807 | refused |
| `[sweep] idle_secs`; `[audit] retention_days` | 1 or more | refused |
| `[sweep] network_open_secs`, `reminder_secs`, `starting_stale_secs`, `notice_stale_secs` | 0 or more | at the next sweep |
| `network_warn_secs` | up to 9223362036854775807 | no warning before the network is cut; so does a number below 0, with a `warning:` line |
| `persistent_warn_secs` | up to 9223362036854775807 | no warning before the deletion; a number below 0 as above |
| `[runners.<name>] disk_reclaim_below_bytes`, `disks_reclaim_above_bytes` | 0 or more | disabled |
| `disk_reclaim_target_bytes`, `disks_reclaim_target_bytes` | 0 or more | the threshold itself |
| `disk_reclaim_min_age_secs` | 0 or more | no least age |
| `disk_reclaim_max_per_sweep` | 1 or more | refused |
| runner.toml `[limits] disks_max_bytes` | 1048576 (1 MiB, the smallest disk) or more | refused |
| runner.toml `[limits] max_lifetime_secs` | 1 to 9223372036854775 | refused |

**A socket's path** (the clients', `[control]`'s, a runner's `socket`, runner.toml's `listen.path`) is absolute, has no `.`, `..` or empty part, and is at
most 107 bytes (103 on a Mac), the most a socket's address holds. So one socket has one spelling, and the broker compares
all of its own in one list: no two listeners on one path, and none on a runner's `socket`. `cap_front_sock` and `cap_register_sock`
are held to the length alone.

**`secret_patterns_extra`**: each entry is compiled by `--check-config`. One that is no regex, or that matches the
empty string and so would refuse every text, is refused by its place in the list (`entry 2`); its text is not
printed, as it may be the secret.

**The runner's pools of uids** (`vm_uid_base`, `proxy_uid_base` and, with capabilities on, `cap_uid_base`, each with `slots`)
hold no uid of the runner's own `listen.uid` or `cap_service_uid`, and none that an account of the host has: a guest that
broke out of its machine would be that user. The line names the key, the uid and the account. The accounts are
asked for uid by uid, so those of LDAP or NIS count. If they do not all answer within 3 seconds, the runner starts and
a `warning:` line says how many are not known. `hostside-check --off-host` compares the services' uids alone, as
it has no host to ask.

## Capacity, worked through

One guest of 512 MiB, chatbot-a's default, with deploy/'s numbers:

1. **The broker.** chatbot-a's create without `mem_mib` (`mem_mb`, the old name) gets `mem_mib_default = 512`. One over `mem_mib_max = 1536` is refused by the broker itself: `broker_quota`, `cap: "mem"`, "2048 MiB of memory is over chatbot-a's mem_mib_max (1536)". The broker knows no memory budget: its only count of guests is the budget's `max_running = 6`, which chatbot-a and chatbot-b share. It sends the 512 to the runner as `mem_mib`, unchanged.
2. **The runner's per-guest limit.** `mem_mib_max = 1536`: 512 passes.
3. **Its cost in the runner's budget.** The guest's memory, its Firecracker's headroom and its proxy's ceiling: 512 + `vmm_overhead_mib` 128 + `proxy_mem_mib` 64 = 704 MiB. With capabilities on, which is every guest of a client that has a grant in config.toml, its `hostside-gateway-front` adds `cap_front_mem_mib` 32: 736 MiB.
4. **The budget.** A create or a start is admitted while the sum over every guest holding a slot, itself included, stays within `mem_budget_mib = 5632`:

   | guests of | each, without capabilities | fit | each, with capabilities | fit |
   |---|---|---|---|---|
   | 384 MiB | 576 | 9 (5184) | 608 | 9 (5472) |
   | 512 MiB | 704 | 8 (5632 exactly) | 736 | 7 (5152) |
   | 1536 MiB | 1728 | 3 (5184) | 1760 | 3 (5280) |

   The next one is the runner's `limit`, "no memory budget: a guest of 512 MiB takes 704 MiB with its overheads, 0 of 5632 MiB are free", which the client sees as `broker_quota`, `cap: "capacity"`. `slots = 12` is a second limit, reached after the budget at these sizes.
5. **The broker's caps against it.** deploy/config.toml gives no client a grant, so as written no guest has capabilities on. The shared group at its cap of 6 guests of 512 holds 4224 MiB; the 1408 left take two of the assistant's guests of 512 (the assistant's group has no `max_running`), and the host is full at 8. Were chatbot-a and chatbot-b given grants, their 6 would hold 4416 MiB and leave room for one guest of 512 more.
6. **The unit.** hostside-runner.service's `MemoryMax=6G` (6144 MiB) bounds the whole subtree: every guest's Firecracker (its cgroup's `memory.max` is `mem_mib + vmm_overhead_mib`, 640 here), every proxy (64), every capability front (32) and the runner itself. 6144 − 5632 leaves 512 MiB for the runner and a `copy_of`'s copy. Nothing checks this sum; change the budget with `MemoryMax`, not `slots`.

The runner's check enforces one rule of its own here: `mem_budget_mib` must hold one guest of `mem_mib_max` with its overheads (1536 + 128 + 64, and + 32 when capabilities are on (`cap_service_uid` is set): 1760 ≤ 5632).

## Words with more than one meaning

**cap.** (1) A limit on use, in the broker: config.toml's `[budgets.<name>]` (`[cap_groups.<name>]` before 2026-12-06; `max_running`, `max_vcpus`, `cpu_ms_day`, `cpu_ms_month`), shared by the clients whose `budget` names it (`cap_group` before; a client without one shares none); and the closed word in a `broker_quota` refusal's `cap` field (`running`, `mem`, `disk`, `capacity`, …), which names the limit reached whichever file holds it (`capacity` is the runner's). `/v1/status` lists a client's under `caps`, with its own spellings (`running`, `vcpus_per_sandbox`). (2) A capability: `hostside-gateway`, the five `cap_*` keys and `cap_front_mem_mib` in runner.toml, `hostside-gateway-front`, `cap_enabled` on the runner's API, and in the guest `$HOSTSIDE_CAP_SOCK` and the `cap::` git remotes. The gateway's word for a capability's limit is `ceiling`.

**client.** (1) A client of the broker: config.toml's `[clients.<name>]`, a socket and a uid. This is SPEC.md's sense, and the name the gateway sees as `principal.client` for that client's guests. (2) A caller of the gateway on the host: hostside-gateway.toml's `[host_callers.<name>]`, a socket, a uid and grants of its own, with no guest; docs/cap.md says "host caller" for it, as the key does.

**agent.** (1) `hostside-agent`, the program inside every guest that the broker speaks to through the runner's `open` (docs/engine.md); runner.md's "the agent". (2) A coding agent: a model-driven CLI that a client runs, often inside a guest (hostside-gateway.toml's model API entries).

**`[limits]`.** Three tables. config.toml's `[limits]` is the broker's, for every client: sizes of a response and an upload, a kept workspace's expiry, a clone's time. runner.toml's `[limits]` is the host's: per guest (`vcpus_max`, `mem_mib_max`, `disk_mib_max`), for all guests (`mem_budget_mib`, `disks_max_bytes`), lifetimes and halts. A grant's `limits` (in config.toml's `[clients.<name>.grants."<cap>"]`, or hostside-gateway.toml's `[host_callers.<name>.grants."<cap>"]`) are that grant's counts under its capability's `ceiling`: the broker reads a grant's for its keys and value types when the config is loaded (the five keys the row above lists, each a whole number as TOML writes it, `nan` and `inf` refused with a float; a `limits` that is not a table, an array among them, refused before any key is looked for; anything else it refuses), forwards the table as written, and the gateway judges the values. The gateway's own check refuses a host caller's grant limit that is not a whole number, or a `limits` that is not a table, the same way. The broker's per-client sizes are not in its `[limits]` but in `[clients.<name>]`.

**`_mb` and `_mib`.** Since 2026-12-06 the broker's keys are `mem_mib_*` and `disk_mib_*` (config.toml; `mem_mb_*` and `disk_mb_*` are the old names, still taken with a warning), and `/v1` takes `mem_mib` and `disk_mib` on a create and a resume (`mem_mb` and `disk_mb` likewise), every sandbox object carrying both with the same value. They are MiB, as the runner's `_mib` keys are: the broker hands them to the runner unchanged as `mem_mib` and `new_mib`. `/v1/status` carries each under both names (`caps.mem_mb_max` and `caps.mem_mib_max`, `caps.disk_mb_max` and `caps.disk_mib_max`, the same value), as every sandbox object does and the control socket's list (`mem_mib`, `disk_mib`). A count of bytes is spelled `_bytes` in all three, with one exception: the broker's `stream_byte_cap`.

**widen** (`switch` before 2026-12-06). config.toml's per-client `widen`: which network profile a running sandbox may change to. `tighten-only` (the default): a new allow list within the current one. `own-profiles`: any of the client's own profiles, either way, never `allow-all`. A change the rule refuses is `broker_widen`. Unrelated to the sweep's cut to `deny-all` and to the control socket's `stop`.

**profile.** A broker network allowlist, defined once at the top of
config.toml as `[profiles.<name>]`. Its body is either `allow` (optionally
with `open_secs`) or `mode = "deny-all"` / `mode = "allow-all"`; a profile
named `deny-all` itself is forbidden, but a differently named `mode =
"deny-all"` profile is valid. A client selects only names with
`profiles = ["<name>", ...]`. Every selected name must be defined, no name
may be selected twice by one client, and
`deny-all` may not be selected;
these are load errors naming the client and profile name. The top-level
`[profiles]` table is optional; if absent or empty, any listed name is the
same unknown-name load error. Omitting the client `profiles` key, or setting
an empty list, gives it
`deny-all` alone. Top-level profile definitions are validated even when no
client lists them: names match `^[A-Za-z0-9_-]{1,128}$`, each `allow`
entry is a host name or a `*.` entry by the runner's proxy's rule (since
HS-157; an entry off it, which loaded before and made every create on the
profile `broker_internal`, is now a load error naming the profile and the
entry), and `open_secs` on
an allow-list profile is 60 through 86400 and above
`[sweep].network_warn_secs`. An unused definition is allowed silently. The old
per-client table and map forms are refused at load with `client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name). Status remains the client's own: `deny-all` first, then its listed names sorted. The runner's proxy receives only the names; the gateway has no profiles.

**grant.** A capability given to someone. In config.toml, `[clients.<name>.grants."<cap>"]` (`scope`, `limits`, and `egress`, which stays in the broker) is for that client's guests: the runner registers it for each guest, and the gateway judges it then. In hostside-gateway.toml, `[host_callers.<name>.grants."<cap>"]` (`scope`, `limits`) is for a host caller, judged when the file is loaded. Either way it names a capability on the menu.

**grant set.** config.toml only: a client's `grant_sets = { <set> = [grant names] }` and `default_grant_set`. A create chooses with `grant_set` or `grants`; with neither it gets the default set, or no grants. The gateway sees only the grants that result.

**scope.** (1) A grant's `scope`: opaque to the broker, judged by the gateway by the capability's kind (`repos` and `branch_prefix` for the GitHub kinds; for `backend`, handed to the tool as it is, in `Capability-Scope`; an `http_api` takes none, and a key in one is `bad_scope`). Written as a table on the grant, or as the name of one of the client's `[clients.<name>.scopes.<scope>]` tables (a named scope, 2026-12-06), which the broker puts in its place when the config is loaded; a name that is not one of the client's is refused, and one no grant uses draws a warning. (2) The gateway's refusal word `scope` (403): a call outside its grant. (3) A `broker_quota` refusal's `scope`: `client` or `group`, whose cap was reached.

**menu.** The gateway's capabilities: hostside-gateway.toml's `[capabilities."<name>"]` and those of its `conf_dir` fragments, each with a `ceiling` (written, or its kind's default for every key left out). A capability not on it does not exist. The broker does not know the menu: its `/v1/status` lists the client's grant names alone.

# Changelog

Changes to what people build on hostside: the HTTP API, the config files, the
CLI and tools, what code in a sandbox sees, and the metrics. Newest first.
Internal changes, fixes that change no interface, and docs are not listed:
the commit history has those.

hostside is alpha and its interfaces still change. A change marked
**Breaking:** says what to do instead. There are no version numbers yet, so
rows are dated. The list starts on 2026-12-08, the day after the source went
public. [CONTRIBUTING.md](CONTRIBUTING.md), *The changelog*, says how rows
are added.

## HTTP API

| date | change |
|---|---|
| 2026-12-12 | An extend of a session whose deadline has passed now answers `broker_not_running` (409) even when the session had reached its maximum lifetime and the broker had not yet marked it stopped. It answered `broker_quota` (403, `cap` `lifetime`) before. An extend of a live session at its maximum is `broker_quota` as before. |
| 2026-12-12 | An extend of a sandbox whose guest is stopping now answers `broker_not_running` (409) and leaves its expiry as it was. It answered 200 with a later `expires_at` before, on a guest that was about to end. |
| 2026-12-11 | New `PUT /v1/sandboxes/{name}/protected` with `{"protected": true}` or `{"protected": false}` protects a stopped kept sandbox as a template, or lifts it. A protected sandbox has `"protected": true` in its object; its agent's resume and delete are refused with the new `broker_protected` (409); `source.from` still copies it, and the copy is not protected; no time expiry or unused-days rule deletes it, and disk pressure reclaims it last. Protecting is `broker_refused` (403) on a sandbox that is not persistent or not stopped, and `broker_quota` (403) with the new `cap` `protected` at the agent's `protected_max`. `GET /v1/status` gains `caps.protected_max` and `usage.protected`. ([SPEC.md](SPEC.md)) |
| 2026-12-11 | `GET /v1/sandboxes/{name}/network`, and the `names` of the audit's `session` row, may now carry a `warned` map beside a name's `refused`, with the proxy's new words `tls_name`, `tls_no_name`, `tls_ech` and `not_tls`, counted where the runner's `tls_name_check` is `log`. The answer is as before while there is no warning. ([SPEC.md](SPEC.md)) |
| 2026-12-11 | A logs read (`GET /v1/sandboxes/{name}/commands/{id}/logs`) that reaches `stream_byte_cap` now ends the read with `broker_stream_cap` and leaves the command running. Before, it killed the command. Only the attached stream of `POST /v1/sandboxes/{name}/commands` still kills at the cap. ([SPEC.md](SPEC.md)) |
| 2026-12-11 | An extend of a sandbox that is no longer running (a stop raced it, or its guest ended before the broker noticed) now answers `broker_not_running` (409), as any call on a sandbox that isn't running. It could answer 200, with the sandbox already stopped, or `broker_internal` (500) before. |
| 2026-12-10 | `POST /v1/sandboxes/{name}/extend` on a running sandbox from before the broker kept its start or expiry now succeeds, with a deadline counted from the guest's own; before, it answered `broker_internal` (500). |
| 2026-12-10 | When the gateway refuses a grant that a `PUT /v1/sandboxes/{name}/grants`, or a resume of a running sandbox, sent, and gives a closed word for it, the answer is now `broker_grant_refused` (409) with the `grant` and `word`: the guest keeps running and nothing changes. Before, it was `broker_internal` (500) and the guest was stopped. Any other failure answers as before. ([SPEC.md](SPEC.md)) |
| 2026-12-10 | New `GET /v1/sandboxes/{name}/commands/daemon/logs?tail_bytes=N` serves the boot daemon's stdout and stderr as a command's logs are served, ending with `{"exit_code", "duration_ms"}` once it ends. A sandbox with no daemon log answers `broker_not_found` (404). ([SPEC.md](SPEC.md)) |
| 2026-12-10 | Requests to `POST /v1/sandboxes`, `PUT /v1/sandboxes/{name}/grants` and `POST /v1/sandboxes/{name}/resume` may carry `narrow`, which narrows a grant's scope for one sandbox. A key past the configured scope is `broker_widen` (403), and a malformed `narrow` is `broker_bad_request` (400). ([SPEC.md](SPEC.md)) |
| 2026-12-09 | New `GET /v1/sandboxes/{name}/network` returns `{"live", "names", "caps"}`, the session's network and capability-call counts, to the sandbox's own agent. It stays readable after the sandbox ends, until its `logs_until`. `broker_logs_gone` (410) means the counts were lost. ([SPEC.md](SPEC.md)) |
| 2026-12-09 | New `GET /v1/sandboxes/{name}/console?tail_bytes=N` streams the sandbox's serial console as ND-JSON, ending with `{"cut": bool}`. It works until `logs_until` after the sandbox ends, then gives `broker_not_found`. `broker_logs_gone` (410) means the host dropped it early. ([SPEC.md](SPEC.md)) |
| 2026-12-09 | The `stopped` notice of a non-persistent sandbox and the `done` notice of a delete now carry `logs_until`, the time until which the console and network counts are served. ([SPEC.md](SPEC.md)) |
| 2026-12-09 | `PUT /v1/sandboxes/{name}/files` now accepts the tar that `git archive --format=tar HEAD` writes. Before, any such upload was refused with `broker_refused`, reason `unsupported_entry`. ([docs/engine.md](docs/engine.md)) |
| 2026-12-08 | **Breaking:** a `POST /v1/sandboxes` whose grant the host refused is now `broker_grant_refused` (409) with `grant` and `word`. It was `broker_upstream` (502, `upstream_code` `boot_failed`) or, for a runner without capabilities, `broker_internal` (500). Match on the new code and read `word`. ([SPEC.md](SPEC.md)) |
| 2026-12-08 | A create, resume or extend that asks for more than the host's `max_lifetime_secs` after the session's start is now `broker_bad_request` (400), and the message names the host's maximum. It was `broker_internal` (500). ([SPEC.md](SPEC.md)) |
| 2026-12-08 | The stream upgrade is now `Upgrade: hostside-stream` on `POST /v1/sandboxes/{name}/stream`. The old token `sb-stream` is still accepted until the next release, and the 101 answers with the token the request sent. ([SPEC.md](SPEC.md)) |

## Config

| date | change |
|---|---|
| 2026-12-11 | New `[agents.<name>] protected_max` (default 4; 0 lets the agent protect none) is how many of its kept sandboxes an agent may protect. They count against it instead of `max_persistent`. When `workspaces_max` is not set, it is now `max_persistent` plus `protected_max` plus the running cap for an agent with `persistent_allowed`, so an agent's default bound rises by 4. ([SPEC.md](SPEC.md)) |
| 2026-12-11 | New runner key `tls_name_check` (`"off"`, `"log"` or `"enforce"`; default `"log"`): the proxy reads the first TLS record of each connection and holds its server name to the name the connection was granted for. `log` lets every byte through and counts a mismatch as `warned`; `enforce` refuses it before a byte reaches the outside, and will become the default; an unknown value is refused when the config is read. Not applied under `allow-all`. ([docs/runner.md](docs/runner.md)) |
| 2026-12-10 | **Breaking:** the gateway now refuses a config where one key is in both `allow_query_keys` and `body_keys`. Remove the key from one list. A `body_require` key with no `body_values` entry is a warning only. ([docs/cap.md](docs/cap.md)) |
| 2026-12-09 | New gateway key `body_require` on an `http_route` capability lists the body keys a request must contain. A request without one is refused with `content` (422). Each listed key must also be in `body_keys`. ([docs/cap.md](docs/cap.md)) |
| 2026-12-09 | New broker key `[logs] retention_secs` (default 86400; 0 serves no console after a delete) sets how long a console and network counts are served after a sandbox ends. New runner key `limits.consoles_kept_max_bytes` (default 268435456) bounds the pool of deleted guests' consoles. ([docs/config-map.md](docs/config-map.md)) |
| 2026-12-08 | The runner's `limits.max_lifetime_secs` now counts from each session's start, a resume's as much as a create's, and no longer from the create. A kept workspace can be resumed however old its create is. ([docs/config-map.md](docs/config-map.md)) |
| 2026-12-08 | The rename: default config paths are now `/etc/hostside/config.toml` and `/etc/hostside/runner.toml`, with the gateway's under `/etc/hostside-gateway`. Old `/etc/sandbox-broker` and `/etc/sb-cap` paths and user names in a config still work for one release, and `--check-config` names each one. ([docs/install.md](docs/install.md)) |

## CLI and tools

| date | change |
|---|---|
| 2026-12-12 | `hostside-check` warns when a range in `/etc/subuid` or `/etc/subgid` covers a uid or gid of the runner's guests, proxies or fronts (`vm_uid_base`, `proxy_uid_base`, `cap_uid_base`, over `slots`), naming the user, the range, the file and line, and the runner's range it reaches. It is a warning: the exit is unchanged. A malformed line is a warning too. Absent files are not read as a problem. ([docs/config-map.md](docs/config-map.md)) |
| 2026-12-12 | A plain `scripts/install.sh` run on a host migrated from the old names now rewrites `/etc/tmpfiles.d/hostside-compat.conf` to this release's copy when the file differs, and runs `systemd-tmpfiles` on it, so the old `/run` paths become `L+` links as the 2026-12-11 release intended. It is printed as `refreshed` on a real run. A host with no such file gets none. ([docs/install.md](docs/install.md)) |
| 2026-12-11 | New `POST /control/v1/sandboxes/{name}/unprotect` on the control socket, and `hostsided control unprotect <sandbox>`, lift an agent's protection of a sandbox. The sandbox is then under the normal rules, and the agent's `max_persistent` is not asked. ([SPEC.md](SPEC.md)) |
| 2026-12-11 | The control socket's fleet list has `protected` beside `held`, and `hostsided control ls` and `hostsided ps` show it. ([SPEC.md](SPEC.md)) |
| 2026-12-11 | New `hostside protect BOX` and `hostside unprotect BOX` protect a stopped kept sandbox as a template and lift it. `hostside ls` and `show` mark a protected sandbox, and `hostside status` shows `protected` beside the kept-sandbox limit. ([docs/cli.md](docs/cli.md)) |
| 2026-12-11 | `hostside network BOX` adds a `WARNED` column when a name has warnings from the TLS name check. `hostsided audit` lists them as `(warned: …)` after a name's refusals. ([docs/cli.md](docs/cli.md)) |
| 2026-12-11 | The old `/run/sandbox-broker`, `/run/sb-cap` and `/run/sb-runner` links that `scripts/install.sh --migrate` leaves are now made over a directory found at those paths, empty or not, so a host whose initramfs was built before the move keeps its old socket paths. `--migrate` and `--check` warn when the running kernel's initramfs still has the old tmpfiles snippets, and name the command that rebuilds it; install.sh does not run it. ([docs/install.md](docs/install.md)) |
| 2026-12-10 | `scripts/install.sh --migrate` can now be run again to finish a move that stopped part way (a failed command, a lost connection). It keeps what it needs for that, which units were enabled and running and which users it will rename, in `/var/lib/hostside-migrate.state` until the move is done. Without `--migrate` such a host is refused. ([docs/install.md](docs/install.md)) |
| 2026-12-10 | `hostside-check` now looks for the runner's default `cap_front` in `/opt/hostside-runner`, as the runner does. It used to look in its own directory and refuse a runner file that the runner's own `--check-config` passes. ([docs/config-map.md](docs/config-map.md)) |
| 2026-12-09 | New `hostside network BOX` prints the sandbox's session network counts, or with `--json` prints `{"live", "names", "caps"}`. Exit 0, or 1 for a refusal. ([docs/cli.md](docs/cli.md)) |
| 2026-12-09 | New `hostside console BOX [--tail SIZE]` prints the sandbox's serial console, and `--json` prints the ND-JSON lines. Exit 0, or 1 for a refusal or a broken stream. `hostside-check` now errors when `[logs] retention_secs` is over 0 and the runner's `limits.consoles_kept_max_bytes` is 0. ([docs/cli.md](docs/cli.md)) |
| 2026-12-08 | `hostsided audit` now lists rows in the order they were written, not by their time, so a clock step can no longer put a later row first. `--since` still filters by time. ([SPEC.md](SPEC.md)) |
| 2026-12-08 | `hostside new` now prints `expires in 5m (--timeout to change)` on stderr when you gave neither `--timeout` nor `--json`. Stdout is still the name alone. ([docs/cli.md](docs/cli.md)) |
| 2026-12-08 | New `hostside-check` program (installed at `/opt/hostside/hostside-check`, run as root) reads the broker's, the runner's and the gateway's configs together. It exits 0 with no error, 1 with one, 2 for an unreadable file. `scripts/install.sh --check` and the end of a live install now run it. ([docs/config-map.md](docs/config-map.md)) |
| 2026-12-08 | `scripts/install.sh` now refuses a live install, `--migrate` or `--check` on a host without `/dev/kvm` or cgroups v2, before changing anything. `--skip-host-preflight` relaxes both checks, and `--dry-run` only warns. ([docs/install.md](docs/install.md)) |
| 2026-12-08 | **Breaking:** the project is renamed to hostside. `sandbox-broker` is now `hostsided`, `sb-runner` is `hostside-runner` and `sb-cap` is `hostside-gateway`; units, users and the `/etc`, `/var/lib`, `/run` and `/opt` paths follow. `scripts/install.sh` refuses an old install until you run `--migrate`, and `--migrate --dry-run` lists every step. For one release the old paths, unit names and binary names are links to the new ones. ([docs/install.md](docs/install.md)) |
| 2026-12-08 | The `hostside` CLI's default socket is now `/run/hostside/$USER/api.sock`. The old `/run/sandbox-broker/$USER/api.sock` is used, with a warning, only when the new path does not exist, until the next release. ([docs/cli.md](docs/cli.md)) |

## Guest

| date | change |
|---|---|
| 2026-12-10 | The daemon an agent's `daemon_entrypoint` starts at boot now has its stdout and stderr kept in a log on the workspace, up to 16 MiB and fresh at each boot. Its end is one console line: `daemon exited: status N` or `daemon exited: killed by signal N`. ([docs/engine.md](docs/engine.md)) |
| 2026-12-09 | The guest agent now passes over a pax global header (type `g`, which `git archive` writes first) in an upload, so a `git archive` tar unpacks as its tree. The header's keywords are not applied. ([docs/engine.md](docs/engine.md)) |
| 2026-12-08 | A request body over a capability route's ceiling now reaches the guest as the gateway's `413`, not a `502` from the capability front. |
| 2026-12-08 | The guest's names are renamed: `HOSTSIDE_CAP_SOCK` (default `/run/hostside/cap.sock`), `HOSTSIDE_WORK` and the relay `hostside-gateway-relay` replace `SB_CAP_SOCK`, `/run/sb/cap.sock`, `SB_WORK` and `sb-cap-relay`. The old env names and the `/run/sb` link work for one release. `git-remote-cap` keeps its name. ([docs/cap.md](docs/cap.md)) |

## Metrics and health

| date | change |
|---|---|
| 2026-12-11 | `hostside_proxy_refusals_total` has four new `word` values, `tls_name`, `tls_no_name`, `tls_ech` and `not_tls`, at 0 for every agent from the start, counted where the runner's `tls_name_check` is `enforce`. ([SPEC.md](SPEC.md)) |
| 2026-12-09 | The broker's `hostside_requests_total` now counts console and network reads under `op="console"` and `op="network"`. ([SPEC.md](SPEC.md)) |
| 2026-12-08 | The runner's `GET /v1/health` now has `kvm`, true when `/dev/kvm` is a character device. The broker exports it as the gauge `hostside_runner_kvm{runner}`: 1, 0, or absent for an older runner. ([docs/runner.md](docs/runner.md)) |
| 2026-12-08 | Metrics are renamed to `hostside_*` for the broker (was `sandbox_broker_*`) and `hostside_gateway_*` for the gateway (was `sb_cap_*`). Both names are exported for one release, so move dashboards and alerts to the new ones. ([docs/install.md](docs/install.md)) |

# The source tree

Which file does what. [README.md](../README.md) says what the project is and how to
build and try it; this is the map a reader needs once they open the source. Paths are from the
repository root.

| | |
|---|---|
| `crates/broker/src/config.rs` | config: runners, clients, listeners, cap groups, profiles, sizes, and a grant's `limits` read by the gateway's keys (`GrantLimits`, the gateway's `Limits` in a second crate) |
| `crates/broker/src/rules.rs` | IDs, create's forced and refused fields, switch rules, the secret-shape check, a client's paths in the guest's terms |
| `crates/broker/src/api.rs` | the `/v1` API: routing, the sandbox and command objects, the wait for room, commands and their lines, waits, logs, notices, status |
| `crates/broker/src/api/` | the `/v1` calls with a file of their own: `environments.rs`, `create.rs`; what a create and a resume share, `boot.rs`; and of one sandbox, `resume.rs`, `lifecycle.rs` (delete, stop, protect, extend), `switch.rs` (profile, grants), `own_keys.rs`, `files.rs` (up and down) and `kill.rs` |
| `crates/broker/src/runner.rs` | the runner's client: its calls, `open`, its errors mapped |
| `crates/broker/src/agent.rs` | the agent's client over `open`: frames, its refusal words mapped |
| `crates/broker/src/sweep.rs` | the sweep table from SPEC.md |
| `crates/broker/src/db.rs` | SQLite schema, migrations and queries; the tag and the counters |
| `crates/broker/src/lib.rs` | caps, the ledger, stop and delete, the watcher and timeouts (and their re-arm), listeners, startup |
| `crates/broker/src/error.rs` | the refusals: the `broker_*` codes and their bodies (`cap`, `scope`, `reason`, `upstream_status`, `upstream_code`) |
| `crates/broker/src/metrics.rs` | the Prometheus text: counters, gauges, fixed-bucket histograms |
| `crates/broker/src/audit.rs` | the private audit's closed words (kinds, outcomes, the proxy's refusal words) and what it keeps of a command's end and a session's names |
| `crates/broker/src/admin.rs` | `hostsided audit` and `ps`: the database read-only, filters, the table, JSON lines, escaping |
| `crates/broker/src/main.rs` | `--config`, `--check-config`, `audit`, `ps`, `control` (`ls`, `revoke`, `stop`, `release`, `unprotect`, `rm-environment`) |
| `crates/broker/src/control.rs` | the control socket's client: `control ls`, `revoke`, `stop`, `release`, `unprotect`, `rm-environment` |
| `crates/frame/` | `hostside-frame`: the frame header codec, the type numbers and names, `VERSION`; std only. The runner depends on this crate alone (H-8: it links no parser of a guest's bytes); `hostside-proto` re-exports it |
| `crates/proto/` | `hostside-proto`: the agent's protocol (frame, types, refusal words, bodies), its one definition: the agent's, the broker's, and (through `hostside-frame`) the header codec the runner uses for `ready` and `halt` |
| `crates/broker/tests/common/` | the fake runner, its fake agent, and the harness |
| `crates/broker/tests/broker.rs` | the `/v1` front |
| `crates/broker/tests/sweep.rs` | the sweep and notices |
| `crates/broker/tests/long_calls.rs` | `long_calls_max`: the cap holds per client, other clients and the broker's own calls are not counted, every kind of long call takes a slot, a call that ends frees it, a client that hangs up frees it at once, a command whose client hangs up runs on |
| `crates/broker/tests/taint*.rs` | taint, and its log line |
| `crates/broker/tests/observe.rs` | what an operator sees: a call's id reaches the runner, every refusal code at 0 from the start, the sweep's last end and its time, a call's time and its steps' |
| `crates/broker/tests/audit*.rs` | the private audit: its rows, refusals, sessions' names, retention, the admin commands, its metrics; and that none of it is logged |
| `crates/broker/tests/contract.rs` | the contract/broker recordings |
| `crates/broker/tests/console.rs` | a sandbox's console (HS-57): running, stopped, deleted within its `logs_until` and past it, dropped early, its cut line and UTF-8 carry, another client's, and `logs_until` on the right notices |
| `examples/` | the config of the four setups of [docs/quickstart.md](quickstart.md), one directory each; a test in `crates/broker/tests/examples.rs` loads each `config.toml` and holds the page to the files |
| `.hostside/` | this repository's own build environment: `.hostside/env` is a recipe ([docs/recipes.md](recipes.md)) that builds and tests the workspace with no network |
| `contract/broker/` | the goldens: client ↔ broker, one JSON file per scenario |
| `.github/workflows/` | CI: `test.yml` (one job: the scrub check, then the workspace's tests and the static agent build), `pages.yml` (deploys `site/`) |
| `hooks/` | `pre-commit`, which runs `scripts/scrub.sh --staged`; enable it once per clone with `git config core.hooksPath hooks` |
| `site/` | the project's web pages: the landing page (`index.html`) and the docs under `site/docs/`, generated from the Markdown sources by `scripts/site/build.py` (pages listed in `scripts/site/nav.toml`) |
| `scrub/` | the scrub check's allowlists and its README: what may appear here, and why |
| `scripts/` | `broker_smoke.py`, a sample client's flow against a running broker; `install.sh`, which puts a built checkout in place on a host and takes it away again (docs/install.md), and `test_install.sh`, its test in a throwaway container; `scrub.sh`, the scrub check (scrub/README.md); `kvm_proof.sh` and `cap_smoke.py`, the live proof under Firecracker (the broker, the runner, the gateway and a guest); `cap_tool.py`, a tool behind the gateway in a page: the proof's, and the example to copy; `walkthroughs/`, the runnable walkthroughs; `hostside_forward.py`; `cap_live_check.py`, the live check against GitHub; and the `mock_*.py` stand-ins; and in `mac/`, the installer of a Mac, what packs its download, and that download's licences (not released: [docs/mac.md](mac.md)) |
| `deploy/` | the example configs (`config.toml`, the broker's; `runner.toml`, the runner's; `hostside-gateway.toml`, the gateway's menu), the systemd units (`hostsided.service`, `hostside-runner.service`, `hostside-gateway.service`) and the tmpfiles.d snippets |
| `crates/agent/` | the guest agent `hostside-agent`: [docs/engine.md](engine.md). `cmdline.rs` the `hostside.*` keys; `init.rs` the boot as PID 1 (e2fsck, the resize, the overlay, pivot_root); `conn.rs` the connection, its one writer under a lock (the frame, types, bodies and refusal words are `hostside-proto`'s); `serve.rs` the listener; `exec.rs` a command; `cmd.rs` and `cmdlog.rs` detached commands; `files.rs` and `tarput.rs` uploads and file reads; `bridge.rs` the loopback bridge; `halt.rs` the clean end; `vsock.rs` the socket; `state.rs` what every operation shares; `log.rs` the console's lines |
| `crates/runner/`, `crates/proxy/`, `crates/addr/`, `crates/cap-front/` | the runner, its checking proxy, the address rule both it and the gateway judge by, and its capability front: [docs/runner.md](runner.md) |
| `crates/cap-mcp/` | `hostside-cap-mcp`, the guest program an agent CLI starts as a stdio MCP server: it offers the sandbox's granted capabilities as tools, reading `GET /_grants` on `$HOSTSIDE_CAP_SOCK` and making each tool call one request there; it holds no credential: [docs/cap.md](cap.md) (*Capabilities as MCP tools*) |
| `crates/cap-gateway/` | the capability gateway `hostside-gateway`: [docs/cap.md](cap.md). `config.rs` the menu and a grant's limits; `path.rs` the one path form; `table.rs` the slot table (who a uid is, what it holds, what ends its calls); `register.rs` the runner's socket; `serve.rs` one call judged, step by step; `plan.rs` what each kind makes of a call; `scope.rs` and `route.rs` a grant's repositories and a route's template; `gitpkt.rs` a push read and judged; `backend.rs` one exchange with a tool or an upstream; `outbound.rs` how an upstream on a network is reached; `secret.rs`, `github.rs`, `net.rs` the credentials; `quota.rs` and `store.rs` the limits, the day's counts and the private audit; `metrics.rs`; `tests/` end to end, with the runner's own registration client |
| `crates/check/` | `hostside-check`: the broker's, the runner's and the gateway's configs read together. `lib.rs` the findings, each a file, a key and a sentence: a grant judged by the gateway's own `judge` against the menu, a client's grants against the runner's capabilities, the runner's two sockets against the gateway's, the runner file matched to a broker runner by its socket, and each client's bundle, sizes and longest timeout against the runner's limits; `main.rs` the binary, which runs each file's own check first and prints in the daemons' form; `tests/grant_limits.rs` holds the broker's and the gateway's readings of a grant's `limits` to be one type |
| `crates/cli/` | `hostside`, the command-line client: [docs/cli.md](cli.md). `args.rs` the command line as clap's tree, with a terse and a long (`--eli5`) form of help for every command and flag, the sizes and durations read by `units.rs`, and the rules clap cannot see (cp's two sides, forward's listener); `schema.rs` `hostside schema`, the tree walked into one JSON document beside a table of what each command prints and how it exits; `api.rs` the client on the socket, refusals as one line, and `fields`, the API's renamed field names in one place; `ndjson.rs` a command's lines and its exit status; `show.rs` the human output; `units.rs` sizes, durations and times; `cp.rs` files in (a tar.gz) and out; `forward.rs` a local listener to a service in a sandbox; `frame.rs`, `shell.rs`, `term.rs` and `bin/hostside_pty.rs` the shell (`hostside-pty` is built static into the sandbox image); `tests/broker.rs` and `tests/pty.rs` the binaries against the broker, its fake runner and a real PTY; scripts/cli_live_check.py the same against a held stack |
| `crates/vm/` | `hostside-vm`, one guest of a Mac's runner: [its contract](../crates/vm/CONTRACT.md) |
| `crates/image-build/` | the guest image's build on a Mac, which has no Docker: `image_build` runs one guest there, whose work disk becomes the image; `guest_net` is that guest's way to the network; `tests/recipe.rs` holds image/mac/recipe.py to the words of image/Dockerfile |
| `image/` | the sandbox image: `Dockerfile`, `build.sh`, `fetch-kernel.sh`, `README.md`; and in `mac/`, what carries out the same Dockerfile in a guest on a Mac |
| `docs/` | the specs of the guest (`engine.md`) and the host (`runner.md`), the decision records (`decisions/`) and proposals: [docs/README.md](README.md) is the map |

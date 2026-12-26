# Fuzz targets

Programs that feed made-up bytes to the code that reads what a guest, or an imported file, sends.
They look for more than a panic: each asserts what its parser promises, and its first lines say what.

This directory is a workspace of its own, on the nightly toolchain. The root workspace does not
build it, and CI does not run it.

| target | reads | code |
|---|---|---|
| `proxy_hello` | a tunnel's first TLS record | `crates/proxy` tls.rs |
| `proxy_name` | names asked for, and a policy's entries | `crates/proxy` name.rs, `crates/frame` names.rs |
| `proxy_socks` | the SOCKS5 handshake | `crates/proxy` socks.rs |
| `proxy_tunnel` | a guest's tunnel frames, over real sockets | `crates/proxy` tunnel.rs |
| `proxy_record` | the connection records, in any order of events | `crates/proxy` record.rs |
| `gateway_push` | a git push's commands | `crates/cap-gateway` gitpkt.rs |
| `gateway_path` | a call's path, query and route | `crates/cap-gateway` path.rs, route.rs, scope.rs |
| `gateway_body` | a call's JSON body, a pull request's answer | `crates/cap-gateway` body.rs, pull.rs |
| `front_call` | a guest's calls, through the whole front | `crates/cap-front` |
| `broker_frames` | the guest agent's frames and bodies | `crates/broker` agent.rs, `crates/proto` |
| `runner_ready` | the guest agent's first frame | `crates/runner` agent.rs |
| `bundle_read` | an imported bundle | `crates/agent` bundle_read.rs |
| `bundle_roundtrip` | what the bundle's writer wrote | `crates/agent` bundle_write.rs |
| `bundle_unpack` | an imported bundle, into a directory | `crates/agent` bundle_unpack.rs |
| `bundle_pax` | PAX records | `crates/agent` bundle_pax.rs |
| `bundle_manifest` | a bundle's manifest, by the host's reader and the guest's | `crates/cli` manifest.rs |
| `agent_tarput` | an uploaded tar, into a directory | `crates/agent` tarput.rs |
| `agent_cmdlog` | a detached command's log | `crates/agent` cmdlog.rs |
| `upload_names` | an upload's tar headers, in the broker | `crates/broker` tar_entries.rs |
| `git_from_guest` | what a sandbox's git says | `crates/cli` git/, ndjson.rs |
| `text_shown` | a guest's words, before a person sees them | `crates/frame`, `crates/cli` display.rs |

## Run

It needs `cargo install cargo-fuzz` and a nightly toolchain. From the root of the repository:

```sh
export CARGO_TARGET_DIR=/tmp/hostside-fuzz-target
cargo +nightly fuzz build
FUZZ_TARGET_DIR=$CARGO_TARGET_DIR fuzz/run.sh 8 2-7     # 8 hours, on CPUs 2 to 7
fuzz/run.sh --status
```

`run.sh` runs on after the shell has gone, and takes the targets in turn. Its corpora, logs and
the inputs that failed are under `/tmp/s257/fuzz` (`FUZZ_DIR`). A row of its summary is one target:
`crashes` counts the failed inputs, `slowest_s` is the slowest single input.

One target, or one input again:

```sh
cargo +nightly fuzz run gateway_push
cargo +nightly fuzz run gateway_push path/to/crash-input
cargo +nightly fuzz tmin gateway_push path/to/crash-input
```

What the targets share has tests of its own: `cargo +nightly test --lib`, in this directory.

## Seeds

`seeds/TARGET` holds a few small inputs that a run starts from. Keep them small and few: the
corpus a run grows stays out of the repository.

## A new target

Reach a private function through a `#[cfg(fuzzing)]` module of its crate that hands the bytes on
and judges nothing, or build the file by its `#[path]`. Then plant a fault in the parser and see
the target find it: a target that cannot is not yet looking.

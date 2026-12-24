# One helper process per guest: the contract

What the runner of a Mac (`crates/runner/src/helper.rs`) and `hostside-vm` hold each other to. The runner starts one
helper for each guest and speaks to it through this alone, so that the VM system behind it can change without the runner.

**Start.** The runner starts the helper with the guest's directory as its working directory, an empty environment
(`RUST_LOG` may be set) and, when the runner is root, a uid of the guest's own. The names it is given are absolute,
and that uid can reach them: it may walk the directories above its own (mode 0711) and list none of them.
The arguments are pairs, `--name value`; an unknown one is an error. (`--version`, first, prints the version and ends, as with
every program here.)

| argument | |
|---|---|
| `--dir D` | where the sockets are; at most 90 bytes long, for `sun_path`'s 104 on a Mac |
| `--kernel F` | an uncompressed kernel image, read-only |
| `--root F` | `/dev/vda`, raw, read-only |
| `--work F` | `/dev/vdb`, raw, read-write |
| `--bundle F` | `/dev/vdc`, raw, read-only; optional |
| `--cmdline S` | the kernel's command line, whole: the helper adds nothing |
| `--cpus N`, `--mem MIB` | |

Before it makes the VM the helper sets its own limits and shuts itself in the Seatbelt profile it was built with
(`src/profile.sb`): its own files, its three sockets and nothing else of the Mac.

**Descriptors.** stdin is held open by the runner: its end means the runner is gone, and the
helper exits 9 at once, guest and all. Nothing is written to it. Before it serves the guest's first read of a disk the helper gives up Mach messages for good and says `helper: released` on stderr, or exits 8. No command
reaches the guest before that line, and a boot without it within 5 s of the agent's ready has failed. stdout is the guest's console (hvc0) and nothing else. stderr is
words alone, a line each: the helper's own begin with `helper: `, and libkrun's log has its own form (errors, unless `RUST_LOG`
says more) and may name a number that the guest chose. The runner logs a bounded count of them, escaped.

**Sockets**, all in `--dir`, all byte streams with no preamble. A half-close is passed on as one, each way; a
connection's end at one side is its end at the other.

- `agent.sock`: the helper listens; each connection is a new one to the guest's vsock port 2500. If nothing
  listens there yet, the connection is closed, and the runner asks again. It is made by the helper's own process,
  since the runner checks its peer's pid and uid.
- `proxy.sock`, `cap.sock`: the runner's side listens. Each guest connection to the host's port 1080 or 1081 is a
  new connection to it. If `cap.sock` is not there, the guest's connection is refused and nothing else happens.
- No other vsock port, no network device, no shared directory, no guest-to-guest path.

**End.** When the guest powers off or resets, the helper exits: 0, or 42 where it can tell a reset. It never boots
again. 2: its arguments; 6 or 7: the VM did not run, or could not be made; 8: its limits or its profile were not
taken; 101: a panic, in whatever thread. A bad memory access or an abort is a signal's end, at once. The runner takes every end as the guest's end. SIGKILL ends the VM too, whatever process it
runs in, within 5 s.

**Bounds.** At most 256 connections at once over all ports, each with a bounded buffer: a guest that opens more has them
refused, never the helper's memory grown without end.

**Building it.** On a Mac with Apple silicon, from the repository's root:

```
cargo build --release --locked -p hostside-vm
codesign --sign - --force --options runtime --entitlements crates/vm/hv.entitlements target/release/hostside-vm
```

Without the entitlement macOS lets it make no VM, and it ends with 6 or 7; a copy that something changed must be signed again.

libkrun is crates.io's own 2.0.0, unpatched: `Cargo.lock` has its checksum. Its threads, and std's under it, must not wait by a Mach message
once the guest runs, and that is seen to at the link (`src/waits.rs`), not by a patch. The wall does not rest on it: before the guest's first
read of a disk the helper gives the messages up, tries one, and exits 8 unless it is refused. A libkrun that needed one after that would
be refused it too, and its guest might fail or hang, within the same walls.

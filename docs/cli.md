# hostside, the command-line client

`hostside` is a client for the broker's `/v1` API ([SPEC.md](../SPEC.md)) on
your client's own Unix socket: sandboxes, commands in them, files in and out,
a forward to a service inside one, and an interactive shell. It uses the API
as it is, so it can do nothing a client of the socket could not do with
`curl`. `hostside schema` describes the whole command line to a program as
one JSON document, and `hostside --eli5` explains it to a person (*Help, the
schema, completions*).

## Install

The script `scripts/install.sh` installs it to `/usr/local/bin/hostside`,
mode 0755, root-owned. It is also built with the workspace:

```sh
cargo build --release --locked
install -m 0755 target/release/hostside ~/.local/bin/    # or anywhere on your PATH
```

Every client user on the host runs `hostside` to connect to the client's socket.

## The socket

The socket is the identity: whoever may connect to a client's socket is that
client, and there is no token ([README.md](../README.md), *Identity is the
listener*). `hostside` takes the first of:

1. `--sock PATH`;
2. `$HOSTSIDE_SOCK`;
3. `/run/hostside/$USER/api.sock`, if it exists.

With none of them it says which to set, and exits 1 (an attached `run`, `logs` and
`shell` exit 255 for it, as for any failure of theirs). Against a held stack
(`HOSTSIDE_HOLD=1 scripts/kvm_proof.sh`, [README.md](../README.md), *Try it*):

```sh
export HOSTSIDE_SOCK=$HOSTSIDE_HOLD_DIR/dev/api.sock
```

## Output and exit status

Output is for a person by default: aligned columns, sizes in KiB, MiB and
GiB, durations as `4m30s`, times as how long ago or how soon. `--json` prints
the broker's JSON as it came instead (for `run`, `logs` and `console`, its
ND-JSON lines), and on a refusal also prints the broker's error body on stdout.

A refusal is one line on stderr, the broker's code and message, with its
extra fields and the HTTP status:

```
hostside: broker_quota: the client's running cap is reached (cap: running, scope: client) [HTTP 403]
hostside: broker_grant_refused: the grant "git.push" was refused: unknown_capability (not on this host's menu) (grant: git.push, word: unknown_capability) [HTTP 409]
```

The second is a create whose grant the host's gateway refused: `grant` is
one the create named, `word` the gateway's reason or `unavailable` (the
runner has no capability setup), and the message carries a short gloss.

| exit | when |
|---|---|
| 0 | done |
| 1 | the broker refused, or could not be reached: every command but an attached `run`, `logs` and `shell`, which exit 255 for it (`forward`: its listener could not be set up; `console`: also a stream that broke) |
| 2 | a usage error |
| the command's own | `run`, `logs` and `shell` exit with the command's exit status (`shell`: 128 + n for a command ended by signal n) |
| 124 | `run` or `logs`: the command reached its timeout and was killed |
| 127 | `run` or `logs`: the command could not be started (no exit code); `shell`: the image has no `/usr/local/bin/hostside-pty` |
| 129, 131, 143 | `shell`: hostside itself was ended by SIGHUP (or the local terminal's input ended), SIGQUIT or SIGTERM, before the session opened or during it; the shell there was hung up |
| 130 | `run`: interrupted by Ctrl-C (the command was sent SIGTERM); `shell`: ended by SIGINT, as above |
| 255 | an attached `run`, `logs` and `shell`: hostside, the broker or the stream failed (as ssh does): no socket, a refusal before the stream, an error line on the stream, a stream that broke; `shell` also when it disconnected (`~.`) |

Durations are `90` (seconds), `500ms`, `30s`, `10m`, `2h`, `1h30m`, `2d`.
Sizes are `512M`, `512MiB`, `2G`, `1.5GiB` (all 1024-based); for `--mem` and
`--disk` a bare number is MiB. Sizes are shown in MiB and GiB.

## Help, the schema, completions

`hostside --help` and `hostside COMMAND --help` are terse, for agents and
engineers: the usage, and one line per command or flag. `--eli5` says it in
plain words instead: what the command does, an example or two, what to watch
for, and its exit codes. It works alone (`hostside --eli5`, `hostside run
--eli5`), before the command word too (`hostside --eli5 run`), and with `help`
(`hostside help run --eli5`). Of `-h`, `--help` and `--eli5`, the first on the
line is the one that prints. `hostside help COMMAND` is `hostside COMMAND
--help`. A `--eli5` that is an option's value (`--task --eli5`) or a word of
run's or shell's command is not the flag.

`hostside schema` prints one JSON document that describes the whole command
line for a program: the version, the socket rule, the environment variables,
the exit codes, the duration and size syntax, the root's own flag (`-V`)
beside the global ones (`--sock`, `--json`, `-h`/`--help`, `--eli5`), and for every command its description, its
positionals (name, required, repeated, whether it takes everything after it,
its possible values, its default) and its flags (long, short, value name,
repeated, possible values, conflicts, requires, default), the groups that are
a rule (`grants`: one of its three ways), what stdout carries without
`--json` and with it, and its exit codes. A conflict is listed on both of its
flags; a default is `null` for a flag, and for an option the broker's to
decide (the help says which) unless hostside applies one (`kill --signal
TERM`); an exit code is a number, or `null` for the command's own exit
status, which is no one number. The commands, positionals, flags and groups
are read from the parser itself, so they cannot drift from it.

```sh
hostside schema | jq '.commands.run.flags[].long'
```

`hostside completions SHELL` prints a completion script for bash, zsh, fish,
elvish or PowerShell. Install it once, for your shell:

```sh
hostside completions bash > ~/.local/share/bash-completion/completions/hostside
hostside completions zsh > "${fpath[1]}/_hostside"        # and start a new zsh
hostside completions fish > ~/.config/fish/completions/hostside.fish
hostside completions elvish > ~/.elvish/completions/hostside.elv
hostside completions powershell >> $PROFILE
```

A misspelt command is answered with the similar ones (`hostside sho`: `stop`,
`show`) and exit 2. A usage error is one of clap's: its line, the usage, and
the way to the help. Help and usage errors are styled on a terminal and plain
elsewhere, or with `NO_COLOR` set (`CLICOLOR_FORCE` styles them anyway).
hostside's own error lines (`hostside: code: message ...`) are always plain
and one line, for scripts.

## Commands

**`status`**: your client's profiles, grants and grant sets, caps and usage
(environments among them: how many you hold, and the most you may).

```sh
hostside status
```

**`ls`**, **`show BOX`**: your sandboxes, or one in full. `ls -q` prints the
names alone, one per line, for scripts and completions (`for b in $(hostside
ls -q)`). `show` of a sandbox made from an environment has a line
`environment  rust-base@7`: the environment and the build it copied.

```sh
hostside ls
hostside ls -q
hostside show sw-dev-1
```

**`new`**: creates a sandbox, waits until it runs, and prints its name, so
`box=$(hostside new)` works. It says on stderr when the sandbox ends
(`expires in 5m (--timeout to change)`), unless you gave `--timeout` or
`--json`. `--task TEXT` (a label of yours: 1 to 32 of `a-z`,
`0-9` and `-`, the broker's rule; hostside checks it, so any other is a usage
error), `--profile NAME`, `--keep` (a
persistent sandbox: its workspace is kept when it stops), `--no-keep` (not
kept: `"persistent": false`, over an environment's default that keeps; not
with `--keep` or `--keep-for`), `--keep-for
DURATION` (how long a stopped kept workspace lasts), `--vcpus N`, `--mem
SIZE`, `--disk SIZE`, `--timeout DURATION` (the session's), `--grant NAME`
(repeated) or `--grant-set NAME` or `--no-grants`, `--env NAME=VALUE`
(repeated), `--git URL [--rev REV] [--depth N]` (a public clone into
`/work/sandbox`), `--from BOX` (a copy of a stopped kept sandbox),
`--environment NAME` (a copy of one of your environments, with its defaults;
below). Of `--git`, `--from` and `--environment`, the one that comes last
wins. hostside
sends only what you give: what you leave out (sizes, the session's time, the
profile, the grants) comes from the broker's config for your client, or from
the environment's defaults, and what
you give the broker may clamp (SPEC.md, *Limits*).

```sh
box=$(hostside new --task review --keep --mem 2G --timeout 30m --grant-set work)
box=$(hostside new --environment rust-base --disk 12G)
box=$(hostside new --environment rust-base --no-keep)
```

With `--environment`, a flag you give replaces the environment's default for
it, and some go together (SPEC.md, *A create from an environment*):
`--keep`, `--no-keep` and `--keep-for` take nothing of the default's keeping,
so `--keep-for` alone is a sandbox that is not kept, which the broker
refuses (give `--keep --keep-for 2d`); any grant option takes nothing of the
default's grants. `--disk` is at least the environment's size: a larger one
grows the copy, a smaller one is `broker_bad_request`. An environment you do
not have is `broker_not_found`.

**`run BOX [OPTIONS] CMD [ARGS...]`**: runs a command and streams its stdout
and stderr to yours as they come; exits with its exit status. Everything from
the first word after `BOX` that is not an option belongs to the command (use
`--` before a command that starts with `-`). `--cwd DIR`, `--env
NAME=VALUE`, `--sudo`, `--timeout DURATION`, `--detach` (prints the
command's id). A stream that ends in an error line (`broker_stream_cap`) or a
timeout says so on stderr and exits non-zero. A refusal before the stream
(`broker_not_running`, as an HTTP error answer) is one line on stderr and
exit 255.

```sh
hostside run sw-dev-1 -- npm test
hostside run sw-dev-1 --sudo --env DEBIAN_FRONTEND=noninteractive -- apt-get install -y jq
```

Ctrl-C stops the command too, as ssh does: hostside sends it SIGTERM, waits
up to 3 s for its end, says in one line what happened, and exits 130. It
takes the command's id from the response's `Broker-Command-Id` header (a
Ctrl-C before the broker's answer waits for it, up to 30 s, since the command
may be starting). Against an older broker without that header, it falls back
to finding the one command whose start the broker recorded while the run's
request was on its way (if that command has already ended, or no such command
or more than one is found, it stops none and says so). A second Ctrl-C, or a
kill that fails, just exits. Any other way hostside ends (SIGTERM, a lost
connection) leaves the command running, as every command is the guest's to
keep (SPEC.md, *Commands*): `hostside cmds` finds it and `hostside kill`
stops it.

**`cmds BOX [ID]`**, **`logs BOX ID [--tail SIZE]`**, **`kill BOX ID
[--signal SIG]`**: the sandbox's commands (newest first), one of them, its
output (followed while it runs; it exits with the command's status when the
command ends, as `run` does), and a signal
(`TERM` by default; a number or a name).

```sh
id=$(hostside run sw-dev-1 --detach -- make -j2)
hostside logs sw-dev-1 "$id" --tail 4K
hostside kill sw-dev-1 "$id" --signal INT
```

**`console BOX [--tail SIZE]`**: the sandbox's serial console, as the host
keeps it: the kernel's and the boot's lines, and a crash's last words, across
a persistent sandbox's resumes (each boot begun by a line
`hostside-runner: boot at <time>`). It is read once, not followed: at most the most recent part the host keeps (1 MiB
by default), or its last `SIZE` bytes. It answers while the sandbox runs,
while it is stopped, and for a while after it ends and is deleted (a day by
default; the `stopped` or `done` notice's `logs_until` says until when), so
a crash's cause can be read after the broker has deleted the sandbox. When
the console's start is left out, a line on stderr says so (`--json` prints
the lines as they came, the last `{"cut": true}`). A sandbox past its time
is `broker_not_found`; one whose console the host dropped early (its room
for them was full) is `broker_logs_gone`. Exit 0, or 1 for a refusal or a
stream that broke (SPEC.md, *The console*).

```sh
hostside console sw-dev-1 --tail 4K
```

**`network BOX`**: what the sandbox's session asked of the network, as the
host counted it: each name its proxy granted or refused (with the refusal's
word, such as `not_allowed`), the names past the first 256 together as
`(others)`, and each capability's calls, granted or refused. A name that
the runner's TLS name check (`tls_name_check = "log"`) would have refused
has a `WARNED` column, by the same words (`tls_name`, …): the connection
went through. While the
sandbox runs, the running session's, read now; once it has stopped, its
last session's; and, like the console, for a while after it ends and is
deleted (until its `logs_until`). A first line says which, then the names
as columns, then the capabilities if any were called; `--json` prints the
broker's `{"live", "names", "caps"}`. A sandbox past its time is
`broker_not_found`; one whose end kept no counts (a guest the host lost, or
counts the host lost: a runner's restart, a proxy or a gateway that never
gave them, an end taken up after the first had taken them) is
`broker_logs_gone`. Exit 0, or 1 for a refusal (SPEC.md, *The network
counts*).

```
$ hostside network sw-dev-1
the running session, counted now

NAME                GRANTED  REFUSED
(others)            0        not_allowed 12
pastebin.com        0        not_allowed 3
registry.npmjs.org  41       -

CAPABILITY  GRANTED  REFUSED
github.pr   2        too_large 1
```

**`cp SRC DST`**: one side is `BOX:PATH`.

- In: a file, or a directory with everything under it: files, directories
  and symlinks (a fifo, socket or device stops the copy before a byte is
  sent; the sandbox refuses the whole upload, as `escape`, when a symlink's
  target leads out of what is copied). It goes up as one tar.gz (`PUT …/files`), which the sandbox
  unpacks and merges into what is there. `PATH` ending in `/` is a directory
  to copy into, under the local name; otherwise `PATH` is the copy's own name.
  A relative `PATH` is under `/work/sandbox`. Modes are kept (at most `0777`);
  the owner is the sandbox user. Refused while the sandbox's profile is
  allow-all, and up to the client's upload cap (`hostside status`). An upload
  marks the sandbox tainted where the client's `uploads_taint` is on (SPEC.md,
  *State*).
- Out: one regular file (the API reads files, not directories, and never
  follows a symlink). `LOCAL` may be a directory to copy into. The file is
  written aside and renamed at the end, so a transfer that breaks leaves no
  short file behind.
- `-` is stdin (read whole) or stdout.

```sh
hostside cp ./src sw-dev-1:/work/sandbox/
hostside cp sw-dev-1:coverage/report.txt .
hostside cp sw-dev-1:out.json - | jq .
```

**`profile BOX PROFILE`**, **`grants BOX ...`**, **`extend BOX
[DURATION]`**: a network profile (your client's rule decides which moves it
allows), the capability grants (`--grant NAME`, repeated, or `--grant-set
NAME`, or `--no-grants`), and the session's expiry (by `DURATION`, or with
none given by your client's extend cap as `hostside status` shows it; clamped
to the extend cap and to what is left of the session's lifetime).

```sh
hostside profile sw-dev-1 deny-all
hostside extend sw-dev-1 15m
```

**`stop BOX`**, **`resume BOX`**, **`rm BOX`**: stop it (it prints what the
session used; a kept sandbox keeps its workspace, and a sandbox that is not
kept is gone), boot a kept one again (`--disk SIZE` grows it; the grant
options select among those it had), and delete it with its workspace.

```sh
hostside stop sw-dev-1 && hostside resume sw-dev-1
hostside rm sw-dev-1
```

**`protect BOX`**, **`unprotect BOX`**: protect a stopped kept sandbox as a
template, or lift it. While it is protected you cannot resume or delete it
(`broker_protected`), no expiry or unused time deletes it (protecting clears
any expiry it had, and unprotecting does not bring it back), and the broker
reclaims it last when disk is short. `hostside new --from BOX` still copies
it, and the copy is not protected. Protected sandboxes count against your
client's `protected_max` (`hostside status` shows it) and not against its
kept-sandbox limit; unprotecting one needs a place among the kept (with none allowed, or none free, the operator's `hostsided control unprotect` lifts it). They print
the one line `changed` prints, with `protected` at its end while it is.

```sh
hostside stop sw-dev-1 && hostside protect sw-dev-1
hostside new --from sw-dev-1
hostside unprotect sw-dev-1
```

**`environment save NAME BOX [OPTIONS]`**, **`environment ls`**,
**`environment show NAME`**, **`environment rm NAME`**: your environments, a
named starting point for sandboxes (SPEC.md, *Environments*). The noun is
spelled out because `--env` sets a variable.

- `save` makes the environment `NAME` from `BOX`, a stopped kept sandbox of
  yours, or replaces the one of that name (`PUT /v1/environments/NAME`).
  Nothing is copied: the sandbox's workspace becomes the environment's disk,
  and the sandbox is deleted. `NAME` is 1 to 40 of `a-z`, `0-9` and `-`,
  starting with a letter or a digit (the broker's rule; hostside checks it
  wherever it takes an environment's name, `new --environment` included, so
  any other is a usage error). The options are the defaults of the
  sandboxes made from it, each sent only when given: `--profile NAME`,
  `--grant NAME` (repeated) or `--grant-set NAME` or `--no-grants`, `--vcpus
  N`, `--mem SIZE`, `--timeout DURATION`, `--keep` and `--keep-for DURATION`.
  Without a grant option the sandboxes made from it get your client's
  default grant set; under `tighten-only`, from a sandbox with no grants,
  that can be refused (`broker_widen`), and `--no-grants` is the way through.
  It prints one line, the name, its build and whether it was made or
  replaced (`rust-base  build 7  made`); with `--json`, the environment as it
  came. A refusal seals nothing and leaves the sandbox as it was, unless it
  is `broker_upstream` or `broker_internal`: then the broker may have sealed
  the sandbox's disk and not made the environment, and such a sandbox will
  not resume (`broker_refused`). Run `save` again to finish it, or delete
  the sandbox (`hostside rm BOX`). If hostside loses the answer, run `save`
  again too: once the first has landed it is `broker_not_owner` (the sandbox
  is gone), and `environment show NAME` names the sandbox it was made from.
- `ls` lists them, one line each: name, build, disk (used and size), whether
  it is stale (`yes`, `no` or `-` when the broker cannot tell), when it was
  built, and what it was built on (`NAME@BUILD`). With none, it says `no
  environments`.
- `show NAME` prints one as `key  value` lines: name, build, built, made
  from, built on, base image (its first 12 hex), recipe (its first 12 hex),
  disk, stale, and one line per default (`default profile  deps-rust`).
- `rm NAME` deletes it and its disk, and prints nothing. It waits for creates
  from it already under way. Sandboxes made from it keep their own disks.

`show` and `rm` of a name you do not have are `broker_not_found`. Exit 0; 1
the broker refused, or could not be reached; 2 a usage error.

```sh
hostside stop sw-dev-1
hostside environment save rust-base sw-dev-1 --profile deps-rust --no-grants --mem 1536M
hostside environment ls
hostside new --environment rust-base
hostside environment rm rust-base
```

**`forward BOX TARGET [--listen-tcp ADDR | --listen-unix PATH]`**: a local
listener whose every connection is a stream of its own (`POST …/stream`) to
`TARGET` in the sandbox: a TCP port on the guest's loopback (neither 1080 nor
2500), or a Unix socket's path under `/work/` or `/run/`. It does what
[scripts/hostside_forward.py](../scripts/hostside_forward.py) does: half-close travels
both ways, and both sockets are closed however a stream ends. Anyone who can
connect to the listener reaches the service, so `--listen-tcp` takes loopback
addresses alone (`127.0.0.1:PORT`, `[::1]:PORT`, `localhost`; port 0 picks
one, and `--listen-unix` makes its socket 0600 from its first moment and
removes it at the end. For a port `TARGET` the default listener is `127.0.0.1`
and the same port; a socket `TARGET` needs `--listen-unix` or `--listen-tcp`.
Each open connection holds one of the client's long-call slots. It exits 1
only when the listener cannot be set up; a stream the broker refuses or that
fails is logged on stderr (`hostside forward: stream 1: refused: ...`) and
the listener goes on. Ctrl-C (or SIGTERM, or SIGHUP) stops it, exit 0.

```sh
hostside run sw-dev-1 --detach -- python3 -m http.server 8080 --bind 127.0.0.1
hostside forward sw-dev-1 8080 &
curl http://127.0.0.1:8080/
```

## A build in a sandbox

Ask for the size up front: a running sandbox cannot be resized (`resume --disk`
grows a kept one once stopped), and what you ask is bounded by your client's
caps, which `hostside status` shows (`vcpus a sandbox`, `memory a sandbox`,
`disk a sandbox`, `session at most`): vCPUs and the timeout are clamped to them,
memory or disk over them refused (`broker_quota`, exit 1). Fetch on a dependency
profile, then move back to `deny-all` to build and test with the network closed
(your client's rule decides which moves it allows; `tighten-only`, the default,
only narrows, so create on the profile you need first):

```sh
box=$(hostside new --task build --mem 4G --disk 8G --vcpus 2 --timeout 1h --profile deps-rust)
hostside run "$box" -- cargo fetch
hostside profile "$box" deny-all
hostside run "$box" -- cargo build --locked
```

Run a long job with `run --detach` and wait with `logs`, which follows the
output and exits with the command's status when it ends. The command does not
depend on your connection: if `logs` is cut off, the output stays in the
sandbox and `logs` again picks it up. `--tail` starts from the end, so what is
already written does not count against the output cap (`output at most`; past
it the read ends, `logs` exits 255, and the command runs on: `logs --tail`
picks it up again).

```sh
id=$(hostside run "$box" --detach -- cargo test --workspace)
hostside logs "$box" "$id" --tail 4K      # exits with cargo's status (255 past the cap)
```

When a build dies strangely (a linker killed by signal 7, "Bus error"), check
the free space first: `hostside show "$box"` says on its `disk` line `8 GiB
(7.1 GiB used, 900 MiB free in /work)`. A whole-workspace Rust debug build can
exceed 8 GiB of disk; for one such build, no debug info and no incremental
artifacts cut it from over 7 GiB to 1.4 GiB:

```sh
hostside run "$box" --env CARGO_PROFILE_DEV_DEBUG=0 --env CARGO_PROFILE_TEST_DEBUG=0 --env CARGO_INCREMENTAL=0 -- cargo build
```

The image's Rust toolchain has one target, the guest's own
(`x86_64-unknown-linux-gnu`), and it is on the read-only root, so a target
cannot be added to it in a sandbox: a build for `x86_64-unknown-linux-musl`
does not run there.
[CONTRIBUTING.md](../CONTRIBUTING.md) says which of hostside's own checks run
in one.

## The shell

```sh
hostside shell sw-dev-1                  # bash -l
hostside shell sw-dev-1 --sudo -- htop   # any command, on a terminal, as root
```

`hostside shell BOX [--cwd DIR] [--env NAME=VALUE]... [--sudo] [--timeout
DURATION] [-- CMD...]` is an interactive terminal in the sandbox, like `ssh`:

- Your terminal is in raw mode for the session, so Ctrl-C, Ctrl-Z, Ctrl-D
  and the rest go to the sandbox. It is restored when hostside ends, on
  every way out it can see: the shell's exit, `~.`, an error, a panic, and
  SIGTERM, SIGHUP, SIGINT or SIGQUIT sent to it. (A `kill -9` cannot be
  seen: `reset` fixes the terminal then.)
- `~.` first on a line disconnects; `~~` sends one `~`. There is no other
  escape.
- It exits with the shell's exit status (128 + n for a shell ended by signal
  n), 128 + n when hostside itself was ended by signal n (143 for SIGTERM,
  130 for SIGINT), 255 when it disconnected or failed (no socket, a
  refusal), and 127 when the sandbox's image has no `hostside-pty`.
- `TERM` is yours (else `xterm-256color`), and the initial size is your
  terminal's. A resize (SIGWINCH) is sent on as it happens.
- A stop signal (Ctrl-C included) while the session is being set up stops
  hostside and the helper both; so does any failure to open the session.

How it works, with no change to the broker or the guest agent:

1. A small static helper
   ([crates/cli/src/bin/hostside_pty.rs](../crates/cli/src/bin/hostside_pty.rs),
   installed at `/usr/local/bin/hostside-pty` in the sandbox image) is started
   as a **detached command**. It lives in the image rather than being uploaded:
   an upload would mark the sandbox tainted and is refused on an allow-all
   profile.
2. The helper `lstat`s `/work` and refuses to run unless it is a real
   directory (not a symlink) owned by root with the sticky bit set (as the
   guest agent makes `/work`, mode `1777`, like `/tmp`) or owned by the
   helper's own uid (and not world-writable without sticky). Because a
   root-owned sticky directory lets only root or an entry's own uid rename or
   unlink entries in it, no other guest user can swap or remove what the
   helper puts there. Inside `/work`, the helper creates a fresh private
   directory `/work/.hostside-XXXXXX` with `mkdtemp(3)` (mode `0700`, owned
   by the helper's user), listens there on a socket with a random name made
   `0600`, prints a ready line carrying the socket's full path (which
   hostside reads from the command's log), and takes exactly one connection.
   Then it removes the socket and its private directory (and does so on every
   way out) and starts the shell on a new pseudo-terminal, with the command's
   user, directory and environment.
3. hostside opens that socket as a `/stream`, and both ends speak small
   frames: bytes either way, a window size, and at the end the shell's exit
   status.
4. When the shell exits, the helper sends what it printed last and its
   status, and exits with it. When the connection ends first (`~.`, a lost
   connection, hostside killed), it hangs the shell up (SIGHUP to its process
   group, then SIGKILL after 3 s). It leaves no files.

What it costs and what to know:

- **It needs an image built with `/usr/local/bin/hostside-pty`** (no `python3`
  is needed in the sandbox). Without it, hostside says so and exits 127.
- **The helper is a detached command**: it is in `hostside cmds`, it counts
  against the eight a guest runs at once, it needs a writable `/work` for
  its socket, and its end sends your client a `done` notice
  (`cmd_finished`), as any detached command's does. Its arguments (its
  socket path, terminal size and shell command) are in the broker's audit as
  any command's are. The open stream holds one long-call slot.
- **Anything in the guest that runs as the shell's user (or as root) could
  connect to the helper's socket before hostside does**, in the moment
  between the ready line and hostside's connection. It would get a shell as
  that same user, which it already is, and hostside would fail to connect and
  say so. The helper serves only your own sandbox, and adds no power: a
  caller of the socket can already run any command there.
- **The shell lasts as long as the sandbox's session**: at its expiry the
  guest stops, and the shell with it. `hostside extend` moves the expiry.
  The idle stop does not end it: the helper is a running command, and a
  sandbox with one is not idle (SPEC.md, *Idle*).
- A `--timeout` is the helper's command's: at it the helper is killed, and
  the shell is hung up (SIGHUP, as when a terminal closes; a program that
  ignores SIGHUP runs on until the session ends).
- **Not handled**: a session cannot be reattached after a disconnect (the
  shell is hung up); no agent or X11 forwarding, no port forwarding inside
  the session (use `hostside forward`); no escapes besides `~.` and `~~`. A
  resize made while the session is being set up is sent once it is open.
  When stdin is not a terminal, nothing is in raw mode, the escape is off,
  and the end of stdin is sent as one Ctrl-D.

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
3. `/run/hostside/$USER/api.sock`, if it exists. On a Mac it is
   `~/.hostside/api.sock` instead, the place for a forwarded socket or a link
   to one ([mac.md](mac.md)). It is refused when it, its directory or what the link
   leads to belongs to another user, when the directory's mode lets others write in it, and when
   the program listening on it runs as another user (root apart).

With none of them it says which to set, and exits 1 (an attached `run`, `logs` and
`shell` exit 255 for it, as for any failure of theirs; `environment build`
looks for it at its step 2, after the recipe). Against a held stack
(`HOSTSIDE_HOLD=1 scripts/kvm_proof.sh`, [README.md](../README.md), *Try it*):

```sh
export HOSTSIDE_SOCK=$HOSTSIDE_HOLD_DIR/dev/api.sock
```

From 0.5.0 on, both also take `ssh://[user@]host[:port]`, that user's own socket on another
host: each connection is one `ssh` with your own config, keys and `known_hosts`,
which runs `hostside` there, so it must be on the `PATH` ([remote.md](remote.md)).
The address is in that form or refused (exit as for no socket), before any ssh is
started; and what ssh asks, it asks on the terminal.

A socket forwarded over SSH is a path like any other. A forward that has ended leaves its socket file
behind, so when the file is there and nothing listens on it, the
`cannot connect to the broker` message has a second line that says so and
names the two likely causes: the tunnel has ended, or `hostsided` is not
running.

## Output and exit status

Output is for a person by default: aligned columns, sizes in KiB, MiB and
GiB, durations as `4m30s`, times as how long ago or how soon. `--json` prints
the broker's JSON as it came instead (for `run`, `logs` and `console`, its
ND-JSON lines), and on a refusal also prints the broker's error body on stdout
(`environment build` prints one object of its own for every failure but a
usage error, *environment build*; `up` prints one of its own on success too,
*up*; `capabilities` and its `import` and `review` ask no broker, and print
hostside's own object, *Your own capabilities*; `git push` and `git fetch` print one of
their own on success too, and a broker's refusal is still the broker's own
answer, *git push*).

Text the guest or the broker supplies is escaped on its way to the terminal,
by two escapings. A refusal's line, a single-line summary and a console's text
on a terminal keep every printable character (Unicode included) as it is and
escape only what could move the cursor or reorder the line it sits in: control
characters (0x00–0x1f and 0x7f–0x9f) as `\xNN` and the invisible formatting
ones (bidirectional marks and overrides, zero-width characters and the
byte-order mark) as `\u{hex}` — a console read keeps newline and tab as the
line and indent they are, and on a pipe prints its text as it came. Table
cells and a build's status lines are escaped for display instead: backslash as
`\\`, newline, carriage return and tab by name, other ASCII control characters
as `\xNN`, and every non-ASCII character — printable Unicode included — as
`\u{hex}`, so a cell stays one line of ASCII whatever came into it. `--json`
prints the text as it came.

A refusal is one line on stderr, the broker's code and message, with its
extra fields and the HTTP status:

```
hostside: broker_quota: the client's running cap is reached (cap: running, scope: client) [HTTP 403]
hostside: broker_grant_refused: the grant "git.push" was refused: unknown_capability (not on this host's menu) (grant: git.push, word: unknown_capability) [HTTP 409]
```

The second is a create whose grant the host's gateway refused: `grant` is
one the create named, `word` the gateway's reason or `unavailable` (the
runner has no capability setup), and the message carries a short gloss.

Some refusals carry a hint: one more line on stderr, `hostside: hint: …`,
naming what to do next, keyed once in the client on the refusal's code and
its structured fields (`cap` for a `broker_quota`, `word` for a
`broker_grant_refused`, `upstream_code` for a `broker_upstream`; the few
wordings some codes carry are told apart by the words of the message). A hint
says what a command does or what a cap counts, in words that are true
whatever the sandbox's state — the client cannot see kept, protected, held —
and promises no outcome for the sandbox in question; a refusal whose message
already names the step (`… is stopped; resume it first`) carries none. The
running cap says it is the budget group's, that `hostside ls` lists yours,
and that a place frees when one ends; the same cap when calls are already
waiting for a place, or a wait ran out, at `--wait DURATION` (on `new`,
`resume` and `up`) instead; the drain cap (`cap: draining`) says the operator has stopped new sandboxes
for now and that `--wait DURATION` waits until it ends; the workspaces cap says a workspace is a sandbox
or an environment, that `hostside ls` and `hostside environment ls` list
yours, and that removing one frees a place; a CPU cap says it is the host's
budget and the operator's to raise; a sandbox that is not there points at
`hostside ls`; a new one refused because the last was not kept, or one whose
guest is gone, at `hostside new`; one whose session ended on its own at a
`stop`, which records the end once the guest's halt is done; a held one at
the operator; a full workspace at deleting files in it; a
detached command on an unwritable workspace at running it attached; a grant
the host has none of at `hostside status` and `hostside capabilities`; and a
boot that failed on the host at trying again. The persistent cap's hint stays
where it was (only `new` and `up` print it, since it names their
`--no-keep`). No hint is printed with `--json`, this one included.

An answer that is not a refusal of a hostside broker in its recognisable
form — the JSON object every broker refusal carries, `error` with its `code`
and `message` — is said in one line with its status and the first 200
characters of the body, escaped, the bound taken after the escaping, and
says what it means: a proxy in front of the broker, or another program on
that socket, answered.

| exit | when |
|---|---|
| 0 | done |
| 1 | the broker refused, or could not be reached: every command but an attached `run`, `logs` and `shell`, which exit 255 for it (`forward`: its listener could not be set up; `console`: also a stream that broke; `environment build`: 4 where what a create or the save did is not known, below; `git push` and `git fetch`: also a refusal of hostside's own, *git push*, below) |
| 2 | a usage error (`environment build`: also the recipe refused; `up`: also not in a git checkout, no recipe, no name for the environment, another project's environment of that name, or the recipe refused; `git push`: `--history` out of range) |
| the command's own | `run`, `logs` and `shell` exit with the command's exit status (`shell`: 128 + n for a command ended by signal n); `logs --no-follow` of a command that still runs exits 0 |
| 124 | `run` or `logs`: the command reached its timeout and was killed |
| 127 | `run` or `logs`: the command could not be started (no exit code); `shell`: the image has no `/usr/local/bin/hostside-pty` |
| 3, 4 | `environment build` and `up`: a command of the build ended without success (3), or what a create or the save did is not known (4); *environment build*, below; `up` also has `git push`'s, below. `git push` and `git fetch`: git failed, locally or in the sandbox, with the end of its output (3); `git push`: a call was sent and not answered once anything may have changed (the upload, the update), so what the sandbox holds is not known (4), and the line says how to look, `hostside run BOX git -C /work/sandbox log -1`; `git fetch` never exits 4; *git push*, below |
| 129, 131, 143 | `shell`: hostside itself was ended by SIGHUP (or the local terminal's input ended), SIGQUIT or SIGTERM, before the session opened or during it; the shell there was hung up |
| 130 | `run`: interrupted by Ctrl-C (the command was sent SIGTERM); `shell`: ended by SIGINT, as above; `environment build` and `up`: Ctrl-C, SIGTERM or SIGHUP; `export` and `import`: Ctrl-C, SIGTERM or SIGHUP (partial file removed and sandbox stopped, or new sandbox deleted); `git push` and `git fetch`: Ctrl-C, SIGTERM or SIGHUP, stopped between two of their steps (a second ends at once) |
| 255 | an attached `run`, `logs` and `shell`: hostside, the broker or the stream failed (as ssh does): no socket, a refusal before the stream, an error line on the stream, a stream that broke; `shell` also when it disconnected (`~.`) |

Durations are `90` (seconds), `500ms`, `30s`, `10m`, `2h`, `1h30m`, `2d`.
Sizes are `512M`, `512MiB`, `2G`, `1.5GiB` (all 1024-based); for `--mem` and
`--disk` a bare number is MiB. Sizes are shown in KiB, MiB and GiB.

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

`hostside --version` (or `-V`) prints `hostside 0.8.0`, with the commit the
program was built from after the version when the build has one:
`hostside 0.8.0 (7d36640)`. Every program of hostside says the same of itself
with `--version`: `hostsided`, `hostside-runner`, `hostside-gateway`,
`hostside-check`, `hostside-proxy` and `hostside-gateway-front`. It reads no
config and needs no root. `hostside status` says the same of the host's
broker on its first line (below).

`hostside schema` prints one JSON document that describes the whole command
line for a program: the version, the socket rule, the environment variables,
the exit codes, the duration and size syntax, the root's own flag (`-V`)
beside the global ones (`--sock`, `--json`, `-h`/`--help`, `--eli5`), and for every command its description, its
positionals (name, required, repeated, whether it takes everything after it,
its possible values, its default) and its flags (long, short, value name, required,
`optional_value`, repeated, possible values, conflicts, requires, default), the groups that are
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

For command output, table headers are bold and some states are coloured when
the output stream is a terminal. `NO_COLOR` set to any value disables this;
piped output and `--json` are plain.

## Your own capabilities

A start asks for names: an environment's or a recipe's (`grants`, needed; `wants`), a stopped sandbox's, and your own `--grant NAME` (granted) and `--hold NAME` (sent, not granted; repeat either). `hostside` looks each up in your own capabilities file (`~/.config/hostside/capabilities.toml`), then in the host's menu (the grants `hostside status` lists); the first that has it supplies it. No start reads a capabilities file from a checkout, and `--own FILE` is gone: `hostside up` does not read a checkout's `.hostside/capabilities.toml`, and says so in one line when there is one. The list is printed on stderr, each name with what gets it, why, its line from the recipe's `[describe]`, and who supplies it (a resume of a stopped sandbox that holds nothing of yours, with neither `--grant` nor `--hold`, reads no file and sends its body as before; it prints its list all the same, every name the host's); the names from your file are printed one row per capability with methods, paths, hosts and key sources; `hostside capabilities` prints every field of their definitions; where a project's list (an environment's, a recipe's, a stopped sandbox's) draws on your file, it is approved once, and its digest covers every definition field, including fields not in the summary (`--trust DIGEST` for a script), as [your own capabilities](capabilities-file.md) says. The digest takes in whose list it is (the checkout's top directory for `up` and `environment build`, the environment's name for `new --environment`, the sandbox's name for a resume) and the host (the broker socket, links resolved), so the same list elsewhere or on another host asks again; one yes approves one project: `up`'s covers the sandbox it makes (a list changed during the build is not sent: run `up` again), and is remembered for the checkout alone, so a later `new --environment` asks for the environment's own. An approval is written to the trusted-capabilities file only once the host accepts a call carrying the list (so a refused or unanswered create or resume remembers nothing and asks again, while a build whose create succeeded keeps the approval even if its setup script fails). On a client the host does not let send capabilities of its own, a name your file supplies is refused before any key source runs, naming it; a wanted name your file alone supplies is left out instead, and the list says so (HS-216); one the menu has too is still refused, until you take it out of your file to get the host's. `--allow-open-key-file` relaxes only the group-or-others permission refusal on a key file for that command.

How the lists meet: a start from an environment with a list, or one that sends something of yours, states its list: the needed names, `--grant`'s, and a set's names in `grants`, and the wanted names someone supplies in `wants` (HS-216; no `wants` key when none is to send). A wanted name you also give with `--grant` is needed, and goes in `grants`. A wanted name nobody supplies is left out before anything is sent, with the line `nobody supplies it: starting without`. The host may leave a wanted name out too, where its limit refuses it (a client under `own-profiles`, say): the start is made all the same, and each name left out prints one line on stderr, `starting without NAME: REASON`, both words escaped. `--json` prints the host's answer as it is, `left_out` and all, and prints no line. Your client's default grant set is not added. A needed name nobody supplies is refused by name. `--hold NAME` for a name the environment grants or wants, or with `--grant NAME`, is a usage error (exit 2): one or the other; so is `--no-grants` where the environment has needed names (with it, the wanted names are left out), and `--trust` where nothing is asked. `--hold NAME` for a name your file does not define, `--grant NAME` that neither has, and a name that two flags would take from two suppliers are refused. A start that names none of this (no list, no flag of these) sends its body as before.

`resume` of a stopped sandbox reads its stored names, each with the supplier it had: a name that was yours is looked up in your file alone and sent again, a name that was the host's stays the host's. If your file no longer has a granted one, the resume is refused by name; a held one is dropped with a line. `--grant` and `--hold` add to them; `--grant-set` and `--no-grants` replace them. A resume of a running sandbox boots nothing and sends nothing of yours: `--hold` there is a usage error, and so is `--grant NAME` for a name your file defines and the sandbox does not hold. `hostside grants BOX --add NAME --remove NAME` grants or takes away names one by one (repeat either; a name the sandbox holds from you or a grant configured for your client), and reads no file; a call in flight under a name taken away ends, and calls under the names that stay go on; `--for DURATION` (`30s`, `5m`, `2h`) with `--add` grants the added names for that long, and then the host takes them away by itself (a name of yours goes back to held), as `--for` with `--grant` does on `grants`, `up`, `new` and `resume`; `--for` in a command with no `--add` or `--grant` name is a usage error (exit 2). The list `--add` and `--remove` write out, and a resume's, keep the limits the sandbox has on the names they keep: each is sent back as the `until` the sandbox showed, unchanged, so it ends when it would have (one that passes while the command is on its way makes the host refuse the change, and nothing changes: run it again); `grants BOX --grant NAME` states the list whole, and its names have no limit but the one its `--for` gives; `--grant-set` and `--no-grants` on a resume replace the names and carry no limit. `--add`, `--remove` and a resume read the sandbox, then write: a change another command makes in between is written over; `--add X` for a name already granted changes nothing of it unless `--for` gives it a new limit; a name already as asked (adding one granted already, removing one not granted) changes nothing and is said in one line on stderr, `X is already granted` or `X is not granted`, exit 0: the other names are changed (with nothing to change, the sandbox is read and not changed, and `--json` prints that read's answer). `--add X --remove X` on one line, and `--hold X --grant X` on `new` or `resume`, are usage errors (exit 2) naming X. `show` prints an `own` line with the names the sandbox holds from your client, running or stopped, and a `describe` it was started with is in its JSON.

`hostside renew BOX [--allow-open-key-file]` needs no file: it reads the names the running sandbox holds from you, looks them up in your file (a name the file no longer has is refused before any key source runs), runs their key sources again, and sends them with the definitions as your file has them now. The host takes the keys only if those definitions are the ones the sandbox holds; if one has changed, nothing is renewed, the sandbox keeps its keys, and the refusal names what changed and says the way on is `hostside stop BOX`, then `hostside resume BOX`. Success prints `BOX keys renewed: UPSTREAMS` with names sorted; `--json` prints nothing for the empty 204 response. A sandbox that holds nothing of yours is refused, and so is a renewal from a client the host does not let send capabilities of its own, before your file is read. A refused renewal leaves the old keys in place. Nothing is asked. There is no automatic refresh.

`hostside capabilities` prints your file's table and every field under each row; `hostside capabilities import FILE [--trust DIGEST]` adds FILE's capabilities to your file once approved; `hostside capabilities review FILE` compares them with yours and changes nothing. None of them asks the broker.

With `--json` each prints one object. No key source is run for it and no key is read: `key` says where a key comes from.

```json
{"capabilities": [
  {"name": "tracker.read",
   "capability": {"upstream": "tracker", "methods": ["GET"], "path_template": "/issues"},
   "upstream": {"base": "https://tracker.example.com", "auth": {"kind": "bearer"}},
   "key": {"helper": "tracker-token", "command": ["pass", "show", "tracker"]}}]}
```

- `capability` and `upstream` are the definitions as your file writes them; a default is not listed. `key` is `{"env": NAME}`, `{"file": PATH}`, `{"helper": NAME, "command": [...]}` (`command` is `null` where `helpers.toml` does not give one), or `null` for no key. With no capabilities the list is empty, and nothing is on stderr.
- `review FILE --json` prints `{"file": FILE, "digest": "sha256:...", "capabilities": [...]}`. Each capability of FILE is as above (a helper by its name alone, since FILE gives no command) with two more keys. `state` is `new` (yours has none of that name), `same` or `different`. `yours` is your own, in the same form without `state`, when it is `different`, and `null` otherwise.
- `import FILE --json` prints review's keys, and `into` (the path of your file), `added` (`true` or `false`) and `lines` (why nothing was added, as on stderr; `[]` when it was). `state` is against your file as it was before. It never asks, on a terminal either: only `--trust` with FILE's `digest` adds anything, and without it the command ends with exit 1 and `added` `false`. When FILE or your own file cannot be read or parsed, stdout has nothing.

## Commands

Use `hostside up --name review` or `hostside new --name review` to choose
an exact name matching `^[a-z0-9][a-z0-9-]{0,39}$`. A name your client has
used is refused even after deletion. Other clients may use the same name.
By default `up` and `new --environment my-project` use the environment
name and a number, for example `my-project-1`. Other creates, including
`new --from` and imports, use your client name and a number. Each client
counts from 1 for each base and skips used names. Existing names still work.

A BOX is a sandbox's name: 1 to 128 of the letters, digits, `-` and `_` (the
broker's rule). Any other is a usage error, exit 2, before anything is sent:
the line on stderr shows what was given, its first 40 characters, and says
`hostside ls` lists the names. The BOX of `cp` (`BOX:PATH`) and of
`new --from` are judged the same way.

**`status`**: first a `host` line, the version and commit of the broker you
are talking to (`host  hostside 0.8.0 (7d36640)`; the commit is left out when
that broker's build has none, and a broker from before the line sends neither
and prints no `host` line). Then what your sandboxes run on, `arch` (`x86_64` or
`aarch64`) and `base image` (the first 12 hex of the hash of the image the host
boots now, with ` (without rust)` after it when that image was built without
its Rust toolchain), each left out when the broker does not know it. A trusted client also has
`host cpu wait  12% over a recent minute (0% is no waiting for a core)`: how busy the host is, everything on it counted
(SPEC.md, *Trusted clients*, `host_cpu_wait_percent`), and no line when it is not known. Then your client's profiles, grants and grant sets, caps and usage
(environments among them: how many you hold, and the most you may). The
profiles are the ones you may name, one alone or several together
(`deny-all`, `allow-all` and a profile configured with a `mode` only alone:
SPEC.md, *Profiles that compose*). They are listed one to a line under
`profiles`, each with what it allows: its hosts as the config lists them
(sorted), `no network` for `deny-all`, `every host` for a profile that allows
them all, and, for any profile that opens the network, how long it stays open
(`closes after 15m`: the profile's own `open_secs`, else the sweep's). A sandbox
on several profiles is held to the smallest of their limits. A broker from before
`profile_networks` sends no such answer, and the names are then on one line.

```text
profiles          deny-all   no network
                  deps-py    files.pythonhosted.org, pypi.org (closes after 15m)
                  open       every host (closes after 15m)
```
 It also prints your waiting creates and
resumes (with the sandbox name for a resume), what room each waits for —
`for running`, `for capacity`, `for disk` when the room it lacks is the host's disks, or `for draining` when
the operator has stopped new sandboxes (*drain*, below) — its
arrival time, wait deadline and how many calls are ahead of it. While the operator's drain is on it prints a
`draining` line with the time it ends, since when, and the operator's reason; none when it is off.

It prints `trusted  yes` for a trusted client (SPEC.md, *Trusted clients*) and `trusted  no` for any other. For a trusted client it prints
a `profile rule` line only when its config writes `widen`, and each limit the client has none of its own
for says where the limit is instead of a number: `the host's` for `vcpus a
sandbox`, `memory a sandbox`, `disk a sandbox` and `session at most` (the
runner's maximum, which the broker does not show; a create over it is
refused, naming it; the operator's runner.toml `[limits]` holds it), `no limit` for `extend at most`, and for the counts
`yes` (`kept sandboxes`), `N (no cap)` (`workspaces`, `protected`,
`environments`). A limit its config writes is printed as for any client.
It also prints `own hosts  yes` when the client may name hosts of its
own (`--allow`, below; SPEC.md, *A client's own hosts*), and `own hosts  no
(profiles written)` when its config writes `profiles` (from the status's
`own_hosts`; a broker from before HS-157 sends none, and then no
`own hosts` line is printed). When the client may not send capabilities of its
own (it is not trusted, or its config writes `profiles` or `widen`: SPEC.md,
*A client's own capabilities*), it also prints `own capabilities  no` with the
reason (`not trusted`, `profiles written`, `widen written`, or `profiles and
widen written`); no line is printed for a client that may.

```sh
hostside status
```

**`ls`**, **`show BOX`**: your sandboxes, or one in full. `ls -q` prints the
names alone, one per line, for scripts and completions (`for b in $(hostside
ls -q)`). `show` of a sandbox made from an environment has a line
`environment  rust-base@7`: the environment and the build it copied. A
sandbox on several profiles shows them joined by `+`, sorted, in `ls`'s
`PROFILE` column and `show`'s `profile` line (`deps-rust+github`). A
sandbox with hosts of its own (`--allow`) has them after its profiles
there, each after a `+` (`github+api.example.com`,
`deny-all+api.example.com`): a profile's name has no dot and a host name
has one, so the two read apart. `show` also has an `allow` line with the hosts alone, joined by `, `.
`show`'s `grants` line, and the one line `grants` and `resume` print, mark
each granted name with who supplied it: `a.read (host)` for a grant of the
host's menu, `notes (client)` for one of your own capabilities (the
sandbox's `own`, which `show` lists on its `own` line too: SPEC.md, *A
client's own capabilities*).
A stopped sandbox's status says why, in `ls` and in `show`'s `status` line:
`stopped (crash)`, `stopped (out_of_memory)`, `stopped (timeout)`,
`stopped (idle)`, and `stopped (stop)` for a stop of your own. It is the
broker's `stopped_reason` (SPEC.md, *The sandbox object*), which `--json`
prints as it is. A sandbox that a broker from before the field stopped has no
reason, and says `stopped` alone.
`ls`'s `EXPIRES` is when the sandbox next goes away by itself: a running one
stops then, and a kept, stopped one is deleted then (its kept disk's expiry).
`-` means it has no expiry; a kept disk with none can still be reclaimed
under disk pressure (SPEC.md, *Sweep*). `no end` is a running session with
none (`--timeout none`): it runs until it is stopped, or the guest ends or is
idle. The create's message, `show`, `resume` and `extend` say `no end` too;
an extend of it is refused (there is no end to move), and after a command's
stream breaks, hostside says the session did not run out of time.

```sh
hostside ls
hostside ls -q
hostside show dev-1
```

`show`'s `base image` line is the image the sandbox last booted on, which
can be another than the host's now; it is left out when the broker has none.

**`new [--name NAME]`**: creates a sandbox, waits until it runs, and prints its name, so
`box=$(hostside new)` works. Unless `--json` is given, it prints one line on stderr: when the
session ends, whether the workspace is kept, and its effective expiry after stopping. `--task TEXT` (a label of yours: 1 to 64 of `a-z`,
`0-9` and `-`, the broker's rule; hostside checks it, so any other is a usage
error), `--profile NAME` (repeated: a sandbox on several profiles reaches
every name any of them allows; at most eight, none twice, and `deny-all`,
`allow-all` and any profile configured with a `mode` only alone: SPEC.md,
*Profiles that compose*; one is sent as `profile`, several as `profiles`,
and the broker judges them, exit 1 for a refusal), `--allow HOST` (repeated:
hosts of your own the sandbox may reach beside its profiles, or alone
with no `--profile`, sent as `allow`; only a trusted client whose config
does not write `profiles` may, `hostside status` says so as `own hosts`,
and the broker refuses any other, exit 1: SPEC.md, *A client's own
hosts*), `--keep [DURATION]` (`keep
D` means the sandbox is disposable: its workspace is deleted D after its last
stop; it stops at most the idle time after its last use. There is no hard
maximum lifetime. Bare `--keep` keeps it with the longest expiry the broker
allows (`snapshot_expiration_max_ms`); there is no time expiry only when that
limit is 0), `--no-keep` (not
kept: `"persistent": false`, over an environment's default that keeps; not
with `--keep`), `--vcpus N`, `--mem
SIZE`, `--disk SIZE`, `--timeout DURATION` (the session's; `none` for no end,
which only a client the operator allows may ask, SPEC.md, *A session with no
end*, and any other is refused, never clamped), `--wait DURATION`
(wait for room), `--grant NAME`
(repeated) or `--grant-set NAME` or `--no-grants`, `--for DURATION` (each
`--grant` name for that long; a usage error without one), `--env NAME=VALUE`
(repeated), `--git URL [--rev REV] [--depth N]` (a public clone into
`/work/sandbox`), `--from BOX` (a copy of a stopped kept sandbox),
`--environment NAME` (a copy of one of your environments, with its defaults;
below), `--killed-first` (the sandbox is the first to go when the host runs
out of memory, sent as `"killed_first": true`; without it, your client's
setting decides. It can only make a sandbox easier to kill, never harder;
a runner that cannot do it refuses the create, exit 1: SPEC.md, *First to
go when memory runs out*). Of `--git`, `--from` and `--environment`, the one that comes last
wins. hostside
sends only what you give: what you leave out (sizes, the session's time, the
profile, the grants) comes from the broker's config for your client, or from
the environment's defaults, and what
you give the broker may clamp (SPEC.md, *Limits*).

`--wait` has the same duration syntax as `--timeout`, at most `1h` (a longer
one is a usage error, exit 2, before anything is sent), and asks the broker to
wait for running or host-capacity room. If no answer has come after two
seconds, hostside writes `hostside: this call may be waiting for room;
hostside status shows it` on stderr. It does not wait for any other refusal.

```sh
box=$(hostside new --task review --keep --mem 2G --timeout 30m --grant-set work)
box=$(hostside new --environment rust-base --disk 12G)
box=$(hostside new --environment rust-base --no-keep)
```

`--git URL` clones a public repository into `/work/sandbox` before the
first command, `--depth N` commits deep (1 by default, so shallow). `--rev
REV` is what is checked out: a branch or a tag by its name, or a commit by
its full id (40 hex digits, or 64 in a sha256 repository), which is fetched
at that depth and checked out detached, with no branch made. An
abbreviated id cannot be fetched: `--rev 55b4163` is taken as a name, and
when no branch or tag has it, the refusal says a full id works. A branch or
tag whose *name* is 40 or 64 hex digits is taken as a commit id instead,
and the create fails as for a commit the server does not have. `hostside
git fetch` reads a sandbox made from a commit by its `HEAD` (the first row
of its table below), and `hostside git push` puts branches into it as into
any sandbox, its `HEAD` staying detached (the output says so); as a shallow
sandbox like one a first push made, both refuse a history it does not
reach. A sha256 one both refuse by name.

```sh
box=$(hostside new --git https://github.com/o/r --rev 55b41638296db59e2f36d0d6465fe1897be33ac5 --depth 50)
hostside run "$box" -- git -C /work/sandbox rev-parse HEAD
```

With no keep flag and no environment keep default, `new` keeps for 1d by
default when the client may keep and `--env` is absent. Use `--no-keep` for a
throwaway; it is the broker's to delete once it has stopped: usually within seconds, with no time promised (it is still listed
until then), and an idle stop can come before the
session ends. `--env` is refused on kept sandboxes, so with no explicit or
environment keep default, `new --env NAME=VALUE` makes a throwaway and says
so on stderr. `--keep --env` is sent and refused by the broker. Disk pressure
can delete a kept workspace sooner (SPEC.md, *Sweep*).

The idle stop comes when nothing has used the sandbox for `idle_secs` (10
minutes in the example config; a client may have its own, and 0 turns the
stop off). Use is a call you make on it by name, a command of its that runs,
an upload, a `forward` or `shell` stream of its that moves (bytes either
way), and the network its guest uses: every name the proxy grants or
refuses and every capability call, as the host counts them. Before an idle
stop the broker reads those counts and leaves a sandbox whose counts rose
alone for another `idle_secs`; a process that keeps polling therefore holds
its sandbox to its deadline. A boot daemon that is merely alive is not use,
so a guest with one and nothing else is stopped at its idle time (SPEC.md,
*Idle*).

With `--environment`, a flag you give replaces the environment's default for
it, and some go together (SPEC.md, *A create from an environment*):
`--keep [DURATION]` and `--no-keep` take nothing of the default's keeping;
bare `--keep` gets the broker's longest expiry allowed (`snapshot_expiration_max_ms`,
no expiry only when that is 0); `--keep DURATION` has the disposable-workspace
meaning above. Where the environment has no list of names (no `grants` and
no `wants`: a `grant_set`, or nothing), any grant option takes nothing of the
default's grants; where it has one, `--grant` and `--grant-set` add to its
names, and `--no-grants` leaves out its wanted ones (*Your own
capabilities*, above). Any `--profile` or `--allow` takes nothing of the
default's network (its profiles and its hosts go together).
`--disk` is at least the environment's size: a larger one grows the copy, a smaller one is `broker_bad_request`. An environment you do
not have is `broker_not_found`.

**`up [--name NAME] [--wait DURATION] [--task TEXT] [--keep [DURATION]] [--no-keep] [--grant NAME]... [--for DURATION] [--hold NAME]... [--trust DIGEST] [--allow-open-key-file]`**: from a git checkout, a workspace
with the checkout's commit in it, in one command. Run it inside a checkout
whose top holds `.hostside/env/recipe.toml` ([recipes.md](recipes.md)). In
order, each step the command of that name, by the same code:

1. The checkout's top and its recipe, `<top>/.hostside/env/`. The top is the
   nearest directory, from the current directory's real path upward, in which
   the file system finds the name `.git` (a directory or a file), so a
   checkout nested in another is its own. Git is asked too, with none of
   your `GIT_*` variables (`GIT_DIR` and `GIT_WORK_TREE` are not obeyed), and
   must take that same directory for the top of its work tree; when it does
   not (a `.git` file naming an enclosing repository, `core.worktree`, a bare
   repository) it is refused: `hostside: /path is not in a git checkout of its
   own: the nearest directory with a .git is /path, and git does not take it
   for the top of its work tree (…)`. A checkout of which a part belongs to
   another user (the directory, its `.git`, or the git directory a `.git` file
   names), which git refuses to read, is said so:
   `hostside: /path is in a git checkout that belongs, in whole or in part, to
   another user, and git will not read it (git: detected dubious ownership in
   repository at '/path'); run hostside as the user who owns /path, its .git and
   the git directory it uses, or in a copy of your own with its git directory inside
   it; if you trust whoever owns those, you can instead name the directory in
   git's safe.directory setting`. Not in a checkout is `hostside: /path is
   not in a git checkout; hostside up is run inside one`; no `recipe.toml`
   there is `hostside: no .hostside/env/recipe.toml in /path/to/top; the
   smallest has setup = "setup.sh" and profile = "..." (name = "..." when the
   directory's name is not one): hostside environment build --eli5 explains
   them`. The recipe directory is the checkout's own: it is read through
   directories opened without following a link, and `.hostside`,
   `.hostside/env`, `recipe.toml` or `.hostside/capabilities.toml` that is a
   symlink is refused (`hostside: /path/to/top/.hostside/env is a symlink;
   hostside up reads the recipe directory of the checkout itself, not through
   a symlink`). Each is exit 2, before the broker is asked for anything.
   What this defends: hostside holds a cloned repository's files and links to
   these rules, so a clone cannot get a file from outside its recipe directory
   uploaded, or your capabilities sent without your approval of that project
   on that host. It does not defend against a `.git` directory someone else
   wrote (an unpacked archive, a copied working tree): git itself runs what
   such a directory configures, so do not run `hostside up`, or any git tool,
   in one. Your environment, `PATH` and other processes are your own.
2. The environment's name: the recipe's `name`, or else the name of the
   checkout's top directory, when that is an environment's name (1 to 40 of
   `a-z`, `0-9` and `-`). Neither is exit 2 (`hostside: the checkout's
   directory name "My_Project" is not an environment's name (1 to 40 of a-z,
   0-9 and -); add name = "..." to .hostside/env/recipe.toml`).

   Then `HEAD` must have a commit, as step 5's push needs one: in a repository
   with no commit, or on a branch that has none yet (`git switch --orphan`),
   `up` ends with exit 2, with nothing asked of the host (`hostside: HEAD in
   /home/you/src/app has no commit yet, so there is nothing to push; make a
   first commit on this branch, then run hostside up again`). A detached `HEAD`
   has one. What else step 5's push would refuse of `HEAD` is refused here too,
   in the push's words and with exit 2: a `HEAD` that means more than one ref
   (``hostside: `HEAD` matches more than one ref (refs/tags/HEAD,
   refs/remotes/HEAD/HEAD)``).
3. `hostside environment build NAME <top>/.hostside/env --if-changed`, with the
   top of the checkout as the recipe's source (`--source`, *environment
   build*), so an environment that is current is not built again. Its
   progress is on stderr as for that command (on a terminal, the status line
   and the `built in` line of *environment build*, *What a terminal shows*),
   and the line `hostside:
   environment hs-up-demo  build 43  made` (`replaced` or `unchanged`)
   follows it. `--wait` is its `--wait`. Before the build's create, the
   recipe's names, the build's (`grants` at its top level) and the
   sandbox's (`[sandbox]`'s `grants` and `wants`), are looked up and printed,
   and approved together where they draw on your own file (*Your own
   capabilities*, above); `--trust` is for that list.

   The host keeps environments by name, so two projects can have one name. An
   environment that the `up` of another project built is not built over: `up`
   ends with exit 2, with nothing asked of the host but that environment, and
   says `hostside: the environment dev was built by another project,
   /home/you/src/other: nothing was replaced; give this project's a name of its
   own (name = "..." in .hostside/env/recipe.toml), or replace that one on
   purpose: hostside environment build dev /home/you/src/app/.hostside/env`.
   After that command, `up` goes on here, and is refused in the other project.
   Where nothing would be built (the two recipes are the same, files included),
   `up` goes on, and the environment stays the other project's.

   One project is every worktree of a repository, and every clone, wherever it
   is: the same git directory, or a root commit in common. So a fork, and a
   project begun as a copy of another with its history, count as the same
   project, and are not refused. Nor is anything refused where a shallow clone
   is on either side, whose root commit is not known, or a repository with more
   than 16 root commits.

   `up` knows only what it recorded itself, in `environments-built`, beside the
   trusted-capabilities file: digests of the host and of the git directory, the
   environment's name, build and time, the checkout's path and the root commits.
   **With no such line, `up` builds over the environment as it is**: one built
   before hostside kept this record, by `environment build` or `save`, on
   another machine or through another socket, or where the file cannot be read
   or written. `up` then records its own build, also when it found the
   environment `unchanged`. Two projects' `up`s at the same time can still
   replace one another's.
4. `hostside new --environment NAME`, with the environment's own defaults
   and nothing else added: its sandbox, session and keeping information on one line on stderr, as `new` prints them. `--task TEXT` is
   `new`'s; left out, the task is the current branch's name with each run of
   characters other than `a-z` and `0-9` made one `-`, in lowercase, with no
   `-` at either end, cut at 64 (`feature/Add-Login` is `feature-add-login`);
   a detached `HEAD`, or a name with nothing left, gives no task. `--grant`
   and `--hold` are `new`'s, for this sandbox; when step 3 builds, they are
   printed with the recipe's lists and judged there, before the build (a
   usage error is exit 2 with nothing built). `--wait` is
   `new`'s `--wait`: each of the two creates waits at most that long.
   `--keep [DURATION]` and `--no-keep` are `new`'s, with its parsing (the two
   together are a usage error), its lines and its hint when a cap refuses a
   keep; with neither, `up` does what `new --environment NAME` does.
5. `hostside git push BOX HEAD:BRANCH`, where BRANCH is the current branch
   (`main` for a detached `HEAD`), so the workspace has the branch checked out
   at `/work/sandbox` with the commit in it. The push's result is on one line on stderr.
6. The sandbox's name on stdout, one line (so `box=$(hostside up)` works),
   and last on stderr `hostside shell dev-12`.

   Where an earlier `up` in this checkout, on this host, made a sandbox that
   can still be gone back to, one line comes just before that last one, naming
   the newest and saying how many others there are: `hostside: this checkout
   already has dev-3 (running): hostside shell dev-3`, or `hostside:
   this checkout already has dev-3 (stopped) and 1 other: hostside resume
   dev-3 && hostside shell dev-3` (with `--sock` in the commands when
   `up` was given it). A stopped sandbox counts only if it is kept, and
   neither held nor protected. `up` still makes the new one. It remembers what
   it made in `sandboxes-made`, beside the trusted-capabilities file
   (`$XDG_STATE_HOME/hostside/`, or `~/.local/state/hostside/`): digests of
   the checkout's path and of the host, each sandbox's name and when it was
   made, and nothing else. A sandbox made by `new`, or from another checkout,
   is not counted, and where the file or the list cannot be read, nothing is
   said.

The push sends the commit, and the build reads the recipe directory and the
tracked files its `include` matches as they are on disk, including staged files:
an uncommitted change to one of them is in the environment, and not in the
sandbox's repository. When `git status --porcelain` is not empty after the
push, one line on stderr says how many paths differ: `hostside: 3 paths differ
from the commit; the sandbox has the commit, without them` (`1 path differs
from the commit; the sandbox has the commit, without it`).

If a step fails, `up` ends with that step's own exit status and prints no name
on stdout. When it fails after the sandbox was made (the push), the sandbox is
left as it is and the line says so: `hostside: the push did not end well;
dev-12 was made and is left as it is (hostside show dev-12; hostside rm
dev-12 deletes it)`. `up` deletes nothing. The exit statuses are the
steps': 0 up; 1 the broker refused a step or could not be reached, or a check
of the build failed; 2 a usage error, or what step 1 and 2 refuse, another project's
environment (step 3), or a recipe the build refuses; 3 a command of the build, or git, ended without success;
4 not known whether something was made (the build's, or the push's); 130
Ctrl-C, SIGTERM or SIGHUP.

With `--json`, stdout has one object in place of the name, on success and on
every failure but a usage error (such as `--grant` and `--hold` of one name)
and a signal before the build begins, which ends `up` at once as it does without
`--json`.
stderr has the same lines as without it, but for the last, `hostside shell
BOX`, and hints:

```json
{"outcome": "failed", "step": "push",
 "environment": {"name": "dev", "build": 43, "…": "as environment build --json"},
 "sandbox": {"name": "dev-12", "status": "running", "…": "as new --json"},
 "push": {"outcome": "failed", "…": "as git push --json"}}
```

| key | holds |
|---|---|
| `outcome` | `done`, or the class of the failure by the exit: `refused` (1), `recipe` (2, also for a checkout that cannot be used), `failed` (3), `unknown` (4), `interrupted` (130). One case has another exit: a create of the sandbox that was sent and not answered is `unknown` with exit 1, which is `new`'s exit for it |
| `environment` | what `environment build --json` prints: the environment, or that command's object for a failure. `null` when the step was not reached |
| `sandbox` | what `new --json` prints: the sandbox, or the broker's refusal (`{"error": …}`). `null` when the step was not reached, and when the broker gave no answer (the reason is on stderr) |
| `push` | what `git push --json` prints: its object, or the broker's refusal. `null` when the step was not reached, and when the broker could not be reached |
| `step` | only on a failure: the step it ended in, `checkout` (steps 1 and 2), `environment`, `sandbox`, `push`, or `status` (after the push, while it looked at what was not sent) |

A sandbox that was made is in `sandbox` whatever failed after it. The reason
for a failure in `checkout` is on stderr alone.

```sh
cd ~/src/hostside
hostside up                       # builds the environment if its recipe changed, makes a sandbox, pushes HEAD
box=$(hostside up --task review)  # the name alone on stdout
hostside shell "$box"
hostside up --json | jq -r .sandbox.name
```

**`run BOX [OPTIONS] CMD [ARGS...]`**: runs a command and streams its stdout
and stderr to yours as they come; exits with its exit status. Everything from
the first word after `BOX` that is not an option belongs to the command (use
`--` before a command that starts with `-`). `--cwd DIR`, `--env
NAME=VALUE`, `--sudo`, `--timeout DURATION`, `--detach` (prints the
command's id, and says on stderr how to follow it, below). At the output cap, `run` says on stderr that output past the cap was not kept, waits for the command, and exits with its status. A stream that ends in an error line or a timeout says so on stderr and exits non-zero. A refusal before the stream
(`broker_not_running`, as an HTTP error answer) is one line on stderr and
exit 255.

When the command itself ends with a non-zero exit and the sandbox's count of
refused connections rose while it ran, `run` adds one line on stderr after
the command's output: `hostside: 3 connections were refused while this ran;
hostside network dev-1 lists them` (`1 connection was refused` for one).
It reads the counts `hostside network` shows once before the command starts
and once after it fails, each read given 2 s: if either does not answer in
time or is refused, nothing is said and the exit status is the command's, as
always. Nothing is said for exit 0, for `--detach`, for a timeout, an
interrupt or a command that could not start, or with `--json`, which reads
nothing extra.

A program the sandbox does not have ends the run with the sandbox agent's own
line on stderr, `hostside-agent: exec nosuchprogram: 2` (2 is the system's
"no such file"), and exit 127. When the run exited 127 and that line, for the
very program named, is the whole of what the command printed (nothing on stdout
and nothing else on stderr), `run` adds one line after it on stderr:
`hostside: nosuchprogram was not found in the sandbox`. A program that prints
such a line itself, or any other number after the colon, gets nothing added.
It is `hostside run` only: `logs` reads the agent's line as any other output,
and `shell` still reads it for its own check of the terminal helper. Nothing is
added with `--json`.

With `--detach`, stdout is the command's id and nothing else, so `id=$(hostside
run BOX --detach -- CMD)` holds the id. One line on stderr follows it:
`hostside: c-7 runs detached; follow it with: hostside logs dev-1 c-7`.
It is said whether or not stderr is a terminal, and not with `--json`, as the
refused-connections line above.

```sh
hostside run dev-1 -- npm test
hostside run dev-1 --sudo --env DEBIAN_FRONTEND=noninteractive -- apt-get install -y jq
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

**`cmds BOX [ID]`**, **`logs BOX [ID] [--tail SIZE] [--no-follow]`**, **`kill BOX ID
[--signal SIG]`**: the sandbox's commands (newest first), one of them, its
output (followed while it runs; it exits with the command's status when the
command ends, as `run` does), and a signal
(`TERM` by default; a number or a name). When the agent cut the command log,
`logs` reports that output past the cap was not kept and returns the command's
status; the logs read's own stream cap still ends the read with an error.
`--no-follow` prints what there is now and exits without waiting: 0 for a
command that is still running (with `--json`, the last line is
`{"running": true}`), and for one that has ended exactly as without it. It
works with `--tail`. With no `ID`, `logs` reads the newest command of the
sandbox, the first row `hostside cmds BOX` lists (the shell's helper and
detached commands are in that list too), and does exactly what it does when
that id is given: `--tail`, `--no-follow` and the exit status are the same.
First it says one line on stderr, `hostside: the newest command is c-7` (the
real id; also with `--json`, where it is the only place the id is said). A
sandbox that has run no command is `hostside: dev-1 has run no command`,
exit 255.

```sh
id=$(hostside run dev-1 --detach -- make -j2)
hostside logs dev-1 "$id" --tail 4K
hostside logs dev-1
hostside logs dev-1 "$id" --no-follow
hostside kill dev-1 "$id" --signal INT
```

**`console BOX [--tail SIZE]`**: the sandbox's serial console, as the host
keeps it: the kernel's warnings and errors, the boot's lines, and a crash's last words, across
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
hostside console dev-1 --tail 4K
```

**`network BOX`**: what the sandbox's session asked of the network, as the
host counted it: each name its proxy granted or refused (with the refusal's
word, such as `not_allowed`), the names past the first 256 together as
`(others)`, and each capability's calls, granted or refused. Where the
runner's TLS name check is set to `log` (the default, `enforce`, refuses
instead), a name it would have refused has a `WARNED` column, by the same words (`tls_name`, …): the connection
went through. While the
sandbox runs, the running session's, read now; once it has stopped, its
last session's; and, like the console, for a while after it ends and is
deleted (until its `logs_until`). It prints the names as columns, then the
capabilities if any were called, each with its
`SUPPLIER` (`host`, the menu's; `client`, the sandbox's own; `-` for
`(others)`) when the broker says it. A line below says what the counts
cover: every count since the session started, across profile changes (a name
refused before a move to a profile that allows it keeps its refusals beside
the grants since). `--json` prints the
broker's `{"live", "names", "caps"}`. A sandbox past its time is
`broker_not_found`; one whose end kept no counts (a guest the host lost, or
counts the host lost: a runner's restart, a proxy or a gateway that never
gave them, an end taken up after the first had taken them) is
`broker_logs_gone`. Exit 0, or 1 for a refusal (SPEC.md, *The network
counts*). A session with nothing counted prints one line saying so (`the
running session: no names asked for, no capabilities called`), without the
line about what the counts cover.

```
$ hostside network dev-1
NAME                GRANTED  REFUSED
(others)            0        not_allowed 12
pastebin.com        0        not_allowed 3
registry.npmjs.org  41       -

CAPABILITY  SUPPLIER  GRANTED  REFUSED
github.pr   host      2        too_large 1

the running session, counted now: every count since it started, across any profile changes
```

**`notices [--box BOX] [--wait DURATION]`**, **`notices ack ID...`**: the notices the
broker holds for your client (a sandbox stopped, a command done, a warning
before a cut or a delete: SPEC.md, *Notices*) that you have not acked,
oldest first. One line each: `ID`, when, the kind (the notice's `type`), the
sandbox, and the rest of the notice (its `action`, then its other fields as
`key=value`); with none it prints nothing and exits 0. `--json` prints the
broker's `{"notices": [...]}` as it came. Listing never acks: a notice is
listed again, and again, until it is acked, and it is acked once it is
durably recorded on your side, not when you have read it. `ack` takes
one or more ids and prints nothing; an id that is not one of yours is
`broker_not_found`, and the ids before it were acked. `--wait DURATION` waits for a notice when there is none
(at most `2m`, the broker's longest wait; a longer one is a usage error),
and returns at once when there is one. `--box BOX` lists only the
notices of that sandbox: hostside asks the broker as before and prints only
the rows whose sandbox is `BOX` (judged as any `BOX` is: a bad name is a
usage error, exit 2); with `--json`, the same `{"notices": [...]}` object
with only those rows, and any other key as it came. A sandbox with no
notices prints nothing, as an empty list does. With `--wait`, `--box` waits
for a notice of that sandbox, up to the duration given: the broker's wait
ends at the first notice of any sandbox, so while it holds others' notices
hostside asks it once a second. `ack` takes no `--box`. Exit 0, or 1 for a refusal.

```sh
hostside notices
hostside notices --box dev-1
hostside notices --wait 90s
hostside notices ack 412 413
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
  written aside under a fresh temporary name, created exclusively and without
  following a link already at that name, with the mode a new file has under the
  umask, and renamed at the end, so a transfer that breaks leaves no short file
  behind.
- `-` is stdin (read whole) or stdout.

A copy that succeeds says one line on stderr, in one form: `copied 14 files
(2.3 MiB) to dev-1:/work/sandbox/src` for a directory in (the files counted
before compression), `copied 1 file (4 B) to dev-1:/work/sandbox/a.txt` for
a file or stdin in, and `copied 1 file (6 B) to ./a.txt` for a file out (the
local path it was written to, or `copied 1 file (6 B) to stdout` for a copy
out to `-`: the line is on stderr, so the bytes on stdout are untouched);
`--json` prints no line for any. A line that cannot be written (stderr closed
or a broken pipe) is dropped: it comes after the copy, the delete or the
command, and never changes the exit status.

```sh
hostside cp ./src dev-1:/work/sandbox/
hostside cp dev-1:coverage/report.txt .
hostside cp dev-1:out.json - | jq .
```

**`profile BOX [PROFILE...] [--allow HOST...]`** (or `profile BOX --add-allow HOST...`), **`grants BOX ...`**,
**`extend BOX [DURATION]`**: a network profile, or several together (your
client's rule decides which moves it allows, a list judged by every name any
of its profiles allows: SPEC.md, *Profiles that compose*; as for `new`, one
is sent as `profile` and several as `profiles`, and the broker judges them,
exit 1 for a refusal: `broker_widen` for a move the client's rule does not
allow, `broker_refused` for `--allow` from a client that may not name its own
hosts), with hosts of your own as `new --allow` takes
them (at least one `PROFILE`, `--allow` or `--add-allow`; `--allow` alone is
`deny-all` and those hosts). A change states the sandbox's whole network: `profile` without
`--allow` leaves it no hosts of its own, so `hostside profile BOX
deny-all` closes everything. It withdraws the sandbox's named network grants
too (`open`, below), and stderr names them. `--add-allow HOST` (repeated) keeps the profiles
and hosts of its own the sandbox has and adds these; with a `PROFILE` or
`--allow` it is a usage error (exit 2). The broker judges the result as any
profile change. After the sandbox line, stderr says `hostside: dev-1: added
to its own hosts: files.example.com`, and for a name that was among them
`hostside: dev-1: already among its own hosts: api.example.com` (exit 0).
A host a profile already allows is added to its own all the same.
On a sandbox with named network grants `--add-allow` changes nothing and exits
1: `open` adds hosts beside them.
`--add-allow` reads the sandbox, then writes: a change another command makes
in between is written over. The capability grants (`--grant NAME`, repeated, or
`--grant-set NAME`, or `--no-grants`; `--for DURATION` with `--grant` gives
those names a time limit), and the session's expiry (by
`DURATION`, or with none given by your client's extend cap as `hostside
status` shows it; clamped to the extend cap and to what is left of the
session's lifetime). A trusted client with no extend cap of its own gives a
`DURATION` (with none, hostside says the status names no extend cap), and
one past the host's session length is refused, naming it. Each prints one line, the sandbox as it now is
(`dev-1 running, profile deps-rust+github, session ends in …`): its name,
status, profile (several joined by `+`, then its own hosts, each after
a `+`), grants (a name with a time limit followed by `(until HH:MM)`, your
local time: `dev-12 running, grants tracker.read (host), tracker.write (host)
(until 14:07)`) and expiry. When a `profile` change, with `--allow` or without,
took away hosts of its own the sandbox had, a second line on stderr names
them: `hostside: dev-1: taken from its own hosts: api.example.com;
--add-allow puts them back`. `resume`,
`protect` and `unprotect` print the same line.

```sh
hostside profile dev-1 deny-all
hostside profile dev-1 deps-rust github
hostside profile dev-1 github --allow api.example.com
hostside profile dev-1 --add-allow files.example.com
hostside extend dev-1 15m
```

**`open BOX NAME [--profile P]... [--allow HOST]... (--for DURATION | --until TIME|withdrawn)`**,
**`close BOX NAME`**: a named network grant (SPEC.md, *Network grants*). A host
is open while any grant covers it, so `close`, or a grant's end, closes only
what no other grant covers. `open` always states the end: `--for` takes a
duration as `extend` does, `--until` a time as `hostside show` prints one, or
`withdrawn` for no end. Giving a name again replaces that grant, which is also
how one is extended. `close BOX default` closes what the sandbox's profile
gives. A client on `widen = "own-profiles"` gives grants of its own profiles
(`--profile`) and names no hosts, and one on `tighten-only` gives none (exit 1
for a refusal). Each prints the sandbox line, as `profile` does, with the whole
network. `hostside show` prints each grant on its own line with its end.

```sh
hostside open dev-1 lookup --allow x.example.com --for 15m
hostside open dev-1 reports --allow x.example.com --allow z.example.com --until withdrawn
hostside close dev-1 reports
```

**`stop BOX`**, **`resume BOX`** (also `start BOX`, its alias), **`rm BOX`**: stop it (it prints what the
session used, as `dev-1 stopped: ran 4m30s, cpu 1.4s, memory at most 612 MiB, net
in 12 KiB, net out 7.4 KiB`, where the memory is the most it needed at once,
cached files left out, and is not there when the host does not know it (a line on stderr then
advises on `--mem` in two clear cases, and not with `--json`: the session came within a
tenth of all its memory, or ran for a minute or more and half its memory would have been
plenty: `memory: it needed 612 MiB of its 4 GiB; for the same work --mem 1G would do`). After the cpu,
`(12s waiting)` says the host was busy: how long the sandbox was ready to run and had
no core (SPEC.md, `cpu_wait_ms`). It is there when that is a second or more and at least a twentieth
of the cpu; `--json` has it always. The two net counts are the bytes the session sent through the
host's network proxy, into the sandbox and out of it, followed by `; workspace
kept` for a sandbox that is kept, with `until DATE (TIME)` when it expires, or
`; not kept: the host will delete it` for one that is not; a kept sandbox keeps its workspace, and a sandbox that is not
kept is the broker's to delete once it has stopped: usually
within seconds, with no time promised, and it stays listed until then; `hostside new` keeps a workspace for a day unless it is given `--no-keep` or its environment's default says otherwise, when the client may keep), boot a kept one again (`--disk SIZE` grows it; `--timeout DURATION` sets
how long the new session runs, as for `new`, and the sandbox keeps it for
its later resumes; `--wait
DURATION` waits for running or capacity room with the same syntax and
two-second stderr line as `new --wait`; the grant
options select among those it had, and `--for DURATION` limits the `--grant`
names as for `new`), and delete it with its workspace. A
successful `rm` says `deleted dev-1` on stderr (nothing with `--json`).

```sh
hostside stop dev-1 && hostside resume dev-1
hostside rm dev-1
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
hostside stop dev-1 && hostside protect dev-1
hostside new --from dev-1
hostside unprotect dev-1
```

**`drain [--for DURATION] [--reason TEXT] [--wait]`**, **`drain --off`**: the
operator's switch that starts no new sandboxes, so that a host empties before an upgrade
(SPEC.md, *Draining a host*). It is the operator's, and speaks to the broker's *control*
socket, not yours: the socket is `--sock PATH`, else `$HOSTSIDE_CONTROL_SOCK`, and nothing
else; `$HOSTSIDE_SOCK` is a client's socket and is never used. The path is `[control] listen`
in the broker's config. With neither, it is a usage error (exit 2) that says both. A socket
that is not there, or refuses, is said with its path and that either the broker is not
running or it has no `[control]`; a client's socket given by mistake is told so (the broker
answers 404); a broker from before the switch says it has none. It takes no `ssh://` address.

`hostside drain` turns it on for `--for` (a duration of whole seconds, 1s to 24h; an hour when
left out), with `--reason` (at most 200 characters, no control characters), which every client
sees in `hostside status` and in the refusal. A second `drain` replaces the time and the
reason. While it is on a create and a resume that boots are refused (`cap: draining`, with
`until`), or wait with `--wait DURATION` until it ends; sandboxes that run go on, with their
commands, uploads, extends and stops. It ends by itself at its time, a restart of the
broker included. `drain --off` turns it off at once; with it off already, it says so and
exits 0. It prints a line, `draining until 2026-12-27T14:00:00Z (kernel upgrade); 3 running`,
or `not draining; 0 running`. When a runner does not list its guests, or has not answered for a resume, the broker cannot tell what runs (`running` is `null`), and the line says `cannot tell what runs` in place of the number. With `--json`, the broker's answer as it came, `null` included.

With `--wait`, it then looks every two seconds, prints `N still running: NAME (CLIENT), …` each
time what runs changes, and exits 0 with `nothing runs any more`, only while the switch is
on and nothing runs. It exits 1 when the answer says the switch is off before that (its time
ran out, or another `drain --off`), and says so, with what still runs if that is known. When
the broker cannot tell what runs it says so once, names nothing, and goes on waiting; if the
switch ends meanwhile it exits 1. It never stops a sandbox. Ctrl-C ends the waiting and leaves the switch on. With `--json`, each answer that
changes is one line.

```sh
hostside --sock /run/hostside/control/api.sock drain --for 2h --reason 'kernel upgrade' --wait
hostside drain --off     # HOSTSIDE_CONTROL_SOCK is set
```

**`export BOX FILE [--with-caches] [--exclude PATH]... [--label NAME=VALUE]... [--force] [--max-size SIZE]`** and **`import FILE [--profile NAME]... [--allow HOST]... [--grant NAME]... [--grant-set NAME] [--no-grants] [--for DURATION] [--vcpus N] [--mem SIZE] [--disk SIZE] [--timeout DURATION] [--keep [DURATION]] [--wait DURATION] [--killed-first]`**: move a kept sandbox's workspace and root overlay changes between hosts as a single local bundle file (`.hsb`, gzip-compressed PAX tar, mode `0600`), carrying uncommitted work, coding-agent logs and installed packages. [moving.md](moving.md) is the walk through it.

```console
$ hostside stop dev-4
$ hostside export dev-4 dev.hsb
dev-4: 1.6 GiB in 42,552 files; left out 610 MiB (/work/.cargo/registry, ...)
largest: /work/sandbox 700 MiB, /work/.cache/ms-playwright 400 MiB
wrote dev.hsb, 575 MiB. It holds this sandbox's files and agent logs: keep it private.
```

then, against the other host:

```console
$ hostside import dev.hsb --profile deps-npm
dev-1: imported from dev-4 (exported 2026-12-22, hostside 0.4.0, x86_64)
it was used with the grant gh.read, which this sandbox does not have
stopped; start it with: hostside resume dev-1
```

- **Export** requires a stopped, kept, unprotected, unheld sandbox whose broker reports non-null `arch` and `base` (0.4.0+) and whose own last-boot `base` is recorded (otherwise it refuses: `it has not run since the host was upgraded; run it once, stop it, and export again`). An existing `FILE` is refused before anything starts unless `--force` is given, and `FILE`'s directory must be writable. The CLI resumes the sandbox (without sending client-own capabilities or changing its stored timeout), runs `/usr/local/bin/hostside-bundle pack` as root over a `/stream` socket under `/run/bundle-<random>/s`, writes `FILE.part` (`0600`, `O_EXCL`; an old `0600` regular `.part` of yours is replaced), hashes as it writes, verifies the byte count and SHA-256 against the helper's summary line, syncs, renames `FILE.part` to `FILE`, syncs the directory, and stops the sandbox. Default caches (cargo, npm, pip, apt and Rust `target` directories under `/work/sandbox`) are left out unless `--with-caches` is passed; `--exclude PATH` (plain absolute guest path, repeated; `/`, `/work` and `/work/.sb` are refused) leaves out additional paths; `--label NAME=VALUE` (repeated) records user labels in the manifest; `--max-size SIZE` overrides the default transfer cap of the sandbox's disk size plus a tenth. Any failure or Ctrl-C removes `FILE.part` and stops the sandbox again (leaving an existing `FILE` untouched).
- **Import** decodes the bundle's gzip start and first tar header locally (bounded to 1 MiB for `manifest.json`), checks `format` (1), and `arch` (exact match, no override), and creates a new kept sandbox (`task` `import-unfinished`, which its resume below makes `import`; a host of 0.4.0 takes no `task` on a resume, and there it is `import` from the start) with the network, grant, size, timeout, keeping, wait and `--killed-first` options as `new` takes them (`--disk` defaults to the bundle's recorded `disk_mib`, `--keep` defaults to `1d` when omitted; no `--env`, no `--label`, no `--no-keep`, and no client-own `own` capabilities). The CLI streams the exact file size into `/usr/local/bin/hostside-bundle unpack` as root (failing if the file's size changes, and keeping its half of the stream open until the helper finishes), stops the sandbox, resumes it so the guest agent applies `/work/.sb/import` before mounting the root overlay, reads `/work/.sb/imported` as root to confirm it matches the manifest, checks `/opt/bundle` if the source had one mounted, and stops the sandbox. Any failure or Ctrl-C after creation deletes the new sandbox and says so (naming the sandbox if deletion fails: one whose `task` is still `import-unfinished` is not a finished import).
- **Another base image** is a warning on stderr, naming both, and the import goes on: each host builds its own image, so two hosts usually differ, on the same release too. What that means in practice: if packages were installed with `apt`, the bundle brings the old host's list of installed packages, so `apt` and `dpkg` may call a package of this image missing, or name an older version; installing and upgrading still work. When the two guests also run different systems or releases (`ubuntu 22.04` and `ubuntu 24.04`), a second warning says so: that move has not been tried, and what was installed or built there may not work. With `--json` the two images are in the summary as `manifest.recorded.base` and `sandbox.base`.
- **Long transfers and progress**: while an export or import streams, whenever under five minutes remain on the session (never, for a session with no end), `hostside` asks `extend` for ten minutes (falling back to one minute if refused; if both are refused or gain no time, the transfer goes on and names the limit if it fails). Progress is drawn on stderr only when stderr is a terminal and `--json` is not set. `--json` prints one JSON summary object on stdout (`file`, `sandbox`, `bytes`, `sha256`, `entries`, `unpacked_bytes`, `sockets`, `changed`, `left_out`, `largest`, `manifest` for `export`; `sandbox`, `manifest`, `entries`, `unpacked_bytes`, `missing_grants`, `missing_profiles`, `missing_allow`, `missing_bundle_disk` for `import`). Exit 0 done; 1 refused or failed; 2 usage error; 130 interrupted by Ctrl-C, SIGTERM or SIGHUP.

**`environment save NAME BOX [OPTIONS]`**, **`environment ls`**,
**`environment show NAME`**, **`environment rm NAME`**: your environments, a
named starting point for sandboxes (SPEC.md, *Environments*). The flag is
spelled out (`--environment`) because `--env` sets a variable; the command may
be typed `env` (`hostside env ls`), as `start` is `resume`: every subcommand
is the same, and what hostside prints keeps the word `environment`.

- `save` makes the environment `NAME` from `BOX`, a stopped kept sandbox of
  yours, or replaces the one of that name (`PUT /v1/environments/NAME`).
  Nothing is copied: the sandbox's workspace becomes the environment's disk,
  and the sandbox is deleted. `NAME` is 1 to 40 of `a-z`, `0-9` and `-`,
  starting with a letter or a digit (the broker's rule; hostside checks it
  wherever it takes an environment's name, `new --environment` included, so
  any other is a usage error). The options are the defaults of the
  sandboxes made from it, each sent only when given: `--profile NAME`
  (repeated, as for `new`), `--allow HOST` (repeated, as for `new`: the
  defaults' own hosts, refused by the broker for a client that may not
  name its own, whoever runs `save`), `--vcpus
  N`, `--mem SIZE`, `--timeout DURATION`, `--keep [DURATION]` or `--no-keep`
  (the default of not keeping: `persistent: false`, so `new --environment`
  adds no keep of its own; the two together are a usage error, exit 2).
  Capabilities are not carried into a saved environment: `save` sends no
  list of names, and nothing the sandbox was granted becomes a list of the
  environment's (proposal 0016, `R-106`; under a `widen` rule the menu's
  grants it held stay as the limit a create from it is judged against,
  SPEC.md, *What it keeps*). `save` has no `--grant`, `--grant-set` or
  `--no-grants`. A sandbox made from the environment gets what its start
  names (`new --environment NAME --grant NAME`, or a recipe's lists through
  `environment build`), or else your client's default grant set. When the
  broker has made the environment, `save` says so on stderr in one line:
  `hostside: capabilities are not carried into a saved environment: a
  sandbox made from it gets what its start names (--grant NAME, a recipe's
  lists), or your client's default grant set`.
  It prints one line, the name, its build and whether it was made or
  replaced (`rust-base  build 7  made`); with `--json`, the environment as it
  came. A grant of the sandbox's whose time limit is still to come is not kept: a
  sandbox made from the environment may not have it, unless your client may
  widen. (`save` names no grants. A recipe or an API call whose environment
  does name such a grant is refused, `broker_refused`.) A refusal seals nothing and leaves the sandbox as it was, unless it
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
  from, built on, base image (its first 12 hex), arch, recipe (its first 12 hex),
  disk, stale, and one line per default (`default profile  deps-rust`;
  several joined by `+`, `default profile  deps-rust+github`; the hosts
  joined by `, `, `default allow  api.example.com, cdn.example.com`;
  `default wants  tracker.write`), and one line for each name with a line
  of description (`describe tracker.write  files the issues it finds`).
- `rm NAME` deletes it and its disk, and prints nothing. It waits for creates
  from it already under way. Sandboxes made from it keep their own disks.

`show` and `rm` of a name you do not have are `broker_not_found`. Exit 0; 1
the broker refused, or could not be reached; 2 a usage error.

```sh
hostside stop dev-1
hostside environment save rust-base dev-1 --profile deps-rust --mem 1536M
hostside environment ls
hostside new --environment rust-base
hostside environment rm rust-base
```

**`environment build NAME DIR [--if-changed] [--wait DURATION] [--source SOURCE] [--dry-run] [--trust DIGEST] [--allow-open-key-file]`**: builds the environment
`NAME` from the recipe in the directory `DIR`, in a sandbox of yours, and
saves it as `save` does, with the recipe's digest: the format, its rules
and the digest are [recipes.md](recipes.md). `DIR` is opened without
following a symbolic link anywhere in it as written: a component that is a
link is refused (exit 2), naming it and giving its real path. A
build is ordinary calls and the environment `PUT`, so any client can make
the same calls; nothing on the host reads the recipe. `NAME` follows `save`'s
rule (a usage error otherwise). Each call is sent once, but for the reads
that wait on a command (repeated until it has ended) and the `PUT` (*A lost
answer*, below). A call whose connection to the broker could not be made
was not sent, so the broker did nothing with it: its line is the one every
command prints for it (`hostside: cannot connect to the broker at …`), and
where it ends the build, it ends it as a refusal does, exit 1 (`refused`),
at any step, the create and the `PUT` included. Only a create or a `PUT`
that was sent and got no answer leaves what it did not known (exit 4,
`unknown`). Each step below names the `step` the build is in while it
runs, which a failure or a signal there reports (*What it prints*); the
create's answer ends `create`, and `upload` begins with it. In order:

1. **The recipe** (`recipe`). It walks `DIR`, then reads each file once,
   in the order of the paths' bytes, into the digest and the directory
   packed as step 5 sends it, together; then it parses and checks
   `recipe.toml`, one of those files (recipes.md, *The directory*). What
   the format refuses is one line each on stderr, every problem found, and
   exit 2 (`recipe`), with nothing asked of the broker (the socket is not
   even looked for). A recipe with `include` has the files it names read
   from the source directory in the same way, as entries under `deps/`
   (below). A `DIR` that is not a directory, or cannot be opened
   or listed, is one line (`hostside: rust-web: not a directory` for a path
   that exists and is not a directory; a path that does not exist gets the
   system's own words, `hostside: rust-web: No such file or directory (os
   error 2)`) and nothing more. A file named by `setup` must be executable by
   its owner (`chmod +x setup.sh`), or the build is refused here, at this
   step, with nothing asked of the broker. A
   problem of the directory is `hostside: <DIR>/<path>:
   <text>` (`hostside: rust-web/x: not a file, a directory or a symlink`),
   one of `recipe.toml` `hostside: recipe.toml: <key>: <text>` (`hostside:
   recipe.toml: mem: a size is a string, such as "1536M"`; a key of
   `[sandbox]` is `sandbox.<key>`), and a `recipe.toml` that is not TOML
   the one line `hostside: recipe.toml: line <n>, column <m>: <the parser's
   message>`. The words after the key or the path are for a person, and not
   part of the contract, but for hostside's own that recipes.md and this
   page show (a system's error, such as a file that cannot be read, is the
   system's words). The directory's problems come first, in the order of a
   walk that visits each directory's names in byte order and goes into a
   directory where it meets it; the problems of reading a file (one that
   cannot be read, `changed while it was read; build again`, `too big for
   a recipe.toml (over 1 MiB)`) are among them, at the file's place in
   that walk, though the files are read after it. Then those of
   `recipe.toml`: not a regular file of the directory, not UTF-8 text, or
   not TOML, each the one line of it; or else its keys', in the order of
   its keys' names, not the file's order (a TOML table is read sorted),
   with `[sandbox]`'s at the place of the key `sandbox` among them, in its
   own keys' order (then `profile` with `profiles`, then `grants` with
   `grant_set`, if both are there); and last those found once every key is
   read: first `profile` with `profiles` at the top, if both are there,
   then `setup` missing or off its rule, none of `profile`, `profiles` and
   `allow` given, `from` off its rule or the name being built, in that
   order. `allow`, at the top or in `[sandbox]`, is refused when it is not
   an array of strings or is empty (`recipe.toml: allow: must be an array of
   one or more host names`), and for its first entry that is not a host
   name or a `*.` entry by the broker's rule, in the broker's words
   (`recipe.toml: sandbox.allow: "localhost" is not a host name or a *.
   entry (no_dot)`; recipes.md, *Anything else is refused*).
   `profiles`, at the top or in `[sandbox]`, is refused in the broker's own
   words for a profile list (without the subject, which the key's path
   before them already gives), when it is not an array
   of strings (`recipe.toml: profiles: must be an array of profile
   names`), is empty or names more than eight (`recipe.toml:
   sandbox.profiles: names one to eight profiles`), names
   one twice (`recipe.toml: profiles: names "github" twice`), or
   stands with `profile` in one table (`recipe.toml: profiles: give profile
   or profiles, not both`). Which names, and which of them may be together,
   is not judged here. Then one line,
   `hostside: recipe 369b72807037, 4 entries, 1.2 KiB packed` (the digest's
   first 12 hex).
2. **The environment as it is** (`read`). The socket is found here, after
   step 1, as every command finds it (*The socket*): with none, the line
   that says which to set, and exit 1 (`refused`, `step` `read`, `error`
   `null`, `lines` `[]`). Then `GET /v1/environments/NAME`; none
   of that name (`broker_not_found`) is a new one. With `--if-changed`, if it
   exists, its `recipe` is this digest and its `stale` is `false`, it prints
   `rust-web  build 7  unchanged` on stdout and exits 0. A `stale` of `true`
   or `null` (the broker cannot tell) builds it.
3. **Before a guest boots** (`read`, then `checks`). `GET /v1/status`. A
   status without `allow_all_profiles` is a broker from before HS-89, and
   hostside does not build on it: `hostside: the broker is too old to build
   from a recipe (its status has no allow_all_profiles)`, exit 1 (`refused`,
   at `checks`), checked before anything else is sent. Then, with `from`,
   `GET /v1/environments/FROM` (whose `broker_not_found` is a check below,
   not a refusal). A read of step 2 or 3 that the broker refused is its
   line, and one not answered `hostside: the broker did not answer the read
   of the environment` (`of the status`, `of the environment it is built
   on`), each exit 1 (`refused`, at `read`). Then each check
   that fails is one line on stderr, every one of them in this order, and
   exit 1 (`refused`), with nothing made. A
   check that would judge a name an earlier check refused is not made (an
   unknown `grant_set` is not judged again under `widen`, nor an unknown
   `from` against `disk`):
   - every profile the recipe names (`profile` or `profiles`, and
     `sandbox.profile` or `sandbox.profiles`) is one of yours: `hostside:
     recipe.toml: profile: deps-rust is not one of your profiles (deny-all,
     github)`. For a list it is one line for the key, naming the first name
     that is not yours, in the order given: `hostside: recipe.toml:
     profiles: deps-go is not one of your profiles (deny-all, github)`;
   - every grant set it names (`grant_set`, `sandbox.grant_set`) is one of
     yours, and every name of `grants` and `sandbox.grants`: `hostside: recipe.toml:
     grant_set: push is not one of your grant sets (read)`, `hostside:
     recipe.toml: sandbox.grants: gh.write is not one of your grants
     (gh.read)` (`none` when you have none). A client that may send its
     own capabilities (trusted, `own hosts  yes`, no `profile rule`) may
     name any: its own file may supply them, and step 4 says who does.
     `sandbox.wants` is never checked here: a wanted name nobody supplies
     is left out at each create;
   - the build's profile is not one of `allow_all_profiles`, since an
     upload is refused under one: `hostside: recipe.toml: profile: open
     allows every host, and the recipe's upload is refused under it`. A
     build list of one name (`profiles = ["open"]`) is judged the same way,
     under `profiles`. A list of two or more is not judged here;
   - the sizes are within your caps, and the build's `timeout` too, which the
     broker would otherwise shorten (a cap your status does not show, as a
     trusted client's left-out ones, is not checked here: the runner judges
     it at the create, naming its maximum): `hostside: recipe.toml: mem: 4 GiB is
     over your mem_mib_max (2 GiB)` (likewise `disk` and `disk_mib_max`,
     `sandbox.mem`), `hostside: recipe.toml: timeout: 2h is over your
     timeout_max_ms (45m)`;
   - with `from`: it is one of your environments, and `disk` is not below
     its disk: `hostside: recipe.toml: from: rust-base is not one of your
     environments`, `hostside: recipe.toml: disk: 4 GiB is below rust-base's
     disk (8 GiB)`;
   - your client may keep sandboxes: with `caps.environments_max` `null`, or
     missing from a client that is not trusted (`persistent_allowed` off), no
     build can run, for a new name or a
     replacement, since its sandbox is a kept one: `hostside: your client
     may not keep sandboxes, so it can build no environment`;
   - a new name (step 2 found none) has room: `usage.environments` below
     `caps.environments_max`. `hostside: rust-web would be a new
     environment, and you hold 2 of 2 (environments_max)`, or with a cap of
     0, `hostside: rust-web would be a new environment, and your client may
     hold none (environments_max is 0)`. A replacement adds none and needs
     no room, whatever the cap. A trusted client with no `environments_max`
     has no count, and passes;
   - the grants of `[sandbox]` pass your client's `widen` rule
     (`profile_rule`) from the build's, as the `PUT` judges them (SPEC.md,
     *Making one*). The build's are its top-level `grants` and its
     `grant_set`'s, or none; the defaults' are `sandbox.grants` or
     `sandbox.grant_set`'s. With neither nothing is checked here: what a
     sandbox made from it that names none gets (the supplied `wants`, or
     with no `wants` your `default_grant_set`) is judged at that create. Under `tighten-only` each default must be
     one of the build's: `hostside: recipe.toml: sandbox.grants: under
     tighten-only a sandbox made from it may hold only the build's grants,
     and gh.read is not one (the build has none)`.
     Under `own-profiles` an explicit list must be empty or within the
     build's: `hostside: recipe.toml: sandbox.grants: under own-profiles a
     list of grants must be empty or within the build's; name a grant_set
     instead`. For a trusted client with no `profile_rule` in its status (no
     `widen` written) this is not checked: the broker does not judge its
     defaults against the build's;
   - the packed directory is within your upload cap: `hostside: the recipe
     directory packs to 40 MiB, over your upload cap (32 MiB)`;
   - a recipe that lists `allow`, at either level, is from a client that may
     name its own hosts: your status has `own_hosts` `true`
     (`hostside status`: `own hosts  yes`). Otherwise one line for each key
     that lists them, naming the hosts: `hostside: recipe.toml: allow: your
     client may not name its own hosts (index.crates.io, static.crates.io);
     a profile from the operator that allows them would do` (and
     `sandbox.allow`). The broker would refuse the create, or the `PUT`
     after the script, all the same (SPEC.md, *A client's own hosts*).

   Not checked here: `sandbox.profile` or `sandbox.profiles` against the
   build's profiles under your `widen` rule. The broker judges it at the
   `PUT`, after the script ran (*A refused `PUT`*, below; recipes.md,
   *`[sandbox]`*). Nor is anything the broker judges about a list of
   profiles at the create: a profile that stands alone (`deny-all`,
   `allow-all`, or one configured with a `mode`) named with another, or a
   union of more than 100 names. That is step 4's refusal, with the broker's
   own line (SPEC.md, *Profiles that compose*); hostside does not guess it.

   One more line is a note and not a failure: with `from` stale, `hostside:
   rust-base is stale, so rust-web will be too; build rust-base again, then
   rust-web, to clear it`. It is printed only when every check of step 3
   passed, and is never in `lines`.

   Then, when the recipe lists `allow` at either level, and before anything
   is created, two lines say which hosts the recipe opens: `hostside: the
   build opens these hosts beside its profiles: index.crates.io,
   static.crates.io` and `hostside: sandboxes made from it open these hosts
   beside their profiles: api.example.com`, each `none` for a level that
   lists none. The hosts are the recipe's own, in the order written; the
   profiles' hosts are the operator's and are not listed. A recipe is the
   project's text, and the build is where you adopt it (proposal 0014,
   `K-133`): read these lines, or `recipe_hosts` in the `--json` object,
   below, before you build a recipe you did not write. Neither line is
   printed when the recipe lists no `allow`, nor with `--if-changed` when
   step 2 found it unchanged.
4. **The sandbox** (`create`). First the build's names: the recipe's
   top-level `grants` are looked up in your own capabilities file, then the
   host's menu, printed, and approved where they draw on your file
   (*Your own capabilities*, above; `--trust` is for that list). A name
   nobody supplies, a list not approved, or a key source that fails is exit
   1 (`refused`, step `checks`), with nothing made; `--trust` where nothing
   is asked is a usage error, exit 2, with no object. Then `POST /v1/sandboxes`
   with `persistent: true`;
   `profile`, or `profiles` as the recipe wrote it (a list of one is sent
   as a list), and `allow` when the recipe lists it; `grant_set`, or the
   top-level `grants` written out, or with neither `"grants": []`, and
   `own` with the capabilities of yours among those grants; `vcpus`, `mem_mib`,
   `disk_mib` and `timeout_ms` (the session's) where the recipe gives them;
   `source: {"environment": FROM}` with `from`; and `snapshot_expiry_ms`
   from `keep_failed` (24 hours when absent), and `wait_ms` when
   `--wait DURATION` is given (same syntax and two-second stderr line as
   `new --wait`). A refusal is exit 1
   (`refused`), with nothing made, and so is a create whose connection could
   not be made. A create sent and not answered is exit 4
   (`unknown`): a sandbox may
   have been made (`hostside ls`; no build uses it, and it goes at its
   expiry once it stops), and building again is the remedy. Then `hostside:
   building rust-web in dev-14`, and with `from`, `hostside: building
   rust-web in rust-base-14, on rust-base@7` (the build the create copied).
5. **The script.** Every command of a build is `POST …/commands` with
   `{"command", "args", "cwd": "/work", "sudo": true, "detach": true}` and no
   `timeout_ms`: the session's `timeout` bounds it, and ends it `lost`.
   hostside then reads it, `GET …/commands/ID?wait=20`, again until its
   `status` is not `running`, and that object decides (step 6's rule).
   - With `from`, first `rm` with `["-rf", "--", "/work/.recipe"]` (`upload`),
     so a recipe directory the disk beneath holds does not merge with this
     one.
   - The upload (`upload`): `PUT …/files?cwd=/work`, one tar.gz whose
     entries are under `.recipe/`. It is scanned as every upload is. For a
     client whose `uploads_secret_check` is on (SPEC.md, *The check on
     uploads*; it is off by default), a file
     with a secret's shape is `broker_secret`, and its message names the
     file under `.recipe/`, which is the recipe directory (`hostside:
     broker_secret: upload contains a known secret shape (a GitHub token)
     in .recipe/files/config.json; refused (nothing was stripped) [HTTP
     403]`).
   - `setup` (`setup`): the command `/work/.recipe/<setup>`, with no
     arguments (`hostside: running setup.sh as root in /work (c-2)`). hostside
     follows its log from the first byte, `GET …/commands/ID/logs`: the
     script's stdout and stderr both go to hostside's stderr, as they come
     (on a terminal, under the status line of *What a terminal shows*, below,
     and nowhere else).
     The read may end at the log's exit line, or early: a refusal of it
     (`broker_not_running` once the session has ended), an `{"error"}` line,
     your client's `stream_byte_cap`, or a break. An early end is said
     (`hostside: the log is no longer followed (the output cap); waiting for
     setup.sh to end`). However the read ended, the exit line included,
     hostside then reads the command as above: the log's last line decides
     nothing, since the broker's table may not have the end yet when the log
     has it. If the agent log reached its cap, the exit line says `capped`
     and hostside reports that later output was not kept.
6. **Success.** `setup`'s object has `status` `finished`, `exit_code` 0,
   and `timed_out` false (`hostside: setup.sh exited 0`).
   Then it removes `/work/.recipe` (the same `rm`, `remove`), which must
   succeed by the same rule; stops the sandbox (`POST …/stop`, `stop`),
   whose answer must have `status` `stopped` (`hostside: stopped
   dev-14`); and sends the `PUT` (`put`) with `[sandbox]` as `sandbox`
   and the digest as `recipe`. Its answer is the one line on stdout, as
   `save`'s: `rust-web  build 8  made`, or `replaced`.
7. **Failure.** Anything else in steps 5 and 6 fails the build, and no
   `PUT` is sent. First a line for what failed:
   - a command that ended without success, exit 3 (`failed`): the first of these that
     holds of its object, for `setup` as shown and for an `rm` with
     `removing /work/.recipe` in its place:
     1. `status` `lost`: `hostside: setup.sh was lost: the session ended
        under it (its timeout, a stop, a crash, or the host out of memory:
        hostside console dev-14)`;
     2. `timed_out`: `hostside: setup.sh reached its timeout` (hostside
        sends none, so this holds only for a command the broker timed out
        on its own);
     3. a `signal`: `hostside: setup.sh was ended by SIGKILL`;
     4. `exit_code` `null`: `hostside: setup.sh could not be started (the
        agent could not fork it or open its pipes)`;
     5. any other `exit_code`: `hostside: setup.sh exited 3`, and for
        `setup` with 127 (not an `rm`), `(it, or a program it ran, could not
        be run: is its #! line one the image can run?)`.

     With `oom` set, `(the guest ran out of memory)` ends the line, and with
     `log_full`, `(the workspace had no room for its log)`, whichever it is;
   - a refusal of a call, exit 1 (`refused`): its line, as every command
     prints one;
   - a call with no answer, exit 1 (`refused`): `hostside: the broker did not answer
     the upload` (or `the start of setup.sh`, `the wait on setup.sh`, `the
     removal of /work/.recipe`, `the stop`); one whose connection could not
     be made, exit 1 (`refused`), with that line. No environment was made
     either way;
   - the stop of step 6 answered with `status` `gone` (the runner no longer
     has the guest), or refused `broker_not_found` (the guest found gone as
     the stop ran, or the sandbox deleted: SPEC.md, *Refusals*), exit 1
     (`refused`): `hostside: dev-14 is gone; nothing is kept`, with `kept`
     and `expires_at` `null`, and for `broker_not_found` that refusal in
     `error`.

   Then, unless the failure was step 6's stop, hostside stops the sandbox
   (`POST …/stop`; a stop takes any state, so it is sent whether or not the
   session still runs), and says what is left from its answer:

   ```
   hostside: the build failed; dev-14 is kept, stopped (expires in 24h)
   hostside: look at it:     hostside resume dev-14
   hostside: its log:        hostside resume dev-14 && hostside logs dev-14 c-2
   hostside: finish it:      hostside environment save rust-web dev-14 --profile deps-rust --mem 1536M --keep 7d
   hostside: or delete it:   hostside rm dev-14
   ```

   That is for `status` `stopped`, its expiry the answer's
   `snapshot.expires_at` (`no expiry` when it has none). For `gone`, or a
   refusal `broker_not_found`, which says the same of the sandbox, the
   one line `hostside: the build failed, and dev-14 is gone; nothing is
   kept`, with `kept` and `expires_at` `null`; `error` stays the failure's.
   For a stop refused otherwise, not answered, or whose connection could
   not be made, this one or step 6's, the
   first line is `hostside: the build failed; dev-14 is kept, and may
   still run: hostside stop dev-14`, and the rest as above. Step 6's stop
   answered `gone` or `broker_not_found` has its one line above and nothing
   more. The exit is the failure's.

   The `its log` line is there when the failure is a command's (exit 3), or
   a signal came while `setup` ran, and names that command; a command's log
   is read from a running sandbox, and it lives on the sandbox's disk, so it
   outlasts the stop. The `save` line carries `[sandbox]` as `save`'s
   options (a duration `keep` is `--keep
   DURATION`, `keep = false` is `--no-keep`, each profile of a list has its own `--profile`, and each host
   of `allow` its own `--allow`), but not its lists: `save` takes none, so
   for a recipe whose `[sandbox]` has `grants`, `grant_set` or `wants` the
   line after it says `(it leaves out the recipe's sandbox.grants,
   grant_set, wants and describe: environment save carries no
   capabilities; build again to keep them)`. To finish
   a build by hand, resume the sandbox, do what the script did not, remove
   `/work/.recipe`, stop it, and run that line; the environment then has no
   recipe digest, so `--if-changed` builds it again. Its expiry deletes a
   kept sandbox you leave.

**What a terminal shows.** While the build's script runs, on a terminal
(stderr is one, `TERM` is not `dumb`, not with `--json`; `NO_COLOR` still
takes the colours off, but the in-place lines need none), nothing of the
script's output is printed as it comes. Instead one status line is drawn in
place, updated about once a second, and the script's most recent output line
stands under it, dimmed and cut to the terminal's width (the terminal's own,
else `COLUMNS`, else 80), replaced as new lines come:

```
building rust-web · 3m12s of 30m · setup.sh
arm-linux-gnueabi-gcc -O2 -c …
```

`30m` is the recipe's `timeout` (docs/recipes.md), the build's limit, and is
left out when the recipe gives none; `setup.sh` is the recipe's `setup`, and
while the script is not the step the status names the step's own word
(`remove`, `stop`, `put`) instead. Everything of the script's in that line is
escaped (a carriage return, an escape sequence or a very long line in its
output cannot break the status or move the cursor). A first build — step 2
found no environment of the name — says so once, on a terminal and on a pipe,
in the line before the status starts: `hostside: first build of this
environment; later starts reuse it until the recipe changes`. When the build
ends well, the two lines are replaced by one, and stdout's line is as it
always was: `hostside: environment rust-web  build 8  replaced  built in
14m02s`, the time the build took. When it fails, the status comes down, the
script's last 20 lines are printed in full (escaped, not dimmed), then the
failure's lines as step 7 prints them; the rest of the script's output is on
the kept sandbox's log, and the `its log` line names how to read it
(`hostside logs dev-14 c-2`). On a signal the status only comes down, and
the interrupt's lines follow as *Ctrl-C* says. On a pipe (a CI, a test),
none of this: every line as it comes, as it always was, and the first-build
line with it.

**A refused `PUT`.** The broker judges the defaults again, so the `PUT` can
still be refused after a script that succeeded; this is where
`sandbox.profile` or `sandbox.profiles` is judged under your `widen` rule
(`broker_widen`). The
refusal's line, then:

- `broker_upstream` or `broker_internal`, exit 4 (`unknown`): the sandbox's disk may be
  sealed without the environment made, and a sealed one will not resume
  (`broker_refused`). `hostside: the environment may not be saved;
  dev-14 is kept, and its disk may be sealed`, then the `finish it`
  line (the `PUT` sent again finishes it, since sealing a sealed guest
  succeeds) and the `or delete it` line, with no `look at it` or `its log`.
- `broker_not_owner`, exit 1 (`refused`): the sandbox is no longer a kept one of yours
  with a guest. `hostside: the environment was not saved, and dev-14 is
  no longer yours to keep (hostside ls)`, and nothing more.
- any other refusal, exit 1 (`refused`): it left the sandbox as it was (SPEC.md, *A
  failure*). `hostside: the environment was not saved; dev-14 is kept,
  stopped (expires in 24h)`, its expiry from step 6's stop, and the other
  lines of step 7.

**A lost answer.** When the `PUT` gets no answer (its connection could not
be made, or it closed before an answer), hostside sends it once more, with
the same body. An answer that is not the environment (not a 200 or 201
holding an object with its name and the build's recipe digest) is treated
as no answer. The broker answers the second after the first has ended
(SPEC.md, *Sent again*):

- a made or replaced environment: the build landed now, and it prints the
  line of step 6, exit 0;
- `broker_not_owner`, when the first try was sent: the first may have
  landed, which deletes the sandbox. hostside reads the environment (`GET /v1/environments/NAME`). If
  its `made_from` is the build's sandbox, the build landed: the line of step
  6 (`made` when step 2 found no environment of that name, else
  `replaced`), exit 0. Anything else is exit 4 (`unknown`), with no claim
  about the sandbox: for another `made_from`, or `broker_not_found`,
  `hostside: the save may have landed, and the environment changed since:
  hostside environment show rust-web`; for the `GET` refused, not answered,
  or not connected, `hostside: the save may have landed (could not confirm
  it: hostside environment show rust-web)`. Either way `error` is the
  second `PUT`'s `broker_not_owner`, as the broker answered it: `outcome`
  is what says the save is not known;
- `broker_not_owner` when the first try could not connect, and any other
  refusal: as *A refused `PUT`* says for it (for `broker_not_owner`, exit 1);
- no answer either, with neither try's connection made: neither was
  sent, so nothing was saved, exit 1 (`refused`), with the connection's
  line, and the sandbox kept as for any other refusal (*A refused `PUT`*);
- no answer either, with one try sent: exit 4 (`unknown`), with `hostside:
  the broker did not answer the save twice; it may have landed: hostside
  environment show rust-web names dev-14 on its made from line if it
  did`, then `hostside: if it did not, finish it:` with the `save` line.

**Ctrl-C** (or SIGTERM, or SIGHUP), exit 130 (`interrupted`) each time.
`outcome` alone says so: `step` keeps the step the build was in when the
signal came, and `kept` says what may be left:

- before the create is sent (`step` `recipe`, `read` or `checks`, `kept`
  `null`): `hostside: interrupted; nothing was made`;
- with the create sent and not answered (`step` `create`, `kept` `null`,
  as not known): at once, `hostside: interrupted; a sandbox may have been
  made (hostside ls)`;
- from the create's answer until the `PUT` is sent (`step` `upload`,
  `setup`, `remove` or `stop`): hostside sends `setup`
  SIGTERM if it runs (`POST …/commands/ID/kill`, `{"signal": 15}`), waits
  up to 3 s for its end (`?wait=3`), as `run` does, then stops the sandbox
  as step 7 does and prints step 7's lines, with the first line
  `hostside: interrupted` in place of the failure's; `kept` and
  `expires_at` are step 7's, from the stop's answer;
- with the `PUT` sent and not answered (`step` `put`, `kept` `null`, as
  not known): at once, `hostside: interrupted
  during the save, which runs to its end without hostside: hostside
  environment show rust-web names dev-14 on its made from line if it
  landed`.

So under `interrupted`, `step` `create` or `put` is a call in flight whose
outcome is not known (`kept` `null`), a `step` before `create` is nothing
made, and any other `step` has `kept` from the stop's answer. A signal once step 7's stop is under way, after a failure,
exits 130 at once, with `hostside: interrupted; left as it is` and, with
`--json`, the object as it stands then (`outcome` `interrupted`,
`expires_at` `null`; `step`, `kept`, `command`, `output_tail` and `error`
as the failure set them). A second signal exits 130 at once, with
`hostside: interrupted again; left as it is` and the object as it stands
then, likewise.

**`include` and `--source`.** A recipe with an `include` (recipes.md, *Files
of the repository*) has files of a source directory put under `deps/` of the
directory that is built, as if you had copied them there first, so that the
digest and the upload are those of that directory. The source directory is
`--source SOURCE`; without it, the top of the git checkout that holds `DIR`:
the nearest directory, from `DIR`'s real path upward, in which the name
`.git` is found, which git must take for the top of its work tree too (recipes.md,
*The source directory*). A recipe with an `include` and
neither is refused at step 1, exit 2: `hostside: recipe.toml: include: env is
not in a git checkout; give --source DIR`. `--source` for a recipe with no
`include` is refused too, since nothing would be read from it: `hostside:
--source /src: recipe.toml has no include, so no file is read from there`. A
pattern that matches no file, or a directory or a symlink, is refused naming
the pattern (and the path); recipes.md has them all. After the line that names
the digest, `hostside: 4 files of the source directory under deps/ (include)`
says how many were taken.

**`--dry-run`** reads the recipe, resolves its `include` and makes the digest,
as step 1 does, then prints the digest and one line for each included file
(`deps/<path>`) and exits 0, asking the broker nothing (it works with no
broker running). With `--json`: `{"recipe": DIGEST, "included": [...]}`. Step
1's refusals are made too, with the same lines and exit 2. It is refused with
`--if-changed` or `--wait`, which it would ignore.

**What it prints.** stdout has the one line of step 2 or step 6 and nothing
else. stderr has hostside's progress lines, the names and approval table when
there is one, and the script's output between them; with `--json` too. With `--json`, stdout has
instead, on success, the environment as the broker sent it (the `PUT`'s
answer; the `GET`'s for `unchanged` and for a lost answer found landed),
whose `name`, `build` and `recipe` (the digest) say which version it is,
with one key of hostside's own added, `recipe_hosts` (below).
On every failure but a usage error it has one object, with every key
always there:

```json
{"outcome": "failed", "kept": "dev-14", "step": "setup",
 "recipe": "369b72807037306b763f101e6e0ce70bc46cb04491998ee95ab0fabf559a2899",
 "expires_at": "2026-12-13T16:20:00Z",
 "command": {"id": "c-2", "status": "finished", "exit_code": 3, "…": "its object"},
 "output_tail": "…the end of what the script printed…", "error": null, "lines": [],
 "recipe_hosts": {"build": ["index.crates.io"], "sandbox": []}}
```

| key | holds |
|---|---|
| `outcome` | the class of the failure, the exit's one to one: `refused` (1), `recipe` (2), `failed` (3), `unknown` (4), `interrupted` (130) |
| `kept` | the build's sandbox when one was made and is kept, stopped or maybe still running; `null` when none was made, when it is gone (a stop answered `gone` or `broker_not_found`), and when it is not known: a create or a `PUT` sent and not answered, or a signal while one was in flight, and `broker_not_owner` on the `PUT` |
| `step` | the step the build was in when it ended, or when a signal came: `recipe`, `read`, `checks`, `create`, `upload`, `setup`, `remove`, `stop` or `put`, as the steps above name them |
| `recipe` | the digest, from the end of step 1; `null` at `recipe` |
| `expires_at` | the kept sandbox's `snapshot.expires_at` from the stop's answer, as the API gives it; `null` when `kept` is `null`, the stop was not answered, not connected or refused, a signal came before its answer, or the snapshot has no expiry |
| `command` | the object of the command that ended without success (`setup` or an `rm`), as its last read gave it; `null` otherwise: for a signal before any command ended so, and when a command's start or a wait on it was refused, not answered or not connected |
| `output_tail` | for `setup` that ended without success: the end of its output as hostside followed it, at most 2 KiB (stdout and stderr together as they came, decoded as stream lines are, cut on a character), as a failed clone's `stderr_tail` is 2 KiB (SPEC.md, *Refusals*); `""` when it printed nothing. `null` for any other step, and whenever the log read ended early, without its `exit_code` line (its log is then the `its log` line's) |
| `error` | the inner object of the refusal the build ended on, `{"code", "message", …}` as SPEC.md, *Refusals*, gives it (`error.code` is the code), whatever the `outcome`: for *A lost answer*'s `broker_not_owner`, that refusal, whatever the `GET` after it answered; `null` when the broker did not answer, or the connection could not be made, and for a failure that is not a refusal |
| `lines` | for `recipe` and `checks`, the lines printed for them, each without its `hostside: ` (the too-old broker's line included); `[]` otherwise |
| `recipe_hosts` | *since HS-158*: the hosts the recipe lists under `allow`, `{"build": […], "sandbox": […]}`, each as written, in the recipe's order, and `[]` for a level that lists none; read from the recipe before anything is made, so they are the recipe's own and not the build sandbox's last network. `null` when the recipe was not read whole (`outcome` `recipe`, and a signal during step 1). On success the environment object carries the same key |

The class is `outcome`'s, and the exit status says the same; neither needs
a rule over the other keys. Within a class, the other keys say more:

| `outcome` | exit | what it covers, and how the object tells them apart |
|---|---|---|
| `refused` | 1 | nothing was saved: a check failed or the broker is too old (`step` `checks`, `lines`); the broker refused (`error.code`); a call's connection could not be made, at any step, or a call other than the create and the `PUT` was not answered, or the sandbox went (`error` `null`, but for a stop's `broker_not_found`; `step` the call's). A sandbox made is in `kept`, or `null` when it is gone or no longer yours |
| `recipe` | 2 | the recipe refused (`step` `recipe`, `lines`): nothing asked of the broker |
| `failed` | 3 | a command of the build ended without success: `command` (`step` `setup`, or `upload` or `remove` for an `rm`), and for `setup` `output_tail`; the sandbox in `kept`, or `null` when it is gone |
| `unknown` | 4 | whether a sandbox or the environment was made is not known: `step` `create` (sent, no answer) or `put` (`broker_upstream` or `broker_internal` in `error`; no answer to either try, one of them sent; or `broker_not_owner` in `error` with the environment not showing the build's sandbox). Building again with `--if-changed` settles it |
| `interrupted` | 130 | a signal: `step` the step it came in, and `kept` as the Ctrl-C stages above give it |

| exit (`outcome`) | when |
|---|---|
| 0 | made, replaced, or with `--if-changed` unchanged |
| 1 (`refused`) | a check of step 3 failed, or the broker is too old; the broker refused, at any step but those of exit 4; a call's connection could not be made, at any step, the create and the `PUT` included (the `PUT` on both tries); a call other than the create and the `PUT` was not answered; or the sandbox went. Nothing was saved, and a sandbox made is kept and named, or said gone |
| 2 (`recipe`) | a usage error (with no object), or the recipe refused (step 1): nothing asked of the broker |
| 3 (`failed`) | a command of the build ended without success: `setup`, or a removal of `/work/.recipe`. The sandbox is kept and named, or said gone; with `--json`, the command's object, and for `setup` the output's tail |
| 4 (`unknown`) | the outcome is not known: a create sent and not answered (one whose connection could not be made is exit 1), a `PUT` answered `broker_upstream` or `broker_internal`, a `PUT` not answered on either try with one of them sent, or answered `broker_not_owner` with the environment not showing the build's sandbox. Building again with `--if-changed`, or the printed `save` line, settles it |
| 130 (`interrupted`) | a signal, as above |

```sh
hostside environment build rust-web ./env/rust-web
hostside environment build rust-web ./env/rust-web --if-changed --json | jq .build
hostside environment build rust-web ./env/rust-web --source ~/src/rust-web   # a recipe with include
```

A build is a sandbox like any other: it runs behind the same wall, is
ledgered to your client, takes one of your kept places until the `PUT`
takes it (`max_persistent`), and must fit one session (`timeout`) and its
profile's open limit (recipes.md, *The setup script*).

**`git push BOX [<refspec>]`**, **`git fetch BOX [<refspec>]`**: the
sandbox's `/work/sandbox` as a git remote. `push` puts a commit of your local
repository into a branch of the sandbox's repository; `fetch` brings one of
the sandbox's branches back into a local branch of yours. Each does what
the git command of its name does, and where git refuses, it refuses with
git's reason and says what to do instead; what git can do and these cannot
(a forced push, a delete, a tag) is refused by name, never done another
way, and nothing is accepted and then ignored. `-C PATH` sits on `git`, as
`git -C PATH` does (`hostside git -C PATH push BOX`; after the verb it is a
usage error, exit 2, which says so): the local repository, where its `.git` is or a
directory under it (a linked worktree works, and a bare one); without it,
the repository of the current directory, and a directory outside any
repository is refused. The socket is looked for first, as for every
command. Neither command touches your working tree, index or `HEAD`, and
no hook runs on either side: every git they run, yours and the sandbox's,
has `core.hooksPath=/dev/null`, and yours also with none of your global or
system configuration and none of your `GIT_*` variables. A fetch writes
nothing in the sandbox: no ref, no index, no object, no file; what it needs
there it does in a temporary directory under `/tmp`, removed afterwards.
Both need git 2.32 or later on both sides and refuse an older one by name.
`BOX` is one of your running sandboxes, and the broker's refusals are
passed on as every command does (*Output and exit status*).

```sh
box=$(hostside new --task review)
hostside git push "$box"              # the current branch, under its own name, into a new sandbox
hostside run "$box" -- sh -c 'cd /work/sandbox && echo fixed > fix.txt && git add -A && git commit -q -m "fix"'
hostside git fetch "$box"             # the sandbox's HEAD into hostside/$box
git log -p main..hostside/"$box"      # what the agent committed
hostside cp notes.md "$box":/work/sandbox/
hostside git fetch "$box" --uncommitted   # notes.md too, uncommitted, as one commit on top
```

### git push

`hostside git push BOX [<refspec>] [--history N] [--json]` puts one commit
of your local repository into a branch of the sandbox's repository at
`/work/sandbox`, as `git push` does with the sandbox as the remote. The
checks on your side come first (git's version, the repository, the
refspec), so nothing is sent while one fails; then the sandbox's, before
anything is uploaded; the update itself is made by git, in the sandbox.
The local working tree's uncommitted changes are not pushed and not
mentioned.

The refspec is git's `[<src>][:<dst>]`. With none, git's
`push.default=current`: the current branch, under its own name.

| refspec | the commit | the branch in the sandbox |
|---|---|---|
| nothing, or `HEAD` | `HEAD` | the current branch's name. A detached `HEAD`, or one on a branch with no commit yet, is refused: `hostside git push BOX HEAD:<branch>` pushes it |
| a local branch, as `feature` or `refs/heads/feature` | that branch | the same name |
| a name that is more than one ref (`dup`, a branch and a tag), with `:<dst>` or without | refused, as git: "`dup` matches more than one ref (refs/tags/dup, refs/heads/dup)" | |
| a tag, a remote-tracking ref, a commit id, `HEAD~2`, any other rev alone | | refused without `:<dst>`: "`v1` is a tag: tags are not pushed; `v1:<branch>` pushes its commit to a sandbox branch"; "`origin/main` is a remote-tracking ref, not a branch: give a destination, `origin/main:<branch>`"; "`HEAD~1` is not a branch here: give a destination, `HEAD~1:<branch>`" |
| `<src>:<dst>` | `<src>` peeled to a commit, an annotated tag included (a tree or a blob is refused: "`HEAD^{tree}` is not a commit in the local repository") | `<dst>`, a branch name or `refs/heads/<name>`; anything else under `refs/` is refused (`main:refs/tags/x`); the name is judged as `git check-ref-format refs/heads/<name>` judges it, so `@{-1}`, `a..b` and `x.lock` are refused, not expanded |
| `:<dst>`, git's delete | refused: "`:main` would delete the sandbox's branch main: hostside does not delete branches there" | |
| `+<src>:<dst>`, `-f` or `--force` | refused, before anything is sent: "a forced push is not supported: it would discard the sandbox's commits" | |

An empty refspec, or one with whitespace around it, is refused, as git
refuses it; `main:` alone names no sandbox branch and is refused too.

What is in `/work/sandbox` decides what happens, and is checked before
anything is uploaded:

| `/work/sandbox` | result |
|---|---|
| missing, or an empty directory | a **first push**: a new repository, `<dst>` its only branch, checked out, at the commit, with `--history N` commits behind it (shallow; the output says so and gives N) |
| not empty and no `.git` | refused: "`/work/sandbox` is not empty and holds no repository", as `git clone` refuses it |
| `.git` a file (a linked worktree's or a submodule's) or no repository, a bare repository, or a SHA-256 repository | refused, saying which |
| in a merge, a rebase (or an `am`), a cherry-pick, a revert or a bisect | refused, naming it: "the sandbox's repository is in a merge (MERGE_HEAD): end it there first, `hostside run BOX git -C /work/sandbox status`" |
| `<dst>` at a commit your repository lacks, or one the pushed commit does not descend from | refused, as git's "fetch first": "the sandbox's `main` is at 1a2b3c4, a commit the local repository lacks: fetch first (`hostside git fetch BOX`)", or "`4d5e6f7` is not a fast-forward of the sandbox's `main` (its tip 1a2b3c4): fetch first (`hostside git fetch BOX`)" |
| `<dst>` checked out there, and a tracked file changed, staged or not | refused: "`main` is checked out in /work/sandbox and 2 tracked files changed (staged or not): commit or stash them there first; nothing was changed". Untracked files do not count here |
| `<dst>` checked out in a linked worktree of the sandbox's repository | refused: "`main` is checked out in a linked worktree of the sandbox's repository (PATH): hostside does not update a linked worktree" |
| `<dst>` at the commit already | nothing changes: `Everything up-to-date`, exit 0 |
| `<dst>` missing (a new branch), or an ancestor of the commit | the update |

The update, into a repository that is there: what the sandbox lacks of the
commit's history is bundled (`<commit> --not <bases>`, the bases every tip
of the sandbox's refs and every commit of its `.git/shallow` that your
repository has), in a temporary repository outside yours, so a commit no
ref names can be sent. The bundle goes up to a temporary path under `/tmp`
in the sandbox, is fetched there into a temporary ref, and the branch is
moved by git itself there (`git push . <tmp-ref>:refs/heads/<dst>`, under
`receive.denyCurrentBranch=updateInstead`); then the temporary ref and
file go. A commit the sandbox has already is not bundled. A shallow sandbox
(one a first push or a create from `--git` made) cannot take a commit whose
history forks beyond its boundary: refused, "the sandbox's history does not
reach far enough for this commit: fetch first (`hostside git fetch`), or
push a commit it reaches", nothing changed. As git does, an untracked file the update
would overwrite refuses it, nothing changed, with git's own line
(`Untracked working tree file 'new.txt' would be overwritten by merge`),
and an ignored file at a path the update brings is replaced. A branch the
sandbox's `HEAD` is on is checked out there and then; a new branch is made
and not checked out, unless the sandbox's `HEAD` is unborn and names it (as
`git init` leaves it), which git then checks out. The output's last line
says which branch the sandbox has checked out, or that its `HEAD` is
detached.

`--history N` is the first push's: 0 to 10000, 20 by default, as git's
`--depth N+1`, so `0` is the commit alone. Given on a push into an
existing repository it is refused, not ignored: "`--history` is for a first
push, into an empty /work/sandbox: the sandbox's repository exists
already". Out of range is a usage error.

The first push: a shallow repository of the commit, made locally in a
temporary bare repository fetched from yours, its `HEAD` on the branch;
only its `.git` goes up, as one tar.gz (`PUT …/files`, as `cp` uploads),
then the checkout in the sandbox (`git reset --hard`). No submodule content
and no LFS object goes up, only git's objects: the sandbox has the gitlinks
and the pointer files. A tarball over
your client's upload cap (`hostside status`; the broker's own limit is
`[limits] upload_max_bytes`, 32 MiB unless the operator set another) is refused before a byte, with the size: "the first 20 commits of the
repository pack to 40 MiB, over your upload cap of 32 MiB: try a smaller
`--history`". It is not retried with less history. An update's bundle is
held to the same cap, the same way ("what the sandbox lacks of the commit's
history packs to 3 MiB, over your upload cap of 1 MiB").

**What it prints.** Progress and the result are on stderr, in git's
manner: `To BOX`, then ` * [new branch]      main -> main`,
`   1a2b3c4..5d6e7f8  main -> main` or `Everything up-to-date`, then
`BOX has main checked out` or `HEAD is detached in BOX`; a first push
says too `made a shallow repository in /work/sandbox with 20 commits of
history`. A refusal is a `hostside: ` line, and when the sandbox's git
refuses the update, git's own lines follow it (`! [remote rejected]`,
`error:`, `remote: error:`). Nothing is on stdout. With `--json`, stdout
has one object instead, on success and on every failure but a usage
error; stderr is empty. A socket that cannot be reached prints nothing on
stdout:

```json
{"outcome": "done", "commit": "…", "branch": "main", "old": null, "new": "…",
 "new_branch": true, "forced": false, "up_to_date": false, "uncommitted_files": null,
 "checked_out": true, "shallow_depth": 20}
```

| key | holds |
|---|---|
| `outcome` | `done`, or the failure's class, one to one with the exit: `refused` (1), `failed` (3), `unknown` (4), `interrupted` (130) |
| `commit`, `branch` | the commit pushed, and the sandbox's branch without `refs/heads/`; `null` when a check of yours refused before they were known |
| `old`, `new` | the branch's tip before (`null` when there was none) and after; `new` is `null` on a failure |
| `new_branch`, `up_to_date`, `checked_out`, `shallow_depth` | whether the branch was made, whether it was at the commit already, whether the sandbox's `HEAD` is on it after the push, and the first push's `--history` (`null` otherwise); `null` on a failure |
| `forced` | always `false`: a push is never forced |
| `uncommitted_files` | the tracked files changed on the checked-out branch, when that refused the push; `null` otherwise |
| `lines`, `tail`, `error` | on a failure: what was said on stderr, without `hostside: `; the end of the sandbox's git output when it refused or failed; and `null` always, since a broker's refusal is never this object but the broker's own answer on stdout, as every command's |

Exit 0 pushed, or already up to date; 1 refused (a check of hostside's,
git's in the sandbox, or the broker's), or the broker could not be
reached; 2 a usage error; 3 git failed, in the sandbox or locally, with the
end of its output; 4 a call sent and not answered once anything may have
changed (the upload, the update), so what the sandbox holds is not known:
the line says how to look, `hostside run BOX git -C /work/sandbox log -1`
shows its `HEAD`; 130 Ctrl-C, SIGTERM or SIGHUP, which stops it between two
of its steps, removes the sandbox's temporary ref and file while the
sandbox can be reached, and lets an update under way finish, its upload
and its push, so the sandbox is not left half-changed (a second signal
ends at once).

### git fetch

`hostside git fetch BOX [<refspec>] [--force] [--uncommitted] [--json]`
brings the sandbox's branch into a local branch of yours, as `git fetch
BOX <src>:<dst>` does with the sandbox as the remote. It writes nothing in
the sandbox, and works on a running sandbox with an agent at work: every
git it runs there is a read that takes no lock (`--no-optional-locks`, so
an agent's `git add` at that moment does not fail on `index.lock`), and
what it needs there it does in a temporary directory under `/tmp`, removed
at every end. Locally, the objects reach your repository only after
`git index-pack --strict` has checked them in a quarantine, and the branch
is created or moved in one ref transaction, or not at all.

The refspec is git's `[+][<src>][:<dst>]`: `<src>` a branch of the
sandbox, `<dst>` a local branch, each by name or as `refs/heads/<name>`.
With none, the sandbox's `HEAD` into `hostside/<box>`.

| refspec | from the sandbox | into, locally |
|---|---|---|
| nothing, or `HEAD` | its `HEAD`: the tip of the branch checked out there, or the commit a detached `HEAD` is on (one a create from `--rev <commit id>` left: that commit) | `hostside/<box>` |
| `feature` | that branch | `hostside/<box>` |
| `feature:from-box`, `feature:refs/heads/x/y` | that branch | `from-box`, `x/y` |
| `:from-box`, `HEAD:from-box` | its `HEAD` | `from-box` |
| a leading `+` on any of these, or `--force` | | `<dst>` is moved even when it is not a fast-forward |

There is no `--branch`: `git clone --branch` names the remote's branch,
the opposite of what it would name here, and the refspec says both sides
without that trap. A tag or any other ref that is not a branch is refused
on either side (`refs/tags/v1`), a name that is not a branch name as
`git check-ref-format` judges it (`a..b`, `x.lock`) is refused, and `main:`
alone names no local branch. A `<dst>` that is a symbolic ref is checked
before anything is asked of the sandbox; the rest of its rows as the branch
is landed, before anything is moved.

What is in `/work/sandbox`, read once first:

| `/work/sandbox` | result |
|---|---|
| missing, empty, or not a repository | refused: "no repository at /work/sandbox in BOX" |
| `.git` a file, a bare repository, or SHA-256 | refused, saying which |
| a git older than 2.32, or none hostside can run | refused: "the sandbox's git 2.31 is too old: hostside git needs 2.32 or later" |
| `HEAD` unborn, no commit yet | refused: "the sandbox's repository has no commits", with `--uncommitted` as well |
| `<src>` not a branch there | refused: "the sandbox's repository has no branch `other`" |

The local branch `<dst>`, where the first row that holds wins, as git's:

| local `<dst>` | result |
|---|---|
| checked out in any worktree of the local repository, or one a rebase or a bisect in a worktree has reserved | refused, as git: "refusing to fetch into branch 'main' checked out at PATH" |
| a symbolic ref, or a name that conflicts (a branch `hostside` blocks `hostside/<box>`) | refused, with git's reason: "`refs/heads/sym` is a symbolic ref" |
| does not exist | created |
| an ancestor of the fetched commit | fast-forwarded |
| at the fetched commit | nothing changes: `up to date`, exit 0 |
| not an ancestor | refused: "'apart' would lose commits: --force replaces it, or fetch into another branch"; with `+` or `--force`, moved, and the output says `(forced update)` with the old tip |

**Uncommitted work.** Without `--uncommitted`, commits only. If the
sandbox has uncommitted changes, a line on stderr says so before the fetch's
own lines, ``BOX has uncommitted changes in 4 files, not fetched (`--uncommitted` takes them)``,
and `--json` carries the count in `uncommitted_files`. The count is of
files, untracked directories expanded and ignored files not counted, as
`git status --porcelain -uall` lists them whatever the sandbox's own
`status.showUntrackedFiles` says. With `--uncommitted` and a clean working
tree, the same as without. With it and changes, one commit is made on top
of the fetched commit, of the working tree as `git add -A` would stage it:
untracked files that are not ignored included, ignored ones not, a nested
repository as a gitlink, and a tracked file that is ignored afterwards
kept, not deleted. It is made with nothing written under `/work/sandbox`:
a copy of the sandbox's index is added to, the objects go to a temporary
object directory with the sandbox's as an alternate, and the tree is
committed on top. Its author and committer are `hostside
<hostside@localhost>`, both dates the fetched commit's committer date, and
its message `hostside: uncommitted work in BOX`, so the same work fetched
twice gives the same commit and the second fetch is `up to date`. The
output's last line says it: `hostside: BOX's uncommitted changes, 4 files,
are the commit 9f1e2d3 on top of 1a2b3c4`. It is refused while the
sandbox's repository is in a merge, a rebase, a cherry-pick or a revert
("finish or abort it there first"), when its index has unmerged paths, and
for an `<src>` other than the branch checked out there (or `HEAD`), since
the working tree is that branch's. Once the sandbox commits more, a later
fetch into the same `<dst>` is not a fast-forward; where `<dst>`'s tip is
one of hostside's snapshots, which the sandbox's history does not contain,
the refusal says so: "`hostside/BOX` ends in hostside's snapshot of
uncommitted work, which the sandbox's history does not contain: `--force`
replaces it". Nothing is replaced on its own.

**What is sent.** The sandbox lists the fetched commit's history (at most
10,000 commits; more is refused, "`main` in BOX has over 10,000 commits of
history, more than hostside looks through to find what this repository
already has"), and the bases are the commits of it your repository has,
each with a child it lacks (all of them, not one: a merge can have
several). The bundle is `<commit> --not <bases>`, made in a temporary bare
repository outside `/work/sandbox` whose objects reach the sandbox's. With
no base, the whole history is bundled when the sandbox's repository is not
shallow, as git fetches unrelated histories; when it is shallow (one a
first push or a create from `--git` made, into a local repository that
shares nothing with it), refused: "the sandbox's history shares no commit
with this repository and is shallow, so it cannot be sent whole". A commit your repository has
already is not bundled: the branch alone is moved. One bundle is at most
the most one read from a sandbox takes on this broker: the smaller of
64 MiB (the agent's own limit on a file read) and your client's
`stream_byte_cap` (`hostside status`, `caps.stream_byte_cap`; 16 MiB by
default), read from the status before the bundle is made. Over it, refused
with the size, before it is read: "what the sandbox has of `main`'s
history packs to 70 MiB, over the 64 MiB one read from a sandbox takes",
or, when the limit is the broker's cap, "…packs to 20 MiB, over the 16 MiB
one read from a sandbox takes on this broker (its `stream_byte_cap`,
`hostside status`; 64 MiB at most): fetch into a repository that has more
of this history, or ask for the cap to be raised". (Sizes that would round
to the same are given in bytes.) A status that names no `stream_byte_cap`
refuses the fetch as well: the most one read takes is not known, and a
transfer the broker cuts is not told apart from a broken one.

**Landing.** hostside reads the bundle's header itself (a v2 bundle, one
ref, `HEAD`, with its prerequisites listed), and never fetches from it:
the pack goes through `git index-pack --strict --fix-thin` into a
quarantine directory under your repository's `objects`, with your objects
as an alternate; the commit's history is checked whole down to the
prerequisites; then one ref transaction (`git update-ref`) creates or
moves the branch and takes the pack in, or leaves no ref changed and no
object. A bundle that is not one, whose `HEAD` is not the commit asked
for, or whose pack fails the check is refused, with nothing left; a
quarantine left by a killed run is swept by the next fetch. The
transaction is never cut in two: a signal while it runs is seen after it.

**What it prints.** On stderr, in git's manner, after the line on
uncommitted files when there is one: `From BOX`, then
` * [new branch]      main -> hostside/BOX`,
`   1a2b3c4..5d6e7f8  main -> hostside/BOX`,
` + 1a2b3c4...9f1e2d3  main -> from-box (forced update)` or
` = [up to date]      main -> hostside/BOX`; then the line of a snapshot,
when there is one. Nothing is on stdout. With
`--json`, stdout has one object instead, on success and on every failure
but a usage error:

```json
{"outcome": "done", "commit": "…", "branch": "main", "old": null, "new": "…",
 "new_branch": true, "forced": false, "up_to_date": false, "uncommitted_files": 4}
```

| key | holds |
|---|---|
| `outcome` | `done`, or the failure's class, one to one with the exit: `refused` (1), `failed` (3), `interrupted` (130) |
| `commit` | the commit `<dst>` is at: the sandbox's tip, or the snapshot of its uncommitted work |
| `branch` | the sandbox's branch as the refspec named it (`HEAD` when its `HEAD` is detached) |
| `old`, `new` | the local branch's tip before (`null` when there was none) and after; `new` is `null` on a failure |
| `new_branch`, `forced`, `up_to_date` | whether the branch was made, moved though it was not a fast-forward, or was at the commit already; `null` on a failure |
| `uncommitted_files` | the files changed or untracked in the sandbox, taken or not |
| `lines`, `tail`, `error` | on a failure: what was said on stderr, without `hostside: `; the end of git's output when it failed in the sandbox; and `null`, since a broker's refusal is the broker's own answer on stdout, as every command's |

Exit 0 fetched, or already up to date; 1 refused (a check of hostside's,
git's in the sandbox, or the broker's), or the broker could not be
reached; 2 a usage error; 3 git failed, in the sandbox or locally, with the
end of its output; 130 Ctrl-C, SIGTERM or SIGHUP, which stops it between two
of its steps, removes its temporary directory in the sandbox while the
sandbox can be reached (for at most 20 seconds), leaves no local ref
changed unless a landing under way commits (a first signal lets it finish
and says what it did; a second ends at once and says how to check). Never 4: a
fetch changes nothing in the sandbox, and moves the local branch only
after the bundle is whole, so a call sent and not answered is 1, and its
line says that nothing in the sandbox's repository was changed and that a
temporary directory of hostside's may be left under `/tmp`.

### What differs from git, and the limits

Each does what the git command of its name does; where it does not, that
is deliberate, and refused rather than done another way:

- No force and no delete on a push: `+<src>:<dst>`, `-f`/`--force` and
  `:<dst>` are refused with the reason. (`-f`/`--force` on a fetch is git's
  own: it lets `<dst>` move when it is not a fast-forward.)
- No tags: a tag is not pushed by its name, where git pushes the tag;
  `<tag>:<branch>` pushes its commit to a branch. A fetch takes branches on
  both sides, not tags.
- A tag or a remote-tracking ref as `<src>` without `:<dst>` is refused,
  where git would push the tag or make `refs/heads/origin/main` in the
  remote: the line asks for a destination.
- A fetch takes a refspec, not `--branch`.
- `--uncommitted`, which git has no form of, and its snapshot commit: made
  by hostside, deterministic (author and committer `hostside`, dates from
  the fetched commit), so the same work fetched twice is up to date, and
  never written in the sandbox.
- What untracked and ignored files in the sandbox do on a push, as git's
  own: an untracked file the update would overwrite refuses it, nothing
  changed; an ignored file at a path the update brings is replaced.
- `--history N` on a first push, which makes the sandbox's repository
  shallow (git's `--depth` has no form here); a later push is refused when
  the commit's history forks beyond that boundary.
- No hook runs on either side, whatever either repository has: not yours
  (`pre-push`), not the sandbox's (`pre-receive`, `update`, `post-receive`,
  the checkout's).
- Nothing in the sandbox is changed by a fetch, and nothing of yours by
  either: your working tree, index and `HEAD` stay as they are, and a
  local branch a fetch moves is never one you have checked out.

The limits:

- In: the first push's tar.gz and an update's bundle are each at most your
  client's upload cap (`hostside status`, `caps.upload_max_bytes`; the
  broker's `[limits] upload_max_bytes`, 32 MiB unless the operator set another). Over it, refused before
  a byte, with the size and, for a first push, the way out, "try a smaller
  `--history`".
- Out: a fetch's bundle is at most the most one read from a sandbox takes
  on this broker: the smaller of 64 MiB and your client's `stream_byte_cap`
  (`hostside status`, `caps.stream_byte_cap`; 16 MiB by default). Over it,
  refused with the size, before it is read; a status that names no cap
  refuses the fetch too.
- History: a fetch lists at most 10,000 commits of the sandbox's history to
  find what your repository has; more is refused. `--history` takes 0 to
  10000, 20 by default.
- Git: 2.32 or later on both sides, refused below with the version found
  ("git 2.31 is too old: hostside git needs 2.32 or later"; the sandbox's
  the same, with "the sandbox's"). SHA-256 repositories, yours or the
  sandbox's, are refused: "the local repository uses sha256: not supported
  yet", "the sandbox's repository uses sha256, not sha1: not supported
  yet".

**`forward BOX TARGET [--listen-tcp ADDR | --listen-unix PATH]`**: a local
listener whose every connection is a stream of its own (`POST …/stream`) to
`TARGET` in the sandbox: a TCP port on the guest's loopback (neither 1080 nor
2500), or a Unix socket's path under `/work/` or `/run/`. Half-close travels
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
hostside run dev-1 --detach -- python3 -m http.server 8080 --bind 127.0.0.1
hostside forward dev-1 8080 &
curl http://127.0.0.1:8080/
```

## A build in a sandbox

Ask for the size up front: a running sandbox cannot be resized (`resume --disk`
grows a kept one once stopped), and what you ask is bounded by your client's
caps, which `hostside status` shows (`vcpus a sandbox`, `memory a sandbox`,
`disk a sandbox`, `session at most`): vCPUs and the timeout are clamped to them,
memory or disk over them refused (`broker_quota`, exit 1). For a trusted
client a cap shown as `the host's` is the runner's: an ask over it is refused
(`broker_bad_request`, exit 1, naming the host's maximum), not clamped. Fetch on a dependency
profile, then move back to `deny-all` to build and test with the network closed
(your client's rule decides which moves it allows; `tighten-only`, the default,
only narrows, so create on the profile you need first, or on all of them,
`--profile github --profile deps-rust`, and narrow to one, then to `deny-all`):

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
(`x86_64-unknown-linux-gnu`, or `aarch64-` on an arm64 host), and it is on the read-only root, so a target
cannot be added to it in a sandbox: a build for a musl target
does not run there.
[CONTRIBUTING.md](../CONTRIBUTING.md) says which of hostside's own checks run
in one.

## The shell

The default Bash prompt shows the current sandbox, for example
`sandbox@my-project-1:/work/sandbox$`, and so does a root shell's
(`my-project-1:/work/sandbox#`). The guest hostname stays `sandbox`. The
CLI sets the stock prompt to the name through the shell's environment, so a
nested shell has it too; a `PS1` or `PROMPT_COMMAND` of your own wins, custom
prompts and shell files are left alone, and nothing is written in the
workspace. Copies and imports show their own names.

```sh
hostside shell dev-1                  # bash -l
hostside shell dev-1 --sudo -- htop   # any command, on a terminal, as root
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
  sandbox with one is not idle (SPEC.md, *Idle*); what the shell sends and
  receives on its stream is use too.
- A `--timeout` is the helper's command's: at it the helper is killed, and
  the shell is hung up (SIGHUP, as when a terminal closes; a program that
  ignores SIGHUP runs on until the session ends).
- **Not handled**: a session cannot be reattached after a disconnect (the
  shell is hung up); no agent or X11 forwarding, no port forwarding inside
  the session (use `hostside forward`); no escapes besides `~.` and `~~`. A
  resize made while the session is being set up is sent once it is open.
  When stdin is not a terminal, nothing is in raw mode, the escape is off,
  and the end of stdin is sent as one Ctrl-D.

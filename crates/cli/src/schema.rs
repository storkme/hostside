//! `hostside schema`: the command line as one JSON document, for a program. What each
//! command takes is walked from clap's tree ([`crate::args::command`]), so it cannot drift
//! from the parser. What each command prints and how it exits is a table here ([`TABLE`]),
//! since the parser cannot know that. docs/cli.md says the same for a person.

use crate::args;
use crate::ndjson::{EXIT_FAILED, EXIT_NOT_STARTED, EXIT_TIMED_OUT};
use crate::{EXIT_INTERRUPTED, EXIT_REFUSED};
use clap::{Arg, Command};
use serde_json::{json, Map, Value};

/// How a command can end: by a status of hostside's own, or by the remote command's own
/// (`run`, `logs`, `shell`), which is no one number: `code` is then null.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Code(i32),
    Own,
}
use End::{Code, Own};

/// What a command's stdout carries, and every way it ends.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Io {
    /// stdout without --json.
    human: &'static str,
    /// stdout with --json.
    json: &'static str,
    /// Every way it ends.
    ends: &'static [(End, &'static str)],
}

const DONE: (End, &str) = (Code(0), "done");
const REFUSED: (End, &str) = (Code(EXIT_REFUSED), "the broker refused, or could not be reached");
const USAGE: (End, &str) = (Code(2), "a usage error, on stderr");
const OWN: (End, &str) = (Own, "the command's own exit status, 0 when it succeeded");
const TIMED_OUT: (End, &str) = (Code(EXIT_TIMED_OUT), "the command reached its timeout and was killed");
const NOT_STARTED: (End, &str) = (Code(EXIT_NOT_STARTED), "the command could not be started (no exit code)");
/// run and logs: their failures are 255, since their success is the command's own status.
const STREAM_FAILED: &str = "hostside, the broker or the stream failed: no socket; a refusal before the stream (an HTTP error answer, one line on stderr); an error line on the stream (as broker_stream_cap); a stream that broke";

const ORDINARY: &[(End, &str)] = &[DONE, REFUSED, USAGE];

/// Every way the program ends. The statuses are the constants the code exits by, where it
/// has one.
const EVERY_END: &[(End, &str)] = &[
    DONE,
    (
        Code(EXIT_REFUSED),
        "the broker refused, or could not be reached: every command but an attached run, logs and shell, which exit 255 for it. \
         forward: its listener could not be set up, or accept failed",
    ),
    USAGE,
    (Own, "run, logs and shell: the command's own exit status, 0 when it succeeded (for shell, 128 + n when the shell ended by signal n)"),
    (Code(3), "environment build and up: a command of the build ended without success; git push and git fetch: git failed, in the sandbox or locally"),
    (Code(4), "environment build and up: not known whether a sandbox or the environment was made; git push: a call was sent and not answered, once anything may have changed"),
    (Code(EXIT_TIMED_OUT), "run or logs: the command reached its timeout and was killed"),
    (Code(EXIT_NOT_STARTED), "run or logs: the command could not be started (no exit code); shell: the sandbox's image has no /usr/local/bin/hostside-pty"),
    (Code(EXIT_INTERRUPTED), "run: interrupted by Ctrl-C (the command was sent SIGTERM); shell: ended by SIGINT; environment build, up, export, import, git push and git fetch: Ctrl-C, SIGTERM or SIGHUP"),
    (Code(128 + libc::SIGHUP), "shell: ended by SIGHUP, or the local terminal's input ended"),
    (Code(128 + libc::SIGQUIT), "shell: ended by SIGQUIT"),
    (Code(128 + libc::SIGTERM), "shell: ended by SIGTERM"),
    (
        Code(EXIT_FAILED),
        "an attached run, logs and shell: hostside, the broker or the stream failed (as ssh does): a missing socket and a refusal \
         before the stream included; shell also when it disconnected (`~.`)",
    ),
];

/// The defaults hostside itself applies, which clap cannot know (the option is left out, and
/// the code chooses): (command, argument by clap's id, the default), as [`args::REQUIRES`]
/// is. Where the broker decides (`run --cwd`, `--timeout`), there is no entry: null.
const DEFAULTS: &[(&str, &str, &str)] = &[
    ("new", "keep", "1d when no keep flag, no environment keeping default, the client may keep, and --env is absent; otherwise not applied"),
    ("export", "max_size", "the sandbox's disk size plus a tenth"),
    ("import", "keep", "1d when omitted (an imported sandbox is always kept); bare --keep takes the broker's longest expiry"),
    ("import", "disk_mib", "the bundle's recorded disk_mib"),
    ("kill", "signal", "TERM"),
    ("forward", "listen_tcp", "127.0.0.1, and TARGET's port, when TARGET is a port"),
    ("extend", "ms", "the client's extend cap, as /v1/status names it"),
    ("shell", "argv", "bash -l"),
    ("git", "dir", "the current directory"),
    ("git push", "history", "20"),
];

/// The table: by command name, as clap names it. A command of the tree with no row here is a
/// bug, and so is a row for no command; a test says both, and [`io`] refuses to go on
/// without a row.
const TABLE: &[(&str, Io)] = &[
    (
        "status",
        Io {
            human: "your client as `key  value` lines: budget, trusted, profile rule, profiles, own hosts, grants, grant sets, caps and usage",
            json: "GET /v1/status: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "ls",
        Io {
            human: "a table of your sandboxes (name, status, profile (several joined by `+`, then its own host names, each after a `+`), kept, vcpus, memory, disk, expiry, task), or `no sandboxes`; with -q, the names alone, one per line",
            json: "GET /v1/sandboxes: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "show",
        Io {
            human: "one sandbox as `key  value` lines: sizes, profile (several joined by `+`, then its own host names, each after a `+`), grants, times, its kept workspace",
            json: "GET /v1/sandboxes/BOX: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "new",
        Io {
            human: "the sandbox's name, one line (so `box=$(hostside new)` works)",
            json: "POST /v1/sandboxes: the sandbox's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "up",
        Io {
            human: "stdout: the sandbox's name, one line (so `box=$(hostside up)` works); stderr: a line for each step done (the environment, the sandbox, the push), and last `hostside shell BOX`; when the checkout has changes that are not committed, one line says how many paths differ and that the sandbox has the commit without them",
            json: "one object with every key (outcome, environment, sandbox, push), on success and on a failure alike but for a usage error and a signal before the build begins; environment, sandbox and push are what `environment build`, `new` and `git push` print with --json (a broker's refusal included), null for a step not reached or with no answer; a failure's has `step` too: checkout, environment, sandbox, push or status",
            ends: &[
                (Code(0), "up: the name (with --json, the object) is on stdout"),
                (Code(EXIT_REFUSED), "a step was refused by the broker, or the broker could not be reached; if the sandbox was made it is left as it is and named on stderr"),
                USAGE,
                (Code(2), "also: not in a git checkout, no .hostside/env/recipe.toml there, no name for the environment, no commit at HEAD, a HEAD that means more than one ref, or a refused recipe (nothing was asked of the broker)"),
                (Code(3), "a command of the build, or git in the push, ended without success"),
                (Code(4), "not known whether a sandbox or the environment was made, or a push call was not answered"),
                (Code(EXIT_INTERRUPTED), "Ctrl-C, SIGTERM or SIGHUP"),
            ],
        },
    ),
    (
        "run",
        Io {
            human: "the command's stdout and stderr as they come; with --detach, its id, one line; after a command that failed, when connections were refused while it ran, one more line on stderr: `hostside: N connections were refused while this ran; hostside network BOX lists them`",
            json: "the stream's ND-JSON lines as they came (the last one carries the exit code); with --detach, the command's JSON",
            ends: &[
                OWN,
                TIMED_OUT,
                NOT_STARTED,
                (Code(EXIT_INTERRUPTED), "interrupted by Ctrl-C (the command was sent SIGTERM)"),
                (Code(EXIT_FAILED), STREAM_FAILED),
                USAGE,
                (Code(EXIT_REFUSED), "with --detach only: the broker refused, or could not be reached"),
                (Code(0), "with --detach only: started; its id is on stdout"),
            ],
        },
    ),
    (
        "cmds",
        Io {
            human: "the sandbox's commands as a table (id, status, exit, started, took, notes), newest first; with ID, one as `key  value` lines",
            json: "GET …/commands, or GET …/commands/ID: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "logs",
        Io {
            human: "the command's output as it comes, followed while it runs",
            json: "the stream's ND-JSON lines as they came",
            ends: &[OWN, TIMED_OUT, NOT_STARTED, (Code(EXIT_FAILED), STREAM_FAILED), USAGE],
        },
    ),
    (
        "console",
        Io {
            human: "the console's text as it comes (on stderr, a line when its start is left out)",
            json: "the console's ND-JSON lines as they came, its last `{\"cut\": bool}`",
            ends: &[DONE, (Code(EXIT_REFUSED), "the broker refused, could not be reached, or the stream broke"), USAGE],
        },
    ),
    (
        "network",
        Io {
            human: "a table of names (name, granted, refused by word) and one of capabilities when any were called, then whose session the counts are (running, read now; or the last) and that they are every count since it started, across any profile changes",
            json: "GET …/network: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    ("kill", Io { human: "nothing", json: "nothing (the call is the same)", ends: ORDINARY }),
    ("cp", Io { human: "to a LOCAL of `-`: the file's bytes on stdout; on stderr, one line when it succeeds: `copied N files (SIZE) to BOX:PATH`, `copied 1 file (SIZE) to LOCALPATH`, or `copied 1 file (SIZE) to stdout`", json: "nothing on stdout or stderr (to a LOCAL of `-`: the file's bytes)", ends: ORDINARY }),
    (
        "profile",
        Io {
            human: "one line: `BOX status, profile P, grants G, session ends in T` (P is several profiles joined by `+` when there are several, then its own host names, each after a `+`); with `--add-allow`, also on stderr `hostside: BOX: added to its own hosts: H` and, for those it had, `hostside: BOX: already among its own hosts: H`; a change without it that drops hosts of its own says `hostside: BOX: taken from its own hosts: H; --add-allow puts them back` on stderr",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "grants",
        Io {
            human: "one line: `BOX status, profile P, grants G, session ends in T` (P is several profiles joined by `+` when there are several, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "open",
        Io {
            human: "one line: `BOX status, profile P, grants G, session ends in T` (P is the whole network: every grant's profiles joined by `+`, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "close",
        Io {
            human: "one line: `BOX status, profile P, grants G, session ends in T` (P is the whole network: every grant's profiles joined by `+`, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "renew",
        Io { human: "one line: `BOX keys renewed: UPSTREAMS`", json: "nothing (a 204 has no body)", ends: ORDINARY },
    ),
    (
        "capabilities",
        Io {
            human: "your capabilities file's table: each capability with its methods, paths, host and key source, a helper's command, and every field of its definition; on stderr one line when it has none",
            json: "one object, `{\"capabilities\": [...]}`: each has `name`, `capability` and `upstream` (as your file writes them) and `key`, where its key comes from (`env`, `file`, or `helper` and its `command`; null for none), never a key",
            ends: ORDINARY,
        },
    ),
    (
        "capabilities import",
        Io {
            human: "FILE's table and the question on stderr; when it is approved, on stderr one line: `added NAMES to PATH`",
            json: "one object: file, digest (what --trust approves), into (your file), added, capabilities (as review's) and lines (why nothing was added); it never asks, so without --trust it adds nothing (exit 1); nothing on stdout when FILE or your file cannot be read",
            ends: ORDINARY,
        },
    ),
    (
        "capabilities review",
        Io {
            human: "FILE's table, and for each capability whether your file has none of that name, the same one, or a different one, then both",
            json: "one object: file, digest and capabilities, each as `capabilities` lists it (a helper by its name alone) with `state` (`new`, `same` or `different`) and `yours`, your own when it is different",
            ends: ORDINARY,
        },
    ),
    (
        "notices",
        Io {
            human: "the broker's unacked notices for your client (with --box, only that sandbox's), oldest first, as a table (id, when, kind, sandbox, detail: the notice's action, then its other fields as key=value); nothing at all when there are none",
            json: "GET /v1/notices: the broker's JSON as it came, {\"notices\": [...]}; with --box, the same object with only that sandbox's rows",
            ends: ORDINARY,
        },
    ),
    (
        "notices ack",
        Io { human: "nothing", json: "nothing (a 204 has no body)", ends: ORDINARY },
    ),
    (
        "extend",
        Io {
            human: "one line: `BOX status, profile P, grants G, session ends in T` (P is several profiles joined by `+` when there are several, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "resume",
        Io {
            human: "one line: `BOX status, profile P, grants G, session ends in T` (P is several profiles joined by `+` when there are several, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "protect",
        Io {
            human: "one line: `BOX status, profile P, protected` (P is several profiles joined by `+` when there are several, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "unprotect",
        Io {
            human: "one line: `BOX status, profile P` (P is several profiles joined by `+` when there are several, then its own host names, each after a `+`)",
            json: "the sandbox's JSON as the broker answered it",
            ends: ORDINARY,
        },
    ),
    (
        "drain",
        Io {
            human: "one line: `draining until TIME (REASON); N running` or `not draining; N running`; with --wait, then a line each time what runs changes (`2 still running: a-1 (client), ...`), and `nothing runs any more` at the end",
            json: "the control socket's answer as it came, `{draining, since, until, reason, running}`; with --wait, one line each time it changes",
            ends: &[
                (Code(0), "done (with --wait: nothing runs any more)"),
                (Code(EXIT_REFUSED), "the broker refused, or could not be reached on the control socket; with --wait, the time ran out with sandboxes still running (none was stopped)"),
                (Code(2), "a usage error, on stderr; also no control socket named (neither --sock nor $HOSTSIDE_CONTROL_SOCK)"),
            ],
        },
    ),
    (
        "stop",
        Io {
            human: "one line: `BOX stopped: ran 4m30s, cpu 1.4s, memory at most 612 MiB, net in 12 KiB, net out 7.4 KiB`, then `; workspace kept` or `; not kept: the host will delete it`; on stderr, a line of advice when its memory was clearly too small or too large",
            json: "the sandbox's JSON as the broker answered it, with `usage`",
            ends: ORDINARY,
        },
    ),
    (
        "export",
        Io {
            human: "summary lines: sandbox size and file count (plus caches/paths left out), largest directories, and `wrote FILE, SIZE. It holds this sandbox's files and agent logs: keep it private.` (progress on stderr when it is a terminal)",
            json: "one JSON object: file, sandbox, bytes, sha256, entries, unpacked_bytes, sockets, changed, left_out, largest, manifest",
            ends: &[
                DONE,
                (Code(EXIT_REFUSED), "refused (existing file without --force, unwritable directory, broker older than 0.4.0, sandbox not kept/stopped or protected/held, null base, size limit, checksum/size mismatch, helper error, or broker refusal)"),
                USAGE,
                (Code(EXIT_INTERRUPTED), "Ctrl-C, SIGTERM or SIGHUP (partial file removed and sandbox stopped)"),
            ],
        },
    ),
    (
        "import",
        Io {
            human: "summary lines: `BOX: imported from OLD (exported DATE, hostside VER, ARCH)`, optional labels, optional notes on grants/profiles/hosts or `/opt/bundle` the original used, and `stopped; start it with: hostside resume BOX` (progress on stderr when it is a terminal)",
            json: "one JSON object: sandbox (the stopped sandbox as the broker answered it), manifest, entries, unpacked_bytes, missing_grants, missing_profiles, missing_allow, missing_bundle_disk",
            ends: &[
                DONE,
                (Code(EXIT_REFUSED), "refused (bad bundle/manifest, unsupported format, arch or base mismatch, broker older than 0.4.0, helper error, marker mismatch, or broker refusal; any created sandbox is deleted)"),
                USAGE,
                (Code(EXIT_INTERRUPTED), "Ctrl-C, SIGTERM or SIGHUP (any created sandbox is deleted)"),
            ],
        },
    ),
    ("rm", Io { human: "nothing on stdout; on stderr, `deleted BOX`", json: "nothing (a 204 has no body)", ends: ORDINARY }),
    (
        "environment",
        Io {
            human: "nothing of its own: a subcommand is required (save, build, ls, show, rm); each is a command below, under `commands`",
            json: "nothing of its own",
            ends: ORDINARY,
        },
    ),
    (
        "environment save",
        Io {
            human: "one line: the environment's name, its build and `made` or `replaced` (`rust-base  build 7  made`)",
            json: "PUT /v1/environments/NAME: the environment's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "environment build",
        Io {
            human: "stdout: one line, the environment's name, its build and `made`, `replaced` or `unchanged` (`rust-web  build 8  made`); stderr: hostside's lines and the script's output",
            json: "on success the environment as the broker sent it, with one key of hostside's own added, recipe_hosts; on a failure one object with every key (outcome, kept, step, recipe, expires_at, command, output_tail, error, lines, recipe_hosts)",
            ends: &[
                (Code(0), "made, replaced, or with --if-changed unchanged"),
                (Code(1), "a check of the build failed, or the broker is too old; the broker refused, or did not answer, before the save (a sandbox made is kept and named, or said gone)"),
                (Code(2), "a usage error, or the recipe refused (nothing was asked of the broker)"),
                (Code(3), "a command of the build ended without success (the sandbox is kept and named)"),
                (Code(4), "not known whether a sandbox or the environment was made: a create or the save not answered, or the save answered broker_upstream or broker_internal"),
                (Code(EXIT_INTERRUPTED), "Ctrl-C, SIGTERM or SIGHUP (a second one exits at once)"),
            ],
        },
    ),
    (
        "environment ls",
        Io {
            human: "a table of your environments (name, build, disk, stale, built, from), or `no environments`",
            json: "GET /v1/environments: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "environment show",
        Io {
            human: "one environment as `key  value` lines: build, built, made from, built on, base image, arch, recipe, disk, stale, and one line per default (`default profile  P`, P several profiles joined by `+` when there are several; `default allow  H`, its own host names joined by `, `)",
            json: "GET /v1/environments/NAME: the broker's JSON as it came",
            ends: ORDINARY,
        },
    ),
    (
        "environment rm",
        Io { human: "nothing", json: "nothing (a 204 has no body)", ends: ORDINARY },
    ),
    (
        "git",
        Io {
            human: "nothing of its own: a subcommand is required (push, fetch); each is a command below, under `commands`",
            json: "nothing of its own",
            ends: ORDINARY,
        },
    ),
    (
        "git push",
        Io {
            human: "stderr as git prints a push (`To BOX`, the range or `Everything up-to-date`, then what BOX has checked out); nothing on stdout",
            json: "one object with every key (outcome, commit, branch, old, new, new_branch, forced, up_to_date, uncommitted_files, checked_out, shallow_depth), on success and on a failure alike (a failure's has `lines` and `tail` too; its `error` is always null: a broker's refusal is never folded into this object, it is the broker's own answer on stdout as every command's, and a socket that cannot be connected prints nothing on stdout)",
            ends: &[
                (Code(0), "pushed, or already up to date"),
                (Code(EXIT_REFUSED), "refused (a check of hostside's, git's in the sandbox, or the broker's), or the broker could not be reached"),
                USAGE,
                (Code(3), "git failed, in the sandbox or locally"),
                (Code(4), "a call was sent and not answered, once anything may have changed"),
                (Code(EXIT_INTERRUPTED), "Ctrl-C, SIGTERM or SIGHUP (a second one exits at once)"),
            ],
        },
    ),
    (
        "git fetch",
        Io {
            human: "stderr as git prints a fetch (`From BOX`, then `[new branch]`, the range, `(forced update)` or `[up to date]`; a note on uncommitted files, and one line when they were taken as a commit); nothing on stdout",
            json: "one object with every key (outcome, commit, branch, old, new, new_branch, forced, up_to_date, uncommitted_files), on success and on a failure alike (a failure's has `lines` and `tail` too; its `error` is always null: a broker's refusal is never folded into this object, it is the broker's own answer on stdout as every command's, and a socket that cannot be connected prints nothing on stdout)",
            ends: &[
                (Code(0), "fetched, or already up to date"),
                (Code(EXIT_REFUSED), "refused (a check of hostside's, git's in the sandbox, or the broker's), or the broker could not be reached"),
                USAGE,
                (Code(3), "git failed, in the sandbox or locally"),
                (Code(EXIT_INTERRUPTED), "Ctrl-C, SIGTERM or SIGHUP (a second one exits at once)"),
            ],
        },
    ),
    (
        "forward",
        Io {
            human: "nothing on stdout; each connection logged on stderr (`stream N: opened`, `closed`)",
            json: "nothing (the call is the same)",
            ends: &[
                (Code(0), "done, also when Ctrl-C, SIGTERM or SIGHUP stopped it; a stream the broker refuses or that fails is logged on stderr, and the listener goes on"),
                (Code(EXIT_REFUSED), "the listener could not be set up (a bad --listen-tcp address, a port in use, a --listen-unix path that exists), or accept failed"),
                USAGE,
            ],
        },
    ),
    (
        "shell",
        Io {
            human: "the terminal: the shell's output, on a pseudo-terminal in raw mode",
            json: "the terminal, the same",
            ends: &[
                (Own, "the shell's own exit status (128 + n when the shell ended by signal n)"),
                (Code(128 + libc::SIGTERM), "ended by SIGTERM: before the session opened (the helper was stopped), or during it (the shell there was hung up)"),
                (Code(128 + libc::SIGHUP), "ended by SIGHUP, or the local terminal's input ended: as SIGTERM"),
                (Code(128 + libc::SIGINT), "ended by SIGINT: as SIGTERM (a Ctrl-C typed in the session goes to the sandbox, in raw mode)"),
                (Code(128 + libc::SIGQUIT), "ended by SIGQUIT: as SIGTERM"),
                (Code(EXIT_NOT_STARTED), "the sandbox's image has no /usr/local/bin/hostside-pty: build the image again"),
                (
                    Code(EXIT_FAILED),
                    "it disconnected (`~.`); the session broke; or hostside, the broker or the broker's stream failed (no socket, a refusal)",
                ),
                USAGE,
            ],
        },
    ),
    (
        "schema",
        Io { human: "one JSON document: this, describing the whole command line", json: "the same (it is JSON already)", ends: &[DONE, USAGE] },
    ),
    (
        "completions",
        Io { human: "the shell's completion script", json: "the same (it is a script)", ends: &[DONE, USAGE] },
    ),
    (
        "help",
        Io {
            human: "the help: usage and one line per command or flag, of COMMAND or of the whole; the long form with --eli5, before or after COMMAND",
            json: "the same (it is help)",
            ends: &[DONE, USAGE],
        },
    ),
];

/// A command's row.
pub(crate) fn io(name: &str) -> Io {
    find(name).unwrap_or_else(|| panic!("schema: no row for the command {name:?}"))
}

fn find(name: &str) -> Option<Io> {
    TABLE.iter().find(|(n, _)| *n == name).map(|(_, io)| *io)
}

/// The conventional socket on this program's platform.
const DEFAULT_SOCK: &str = if cfg!(target_os = "macos") { "~/.hostside/api.sock" } else { "/run/hostside/$USER/api.sock" };

/// The document: the tree as built, with the table.
pub fn document(cmd: &mut Command) -> Value {
    cmd.build();
    let mut top = Map::new();
    put(&mut top, "name", json!(cmd.get_name()));
    put(&mut top, "version", json!(hostside_client::build_stamp::VERSION));
    put(&mut top, "about", json!(text(cmd.get_about())));
    put(
        &mut top,
        "socket",
        json!({
            "rule": ["--sock PATH", "$HOSTSIDE_SOCK", format!("{DEFAULT_SOCK}, if it exists")],
            "default_path": DEFAULT_SOCK,
            "address": "PATH is a Unix socket's path, or ssh://[user@]host[:port]: that user's own socket on another host, through `ssh`, with hostside on the PATH there",
            "with_none": "one line on stderr saying which to set, exit 1 (an attached run, logs and shell: 255, as for any failure of theirs)",
        }),
    );
    put(
        &mut top,
        "environment",
        json!({
            "HOSTSIDE_SOCK": "the broker's socket, when --sock is not given",
            "USER": "whose conventional socket to look for (else the login name)",
            "TERM": "shell: the terminal's name, sent to the sandbox (else xterm-256color)",
            "NO_COLOR": "set: help and errors are plain, terminal or not",
            "CLICOLOR_FORCE": "set: help and errors are styled even when not on a terminal",
        }),
    );
    put(&mut top, "exit_codes", ends(EVERY_END));
    put(
        &mut top,
        "durations",
        json!({
            "syntax": "a number and a unit, one after another (`1h30m`); a bare number is seconds; zero is refused",
            "units_ms": {"ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000},
            "examples": ["90", "500ms", "30s", "10m", "2h", "1h30m", "2d"],
        }),
    );
    put(
        &mut top,
        "sizes",
        json!({
            "syntax": "a number and an optional unit, in any case, all 1024-based; a bare number is bytes, MiB for --mem and --disk",
            "units_bytes": {"B": 1, "K": 1024, "KB": 1024, "KiB": 1024, "M": 1048576, "MB": 1048576, "MiB": 1048576,
                            "G": 1073741824, "GB": 1073741824, "GiB": 1073741824, "T": 1099511627776u64, "TB": 1099511627776u64, "TiB": 1099511627776u64},
            "examples": ["512M", "512MiB", "2G", "1.5GiB"],
            "shown_in": ["KiB", "MiB", "GiB"],
        }),
    );
    // The root's flags: those every command takes, and its own (-h/--help, -V/--version).
    put(&mut top, "flags", Value::Array(cmd.get_arguments().filter(|a| !a.is_global_set()).map(|a| flag(cmd, a, "")).collect()));
    let globals: Vec<Value> = cmd.get_arguments().filter(|a| a.is_global_set()).map(|a| flag(cmd, a, "")).collect();
    put(&mut top, "global_flags", Value::Array(globals));
    let mut commands = Map::new();
    for sc in cmd.get_subcommands_mut() {
        let name = sc.get_name().to_string();
        commands.insert(name.clone(), command(sc, &name));
    }
    put(&mut top, "commands", Value::Object(commands));
    Value::Object(top)
}

fn put(m: &mut Map<String, Value>, key: &str, value: Value) -> Option<Value> {
    m.insert(key.to_string(), value)
}

/// One command of the tree, with its row. `name` is its path: `new`, `environment save`. A
/// command with subcommands lists them under `commands`, by their own names (the built-in
/// `help` of a subcommand left out).
fn command(sc: &mut Command, name: &str) -> Value {
    let io = io(name);
    let mut positionals = Vec::new();
    let mut flags = Vec::new();
    for a in sc.get_arguments() {
        if a.get_index().is_some() {
            positionals.push(positional(name, a));
        } else {
            flags.push(flag(sc, a, name));
        }
    }
    // The groups that are a rule: one of their args required, or one alone. (The derive makes a
    // group of every struct's args, which requires nothing: not exported.)
    let mut groups = Vec::new();
    for mut g in sc.get_groups().cloned().collect::<Vec<_>>() {
        if g.is_required_set() || !g.is_multiple() {
            groups.push(group(sc, &mut g));
        }
    }
    let mut doc = json!({
        "about": text(sc.get_about()),
        "usage": sc.render_usage().to_string(),
        "positionals": positionals,
        "flags": flags,
        "groups": groups,
        "stdout": {"human": io.human, "json": io.json},
        "exit_codes": ends(io.ends),
    });
    // The visible aliases (`resume`'s `start`), so that a script can read the other name too.
    let aliases: Vec<&str> = sc.get_visible_aliases().collect();
    if !aliases.is_empty() {
        doc["aliases"] = json!(aliases);
    }
    let mut subs = Map::new();
    for sub in sc.get_subcommands_mut().filter(|c| c.get_name() != "help" && name != "help") {
        let sub_name = sub.get_name().to_string();
        subs.insert(sub_name.clone(), command(sub, &format!("{name} {sub_name}")));
    }
    if !subs.is_empty() {
        doc["commands"] = Value::Object(subs);
    }
    doc
}

/// A positional of the command at `path`: whether it takes everything after it (`run` and
/// `shell`'s CMD, `--` included), the values it takes when they are a fixed set, and the
/// default hostside applies when it is left out.
fn positional(path: &str, a: &Arg) -> Value {
    json!({
        "name": a.get_value_names().and_then(|v| v.first()).map(|s| s.to_string()).unwrap_or_else(|| a.get_id().as_str().to_string()),
        "required": a.is_required_set(),
        "repeated": a.get_num_args().is_some_and(|n| n.max_values() > 1),
        "trailing": a.is_trailing_var_arg_set(),
        "possible_values": possible_values(a),
        "default": default(path, a),
        "help": text(a.get_help()),
    })
}

/// The values an argument takes, when they are a fixed set (completions' SHELL); else empty.
fn possible_values(a: &Arg) -> Value {
    Value::Array(a.get_possible_values().iter().filter(|v| !v.is_hide_set()).map(|v| json!(v.get_name())).collect())
}

/// An argument group of the command: its args by the name a program reads (the long one).
fn group(sc: &Command, g: &mut clap::ArgGroup) -> Value {
    let args: Vec<String> = g
        .get_args()
        .map(|id| sc.get_arguments().find(|a| a.get_id() == id).and_then(|a| a.get_long()).unwrap_or_else(|| id.as_str()).to_string())
        .collect();
    json!({"id": g.get_id().as_str(), "args": args, "required": g.is_required_set(), "multiple": g.is_multiple()})
}

/// A flag (or option) of the command `sc`: clap names them by id, a program reads the long
/// name, so conflicts are read back as that. A conflict is one relation: it is listed on
/// both sides, whichever declared it.
fn flag(sc: &Command, a: &Arg, path: &str) -> Value {
    let long = |a: &Arg| a.get_long().map(str::to_string);
    let mut conflicts: Vec<String> = sc.get_arg_conflicts_with(a).into_iter().filter_map(long).collect();
    conflicts.extend(sc.get_arguments().filter(|b| sc.get_arg_conflicts_with(b).contains(&a)).filter_map(long));
    conflicts.sort();
    conflicts.dedup();
    let requires: Vec<String> = args::REQUIRES
        .iter()
        .filter(|(c, f, _)| *c == sc.get_name() && *f == a.get_id().as_str())
        .map(|(_, _, needs)| sc.get_arguments().find(|x| x.get_id().as_str() == *needs).and_then(|x| x.get_long()).unwrap_or(needs).to_string())
        .collect();
    json!({
        "long": long(a),
        "short": a.get_short().map(|c| c.to_string()),
        // The name of the value an option takes; a flag takes none.
        "value": if a.get_action().takes_values() { a.get_value_names().and_then(|v| v.first()).map(|s| s.to_string()) } else { None },
        "takes_value": a.get_action().takes_values(),
        "required": a.is_required_set(),
        "optional_value": a.get_action().takes_values() && a.get_num_args().is_some_and(|r| r.min_values() == 0),
        "repeated": matches!(a.get_action(), clap::ArgAction::Append),
        "possible_values": possible_values(a),
        "conflicts": conflicts,
        "requires": requires,
        "default": default(path, a),
        "global": a.is_global_set(),
        "help": text(a.get_help()),
    })
}

/// What is used when the argument is left out: null for a flag (there is nothing to default
/// to), clap's own default when it has one, else the one hostside applies ([`DEFAULTS`]),
/// else null: the broker's to decide, as the help says.
fn default(path: &str, a: &Arg) -> Value {
    if !a.get_action().takes_values() {
        return Value::Null;
    }
    let values: Vec<String> = a.get_default_values().iter().map(|v| v.to_string_lossy().into_owned()).collect();
    if !values.is_empty() {
        return json!(values.join(","));
    }
    match DEFAULTS.iter().find(|(c, id, _)| *c == path && *id == a.get_id().as_str()) {
        Some((_, _, d)) => json!(d),
        None => Value::Null,
    }
}

fn ends(list: &[(End, &str)]) -> Value {
    Value::Array(list.iter().map(|(end, when)| json!({"code": code(*end), "when": when})).collect())
}

/// A status as a number; the remote command's own, which is no one number, as null.
fn code(end: End) -> Value {
    match end {
        Code(n) => json!(n),
        Own => Value::Null,
    }
}

/// A StyledStr as plain text (its Display drops the styling).
fn text(s: Option<&clap::builder::StyledStr>) -> String {
    s.map(|s| s.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every command of the tree, by its path (`environment save`), at every depth except
    /// under the built-in `help`, which repeats them for `help a b` paths; only the root's own
    /// `help` is a command of the schema.
    fn every_command(c: &Command, prefix: &str, out: &mut Vec<String>) {
        for sc in c.get_subcommands() {
            if !prefix.is_empty() && sc.get_name() == "help" {
                continue;
            }
            let path = if prefix.is_empty() { sc.get_name().to_string() } else { format!("{prefix} {}", sc.get_name()) };
            out.push(path.clone());
            if sc.get_name() != "help" {
                every_command(sc, &path, out);
            }
        }
    }

    /// The document's entry for a command's path.
    fn entry<'a>(commands: &'a Value, path: &str) -> &'a Value {
        let mut words = path.split(' ');
        let mut c = &commands[words.next().expect("a name")];
        for w in words {
            c = &c["commands"][w];
        }
        c
    }

    /// Each command that prints a profile says in its own human line that several are joined by `+`.
    #[test]
    fn the_human_lines_of_profile_printers_say_plus() {
        let doc = document(&mut crate::args::command());
        let cmds = &doc["commands"];
        for path in ["ls", "show", "profile", "grants", "extend", "resume", "protect", "unprotect", "environment show"] {
            let human = entry(cmds, path)["stdout"]["human"].as_str().unwrap_or_else(|| panic!("{path}"));
            assert!(human.contains('+'), "{path}: {human}");
        }
    }

    #[test]
    fn the_git_commands_are_nested_with_their_rows() {
        let doc = document(&mut crate::args::command());
        let git = &doc["commands"]["git"];
        assert_eq!(git["commands"].as_object().unwrap().keys().collect::<Vec<_>>(), ["fetch", "push"]);
        let push = entry(&doc["commands"], "git push");
        assert_eq!(push["positionals"].as_array().unwrap().iter().map(|p| p["name"].clone()).collect::<Vec<_>>(), vec![json!("BOX"), json!("REFSPEC")]);
        assert_eq!(push["positionals"][1]["required"], json!(false));
        fn flag<'a>(c: &'a Value, long: &str) -> &'a Value {
            c["flags"].as_array().unwrap().iter().find(|f| f["long"] == long).unwrap_or_else(|| panic!("{long}"))
        }
        assert_eq!(flag(push, "history")["default"], json!("20"));
        assert_eq!(flag(push, "history")["value"], json!("N"));
        assert_eq!(flag(push, "force")["takes_value"], json!(false));
        // The exits of docs/cli.md's *Both commands* and push's own.
        let codes: Vec<Value> = push["exit_codes"].as_array().unwrap().iter().map(|e| e["code"].clone()).collect();
        assert_eq!(codes, vec![json!(0), json!(1), json!(2), json!(3), json!(4), json!(130)]);
        assert!(push["usage"].as_str().unwrap().starts_with("Usage: hostside git push"), "{}", push["usage"]);
        // The exits of docs/cli.md's *Both commands* and fetch's own (nothing in the sandbox
        // changes, so a call not answered is 1, never 4).
        let fetch = entry(&doc["commands"], "git fetch");
        let codes: Vec<Value> = fetch["exit_codes"].as_array().unwrap().iter().map(|e| e["code"].clone()).collect();
        assert_eq!(codes, vec![json!(0), json!(1), json!(2), json!(3), json!(130)]);
        assert_eq!(flag(fetch, "force")["takes_value"], json!(false));
        assert_eq!(flag(fetch, "uncommitted")["takes_value"], json!(false));
        assert_eq!(fetch["positionals"].as_array().unwrap().iter().map(|p| p["name"].clone()).collect::<Vec<_>>(), vec![json!("BOX"), json!("REFSPEC")]);
        assert!(fetch["usage"].as_str().unwrap().starts_with("Usage: hostside git fetch"), "{}", fetch["usage"]);
        // -C is the noun's own, with the current directory as its default; not among a command's.
        let c: Vec<&Value> = git["flags"].as_array().unwrap().iter().filter(|f| f["short"] == json!("C")).collect();
        assert_eq!((c.len(), c[0]["default"].clone()), (1, json!("the current directory")));
        assert!(push["flags"].as_array().unwrap().iter().all(|f| f["short"] != json!("C")));
    }

    #[test]
    fn every_command_has_a_row_and_every_row_a_command() {
        let mut cmd = args::command();
        cmd.build();
        let mut names = Vec::new();
        every_command(&cmd, "", &mut names);
        for name in &names {
            assert!(find(name).is_some(), "schema: no row for the command {name:?}");
        }
        for (name, _) in TABLE {
            assert!(names.iter().any(|n| n == name), "schema: a row for {name:?}, which is no command");
        }
        // Every status a command can end by is in the list of every way the program ends.
        let every: Vec<i32> = EVERY_END.iter().filter_map(|(e, _)| if let Code(n) = e { Some(*n) } else { None }).collect();
        let every_own = EVERY_END.iter().any(|(e, _)| *e == Own);
        for (_, io) in TABLE {
            for (end, when) in io.ends {
                assert!(!when.is_empty());
                match end {
                    Code(n) => assert!(every.contains(n), "{n} ({when}) is not among the exit codes of the whole program"),
                    Own => assert!(every_own),
                }
            }
        }
    }

    #[test]
    fn the_document_is_the_tree() {
        let mut cmd = args::command();
        let doc = document(&mut cmd);
        let again: Value = serde_json::from_str(&serde_json::to_string(&doc).unwrap()).expect("it parses as JSON");
        assert_eq!(doc, again);
        assert_eq!(doc["name"], "hostside");
        assert_eq!(doc["version"], json!(env!("CARGO_PKG_VERSION")));
        for key in ["socket", "environment", "exit_codes", "durations", "sizes", "flags", "global_flags", "commands"] {
            assert!(doc.get(key).is_some(), "{key}");
        }
        let mut names = Vec::new();
        every_command(&cmd, "", &mut names);
        let commands = doc["commands"].as_object().expect("an object by name");
        for name in &names {
            let c = entry(&doc["commands"], name);
            assert!(c["stdout"]["human"].is_string() && c["stdout"]["json"].is_string(), "{name}: {c}");
            assert!(c["exit_codes"].as_array().is_some_and(|e| !e.is_empty()), "{name}: {c}");
            assert!(c["groups"].is_array(), "{name}: {c}");
        }
        // Every flag of every command, and every positional, the nested commands' too.
        for path in &names {
            let sc = path.split(' ').fold(&cmd, |c, w| c.find_subcommand(w).expect("a command of the tree"));
            let c = entry(&doc["commands"], path);
            for a in sc.get_arguments() {
                let list = if a.get_index().is_some() { &c["positionals"] } else { &c["flags"] };
                let found = list.as_array().unwrap().iter().any(|f| f["long"] == json!(a.get_long()) && f["short"] == json!(a.get_short().map(|c| c.to_string())));
                assert!(found, "{path} {} is not in the schema", a.get_id().as_str());
            }
        }
        // The environment commands are nested under their noun, with their own rows.
        let save = entry(&doc["commands"], "environment save");
        assert_eq!(save["positionals"].as_array().unwrap().iter().map(|p| p["name"].clone()).collect::<Vec<_>>(), vec![json!("NAME"), json!("BOX")]);
        assert!(save["usage"].as_str().unwrap().starts_with("Usage: hostside environment save"), "{}", save["usage"]);
        assert_eq!(commands["environment"]["commands"].as_object().unwrap().keys().collect::<Vec<_>>(), ["build", "ls", "rm", "save", "show"]);
        assert!(commands["ls"].get("commands").is_none(), "a command with no subcommands has no `commands`");
        // The rules a program needs are there, by long name.
        let new = &commands["new"];
        fn flag<'a>(c: &'a Value, long: &str) -> &'a Value {
            c["flags"].as_array().unwrap().iter().find(|f| f["long"] == long).unwrap_or_else(|| panic!("{long}"))
        }
        assert_eq!(flag(new, "grant")["conflicts"], json!(["grant-set", "no-grants"]));
        // A conflict is listed on both sides, whichever declared it.
        let (ls, forward) = (&commands["ls"], &commands["forward"]);
        assert_eq!(flag(ls, "quiet")["conflicts"], json!(["json"]));
        assert_eq!(flag(ls, "json")["conflicts"], json!(["quiet"]));
        assert_eq!(flag(forward, "listen-tcp")["conflicts"], json!(["listen-unix"]));
        assert_eq!(flag(forward, "listen-unix")["conflicts"], json!(["listen-tcp"]));
        assert_eq!(flag(new, "grant")["repeated"], json!(true));
        assert_eq!(flag(new, "rev")["requires"], json!(["git"]));
        assert_eq!(flag(new, "keep")["takes_value"], json!(true));
        assert_eq!(flag(new, "keep")["value"], json!("DURATION"));
        assert_eq!(flag(new, "keep")["optional_value"], json!(true));
        assert_eq!(flag(new, "keep")["default"], json!("1d when no keep flag, no environment keeping default, the client may keep, and --env is absent; otherwise not applied"));
        assert_eq!(flag(new, "mem")["value"], json!("SIZE"));
        // The defaults are hostside's own, where it applies one; the broker's, where it decides.
        assert_eq!(flag(&commands["kill"], "signal")["default"], json!("TERM"));
        assert_eq!(flag(&commands["run"], "cwd")["default"], Value::Null);
        assert_eq!(flag(forward, "listen-tcp")["default"], json!("127.0.0.1, and TARGET's port, when TARGET is a port"));
        assert_eq!(commands["extend"]["positionals"][1]["default"], json!("the client's extend cap, as /v1/status names it"));
        assert_eq!(commands["completions"]["positionals"][0]["possible_values"], json!(["bash", "zsh", "fish", "elvish", "powershell"]));
        assert_eq!(flag(&commands["completions"], "json")["possible_values"], json!([]));
        // What a program cannot guess from the usage: the groups, the trailing command, -V.
        assert_eq!(commands["grants"]["groups"], json!([{"id": "selection", "args": ["grant", "grant-set", "no-grants", "add", "remove"], "required": true, "multiple": true}]));
        assert_eq!(commands["new"]["groups"], json!([]));
        let run = &commands["run"];
        assert_eq!(
            run["positionals"][1],
            json!({"name": "CMD", "required": true, "repeated": true, "trailing": true, "possible_values": [], "default": Value::Null, "help": "the command and its arguments: everything from here on"})
        );
        assert_eq!(run["positionals"][0]["trailing"], json!(false));
        assert_eq!(commands["shell"]["positionals"][1]["trailing"], json!(true));
        assert_eq!(commands["shell"]["positionals"][1]["default"], json!("bash -l"));
        let root: Vec<&str> = doc["flags"].as_array().unwrap().iter().map(|f| f["long"].as_str().unwrap()).collect();
        assert_eq!(root, ["version"]);
        assert_eq!(doc["flags"][0]["short"], json!("V"));
        // -h/--help is on every command: a global, beside --sock, --json and --eli5.
        let globals: Vec<&str> = doc["global_flags"].as_array().unwrap().iter().map(|f| f["long"].as_str().unwrap()).collect();
        assert_eq!(globals, ["sock", "json", "help", "eli5"]);
        // The command's own status is null, and one shape everywhere.
        assert_eq!(run["exit_codes"][0], json!({"code": Value::Null, "when": "the command's own exit status, 0 when it succeeded"}));
        for (name, c) in commands {
            for e in c["exit_codes"].as_array().unwrap() {
                assert!(e["code"].is_null() || e["code"].is_u64(), "{name}: {e}");
                assert!(e["when"].as_str().is_some_and(|w| !w.is_empty()), "{name}: {e}");
                if e["code"].is_null() {
                    assert!(["run", "logs", "shell"].contains(&name.as_str()), "{name}: {e}");
                }
            }
        }
        for e in doc["exit_codes"].as_array().unwrap() {
            assert!(e["code"].is_null() || e["code"].is_u64(), "{e}");
        }
        assert!(doc["exit_codes"].as_array().unwrap().iter().any(|e| e["code"] == json!(2)), "a usage error is an exit code of the whole program");
        let globals: Vec<&str> = commands["ls"]["flags"].as_array().unwrap().iter().filter(|f| f["global"] == json!(true)).filter_map(|f| f["long"].as_str()).collect();
        assert_eq!(globals, ["sock", "json", "help", "eli5"], "{}", commands["ls"]["flags"]);
        assert_eq!(doc["global_flags"].as_array().unwrap().len(), 4);
        assert!(run["usage"].as_str().unwrap().starts_with("Usage: hostside run"), "{}", run["usage"]);
    }
}

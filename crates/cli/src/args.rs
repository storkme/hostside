//! The command line, parsed by clap: global options (before or after the command word), a
//! command word, then that command's options and arguments. [`Cli`] is the whole tree, and
//! the one source of its help: a terse form (usage, and one line per command or flag) and,
//! for `--eli5`, a long one in plain words, held beside it as clap's `long_*`. `-h` and
//! `--help` print the terse one, `--eli5` the long one. From clap's matches come the [`Global`] and [`Cmd`] the rest of the
//! program reads; the rules clap cannot see (cp's two sides, forward's listener, which of
//! `--git` and `--from` came last) are checked here, in hostside's own words.

use crate::units::{parse_duration_ms, parse_mib, parse_session_timeout, parse_size, SessionTimeout};
use clap::{ArgAction, ArgGroup, ArgMatches, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use clap::error::ErrorKind;
use std::ffi::OsString;

/// The help layout, terse and long alike: what the command is, its usage, one line per
/// command, positional or flag, and (in the long form alone) what comes after.
const TEMPLATE: &str = "{about-with-newline}\n{usage-heading} {usage}\n\n{all-args}{after-help}";

/// `--sock`'s line, with the default of this program's platform.
const SOCK_HELP: &str = if cfg!(target_os = "macos") {
    "the broker's socket, $HOSTSIDE_SOCK or ~/.hostside/api.sock"
} else {
    "the broker's socket, $HOSTSIDE_SOCK or /run/hostside/$USER/api.sock"
};

/// The options every command takes, before or after the command word.
#[derive(Args, Debug, Default, PartialEq)]
pub struct Global {
    #[arg(
        long,
        value_name = "PATH",
        global = true,
        display_order = 90,
        help = SOCK_HELP,
        long_help = "Where the broker listens for you: a socket's path, or ssh://[user@]host[:port] \
                     for the one of that user on another host, reached with your own ssh, its \
                     config and keys; hostside must be on the PATH there. The first of these is used: this, \
                     $HOSTSIDE_SOCK, /run/hostside/$USER/api.sock (on a Mac, ~/.hostside/api.sock instead) if it exists. With \
                     none, hostside says which to set and exits 1 (an attached run, logs and \
                     shell: 255, as for any failure of theirs)."
    )]
    pub sock: Option<String>,
    /// The socket as [`sock`](Self::sock), `$HOSTSIDE_SOCK` or the default gives it, resolved
    /// and canonicalised once for the command: the one path both an approval's host and every
    /// connection use (item 11).
    #[arg(skip)]
    pub resolved_sock: std::cell::OnceCell<Result<std::path::PathBuf, String>>,

    #[arg(
        long,
        global = true,
        display_order = 91,
        help = "the broker's JSON as it came; on a refusal, its body too",
        long_help = "Print the broker's JSON exactly as it came, in place of the text for a \
                     person: one document for most commands, the ND-JSON lines of the stream \
                     for run and logs. On a refusal the broker's error body is printed on \
                     stdout as well; the one-line reason stays on stderr."
    )]
    pub json: bool,
}

/// What `--version` says after the program's name: the version, and ` (<commit>)` when this
/// build was stamped with its commit (`crates/build_stamp.rs`).
fn version_text() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| hostside_client::build_stamp::describe(hostside_client::build_stamp::VERSION, hostside_client::build_stamp::commit()))
}

/// The whole command line.
#[derive(Parser, Debug, PartialEq)]
#[command(
    name = "hostside",
    version = version_text(),
    disable_help_flag = true,
    about = "A client for hostsided's /v1 API, on your own Unix socket",
    after_help = "`hostside CMD --eli5` explains a command in plain words; `hostside schema` \
                 describes the whole command line for a program",
    long_about = "hostside talks to hostsided for you: it creates sandboxes, runs \
                  commands in them and shows their output as it comes, copies files in and \
                  out, forwards a local port or socket to a service inside one, and opens an \
                  interactive shell. It uses the broker's /v1 API as it is, on your client's own \
                  Unix socket, so it can do nothing you could not do with curl.\n\
                  \n\
                  The socket is the identity: whoever may connect to it is you, and there is \
                  no token. The first of these is used: --sock PATH, $HOSTSIDE_SOCK, \
                  /run/hostside/$USER/api.sock (on a Mac, ~/.hostside/api.sock instead) if it exists. With none, hostside says \
                  which to set and exits 1 (an attached run, logs and shell: 255, as for any \
                  failure of theirs).\n\
                  \n\
                  Output is for a person by default: aligned columns, sizes in KiB, MiB and \
                  GiB, durations as 4m30s, times as how long ago or how soon. --json prints \
                  the broker's JSON as it came instead (for run and logs, its ND-JSON lines), \
                  and on a refusal prints the broker's error body on stdout too. A refusal is \
                  one line on stderr, as: hostside: broker_quota: the client's running cap is \
                  reached (cap: running, scope: client) [HTTP 403].\n\
                  \n\
                  Every command takes --sock, --json and --eli5 before or after its command \
                  word. `hostside CMD --eli5` explains one command; `hostside schema` \
                  describes the whole of it for a program; `hostside completions SHELL` \
                  scripts it.",
    after_long_help = "Exit status: 0 done; 1 the broker refused, or could not be reached; 2 a \
                       usage error. run, logs and shell exit with the command's own status; 124 \
                       the command reached its timeout and was killed; 127 it could not be \
                       started; 130 run was interrupted by Ctrl-C; 255 hostside, the broker or \
                       the stream failed, or `~.`. A missing socket is 1 for every command but \
                       an attached run, logs and shell, which exit 255 for it.\n\
                       \n\
                       Durations are 90 (seconds), 500ms, 30s, 10m, 2h, 1h30m, 2d. Sizes are \
                       512M, 512MiB, 2G, 1.5GiB (all 1024-based); for --mem and --disk a bare \
                       number is MiB."
)]
pub struct Cli {
    #[command(flatten)]
    pub g: Global,

    // Before --eli5, so that it is the help clap's errors point to ("try '--help'").
    #[arg(
        short = 'h',
        long,
        global = true,
        display_order = 93,
        action = ArgAction::HelpShort,
        help = "print help (--eli5: the long form, in plain words)"
    )]
    pub help: Option<bool>,

    #[arg(
        long,
        global = true,
        display_order = 92,
        action = ArgAction::HelpLong,
        help = "explain in plain words: what each command does, examples, its exit codes",
        long_help = "Prints the long help in place of running: what the command does, an \
                     example or two, what to watch for, and its exit codes. `hostside --eli5` \
                     for the whole tool, `hostside CMD --eli5` for one command. Of -h, --help \
                     and --eli5, the first on the line is the one that prints."
    )]
    pub eli5: Option<bool>,

    #[command(subcommand)]
    pub cmd: Option<Commands>,
}

/// The three ways to choose a sandbox's grants. They conflict pairwise; left out, the
/// broker's config for the client decides (for `new`), or the grants stay as they are.
#[derive(Args, Debug, Default, PartialEq)]
pub struct GrantArgs {
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["grant_set", "no_grants"],
        help = "a capability grant; repeat for more",
        long_help = "One capability grant by name; give the flag again for more. One choice \
                     with --grant-set and --no-grants."
    )]
    grant: Vec<String>,

    #[arg(
        long = "grant-set",
        value_name = "NAME",
        conflicts_with_all = ["grant", "no_grants"],
        help = "a configured set of grants (hostside status lists them)",
        long_help = "All the grants of one of your client's configured sets, by name. One \
                     choice with --grant and --no-grants."
    )]
    grant_set: Option<String>,

    #[arg(
        long = "no-grants",
        conflicts_with_all = ["grant", "grant_set"],
        help = "explicitly none (an empty list)",
        long_help = "No grants at all: an empty list, rather than your client's default. One \
                     choice with --grant and --grant-set."
    )]
    no_grants: bool,

    #[arg(
        long = "for",
        value_name = "DURATION",
        value_parser = duration_ms,
        help = "a time limit for the names of --add or --grant",
        long_help = "The grant's limit: each name of --add or --grant given it is granted for this \
                     long from now, and then the broker takes it away itself. A duration as for \
                     --timeout (30s, 5m, 2h), above 0. Not with --grant-set or --no-grants, nor \
                     with a command that has no --add or --grant (it is a usage error)."
    )]
    for_ms: Option<u64>,
}

impl GrantArgs {
    fn select(self) -> Option<GrantSel> {
        if self.no_grants {
            Some(GrantSel::None)
        } else if let Some(s) = self.grant_set {
            Some(GrantSel::Set(s))
        } else if !self.grant.is_empty() {
            Some(GrantSel::Grants(self.grant))
        } else {
            None
        }
    }
}

/// The options of a start that may draw on the caller's own capabilities file (proposal 0016,
/// `R-95`, `R-100`, `R-101`).
#[derive(Debug, Default, Clone, PartialEq, clap::Args)]
pub struct OwnArgs {
    #[arg(
        long,
        value_name = "DIGEST",
        help = "approve the list printed with this digest, for a script",
        long_help = "Approves the list a start prints, when it draws on your capabilities file, \
                     by the digest it printed: for a script, where no one can type yes. A list \
                     with another digest is refused, and nothing is sent; so is --trust where \
                     nothing is drawn from your file."
    )]
    pub trust: Option<String>,
    #[arg(long, help = "allow a key file readable by group or others")]
    pub allow_open_key_file: bool,
    #[arg(
        long,
        value_name = "NAME",
        help = "send this capability of yours without granting it; repeat for more",
        long_help = "A capability of your capabilities file to send and not grant: the sandbox \
                     holds it, and the guest cannot call it until `hostside grants BOX --add NAME` \
                     grants it. Give the flag again for more."
    )]
    pub hold: Vec<String>,
}

/// The sandbox-creation options shared by `new` and `import`: network, keeping, sizes,
/// session timeout, wait, and capability grants.
#[derive(Args, Debug, Default, PartialEq)]
pub struct CreateOpts {
    #[arg(
        long = "profile",
        value_name = "NAME",
        help = "a network profile (hostside status lists yours); repeat it for several",
        long_help = "The sandbox's network profile, one of your client's. Give the flag again \
                     for several: the sandbox's network is the union of their allow lists, \
                     and the broker refuses a list it cannot join. Left out: your client's \
                     default."
    )]
    profiles: Vec<String>,

    #[arg(
        long = "allow",
        value_name = "HOST",
        help = "a host of your own the sandbox may reach; repeat it for several",
        long_help = "A host name the sandbox may reach beside its profiles, or alone with no \
                     --profile. Give the flag again for several. Only a trusted client whose \
                     config does not write `profiles` may (hostside status says `own hosts  \
                     yes`); the broker refuses any other, exit 1. A host is a public host name \
                     or `*.` and one; the broker judges the rule."
    )]
    allow: Vec<String>,

    #[arg(
        long,
        value_name = "DURATION",
        value_parser = duration_ms,
        help = "keep its workspace (optionally for a duration after it stops)",
        long_help = "A persistent sandbox: when it stops, its workspace is kept. With no \
                     duration, it gets the longest expiry the broker allows (`snapshot_expiration_max_ms`; \
                     no expiry only when that is 0); with a duration, it is deleted that long \
                     after its last stop. `hostside resume BOX` boots it again."
    )]
    keep: Option<Option<u64>>,

    #[arg(
        long,
        value_name = "N",
        value_parser = above_zero,
        help = "vCPUs (clamped to the cap)",
        long_help = "The sandbox's virtual CPUs: a whole number above zero, clamped to your \
                     client's cap for a sandbox."
    )]
    vcpus: Option<u64>,

    #[arg(
        long = "mem",
        value_name = "SIZE",
        value_parser = mib,
        help = "memory, e.g. 1G (a bare number is MiB)",
        long_help = "The sandbox's memory. A size: 512M, 2G, 1.5GiB, all 1024-based; a bare \
                     number is MiB. It must come to a whole number of MiB. Clamped to the cap."
    )]
    mem_mib: Option<u64>,

    #[arg(
        long = "disk",
        value_name = "SIZE",
        value_parser = mib,
        help = "the workspace's size, e.g. 4G (a bare number is MiB)",
        long_help = "The workspace disk's size, read as --mem is. Clamped to the cap."
    )]
    disk_mib: Option<u64>,

    #[arg(
        long = "timeout",
        value_name = "DURATION",
        value_parser = parse_session_timeout,
        help = "how long the session runs, e.g. 30m (clamped to the cap), or none",
        long_help = "The session's lifetime: at its end the guest stops. A duration: 90 \
                     (seconds), 30m, 2h, 1h30m. Clamped to the cap. `hostside extend` pushes \
                     it out later. `none`: no end, for a client the operator allows \
                     (timeout_max_ms = \"none\"); any other is refused, never clamped."
    )]
    timeout_ms: Option<SessionTimeout>,

    #[arg(
        long = "wait",
        value_name = "DURATION",
        value_parser = wait_ms,
        help = "wait for running or host-capacity room",
        long_help = "Wait for running or host-capacity room: a duration as for --timeout, at most 1h. If the broker has not answered after two seconds, hostside says that the call may be waiting and that hostside status shows it."
    )]
    wait_ms: Option<u64>,

    #[arg(
        long = "killed-first",
        help = "the first sandbox to go when the host runs out of memory",
        long_help = "Sends \"killed_first\": true: when the guests' shared memory or the \
                     host's runs out, the host kills this sandbox before any that is not so \
                     marked, at every boot of it. What its disk did not hold yet is lost, and \
                     it ends out_of_memory. A sandbox past its own memory limit is killed \
                     either way. Left out, your client's setting decides; an operator may set \
                     it for every sandbox of your client, and then this flag changes nothing."
    )]
    killed_first: bool,

    #[command(flatten)]
    grants: GrantArgs,
}

#[derive(Args, Debug, Default, PartialEq)]
pub struct NewOpts {
    #[arg(long, value_name = "NAME", value_parser = chosen_name,
          help = "exact sandbox name (default: ENVIRONMENT-N or CLIENT-N)",
          long_help = "Choose an exact sandbox name matching ^[a-z0-9][a-z0-9-]{0,39}$. A name your client has used, even if deleted, is refused. The default is ENVIRONMENT-N or CLIENT-N, counting from 1 per client and base and skipping used names.")]
    name: Option<String>,
    #[command(flatten)]
    own: OwnArgs,
    #[arg(
        long,
        value_name = "TEXT",
        value_parser = task,
        help = "a label of yours: 1 to 64 of a-z, 0-9 and -",
        long_help = "A label of yours, shown by ls and show. Nothing turns on it. 1 to 64 characters, each a \
                     lowercase letter, a digit or a hyphen (the broker's rule: ^[a-z0-9-]{1,64}$), as review \
                     or e2e-run-2. Anything else is a usage error here, before anything is sent."
    )]
    task: Option<String>,

    #[command(flatten)]
    create: CreateOpts,

    #[arg(
        long = "no-keep",
        conflicts_with = "keep",
        help = "not kept, whatever an environment's default says",
        long_help = "Not a persistent sandbox: sends \"persistent\": false, so a sandbox made \
                     from an environment whose default keeps is not kept, and has no expiry for \
                     a workspace. Not with --keep."
    )]
    no_keep: bool,

    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = env_pair,
        help = "in the environment of every command in it; repeat for more",
        long_help = "A variable for every command run in the sandbox. NAME is letters, digits \
                     and underscores; VALUE is everything after the first =."
    )]
    env: Vec<(String, String)>,

    #[arg(
        long,
        value_name = "URL",
        help = "clone a public repository into /work/sandbox",
        long_help = "A public git repository, cloned into /work/sandbox before the first \
                     command. Takes --rev and --depth."
    )]
    git: Option<String>,

    #[arg(
        long,
        value_name = "REV",
        help = "the branch, tag or commit (by its full id) to check out (needs --git)",
        long_help = "What the clone checks out: a branch, a tag, or a commit by its full id (40 hex \
                     digits, 64 in a sha256 repository), which is fetched --depth deep and checked \
                     out detached, with no branch made. An abbreviated id cannot be fetched: it is \
                     taken as a branch or a tag's name, and a name of 40 or 64 hex digits as a \
                     commit id. Only with --git."
    )]
    rev: Option<String>,

    #[arg(
        long,
        value_name = "N",
        value_parser = above_zero,
        help = "a shallow clone, this many commits deep (needs --git)",
        long_help = "A shallow clone, this many commits deep: a whole number above zero. Only \
                     with --git."
    )]
    depth: Option<u64>,

    #[arg(
        long,
        value_name = "BOX",
        help = "start from a copy of one of your stopped kept sandboxes",
        long_help = "The new sandbox starts from a copy of that sandbox's workspace, rather \
                     than an empty one: one of yours, kept and stopped. Of --git, --from and \
                     --environment, the one that comes last wins."
    )]
    from: Option<String>,

    #[arg(
        long,
        value_name = "NAME",
        value_parser = environment_name,
        help = "start from a copy of one of your environments, with its defaults",
        long_help = "The new sandbox starts from a copy of that environment's disk, with the \
                     environment's defaults (profile, grants, sizes, keeping, timeout) for \
                     everything you do not give. `hostside environment ls` lists yours. Of \
                     --git, --from and --environment, the one that comes last wins. --disk is \
                     at least the environment's size: a larger one grows the copy, a smaller \
                     one is broker_bad_request. An environment you do not have is \
                     broker_not_found."
    )]
    environment: Option<String>,
}

/// What `run` and `shell` take: the sandbox, and the options of the command to run there.
#[derive(Args, Debug, Default, PartialEq)]
pub struct Exec {
    #[arg(value_name = "BOX", help = "the sandbox")]
    pub name: String,

    #[arg(
        long,
        value_name = "DIR",
        help = "its working directory (default the sandbox's, /work/sandbox)",
        long_help = "Where the command runs: a directory in the sandbox. The sandbox's own \
                     working directory, /work/sandbox, by default."
    )]
    pub cwd: Option<String>,

    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = env_pair,
        help = "its environment; repeat for more",
        long_help = "A variable in the command's environment. NAME is letters, digits and \
                     underscores; VALUE is everything after the first =. Give the flag again \
                     for more."
    )]
    pub env: Vec<(String, String)>,

    #[arg(long, help = "run it as root", long_help = "The command runs as root, by sudo in the sandbox.")]
    pub sudo: bool,

    #[arg(
        long = "timeout",
        value_name = "DURATION",
        value_parser = duration_ms,
        help = "kill it at this (clamped to the cap)",
        long_help = "How long the command may run. At the end the sandbox kills it, and run \
                     and logs exit 124. Clamped to your client's cap."
    )]
    pub timeout_ms: Option<u64>,
}

/// The shells `hostside completions` writes a script for.
#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Elvish,
    #[value(name = "powershell")]
    PowerShell,
}

/// Every command, as clap reads it.
#[derive(Subcommand, Debug, PartialEq)]
pub enum Commands {
    #[command(
        about = "Your sandboxes: name, status, profile, kept or not, size, expiry, task",
        long_about = "Lists your sandboxes, one line each: name, status, network profile, \
                      kept (persistent) or not, vCPUs, memory, disk (used and size when the \
                      broker knows both), when the session expires, and the task. Sizes are \
                      in KiB, MiB and GiB; times are how soon or how long ago. With none, it \
                      says `no sandboxes`.\n\
                      \n\
                      hostside ls\n\
                      hostside ls -q                                      names only, for a script\n\
                      for b in $(hostside ls -q); do hostside show \"$b\"; done",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error. stdout: the table (with --json, the broker's \
                          `sandboxes` list as it came)."
    )]
    Ls {
        #[arg(
            short,
            long,
            conflicts_with = "json",
            help = "names only, one per line (for scripts and completions)",
            long_help = "One sandbox name per line and nothing else, for scripts and \
                         completions of your own: `for b in $(hostside ls -q)`. With none, \
                         nothing. Not with --json."
        )]
        quiet: bool,
    },

    #[command(
        about = "One sandbox in full: sizes, profile, grants, times and its kept workspace",
        long_about = "One sandbox, as `key  value` lines: name, status, task, profile, \
                      grants, kept or not, vCPUs, memory (and what is available), disk \
                      (used, free in /work), the working directory, when it was created, \
                      was last used and expires, its kept workspace, and what its last \
                      session used.\n\
                      \n\
                      hostside show dev-1\n\
                      \n\
                      A sandbox that is not there is a refusal: `hostside: broker_not_found: \
                      ...`, exit 1.",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Show {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
    },

    #[command(
        about = "Your client: profiles, grants and grant sets, caps and usage",
        long_about = "What your client may do, as `key  value` lines: its budget, the rule \
                      that decides which profile moves it allows, its network profiles (one line \
                      for each: the hosts it allows, or `no network`, or `every host`, and how \
                      long the network stays open on it), its \
                      grants and grant sets, and its caps (how many sandboxes run at once, \
                      vCPUs, memory and disk a sandbox, the session's and the extend's \
                      maximum, upload and output caps, kept and protected sandboxes, and how many \
                      environments you hold and the most you may) beside what it has used. `hostside extend` with no duration takes the extend cap from \
                      here.\n\
                      \n\
                      hostside status",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Status,

    #[command(
        about = "Create a sandbox and print its name",
        long_about = "Creates a sandbox, waits until it runs, and prints its name, so \
                      `box=$(hostside new)` works. Unless --json is given, it also \
                      says on stderr, in one line, when its session ends, then whether its \
                      workspace is kept and for how long after it stops. `--json` \
                      suppresses this line. \
                      What you leave out (sizes, the session's \
                      time, the profile, the grants) comes from the broker's config for your \
                      client, and what you give, the broker may clamp to your caps (`hostside \
                      status`).\n\
                      \n\
                      box=$(hostside new --task review --keep --mem 2G --timeout 30m --grant-set work)\n\
                      hostside run \"$box\" -- npm test\n\
                      \n\
                      With --git, a public repository is cloned into /work/sandbox. With \
                      --from, the sandbox starts from a copy of one of your stopped kept \
                      sandboxes. With --environment, it starts from a copy of one of your \
                      environments (`hostside environment ls`), with that environment's \
                      defaults for whatever you do not give; a flag you give replaces the \
                      default for it. --keep and --no-keep take nothing of the \
                      default's keeping; --keep may take a duration, and bare --keep gets the \
                      longest expiry allowed by the broker (`snapshot_expiration_max_ms`; no \
                      expiry only when that is 0). `--env` needs a sandbox not kept, so with \
                      no explicit or environment keep default it is a throwaway; --keep with \
                      --env is refused by the broker. Any grant option \
                      takes nothing of the default's grants. Of --git, --from and \
                      --environment, the one that comes last wins. --grant, --grant-set and \
                      --no-grants are one choice; --rev and --depth go with --git.",
        after_long_help = "Exit status: 0, the name on stdout; 1 the broker refused (the \
                          running cap, an unknown profile, a failed clone), or could not be \
                          reached; 2 a usage error."
    )]
    New(Box<NewOpts>),

    #[command(
        about = "From a git checkout: build its environment, make a sandbox from it, push the commit in",
        long_about = "Run inside a git checkout whose top holds .hostside/env/recipe.toml (a \
                      recipe: docs/recipes.md). In order, it builds the environment the recipe \
                      describes, as `hostside environment build NAME .hostside/env \
                      --if-changed` does, with the top of the checkout as the recipe's source, \
                      so an environment that is already current is not built again; makes a \
                      sandbox from it, as `hostside new --environment NAME` does, with the \
                      environment's own defaults; and pushes the current commit into the \
                      sandbox, as `hostside git push BOX HEAD:BRANCH` does, so the workspace \
                      has the branch checked out. NAME is the recipe's `name`, or else the name \
                      of the checkout's top directory when that is a valid environment name. \
                      An environment of that name that another project's `up` built is not \
                      built over: `up` refuses and names that project. \
                      BRANCH is the current branch (`main` on a detached HEAD).\n\
                      \n\
                      The sandbox's name is the only thing on stdout, so `box=$(hostside up)` \
                      works. Each step says what it did on stderr, and the last line is \
                      `hostside shell BOX`. The push sends the \
                      commit: when changes are not committed, one line says how many paths \
                      differ and that the sandbox has the commit without them. The build, \
                      though, reads the recipe directory and the included files as they are \
                      on disk, committed or not. \
                      If a step after the sandbox exists fails (the push), the sandbox is left \
                      as it is, named on stderr, and `up` deletes nothing.\n\
                      \n\
                      hostside up\n\
                      box=$(hostside up --task review)\n\
                      hostside up --wait 10m\n\
                      hostside up --no-keep\n\
                      \n\
                      --keep [DURATION] and --no-keep mean what they mean for `hostside new`; \
                      with neither, `up` does what `hostside new --environment NAME` does.\n\
                      \n\
                      --json prints one object in place of the name, on success and on a \
                      failure alike: `outcome`, and `environment`, `sandbox` and `push`, each \
                      what its own command prints with --json (null for a step that gave no \
                      answer); on a failure also `step`, the step that failed.",
        after_long_help = "Exit status: 0, the name (with --json, the object) on stdout; 1 a step was refused by the \
                          broker or could not reach it; 2 a usage error, or a recipe or checkout \
                          that cannot be used (no .hostside/env/recipe.toml, not a git \
                          checkout, no name for the environment, no commit at HEAD, a \
                          HEAD that means more than one ref, another \
                          project's environment of that name, a refused recipe); 3 a command \
                          of the build, or git, ended without success; 4 not known whether \
                          something was made (the step says which); 130 Ctrl-C, SIGTERM or \
                          SIGHUP. A step that fails ends `up` with that step's own status."
    )]
    Up {
        #[arg(long, value_name = "NAME", value_parser = chosen_name,
              help = "exact sandbox name (default: ENVIRONMENT-N)",
              long_help = "Choose an exact sandbox name matching ^[a-z0-9][a-z0-9-]{0,39}$. A name your client has used, even if deleted, is refused. The default is ENVIRONMENT-N, counting from 1 per client and base and skipping used names.")]
        name: Option<String>,
        #[arg(
            long = "wait",
            value_name = "DURATION",
            value_parser = wait_ms,
            help = "wait for running or host-capacity room (for each sandbox it makes)",
            long_help = "Wait for room: a duration as for --timeout, at most 1h. It is given \
                         to the environment's build and to the sandbox, each of which waits at \
                         most that long. If a create has not answered after two seconds, \
                         hostside says that the call may be waiting and that hostside status \
                         shows it."
        )]
        wait_ms: Option<u64>,
        #[arg(
            long,
            value_name = "TEXT",
            value_parser = task,
            help = "a label of yours: 1 to 64 of a-z, 0-9 and - (default: the branch's name)",
            long_help = "The sandbox's label, as for `hostside new --task`: 1 to 64 characters, \
                         each a lowercase letter, a digit or a hyphen. Left out, it is the \
                         current branch's name, with each run of other characters made one \
                         hyphen, cut at 64; a detached HEAD, or a name with nothing left, gives \
                         no label."
        )]
        task: Option<String>,
        #[arg(
            long,
            value_name = "DURATION",
            value_parser = duration_ms,
            help = "keep its workspace (optionally for a duration after it stops)",
            long_help = "As for `hostside new --keep`: a persistent sandbox, kept when it stops. With no \
                         duration, it gets the longest expiry the broker allows; with a duration, it is \
                         deleted that long after its last stop. Left out, `up` does what `hostside new \
                         --environment NAME` does: the environment's keeping default, else 1d when the \
                         client may keep."
        )]
        keep: Option<Option<u64>>,
        #[arg(
            long = "no-keep",
            conflicts_with = "keep",
            help = "not kept, whatever the environment's default says",
            long_help = "As for `hostside new --no-keep`: not a persistent sandbox, so it is deleted \
                         once it has stopped, whatever the environment's default says. Not with --keep."
        )]
        no_keep: bool,
        #[arg(long, value_name = "DIGEST", help = "approve the list printed with this digest, for a script")]
        trust: Option<String>,
        #[arg(long, help = "allow a key file readable by group or others")]
        allow_open_key_file: bool,
        #[arg(long, value_name = "NAME", help = "grant the sandbox this capability too; repeat for more")]
        grant: Vec<String>,
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = duration_ms,
            help = "a time limit for the names of --grant",
            long_help = "The limit of each --grant name: granted for this long from now, then taken away by the broker. A duration as for --timeout, above 0. Needs a --grant."
        )]
        for_ms: Option<u64>,
        #[arg(long, value_name = "NAME", help = "send this capability of yours without granting it; repeat for more")]
        hold: Vec<String>,
    },

    #[command(
        about = "Run a command in the sandbox: its output as it comes, its exit status",
        long_about = "Runs CMD in the sandbox and streams its stdout and stderr to yours as \
                      they come; exits with its exit status. Everything from the first word \
                      after BOX that is not an option is the command's own, hyphens \
                      included: `hostside run BOX ls -la --json` runs `ls -la --json`. Put \
                      `--` before a command that starts with `-`; a later `--` stays in the \
                      command's argv.\n\
                      \n\
                      hostside run dev-1 -- npm test\n\
                      id=$(hostside run dev-1 --detach -- make -j2); hostside logs dev-1 \"$id\"\n\
                      \n\
                      Ctrl-C stops the command too, as ssh does: hostside sends it SIGTERM, \
                      says so in one line, and exits 130; a second Ctrl-C just exits. Any \
                      other way hostside ends (SIGTERM, a lost connection) leaves the command \
                      running: `hostside cmds BOX` finds it, and `hostside kill BOX ID` \
                      stops it.\n\
                      \n\
                      A program the sandbox does not have ends the run with the sandbox \
                      agent's own line, `hostside-agent: exec nosuchprogram: 2`, and exit 127. \
                      When that line is all the command printed, `run` adds one line on \
                      stderr: `hostside: nosuchprogram was not found in the sandbox`. Not \
                      with --json.",
        after_long_help = "Exit status: the command's own; 124 it reached its timeout and \
                          was killed; 127 it could not be started; 130 interrupted by Ctrl-C \
                          (the command was sent SIGTERM); 255 hostside, the broker or the stream \
                          failed: a refusal before the stream is an HTTP error answer (one line on \
                          stderr, as `hostside: broker_not_running: ... [HTTP 409]`), and an \
                          error line on the stream, as broker_stream_cap, ends it; 2 a usage \
                          error. With --detach: 0 and the id; 1 a refusal."
    )]
    Run {
        #[command(flatten)]
        exec: Exec,

        #[arg(
            long,
            help = "start it and print its id; read it later with logs",
            long_help = "Do not wait for the command or stream its output: print its id at \
                         once, and say on stderr how to follow it: `hostside: c-7 runs \
                         detached; follow it with: hostside logs dev-1 c-7` (not with \
                         --json). `hostside logs BOX ID` reads it later. A detached command's \
                         refusal is exit 1, as for any other command."
        )]
        detach: bool,

        #[arg(
            value_name = "CMD",
            required = true,
            trailing_var_arg = true,
            help = "the command and its arguments: everything from here on",
            long_help = "The command to run, with its arguments: everything from its first \
                         word on, a later `--` included. A command that starts with `-` needs \
                         `--` before it."
        )]
        argv: Vec<String>,
    },

    #[command(
        about = "The sandbox's commands, newest first, or one of them",
        long_about = "The commands the sandbox ran, newest first: id, status, exit code, \
                      when it started, how long it took, and notes (timed_out, capped, \
                      oom, its signal). With ID, one command in full. Detached commands \
                      and the shell's helper are in the list too.\n\
                      \n\
                      hostside cmds dev-1\n\
                      hostside cmds dev-1 c-3",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Cmds {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(value_name = "ID", help = "one command's id")]
        id: Option<String>,
    },

    #[command(
        about = "A command's output, followed while it runs; exits with the command's status when it ends",
        long_about = "A command's output, from its start or from its last SIZE bytes \
                      (`--tail 4K`), followed while the command runs, with stdout and \
                      stderr to yours as they come. It exits with the command's status when it \
                      ends, as `run` does: for a command still running and for one that has \
                      already ended, with or without --tail, which changes only where the output \
                      starts. `--no-follow` prints what there is and exits at once, 0 for a \
                      command that still runs. Past the output cap the broker ends the read with an error \
                      and leaves the command running, and it exits 255.\n\
                      \n\
                      With no ID, it reads the newest command of the sandbox, the first one \
                      `hostside cmds BOX` lists, exactly as if you had given its id, and says \
                      which on stderr first: `hostside: the newest command is c-7`. A sandbox \
                      that has run no command is `hostside: dev-1 has run no command`, exit \
                      255.\n\
                      \n\
                      hostside logs dev-1\n\
                      hostside logs dev-1 c-3 --tail 4K\n\
                      id=$(hostside run dev-1 --detach -- make -j2); hostside logs dev-1 \"$id\"",
        after_long_help = "Exit status: the command's own; 124 it reached its timeout and was \
                          killed; 127 it could not be started; 255 hostside, the broker or \
                          the stream failed; 2 a usage error."
    )]
    Logs {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(value_name = "ID", help = "the command's id; the newest command of the sandbox when left out")]
        id: Option<String>,
        #[arg(
            long,
            value_name = "SIZE",
            value_parser = size,
            help = "the last SIZE bytes of its output (e.g. 4K)",
            long_help = "Start from the last SIZE bytes of the output rather than its start. \
                         A size: 4K, 1M (1024-based); a bare number is bytes."
        )]
        tail: Option<u64>,
        #[arg(
            long = "no-follow",
            help = "print what there is now and exit, without waiting for the command",
            long_help = "Print the output there is now, then exit, without waiting for a \
                         running command to end. A command that is still running: exit 0 \
                         (with --json, the last line is {\"running\": true}). A command that has \
                         ended: as without it, its exit status. Works with --tail."
        )]
        no_follow: bool,
    },

    #[command(
        about = "The sandbox's serial console: what its kernel and boot wrote, kept by the host",
        long_about = "The sandbox's serial console as the host keeps it: the kernel's warnings and \
                      errors, the boot's lines, and a crash's last words. Its most recent part, at most \
                      what the host keeps of one (console_keep_bytes), or its last SIZE bytes \
                      (`--tail 4K`). It is read once, not followed. It answers while the \
                      sandbox runs, while it is stopped, and for a while after it ends and is \
                      deleted (a day by default; a notice's logs_until says until when). When \
                      the start was dropped, a line on stderr says so.\n\
                      \n\
                      hostside console dev-1\n\
                      hostside console dev-1 --tail 4K",
        after_long_help = "Exit status: 0 the console was read whole; 1 the broker refused \
                          (broker_not_found: no such sandbox, or its console's time ran out; \
                          broker_logs_gone: the host dropped it early), could not be reached, \
                          or the stream broke; 2 a usage error."
    )]
    Console {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(
            long,
            value_name = "SIZE",
            value_parser = size,
            help = "the last SIZE bytes of the console (e.g. 4K)",
            long_help = "Only the last SIZE bytes of what the host keeps of the console. \
                         A size: 4K, 1M (1024-based); a bare number is bytes."
        )]
        tail: Option<u64>,
    },

    #[command(
        about = "The names the sandbox's network asked for, and its capability calls, counted",
        long_about = "What the sandbox's session asked of the network, as the host counted it: \
                      each name its proxy granted or refused (and why), the names past the \
                      first 256 together as (others), and each capability's calls granted or \
                      refused. While the sandbox runs, the running session's counts, read now; \
                      once it has stopped, the last session's; and for a while after it ends \
                      and is deleted (a day by default; a notice's logs_until says until when).\n\
                      \n\
                      hostside network dev-1",
        after_long_help = "Exit status: 0 read; 1 the broker refused (broker_not_found: no such \
                          sandbox, or its time ran out; broker_logs_gone: the host kept no \
                          counts of its last session) or could not be reached; 2 a usage error."
    )]
    Network {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
    },

    #[command(
        about = "Send a signal to a running command (default TERM)",
        long_about = "Sends a signal to a running command in the sandbox: by number (1 to \
                      64) or by name, with or without SIG (HUP, INT, QUIT, KILL, USR1, \
                      USR2, TERM, CONT, STOP). TERM by default. A kill that reaches nothing \
                      left to kill is not an error.\n\
                      \n\
                      hostside kill dev-1 c-3 --signal INT",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Kill {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(value_name = "ID", help = "the command's id")]
        id: String,
        #[arg(
            long,
            value_name = "SIG",
            value_parser = signal_number,
            help = "a number 1-64, or a name such as TERM, KILL, INT, HUP (default: TERM)",
            long_help = "The signal: a number from 1 to 64, or a name: HUP, INT, QUIT, KILL, \
                         USR1, USR2, TERM, CONT, STOP, with or without SIG before it. TERM \
                         when left out."
        )]
        signal: Option<i64>,
    },

    #[command(
        about = "The notices the broker has for you, oldest first; `notices ack ID...` acks them",
        long_about = "Lists the notices the broker holds for your client and has not seen \
                      acked, oldest first, one line each: its ID, when, its kind, the sandbox \
                      and its other fields (a sandbox stopped, a command done, a warning \
                      before a cut or a delete). With none it prints nothing and exits 0. \
                      Listing never acks: a notice is listed again until `hostside notices \
                      ack ID...` acks it, and you ack once the notice is durably recorded on \
                      your side, not when you have read it. `--wait DURATION` waits for one \
                      to come when there is none (at most 2m); `--json` prints the broker's \
                      answer as it came. `--box BOX` lists only the notices of that sandbox: \
                      the broker is asked as before and the other rows are left out here \
                      (with `--json`, the same object with only those rows). With `--box`, \
                      `--wait` waits for a notice of that sandbox, up to its duration, even \
                      while notices of other sandboxes are listed; hostside then asks the \
                      broker once a second.\n\
                      \n\
                      hostside notices\n\
                      hostside notices --box dev-1\n\
                      hostside notices --wait 90s\n\
                      hostside notices ack 412 413",
        after_long_help = "Exit status: 0; 1 the broker refused (`ack` of an id that is not \
                          yours: broker_not_found), or could not be reached; 2 a usage \
                          error.",
        args_conflicts_with_subcommands = true
    )]
    Notices {
        #[arg(
            long = "box",
            value_name = "BOX",
            help = "only the notices of this sandbox",
            long_help = "Only the notices of this sandbox: the rows of the others are left \
                         out of what is printed. A name that no notice carries prints nothing."
        )]
        name: Option<String>,
        #[arg(
            long = "wait",
            value_name = "DURATION",
            value_parser = notices_wait_ms,
            help = "wait for a notice if there is none: at most 2m",
            long_help = "If there is no notice, wait for one to come: a duration as for \
                         --timeout, at most 2m (the broker's longest wait). It returns at once \
                         when there is one, and prints nothing if none came. With --box it \
                         waits for a notice of that sandbox, and not for any notice."
        )]
        wait_ms: Option<u64>,
        #[command(subcommand)]
        cmd: Option<NoticesCommands>,
    },

    #[command(
        about = "Copy a file or a directory in, or a file out: one side is BOX:PATH",
        long_about = "One side is `BOX:PATH`, as scp reads it (BOX is a word with no `/` in \
                      it); the other is a local path. `-` is stdin (read whole) or stdout.\n\
                      \n\
                      In, a file or a directory with everything under it (files, directories \
                      and symlinks): it goes up as one archive, which the sandbox unpacks \
                      and merges into what is there. PATH ending in `/` is a directory to \
                      copy into, under the local name; otherwise PATH is the copy's own \
                      name. A relative PATH is under /work/sandbox. Modes are kept (at most \
                      0777); the owner is the sandbox user.\n\
                      \n\
                      Out, one regular file (the API reads files, not directories, and never \
                      follows a symlink). LOCAL may be a directory to copy into. The file is \
                      written aside and renamed at the end, so a transfer that breaks leaves \
                      no short file behind.\n\
                      \n\
                      A copy that succeeds says one line on stderr: `copied 14 files (2.3 \
                      MiB) to dev-1:/work/sandbox/src`, or `copied 1 file (6 B) to \
                      ./a.txt` for a file out, `copied 1 file (6 B) to stdout` for a copy out \
                      to `-`. `--json` says nothing.\n\
                      \n\
                      hostside cp ./src dev-1:/work/sandbox/\n\
                      hostside cp dev-1:coverage/report.txt .\n\
                      hostside cp dev-1:out.json - | jq .\n\
                      \n\
                      Watch for: an upload is refused while the sandbox's profile is \
                      allow-all, is capped by your client's upload cap (`hostside status`), \
                      and marks the sandbox tainted where your client's `uploads_taint` is \
                      on. A fifo, socket or device among the files stops the copy before a \
                      byte is sent; a symlink whose target leads out of what is copied makes \
                      the sandbox refuse the whole upload (as `escape`).",
        after_long_help = "Exit status: 0 copied (nothing is printed); 1 the broker refused, \
                          could not be reached, or the local side could not be read or \
                          written (one line on stderr); 2 a usage error."
    )]
    Cp {
        #[arg(value_name = "SRC", help = "a local path, or BOX:PATH")]
        src: String,
        #[arg(value_name = "DST", help = "a local path, or BOX:PATH")]
        dst: String,
    },

    #[command(
        about = "Move the sandbox to another network profile, or a list of them, with hosts of your own",
        long_about = "Moves the sandbox to another of your network profiles (`hostside \
                      status` lists them and shows what each allows), or to a list of them: name several and its network \
                      is the union of their allow lists. `--allow HOST` (repeat it) adds \
                      hosts of your own, beside the profiles or alone (then with deny-all). \
                      The change states the sandbox's whole network: with no `--allow` the \
                      sandbox keeps no hosts of its own. `--add-allow HOST` (repeat it) \
                      instead keeps the profiles and hosts the sandbox has and adds these; \
                      it takes no PROFILE and no `--allow`. Your client's rule decides \
                      which moves it allows. A move it does not allow is a refusal, exit 1: \
                      `hostside: broker_widen: ...` when the network would be wider than the \
                      rule lets it become, and `hostside: broker_refused: ...` when `--allow` \
                      names hosts and your client may not name its own (only a trusted client \
                      may). `--add-allow` is judged the same way.\n\
                      \n\
                      hostside profile dev-1 deny-all\n\
                      hostside profile dev-1 github deps-rust\n\
                      hostside profile dev-1 github --allow api.example.com\n\
                      hostside profile dev-1 --add-allow files.example.com",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Profile {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(value_name = "PROFILE", num_args = 0.., help = "a network profile of yours; name several for their union")]
        profiles: Vec<String>,
        #[arg(long = "allow", value_name = "HOST", help = "a host of your own; repeat it for several")]
        allow: Vec<String>,
        #[arg(long = "add-allow", value_name = "HOST", conflicts_with_all = ["profiles", "allow"], help = "a host of your own to add to what the sandbox has; repeat it")]
        add_allow: Vec<String>,
    },

    #[command(
        about = "Replace the sandbox's capability grants",
        long_about = "Replaces the sandbox's capability grants with one of: `--grant NAME` \
                      (repeat it for more), `--grant-set NAME`, or `--no-grants` (none at \
                      all). It is a replacement, not an addition. Or changes them by name: \
                      `--add NAME` grants one more and `--remove NAME` takes one away, each a \
                      name the sandbox holds from your client's file or a grant configured \
                      for your client; repeat either, and give both at once if you like.\n\
                      \n\
                      hostside grants dev-1 --grant net.http --grant fs.write\n\
                      hostside grants dev-1 --grant-set work\n\
                      hostside grants dev-1 --no-grants\n\
                      hostside grants dev-1 --add tracker.write --remove net.http",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Grants {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[command(flatten)]
        grants: GrantArgs,
        #[arg(long, value_name = "NAME", conflicts_with_all = ["grant", "grant_set", "no_grants"], help = "grant one more name; repeat for more")]
        add: Vec<String>,
        #[arg(long, value_name = "NAME", conflicts_with_all = ["grant", "grant_set", "no_grants"], help = "take one granted name away; repeat for more")]
        remove: Vec<String>,
    },

    #[command(
        about = "Renew a running sandbox's own keys",
        long_about = "Looks up the capabilities the running sandbox holds from you in your capabilities file, reads their keys again, and sends them with the definitions as the file has them now. The host takes the keys only if those definitions are the ones the sandbox holds; if one has changed, nothing is renewed, and the way on is hostside stop, then hostside resume. Nothing is asked.\n\n\
                      hostside renew dev-1",
        after_long_help = "Exit status: 0; 1 the broker refused, could not be reached, your capabilities file no longer has a capability the sandbox holds, or a definition changed; 2 a usage error."
    )]
    Renew {
        #[arg(value_name = "BOX", help = "the running sandbox")]
        name: String,
        #[arg(long, help = "allow a key file readable by group or others")]
        allow_open_key_file: bool,
    },

    #[command(
        about = "Your own capabilities: list them, import a file's, or review one",
        long_about = "Your capabilities file is $XDG_CONFIG_HOME/hostside/capabilities.toml, or \
                      ~/.config/hostside/capabilities.toml. With no more, this prints what it \
                      has. `import FILE` adds a file's capabilities to it, once you approve them; \
                      `review FILE` compares a file's with yours and changes nothing. With \
                      --json each prints one object, with where a key comes from and never a \
                      key.\n\
                      \n\
                      hostside capabilities\n\
                      hostside capabilities review docs/capabilities.toml\n\
                      hostside capabilities import docs/capabilities.toml",
        after_long_help = "Exit status: 0; 1 a file could not be read, was refused, or was not approved; 2 a usage error.",
        args_conflicts_with_subcommands = true
    )]
    Capabilities {
        #[command(subcommand)]
        cmd: Option<CapabilitiesCommands>,
    },

    #[command(
        about = "Push the running session's expiry out",
        long_about = "Pushes the running session's expiry out by DURATION; with none given, \
                      by your client's extend cap, as `hostside status` shows it. Clamped to \
                      the extend cap and to what is left of the session's lifetime.\n\
                      \n\
                      hostside extend dev-1 15m\n\
                      hostside extend dev-1",
        after_long_help = "Exit status: 0; 1 the broker refused, could not be reached, or its \
                          status names no extend cap (give a DURATION); 2 a usage error."
    )]
    Extend {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(
            value_name = "DURATION",
            value_parser = duration_ms,
            help = "how far to push the expiry (default: the client's extend cap)",
            long_help = "How far to push the expiry: a duration, as 15m, 1h30m or 2d. Left \
                         out, your client's extend cap is used."
        )]
        ms: Option<u64>,
    },

    #[command(
        about = "Give the sandbox a named network grant, or replace it",
        long_about = "Gives the sandbox a network grant named NAME: the profiles and hosts it \
                      names stay open until it ends, beside any other grant. A host is open \
                      while any grant covers it, so a grant that ends closes only what no \
                      other grant covers. Its end is always stated: `--for DURATION`, or \
                      `--until` with a time (as `hostside show` prints one) or `withdrawn`. \
                      Giving a name again replaces that grant: this is also how one is \
                      extended. A client on widen own-profiles gives its own \
                      profiles alone, one on tighten-only nothing.\n\
                      \n\
                      hostside open dev-1 lookup --allow x.example.com --for 15m\n\
                      hostside open dev-1 model --profile vendor-anthropic --until withdrawn",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Open {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(value_name = "NAME", help = "the grant's name: a-z, 0-9 and -")]
        grant: String,
        #[arg(long = "profile", value_name = "PROFILE", help = "a network profile of yours; repeat it for several")]
        profiles: Vec<String>,
        #[arg(long = "allow", value_name = "HOST", help = "a host of your own; repeat it for several")]
        allow: Vec<String>,
        #[arg(long = "for", value_name = "DURATION", value_parser = duration_ms, required_unless_present = "until", conflicts_with = "until", help = "how long it stays, as 15m, 1h30m or 2d")]
        for_ms: Option<u64>,
        #[arg(long, value_name = "TIME", help = "when it ends: a time, as 2026-12-30T12:15:00Z, or withdrawn")]
        until: Option<String>,
    },

    #[command(
        about = "Withdraw a named network grant",
        long_about = "Withdraws the sandbox's network grant named NAME. Hosts another grant \
                      covers stay open. `default` is the grant the sandbox's profile gives: \
                      closing it is what the host's time limit does.\n\
                      \n\
                      hostside close dev-1 lookup",
        after_long_help = "Exit status: 0; 1 the broker refused (no such grant among them), or \
                          could not be reached; 2 a usage error."
    )]
    Close {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(value_name = "NAME", help = "the grant's name")]
        grant: String,
    },

    #[command(
        visible_alias = "start",
        about = "Boot a stopped kept sandbox again",
        long_about = "Boots a stopped kept sandbox on its workspace again. `--disk` grows \
                      the workspace, and never shrinks it; `--timeout` sets how long the \
                      new session runs (the sandbox keeps it for later resumes); the grant \
                      options choose among the grants it had. A sandbox that was not kept is gone once it \
                      stops, and cannot be resumed. `start` is the same command.\n\
                      \n\
                      hostside stop dev-1 && hostside resume dev-1 --disk 8G",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Resume {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(
            long = "disk",
            value_name = "SIZE",
            value_parser = mib,
            help = "grow the workspace to this (it never shrinks)",
            long_help = "The workspace's new size, if larger than its own: a size as for \
                         `new --disk`, a bare number in MiB."
        )]
        disk_mib: Option<u64>,
        #[arg(
            long = "timeout",
            value_name = "DURATION",
            value_parser = parse_session_timeout,
            help = "how long the session runs, e.g. 30m (clamped to the cap), or none",
            long_help = "The session's lifetime: at its end the guest stops. A duration: 90 \
                         (seconds), 30m, 2h, 1h30m. Clamped to the cap. `hostside extend` pushes \
                         it out later. It becomes the sandbox's timeout: a later resume that \
                         names none uses it too. `none`: no end, for a client the operator \
                         allows (timeout_max_ms = \"none\")."
        )]
        timeout_ms: Option<SessionTimeout>,
        #[arg(
            long = "wait",
            value_name = "DURATION",
            value_parser = wait_ms,
            help = "wait for running or host-capacity room",
            long_help = "Wait for running or host-capacity room: a duration as for --timeout, at most 1h. If the broker has not answered after two seconds, hostside says that the call may be waiting and that hostside status shows it."
        )]
        wait_ms: Option<u64>,
        #[command(flatten)]
        grants: GrantArgs,
        #[command(flatten)]
        own: OwnArgs,
    },

    #[command(
        about = "Protect a stopped kept sandbox as a template",
        long_about = "Protects a stopped kept sandbox: it keeps its workspace as it is. You \
                      cannot resume or delete it while it is protected, no expiry or unused \
                      time deletes it, and the broker reclaims it last when its disk is \
                      short. `hostside new --from` still copies it, and the copy is not \
                      protected. Protecting clears any expiry the sandbox had, and \
                      `hostside unprotect` does not bring it back. Your client's `protected_max` \
                      says how many you may protect; they do not count against your kept \
                      sandboxes.\n\
                      \n\
                      hostside stop dev-1 && hostside protect dev-1",
        after_long_help = "Exit status: 0; 1 the broker refused (it is not kept, or not \
                          stopped, or you are at your protected limit), or could not be reached; \
                          2 a usage error."
    )]
    Protect {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
    },

    #[command(
        about = "Lift a sandbox's protection",
        long_about = "Lifts the protection of a sandbox, so it can be resumed, deleted and \
                      expired again. It becomes one of your kept sandboxes, so it is refused \
                      if you are at your kept-sandbox limit, and always when your client may keep no sandboxes \
                      (max_persistent 0): the operator's `hostsided control unprotect` lifts it \
                      then. No expiry is restored.\n\
                      \n\
                      hostside unprotect dev-1",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Unprotect {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
    },

    #[command(
        about = "Start no new sandboxes on the host, so that it empties before an upgrade (the operator's)",
        long_about = "The operator's drain switch, on the broker's control socket: while it is on, \
                      nothing new boots on the host (a create, a resume, an environment build's \
                      create); sandboxes that run go on, with their commands, uploads, extends and \
                      stops. A call with --wait waits for the switch to end; one without is \
                      refused with `cap: draining` and the time it ends. It ends by itself after \
                      --for (an hour when not given, a day at most).\n\
                      \n\
                      hostside --sock /run/hostside/control/api.sock drain --for 2h --reason 'kernel upgrade' --wait\n\
                      hostside drain --off\n\
                      \n\
                      The socket is the control socket, from --sock, else $HOSTSIDE_CONTROL_SOCK: \
                      the path `[control] listen` names in the broker's config. $HOSTSIDE_SOCK is a \
                      client's socket and is never used. The reason is shown to every client. \
                      With --wait, drain prints what still runs as it changes and exits 0 when \
                      nothing runs any more, or 1 when the time runs out first; it never stops a \
                      sandbox. Without --for, --reason or --off, drain turns the switch on for an hour.",
        after_long_help = "Exit status: 0 done (with --wait: nothing runs any more); 1 the broker refused, or could not be reached, or (with --wait) the time ran out with sandboxes still running; 2 a usage error, \
                          and no control socket named."
    )]
    Drain {
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = duration_ms,
            conflicts_with = "off",
            help = "how long the switch stays on (1s to 24h, whole seconds; 1h when not given)"
        )]
        for_ms: Option<u64>,
        #[arg(long, value_name = "TEXT", conflicts_with = "off", help = "why, for the clients to read (200 characters at most, no control characters)")]
        reason: Option<String>,
        #[arg(long, conflicts_with = "off", help = "wait until nothing runs any more, printing what still runs as it changes")]
        wait: bool,
        #[arg(long, help = "turn the switch off")]
        off: bool,
    },

    #[command(
        about = "Stop the sandbox (a kept one keeps its workspace)",
        long_about = "Stops the sandbox and prints what its session used, as `dev-1 \
                      stopped: ran 4m30s, cpu 1.4s, net in 12 KiB, net out 7.4 KiB`. The two \
                      net counts are the bytes the session sent through the host's network \
                      proxy, in and out of the sandbox. A kept sandbox keeps its workspace \
                      until its expiry (`; workspace kept`), and `hostside resume` boots it \
                      again; for one that is not kept the line ends `; not kept: the host \
                      will delete it`.\n\
                      \n\
                      hostside stop dev-1",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Stop {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
    },

    #[command(
        about = "Export a stopped kept sandbox to a local bundle file",
        long_about = "Packs a stopped kept sandbox's workspace and root overlay changes into a \
                      portable bundle FILE (mode 0600, written via FILE.part and renamed once \
                      verified). The sandbox must be kept, stopped, not protected and not held; \
                      the CLI resumes it to stream the bundle from the guest's hostside-bundle \
                      helper and stops it again at the end. Default caches (cargo, npm, pip, \
                      apt, Rust target dirs) are left out unless --with-caches is given; \
                      --exclude PATH leaves out additional paths. Fails if the stream exceeds \
                      the sandbox's disk size plus a tenth unless --max-size raises the cap.\n\
                      \n\
                      hostside stop dev-4\n\
                      hostside export dev-4 dev.hsb\n\
                      hostside export dev-4 dev.hsb --with-caches --label why=\"before the trip\" --force",
        after_long_help = "Exit status: 0 written; 1 the broker refused, could not be reached, \
                          the sandbox or host could not be exported, or the transfer failed; \
                          2 a usage error; 130 interrupted by Ctrl-C, SIGTERM or SIGHUP (partial \
                          file removed and sandbox stopped)."
    )]
    Export {
        #[arg(value_name = "BOX", help = "the stopped kept sandbox to export")]
        name: String,
        #[arg(value_name = "FILE", help = "local bundle file to write (refused if it exists unless --force)")]
        file: std::path::PathBuf,
        #[arg(
            long = "with-caches",
            help = "include default caches (cargo, npm, pip, apt, Rust target dirs)",
            long_help = "Include the default package and build caches that export normally leaves \
                         out (cargo registry, npm _cacache, pip, apt, and Rust target directories \
                         under /work/sandbox). Agent records under /work/.sb are still left out."
        )]
        with_caches: bool,
        #[arg(
            long = "exclude",
            value_name = "PATH",
            value_parser = exclude_path,
            help = "additional absolute guest path to leave out; repeat for more",
            long_help = "An absolute plain guest path (no `.`, `..` or patterns) to exclude from \
                         the bundle, along with everything beneath it. Repeat for more. `/`, \
                         `/work` and paths under `/work/.sb` are refused; a path that does not \
                         exist in the guest fails the export."
        )]
        exclude: Vec<String>,
        #[arg(
            long = "label",
            value_name = "NAME=VALUE",
            value_parser = label_pair,
            help = "a user label recorded in the manifest; repeat for more",
            long_help = "A user-defined NAME=VALUE label stored in the bundle's manifest. Labels \
                         are displayed at import and decide nothing. Repeat for more."
        )]
        labels: Vec<(String, String)>,
        #[arg(
            long,
            help = "replace FILE if it already exists",
            long_help = "Replace FILE if it already exists (atomically, after the new bundle is \
                         written and verified). Without --force, an existing FILE is refused \
                         before anything starts."
        )]
        force: bool,
        #[arg(
            long = "max-size",
            value_name = "SIZE",
            value_parser = positive_size,
            help = "maximum bundle bytes to accept (default: disk size plus a tenth)",
            long_help = "Stop the export if the guest sends more than SIZE bytes (e.g. 2G, \
                         512MiB; bare number is bytes). Default is the sandbox's disk size plus \
                         a tenth."
        )]
        max_size: Option<u64>,
    },

    #[command(
        about = "Import a bundle file into a new stopped kept sandbox",
        long_about = "Reads FILE's manifest, checks its format and architecture against \
                      this host (another base image is warned about, and the import goes on), creates a new kept sandbox (task `import`; `import-unfinished` until the bundle is applied), streams \
                      the bundle into the guest's hostside-bundle helper, boots once so the \
                      agent applies the workspace and root overlay, verifies `/work/.sb/imported`, \
                      and stops the sandbox. Profiles, grants and sizes come from the command \
                      line (never from the bundle's recorded `used` list); `--disk` defaults to \
                      the bundle's recorded disk size. Any failure or Ctrl-C after creation \
                      deletes the new sandbox.\n\
                      \n\
                      hostside import dev.hsb --profile deps-npm\n\
                      hostside import dev.hsb --disk 16G --keep 7d",
        after_long_help = "Exit status: 0 imported (the new sandbox is stopped and kept); 1 the \
                          bundle, host or broker refused, could not be reached, or the import \
                          failed (the new sandbox is deleted); 2 a usage error; 130 interrupted \
                          by Ctrl-C, SIGTERM or SIGHUP (the new sandbox is deleted)."
    )]
    Import(Box<ImportArgs>),

    #[command(
        about = "Delete the sandbox and its workspace",
        long_about = "Deletes the sandbox, stopping it first if it runs, with its workspace; \
                      a kept sandbox's workspace goes too. Nothing is printed.\n\
                      \n\
                      hostside rm dev-1",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Rm {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
    },

    #[command(
        visible_alias = "env",
        about = "Your environments: save a sandbox as one, list, show, remove",
        long_about = "Your environments, each a named starting point for sandboxes: a \
                      workspace disk with the defaults of the sandboxes made from it \
                      (`hostside new --environment NAME`). The flag is spelled out because \
                      `--env` sets a variable; the command may be typed `env`. `environment save NAME BOX` makes one from a \
                      stopped kept sandbox, `environment ls` lists them, `environment show \
                      NAME` prints one and `environment rm NAME` deletes it. Each has its own \
                      help: `hostside environment save --eli5`.\n\
                      \n\
                      hostside environment save rust-base dev-1\n\
                      hostside environment ls\n\
                      hostside new --environment rust-base",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error (no subcommand included).",
        subcommand_required = true
    )]
    Environment {
        #[command(subcommand)]
        cmd: EnvCommands,
    },

    #[command(
        about = "Push to a sandbox's repository, or fetch from it",
        long_about = "A sandbox's `/work/sandbox` as a git remote: `git push BOX` pushes a \
                      commit of your local repository into a branch of the sandbox's \
                      repository, and `git fetch BOX` brings one of its branches back into \
                      yours. The local checks come first (the repository, the refspec), so \
                      nothing is sent while one fails; then the sandbox's, before anything is \
                      uploaded. `-C PATH` is the local repository (else the current \
                      directory), as git's own. Each has its own help: `hostside git push \
                      --eli5`.\n\
                      \n\
                      hostside git push dev-1\n\
                      hostside git -C ~/src push dev-1 feature\n\
                      hostside git fetch dev-1",
        after_long_help = "Exit status: 0 done, or already up to date; 1 refused (a check of \
                          hostside's, git's in the sandbox, or the broker's), or the broker \
                          could not be reached; 2 a usage error (no subcommand included); 3 git \
                          failed, in the sandbox or here; 4 (push only) a call was sent and not \
                          answered once anything may have changed; 130 Ctrl-C, SIGTERM or \
                          SIGHUP. Each subcommand's help says more.",
        subcommand_required = true
    )]
    Git {
        #[arg(
            short = 'C',
            value_name = "PATH",
            help = "the local repository (default: the current directory)",
            long_help = "The local repository, as `git -C PATH`: where its `.git` is, or a \
                         directory under it. The current directory when left out."
        )]
        dir: Option<std::path::PathBuf>,

        #[command(subcommand)]
        cmd: GitCommands,
    },

    #[command(
        about = "A local listener that reaches a port or a socket in the sandbox",
        long_about = "A local listener whose every connection is a stream of its own to \
                      TARGET in the sandbox: a TCP port on the guest's loopback (neither \
                      1080 nor 2500), or a Unix socket's path under /work/ or /run/. \
                      Half-close travels both ways, and both sockets are closed however a \
                      stream ends. Each connection is logged on stderr (`stream 1: opened`), \
                      and each open one holds one of your client's long-call slots.\n\
                      \n\
                      hostside run dev-1 --detach -- python3 -m http.server 8080 --bind 127.0.0.1\n\
                      hostside forward dev-1 8080 &\n\
                      curl http://127.0.0.1:8080/\n\
                      hostside forward dev-1 /work/app.sock --listen-unix /tmp/app.sock\n\
                      \n\
                      Watch for: anyone who can connect to the listener reaches the service, \
                      so --listen-tcp takes loopback addresses alone (127.0.0.1:PORT, \
                      [::1]:PORT, localhost; port 0 picks one, and the log line says which) \
                      and --listen-unix makes its socket 0600 from its first moment and \
                      removes it at the end. For a port TARGET the default listener is \
                      127.0.0.1 and the same port. Ctrl-C (or SIGTERM) stops it.",
        after_long_help = "Exit status: 0, also when Ctrl-C, SIGTERM or SIGHUP stopped it; 1 the \
                          listener could not be set up (a bad --listen-tcp address, a port in \
                          use, a --listen-unix path that exists) or accept failed; a stream the \
                          broker refuses or that fails is logged on stderr (`stream 1: refused: \
                          ...`) and the listener goes on; 2 a usage error."
    )]
    Forward {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(
            value_name = "TARGET",
            value_parser = target,
            help = "a port on the sandbox's loopback, or a socket's path under /work/ or /run/",
            long_help = "What the listener reaches in the sandbox: a port from 1 to 65535, \
                         on the guest's loopback, or the absolute path of a Unix socket \
                         there, under /work/ or /run/."
        )]
        target: Target,
        #[arg(
            long,
            value_name = "ADDR",
            conflicts_with = "listen_unix",
            help = "listen on a loopback address and port (default for a port: 127.0.0.1 and that port)",
            long_help = "Where to listen: 127.0.0.1:PORT, [::1]:PORT or localhost:PORT, and \
                         port 0 picks one (the log line says which). Only loopback \
                         addresses: anyone who can connect reaches the service. For a port \
                         TARGET the default is 127.0.0.1 and the same port."
        )]
        listen_tcp: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with = "listen_tcp",
            help = "listen on a Unix socket at PATH (0600; removed at the end)",
            long_help = "Where to listen: a Unix socket at PATH, made 0600 from its first \
                         moment and removed when hostside ends. For a socket TARGET, which has \
                         no default listener, this or --listen-tcp."
        )]
        listen_unix: Option<String>,
    },

    #[command(
        about = "An interactive terminal in the sandbox (default: bash -l)",
        long_about = "An interactive terminal in the sandbox, like ssh. The default Bash prompt shows the sandbox name while HOSTNAME stays sandbox. CMD (by default \
                      `bash -l`) runs on a pseudo-terminal there, with the options given \
                      (--cwd, --env, --sudo, --timeout). Your terminal is in raw mode for \
                      the session, so Ctrl-C, Ctrl-Z, Ctrl-D and the rest go to the sandbox; \
                      it is restored when hostside ends, on every way out it can see (a \
                      `kill -9` excepted: `reset` fixes the terminal then). Type `~.` first \
                      on a line to disconnect; `~~` sends one `~`.\n\
                      \n\
                      hostside shell dev-1                  bash -l\n\
                      hostside shell dev-1 --sudo -- htop   any command, on a terminal, as root\n\
                      \n\
                      Watch for: it needs a sandbox image built with /usr/local/bin/hostside-pty \
                      (without it, hostside says so and exits 127). That helper is started there as a detached \
                      command: it is in `hostside cmds`, counts against the eight commands a \
                      guest runs at once, needs a writable /work, and its end sends your \
                      client a `done` notice. The shell lasts as long as the sandbox's \
                      session (`hostside extend` moves the expiry). A `--timeout` is the \
                      helper's: at it the shell is hung up. After a disconnect there is no \
                      reattaching; there is no client or X11 forwarding, and no port \
                      forwarding inside the session (`hostside forward` is for that).",
        after_long_help = "Exit status: the shell's own (128 + n when it ended by signal n); \
                          128 + n when hostside itself was ended by signal n (143 for \
                          SIGTERM, 130 for Ctrl-C); 127 when the sandbox's image has no \
                          hostside-pty; 255 when it disconnected (`~.`) or failed; 2 a usage error."
    )]
    Shell {
        #[command(flatten)]
        exec: Exec,
        #[arg(
            value_name = "CMD",
            num_args = 0..,
            trailing_var_arg = true,
            help = "what to run there, with its arguments (default: bash -l)",
            long_help = "What to run on the terminal, with its arguments: everything from \
                         its first word on. `bash -l` when left out. A command that starts \
                         with `-` needs `--` before it."
        )]
        argv: Vec<String>,
    },

    #[command(
        about = "Describe the whole command line as one JSON document, for a program",
        long_about = "Prints one JSON document on stdout and nothing else: the version; the \
                      socket rule; the environment variables; the exit codes; the duration \
                      and size syntax; and for every command its description, its \
                      positionals and flags (walked from the parser itself, so they cannot \
                      drift from it), what stdout carries without and with --json, and its \
                      exit codes. No socket is needed.\n\
                      \n\
                      hostside schema | jq .commands.run.flags\n\
                      hostside schema > hostside-schema.json",
        after_long_help = "Exit status: 0; 2 a usage error."
    )]
    Schema,

    #[command(
        about = "Print a completion script for bash, zsh, fish, elvish or PowerShell",
        long_about = "Prints the completion script to stdout. Install it once, for your \
                      shell:\n\
                      \n\
                      hostside completions bash > ~/.local/share/bash-completion/completions/hostside\n\
                      hostside completions zsh > \"${fpath[1]}/_hostside\"; exec zsh\n\
                      hostside completions fish > ~/.config/fish/completions/hostside.fish\n\
                      hostside completions elvish > ~/.elvish/completions/hostside.elv\n\
                      hostside completions powershell >> $PROFILE\n\
                      \n\
                      The scripts complete commands and flags. For sandbox names of your \
                      own, `hostside ls -q` prints them, one per line.",
        after_long_help = "Exit status: 0; 2 a usage error."
    )]
    Completions {
        #[arg(value_name = "SHELL", help = "bash, zsh, fish, elvish or powershell")]
        shell: CompletionShell,
    },
}

/// The commands under `git`.
#[derive(Subcommand, Debug, PartialEq)]
pub enum GitCommands {
    #[command(
        about = "Push a commit of the local repository into a branch of the sandbox's",
        long_about = "Pushes `[SRC[:DST]]` of the local repository into the sandbox's \
                      repository at /work/sandbox. Nothing, or `HEAD`: the current branch, \
                      under its own name. A branch: under its own name. `<src>:<branch>`: \
                      anything git resolves to a commit, into `branch` of the sandbox. A \
                      branch checked out there is moved and checked out there and then; one \
                      the sandbox's HEAD is not on is moved alone. A first push (no \
                      repository at /work/sandbox, or an empty one) puts a shallow repository \
                      made locally there, with `--history N` commits behind the tip (20 by \
                      default), and checks the branch out.\n\
                      \n\
                      hostside git push dev-1\n\
                      hostside git push dev-1 feature\n\
                      hostside git push dev-1 --history 5\n\
                      hostside git -C ~/src push dev-1 HEAD:refs/heads/wip\n\
                      \n\
                      Watch for: what would overwrite the sandbox's working tree (a modified \
                      tracked file, an untracked file in the way), a push that is not a \
                      fast-forward, and a repository in a merge or a rebase are refused, \
                      nothing changed. A forced push (-f) is refused too: it would discard the \
                      sandbox's commits (`hostside git fetch` brings them back first). An \
                      upload over your client's upload cap (`hostside status`) is refused \
                      before a byte is sent. No hook runs, on either side.",
        after_long_help = "Exit status: 0 pushed, or already up to date; 1 refused (a check \
                          of hostside's, git's in the sandbox, or the broker's), or the broker \
                          could not be reached; 2 a usage error; 3 git failed, in the sandbox or here; \
                          4 a call was sent and not answered once anything may have changed \
                          (look in the sandbox before you try again); 130 Ctrl-C, SIGTERM or \
                          SIGHUP."
    )]
    Push {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(
            value_name = "REFSPEC",
            help = "what to push: a branch, or SRC:BRANCH with SRC any commit (default: HEAD to its branch)",
            long_help = "What to push, as `git push` reads it: nothing or `HEAD` (the current \
                         branch, under its own name), a local branch (under its own name, \
                         `refs/heads/<name>` too), or `<src>:<branch>`, where `<src>` is anything \
                         git resolves to a commit and `<branch>` names a branch of the sandbox's \
                         repository. An empty refspec, or one with whitespace around it, is \
                         refused, as git refuses it."
        )]
        refspec: Option<String>,
        #[arg(
            short = 'f',
            long,
            help = "refused: a forced push would discard the sandbox's commits",
            long_help = "Refused before anything is sent: a forced push would discard the \
                         sandbox's commits. `hostside git fetch` brings them back, then push."
        )]
        force: bool,
        #[arg(
            long,
            value_name = "N",
            value_parser = history,
            help = "the history a first push carries: N commits behind the tip (default 20)",
            long_help = "How many commits behind the tip a first push carries, as a shallow \
                         repository: 0 to 10000, 20 by default. Only a first push has it: \
                         with a repository already in the sandbox it is refused."
        )]
        history: Option<u32>,
    },

    #[command(
        about = "Fetch a branch of the sandbox's repository into a local branch",
        long_about = "Brings the sandbox's branch into a local one, as `git fetch BOX \
                      [+][SRC[:DST]]` reads it: alone, the sandbox's HEAD into \
                      `hostside/BOX`; `<branch>` into `hostside/BOX`; `<branch>:<local>` into \
                      the local branch `<local>`. `+` or --force moves it even when it is not \
                      a fast-forward. With --uncommitted, the files changed or untracked in \
                      the sandbox come as one commit on top of the branch, made by hostside \
                      there and in no directory of the sandbox's. Nothing in the sandbox is \
                      written, at any step.\n\
                      \n\
                      hostside git fetch dev-1\n\
                      hostside git fetch dev-1 --uncommitted\n\
                      hostside git -C ~/src fetch dev-1 feature:from-box\n\
                      \n\
                      Watch for: what is not a repository at /work/sandbox, a branch that is \
                      not there, a local branch that is checked out, a fetch that is not a \
                      fast-forward, and with --uncommitted a merge or a rebase in progress in \
                      the sandbox, are refused, nothing changed. A bundle over the most one \
                      read from a sandbox takes on this broker (your client's \
                      `stream_byte_cap`, `hostside status`; 64 MiB at most) is refused before it \
                      is read. No hook runs, on either side.",
        after_long_help = "Exit status: 0 fetched, or already up to date; 1 refused (a check \
                          of hostside's, git's in the sandbox, or the broker's), or the broker \
                          could not be reached; 2 a usage error; 3 git failed, in the sandbox or here; \
                          130 Ctrl-C, SIGTERM or SIGHUP."
    )]
    Fetch {
        #[arg(value_name = "BOX", help = "the sandbox")]
        name: String,
        #[arg(
            value_name = "REFSPEC",
            help = "what to fetch: [+][SRC][:DST], the sandbox's branch and the local one",
            long_help = "What to fetch, as `git fetch` reads it: nothing (the sandbox's HEAD \
                         into `hostside/BOX`), `<branch>`, or `<branch>:<local>`; a leading \
                         `+` (or --force) moves the local branch even when it is not a \
                         fast-forward."
        )]
        refspec: Option<String>,
        #[arg(
            long,
            short = 'f',
            help = "move the local branch even when it is not a fast-forward",
            long_help = "The local branch is moved even when what is fetched is not a \
                         fast-forward of it (as a refspec's leading `+`)."
        )]
        force: bool,
        #[arg(
            long,
            help = "the sandbox's uncommitted changes too, as one commit on top",
            long_help = "The sandbox's working tree as `git add -A` would stage it (untracked \
                         files included, ignored ones not) becomes one commit on top of the \
                         branch, authored by hostside and dated as the branch's tip: the same \
                         work gives the same commit, so a second fetch is up to date. Refused \
                         when a merge, a rebase, a cherry-pick or a revert is in progress \
                         there, or its index has unmerged paths; with a `<branch>` other than \
                         the one checked out in the sandbox. Nothing is written in the sandbox."
        )]
        uncommitted: bool,
    },
}

/// The commands under `capabilities` (proposal 0016, `R-109`).
#[derive(Subcommand, Debug, PartialEq)]
pub enum CapabilitiesCommands {
    #[command(
        about = "Add a file's capabilities to yours, once you approve them",
        long_about = "Reads FILE as your capabilities file is read, prints each capability with \
                      its methods, paths, host and key source, and asks; only yes adds them, at \
                      the end of your file, as they are. A capability or an upstream whose name \
                      your file has already is refused, and nothing is added. A key source in \
                      FILE is a name: a helper you define, a variable, a path. --json prints \
                      one object, with FILE's digest, and never asks: without --trust DIGEST \
                      nothing is added (exit 1).\n\
                      \n\
                      hostside capabilities import docs/capabilities.toml",
        after_long_help = "Exit status: 0 added; 1 refused or not approved; 2 a usage error."
    )]
    Import {
        #[arg(value_name = "FILE", help = "the file whose capabilities to add")]
        file: std::path::PathBuf,
        #[arg(long, value_name = "DIGEST", help = "approve FILE by this digest of its bytes, for a script")]
        trust: Option<String>,
    },
    #[command(
        about = "Compare a file's capabilities with yours; change nothing",
        long_about = "Prints FILE's capabilities as import does, and for each whether your file \
                      has none of that name, the same one (the same upstream, capability and key \
                      source), or a different one, then both.\n\
                      \n\
                      hostside capabilities review docs/capabilities.toml",
        after_long_help = "Exit status: 0; 1 a file could not be read or was refused; 2 a usage error."
    )]
    Review {
        #[arg(value_name = "FILE", help = "the file to compare with yours")]
        file: std::path::PathBuf,
    },
}

/// The commands under `notices`.
#[derive(Subcommand, Debug, PartialEq)]
pub enum NoticesCommands {
    #[command(
        about = "Ack notices: once each is durably recorded on your side",
        long_about = "Acks each notice by ID, which stops the broker sending it again. Ack a \
                      notice once it is durably recorded on your side (in your own records), \
                      not when you have read it: an acked notice is not listed again. An ID \
                      that is not one of yours is broker_not_found, and the ones before it \
                      were acked.\n\
                      \n\
                      hostside notices ack 412 413",
        after_long_help = "Exit status: 0 all acked; 1 the broker refused, or could not be \
                          reached; 2 a usage error. Nothing on stdout."
    )]
    Ack {
        #[arg(value_name = "ID", required = true, num_args = 1.., help = "a notice's id (from `hostside notices`)")]
        ids: Vec<u64>,
    },
}

/// The commands under `environment`.
#[derive(Subcommand, Debug, PartialEq)]
pub enum EnvCommands {
    #[command(
        about = "Make an environment from a stopped kept sandbox, or replace one",
        long_about = "Makes the environment NAME from BOX, a stopped kept sandbox of yours, or \
                      replaces the one of that name. Nothing is copied: the sandbox's workspace \
                      becomes the environment's disk, and the sandbox is deleted. The options \
                      are the defaults of the sandboxes made from it, each sent only when \
                      given. Capabilities are not carried: what the sandbox was granted is not \
                      the environment's, and a sandbox made from it gets what a start names \
                      (--grant NAME, a recipe's lists) or else your client's default grant set; \
                      a line on stderr says so. Prints one line: the name, its build and \
                      whether it was made or replaced (`rust-base  build 7  made`); with \
                      --json, the environment as it came.\n\
                      \n\
                      hostside stop dev-1\n\
                      hostside environment save rust-base dev-1 --profile deps-rust --mem 1536M\n\
                      \n\
                      Watch for: a refusal other than broker_upstream or broker_internal \
                      means this attempt sealed nothing, and the sandbox is as it was and \
                      still resumes. broker_upstream and broker_internal mean the broker may \
                      have sealed the sandbox's disk and not made the environment: such a \
                      sandbox will not resume (broker_refused). Send `save` again to finish \
                      it, or delete the sandbox (`hostside rm BOX`). If hostside loses the \
                      answer, send it again too: once the first has landed it is \
                      broker_not_owner (the sandbox is gone), and `hostside environment show \
                      NAME` names the sandbox it was made from.",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error. stdout: one line (with --json, the environment as it \
                          came)."
    )]
    Save(EnvSaveOpts),

    #[command(
        about = "Build an environment from a recipe directory, in a sandbox of yours",
        long_about = "Builds the environment NAME from the recipe in DIR (a recipe.toml, a setup \
                      script and any files it uses) and saves it as `save` does, with the \
                      recipe's digest. It makes a kept sandbox from the recipe's profile, \
                      uploads DIR to /work/.recipe, runs its setup script there as root, and \
                      follows the script's output on stderr. If the script ends 0 it removes \
                      /work/.recipe, stops the sandbox and saves the environment from it. Prints \
                      one line on stdout (`rust-web  build 8  made`, or `replaced`); with \
                      --json, the environment as the broker sent it. A recipe is checked against \
                      your client's limits before any guest boots, and a refused recipe prints \
                      each problem on a line of its own and exits 2.\n\
                      \n\
                      hostside environment build rust-web ./env/rust-web\n\
                      hostside environment build rust-web ./env/rust-web --if-changed --json | jq .build\n\
                      \n\
                      --if-changed builds nothing when the environment exists, was built from \
                      this exact directory (its digest) and is not stale: it prints `rust-web  \
                      build 7  unchanged`. Watch for: a build that fails keeps its sandbox, \
                      stopped, and prints how to look at it, finish it by hand (`hostside \
                      environment save ...`) or delete it. Ctrl-C stops the script (SIGTERM) and \
                      keeps the sandbox the same way; a second Ctrl-C exits at once.\n\
                      \n\
                      A recipe with `include` (docs/recipes.md) has files of the repository \
                      put under deps/ of the directory it builds, as if you had copied them \
                      there; --source DIR says where they are read from, and without it the \
                      top of the git checkout that holds DIR is used.",
        after_long_help = "Exit status: 0 made, replaced, or unchanged; 1 a check failed or the \
                          broker refused or did not answer before the save; 2 a usage error or a \
                          refused recipe; 3 a command of the build ended without success; 4 not \
                          known whether a sandbox or the environment was made (build again with \
                          --if-changed); 130 interrupted. stdout: one line (with --json, the \
                          environment, or on a failure one object with every key). stderr: \
                          hostside's lines and the script's output."
    )]
    Build {
        #[arg(value_name = "NAME", value_parser = environment_name, help = "the environment: 1 to 40 of a-z, 0-9 and -")]
        name: String,
        #[arg(value_name = "DIR", help = "the recipe directory (holds recipe.toml)")]
        dir: std::path::PathBuf,
        #[arg(long, help = "build nothing when the environment already has this recipe's digest and is not stale")]
        if_changed: bool,
        #[arg(
            long,
            value_name = "SOURCE",
            help = "where the recipe's `include` files are read from (default: the top of the git checkout that holds DIR)",
            long_help = "The directory the recipe's `include` patterns are relative to. Left \
                         out, it is the top of the git checkout that holds DIR (the nearest \
                         directory with a `.git`, which git must take for its top too); a recipe with an `include` and no checkout there \
                         is refused, naming this flag. Given for a recipe that has no \
                         `include`, it is refused, since nothing would be read from it."
        )]
        source: Option<std::path::PathBuf>,
        #[arg(
            long = "dry-run",
            conflicts_with_all = ["if_changed", "wait_ms"],
            help = "read the recipe, resolve its `include`, print the digest and the files, and ask the broker nothing",
            long_help = "Read the recipe as a build does, resolve its `include` and make its digest, \
                         print what a build would send, and exit 0 without asking the broker for \
                         anything (no broker need be running). Prints the digest, then one line for \
                         each included file (`deps/<path>`); with --json, one object, \
                         {\"recipe\": DIGEST, \"included\": [...]}. Every refusal a build makes \
                         before it talks to the broker is made here, with the same message and exit \
                         status. Not with --if-changed or --wait, which it would ignore."
        )]
        dry_run: bool,
        #[arg(
            long = "wait",
            value_name = "DURATION",
            value_parser = wait_ms,
            help = "wait for running or host-capacity room",
            long_help = "Wait for room for the build sandbox: a duration as for --timeout, at most 1h. If its create has not answered after two seconds, hostside says that the call may be waiting and that hostside status shows it."
        )]
        wait_ms: Option<u64>,
        #[arg(
            long,
            value_name = "DIGEST",
            conflicts_with = "dry_run",
            help = "approve the build's list printed with this digest, for a script",
            long_help = "Approves the build's list, when the recipe's top-level grants draw on your \
                         capabilities file, by the digest it printed: for a script, where no one can \
                         type yes. A list with another digest is refused, and nothing is sent; so is \
                         --trust where nothing is drawn from your file."
        )]
        trust: Option<String>,
        #[arg(long, conflicts_with = "dry_run", help = "allow a key file readable by group or others")]
        allow_open_key_file: bool,
    },

    #[command(
        about = "Your environments: name, build, disk, stale, built, built on",
        long_about = "Lists your environments, one line each: name, build, disk (used and \
                      size), whether it is stale (`yes`, `no`, or `-` when the broker cannot \
                      tell), when it was built, and what it was built on (`NAME@BUILD`). With \
                      none, it says `no environments`.\n\
                      \n\
                      hostside environment ls",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error. stdout: the table (with --json, the broker's \
                          `environments` list as it came)."
    )]
    Ls,

    #[command(
        about = "One environment in full: build, disk, base image, architecture, defaults",
        long_about = "One environment, as `key  value` lines: name, build, built, made from, \
                      built on, base image (its first 12 hex), arch, recipe (its first 12 hex), disk, \
                      stale, and one line per default (`default profile  deps-rust`).\n\
                      \n\
                      hostside environment show rust-base\n\
                      \n\
                      An environment you do not have is a refusal: `hostside: \
                      broker_not_found: ...`, exit 1.",
        after_long_help = "Exit status: 0; 1 the broker refused, or could not be reached; 2 a \
                          usage error."
    )]
    Show {
        #[arg(value_name = "NAME", value_parser = environment_name, help = "the environment")]
        name: String,
    },

    #[command(
        about = "Delete an environment and its disk",
        long_about = "Deletes the environment and its disk, and prints nothing. It waits for \
                      creates from it already under way. Sandboxes made from it keep their own \
                      disks.\n\
                      \n\
                      hostside environment rm rust-base",
        after_long_help = "Exit status: 0; 1 the broker refused (an environment you do not \
                          have is broker_not_found), or could not be reached; 2 a usage error."
    )]
    Rm {
        #[arg(value_name = "NAME", value_parser = environment_name, help = "the environment")]
        name: String,
    },
}

/// `environment save`'s arguments, as clap reads them.
#[derive(Args, Debug, Default, PartialEq)]
pub struct EnvSaveOpts {
    #[arg(value_name = "NAME", value_parser = environment_name, help = "the environment: 1 to 40 of a-z, 0-9 and -")]
    pub name: String,

    #[arg(value_name = "BOX", help = "the sandbox to make it from (stopped, kept, yours)")]
    pub sandbox: String,

    #[arg(
        long = "profile",
        value_name = "NAME",
        help = "the default network profile of sandboxes made from it; repeat it for several",
        long_help = "The network profile that sandboxes made from this environment get, one \
                     of your client's. Give the flag again for several: their union is the \
                     default network. Left out: no default, and a create's own rules."
    )]
    pub profiles: Vec<String>,

    #[arg(
        long = "allow",
        value_name = "HOST",
        help = "a host of your own the sandboxes made from it may reach; repeat it for several",
        long_help = "A host of your own that sandboxes made from this environment may \
                     reach by default, beside the --profile ones or alone. Give the flag \
                     again for several. Only a trusted client whose config does not write \
                     `profiles` may (hostside status says `own hosts  yes`); the broker \
                     refuses any other, exit 1, whoever runs `save`. A create that states a \
                     profile or --allow takes none of these."
    )]
    pub allow: Vec<String>,

    #[arg(
        long,
        value_name = "N",
        value_parser = above_zero,
        help = "the default vCPUs (clamped to the cap)",
        long_help = "The default virtual CPUs of sandboxes made from it: a whole number above \
                     zero, clamped to your client's cap for a sandbox."
    )]
    pub vcpus: Option<u64>,

    #[arg(
        long = "mem",
        value_name = "SIZE",
        value_parser = mib,
        help = "the default memory, e.g. 1G (a bare number is MiB)",
        long_help = "The default memory of sandboxes made from it. A size: 512M, 2G, 1.5GiB, \
                     all 1024-based; a bare number is MiB. Refused when over your client's cap."
    )]
    pub mem_mib: Option<u64>,

    #[arg(
        long = "timeout",
        value_name = "DURATION",
        value_parser = duration_ms,
        help = "the default session length, e.g. 30m (clamped to the cap)",
        long_help = "The default session lifetime of sandboxes made from it. A duration: 90 \
                     (seconds), 30m, 2h, 1h30m. Clamped to your client's cap."
    )]
    pub timeout_ms: Option<u64>,

    #[arg(
        long,
        value_name = "DURATION",
        value_parser = duration_ms,
        help = "sandboxes made from it are kept by default",
        long_help = "Sandboxes made from this environment are persistent unless the create \
                     says --no-keep."
    )]
    pub keep: Option<Option<u64>>,

    #[arg(
        long = "no-keep",
        conflicts_with = "keep",
        help = "sandboxes made from it are not kept by default",
        long_help = "Sandboxes made from this environment are not persistent unless the create \
                     says --keep: stores `persistent: false` as its default, so `hostside new \
                     --environment NAME` does not add its own 1d keep. Not with --keep."
    )]
    pub no_keep: bool,
}

/// `environment save`, checked: only what is given is sent.
#[derive(Debug, Default, PartialEq)]
pub struct EnvSave {
    pub name: String,
    pub sandbox: String,
    pub profiles: Vec<String>,
    /// Host names of the client's own (`--allow`), sent as `sandbox.allow`.
    pub allow: Vec<String>,
    pub vcpus: Option<u64>,
    pub mem_mib: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub keep: Option<u64>,
    pub no_keep: bool,
}

impl EnvSaveOpts {
    fn into_save(self) -> EnvSave {
        let EnvSaveOpts { name, sandbox, profiles, allow, vcpus, mem_mib, timeout_ms, keep, no_keep } = self;
        EnvSave { name, sandbox, profiles, allow, vcpus, mem_mib, timeout_ms, keep: keep_of(keep), no_keep }
    }
}

/// `import`'s arguments, as clap reads them.
#[derive(Args, Debug, Default, PartialEq)]
pub struct ImportArgs {
    #[arg(value_name = "FILE", help = "local bundle file to import")]
    pub file: std::path::PathBuf,

    #[command(flatten)]
    pub create: CreateOpts,
}

/// `export`, parsed and checked.
#[derive(Debug, Default, PartialEq)]
pub struct ExportOpts {
    pub name: String,
    pub file: std::path::PathBuf,
    pub with_caches: bool,
    pub exclude: Vec<String>,
    pub labels: Vec<(String, String)>,
    pub force: bool,
    pub max_size: Option<u64>,
}

/// `import`, parsed and checked.
#[derive(Debug, Default, PartialEq)]
pub struct ImportOpts {
    pub file: std::path::PathBuf,
    pub profiles: Vec<String>,
    pub allow: Vec<String>,
    pub keep: Option<u64>,
    pub vcpus: Option<u64>,
    pub mem_mib: Option<u64>,
    pub disk_mib: Option<u64>,
    pub timeout_ms: Option<SessionTimeout>,
    pub wait_ms: Option<u64>,
    pub killed_first: bool,
    pub grants: Option<GrantSel>,
    pub for_ms: Option<u64>,
}

impl ImportArgs {
    fn into_import(self) -> ImportOpts {
        let ImportArgs { file, create } = self;
        let CreateOpts { profiles, allow, keep, vcpus, mem_mib, disk_mib, timeout_ms, wait_ms, killed_first, grants } = create;
        let for_ms = grants.for_ms;
        ImportOpts {
            file,
            profiles,
            allow,
            keep: keep_of(keep),
            vcpus,
            mem_mib,
            disk_mib,
            timeout_ms,
            wait_ms,
            killed_first,
            grants: grants.select(),
            for_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GrantSel {
    Grants(Vec<String>),
    Set(String),
    None,
}

#[derive(Debug, PartialEq)]
pub enum Source {
    Git { url: String, revision: Option<String>, depth: Option<u64> },
    From(String),
    Environment(String),
}

#[derive(Debug, Default, PartialEq)]
pub struct New {
    pub name: Option<String>,
    pub own: OwnArgs,
    pub task: Option<String>,
    pub profiles: Vec<String>,
    /// Host names of the client's own (`--allow`), sent as `allow`.
    pub allow: Vec<String>,
    pub keep: Option<u64>,
    pub no_keep: bool,
    pub vcpus: Option<u64>,
    pub mem_mib: Option<u64>,
    pub disk_mib: Option<u64>,
    pub timeout_ms: Option<SessionTimeout>,
    pub wait_ms: Option<u64>,
    /// `--killed-first`: sent as `"killed_first": true`; left out otherwise.
    pub killed_first: bool,
    pub grants: Option<GrantSel>,
    /// `--for`: the limit of each `--grant` name.
    pub for_ms: Option<u64>,
    pub env: Vec<(String, String)>,
    pub source: Option<Source>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Run {
    pub name: String,
    pub cwd: Option<String>,
    pub env: Vec<(String, String)>,
    pub sudo: bool,
    pub timeout_ms: Option<u64>,
    pub detach: bool,
    pub argv: Vec<String>,
}

/// `git [-C PATH] push BOX [REFSPEC]`: what the library's push takes. `dir` is `-C PATH`,
/// else the current directory, as given (the push makes it absolute).
#[derive(Debug, PartialEq)]
pub struct GitPush {
    pub name: String,
    pub dir: std::path::PathBuf,
    pub refspec: Option<String>,
    pub history: Option<u32>,
    pub force: bool,
}

/// `git [-C PATH] fetch BOX [REFSPEC]`.
#[derive(Debug, PartialEq)]
pub struct GitFetch {
    pub name: String,
    pub dir: std::path::PathBuf,
    pub refspec: Option<String>,
    pub force: bool,
    pub uncommitted: bool,
}

/// One side of a copy: a local path (`-` is stdin or stdout) or `BOX:PATH`.
#[derive(Debug, PartialEq, Clone)]
pub enum Loc {
    Local(String),
    Remote { name: String, path: String },
}

#[derive(Debug, PartialEq, Clone)]
pub enum Target {
    Port(u16),
    Unix(String),
}

#[derive(Debug, PartialEq)]
pub enum Listen {
    Tcp(String),
    Unix(String),
}

/// A command, parsed and checked: what [`run`](crate::run) acts on. Help and version are
/// clap's to answer; a command may be absent (`hostside` alone prints the overview).
#[derive(Debug, PartialEq)]
pub enum Cmd {
    Status,
    Ls { quiet: bool },
    Show { name: String },
    New(New),
    Run(Run),
    Cmds { name: String, id: Option<String> },
    Logs { name: String, id: Option<String>, tail: Option<u64>, no_follow: bool },
    Console { name: String, tail: Option<u64> },
    Network { name: String },
    Kill { name: String, id: String, signal: Option<i64> },
    Notices { wait_ms: Option<u64>, name: Option<String> },
    NoticesAck { ids: Vec<u64> },
    Cp { from: Loc, to: Loc },
    Profile { name: String, profiles: Vec<String>, allow: Vec<String> },
    /// `profile --add-allow` (HS-201): the network the sandbox has, and these hosts of the
    /// client's own.
    ProfileAdd { name: String, hosts: Vec<String> },
    /// `for_ms` is `--for`: the limit of each name of `sel` (`grants BOX --grant NAME`) alone.
    Grants { name: String, sel: GrantSel, for_ms: Option<u64> },
    /// `grants BOX --add NAME --remove NAME`: the sandbox's granted names with these added and
    /// taken out (proposal 0016, `R-110`). `for_ms` is `--for`: the limit of each `add` name.
    GrantsEdit { name: String, add: Vec<String>, remove: Vec<String>, for_ms: Option<u64> },
    Renew { name: String, allow_open_key_file: bool },
    /// `capabilities`: the caller's own file's table.
    Capabilities,
    CapabilitiesImport { file: std::path::PathBuf, trust: Option<String> },
    CapabilitiesReview { file: std::path::PathBuf },
    Extend { name: String, ms: Option<u64> },
    /// `open BOX NAME`: a named network grant given (proposal 0019). `until` is `--until` as typed.
    Open { name: String, grant: String, profiles: Vec<String>, allow: Vec<String>, for_ms: Option<u64>, until: Option<String> },
    Close { name: String, grant: String },
    Resume { name: String, disk_mib: Option<u64>, timeout_ms: Option<SessionTimeout>, wait_ms: Option<u64>, grants: Option<GrantSel>, for_ms: Option<u64>, own: OwnArgs },
    Protect { name: String },
    Unprotect { name: String },
    /// `drain`: the operator's switch on the control socket. `for_secs` is `--for`, in whole seconds.
    Drain { for_secs: Option<u64>, reason: Option<String>, wait: bool, off: bool },
    Stop { name: String },
    Export(ExportOpts),
    Import(ImportOpts),
    Rm { name: String },
    EnvironmentSave(EnvSave),
    EnvironmentLs,
    EnvironmentShow { name: String },
    EnvironmentRm { name: String },
    EnvironmentBuild { name: String, dir: std::path::PathBuf, if_changed: bool, wait_ms: Option<u64>, source: Option<std::path::PathBuf>, dry_run: bool, trust: Option<String>, allow_open_key_file: bool },
    Up { name: Option<String>, wait_ms: Option<u64>, task: Option<String>, keep: Option<u64>, no_keep: bool, trust: Option<String>, allow_open_key_file: bool, grant: Vec<String>, for_ms: Option<u64>, hold: Vec<String> },
    GitPush(GitPush),
    GitFetch(GitFetch),
    Forward { name: String, target: Target, listen: Listen },
    Shell(Run),
    Schema,
    Completions { shell: CompletionShell },
}

// --- value parsers, with the words the hand-written parser used ---

/// A duration in milliseconds, as [`parse_duration_ms`] reads it.
fn duration_ms(s: &str) -> Result<u64, String> {
    parse_duration_ms(s)
}

/// `--keep` alone or `--keep DURATION`, as the parsed `New`/`EnvSave` carry it: 0 for bare.
fn keep_of(k: Option<Option<u64>>) -> Option<u64> {
    k.map(|d| d.unwrap_or(0))
}

/// The most `notices --wait` may ask for: the broker's long-poll limit (SPEC.md, *Notices*).
const NOTICES_WAIT_MAX_MS: u64 = 120_000;

/// `notices --wait`: a duration from 1 ms to the broker's 120 s, checked here so that a longer
/// one is a usage error that names the most, not a wait the broker would shorten.
fn notices_wait_ms(s: &str) -> Result<u64, String> {
    duration_ms(s).and_then(|ms| {
        if (1..=NOTICES_WAIT_MAX_MS).contains(&ms) {
            Ok(ms)
        } else {
            Err("a wait for notices is at most 2m (120 seconds)".into())
        }
    })
}

/// `--wait` of `new`, `resume` and `environment build`: a duration from 1 ms to 1 h, checked here
/// as well as by the broker (whose limit is `wait_ms`, in milliseconds): an impossible wait is a
/// usage error in the words the user typed, and never opens a request.
fn wait_ms(s: &str) -> Result<u64, String> {
    duration_ms(s).and_then(|ms| {
        if (1..=3_600_000).contains(&ms) {
            Ok(ms)
        } else {
            Err("a wait is at most 1h (3600 seconds)".into())
        }
    })
}

/// A size in whole MiB, as [`parse_mib`] reads it.
fn mib(s: &str) -> Result<u64, String> {
    parse_mib(s)
}

/// A size in bytes (`logs --tail`), as [`parse_size`] reads it.
fn size(s: &str) -> Result<u64, String> {
    parse_size(s, 1)
}

/// A positive size in bytes (`export --max-size`).
fn positive_size(s: &str) -> Result<u64, String> {
    parse_size(s, 1).and_then(|n| {
        if n > 0 {
            Ok(n)
        } else {
            Err("a size must be more than zero".into())
        }
    })
}

/// `export --label NAME=VALUE`: non-empty NAME without control chars, VALUE anything after first `=`.
fn label_pair(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() && !k.bytes().any(|b| b < 0x20 || b == 0x7f) => {
            Ok((k.to_string(), v.to_string()))
        }
        _ => Err("write it as NAME=VALUE".into()),
    }
}

/// `export --exclude PATH`: absolute plain guest path (no `.`, `..`, empty component or NUL),
/// and not `/`, `/work`, or under `/work/.sb` (matching `bundle_pack::parse_exclude`).
fn exclude_path(s: &str) -> Result<String, String> {
    let raw = s.as_bytes();
    if raw.is_empty() || raw[0] != b'/' {
        return Err("an excluded path must be absolute (start with /)".into());
    }
    if raw.contains(&0) || raw.len() > 4096 {
        return Err("an excluded path is invalid or too long".into());
    }
    if raw == b"/" {
        return Err("excluded path / is not allowed".into());
    }
    let mut parts = Vec::new();
    for seg in raw[1..].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || seg.len() > 255 {
            return Err("an excluded path must be in plain form (no empty, '.' or '..' segments)".into());
        }
        parts.push(seg);
    }
    if parts[0] == b"work" {
        if parts.len() == 1 {
            return Err("excluded path /work is not allowed".into());
        }
        if parts[1] == b".sb" {
            return Err("excluded path under /work/.sb is not allowed".into());
        }
    }
    Ok(s.to_string())
}

/// `git push --history N`: 0 to 10000 (SCOPE.md), as the push checks it too.
fn history(s: &str) -> Result<u32, String> {
    match s.parse::<u32>() {
        Ok(n) if n <= hostside_client::git::push::MAX_HISTORY => Ok(n),
        _ => Err(format!("a whole number from 0 to {}", hostside_client::git::push::MAX_HISTORY)),
    }
}

fn above_zero(s: &str) -> Result<u64, String> {
    s.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| "a whole number above zero".into())
}

/// A task as the broker accepts one (crates/broker/src/rules.rs, `valid_task`, whose refusal
/// words the rule `^[a-z0-9-]{1,64}$`): 1 to 64 characters, each a lowercase letter, a digit or
/// a hyphen. Checked here too, so that a bad one is a usage error before anything is sent.
fn is_task(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `new --task`, with the broker's rule: the error says it.
fn task(s: &str) -> Result<String, String> {
    if is_task(s) {
        Ok(s.to_string())
    } else {
        Err("a label is 1 to 64 of a-z, 0-9 and - (the broker's rule: ^[a-z0-9-]{1,64}$)".into())
    }
}

/// An environment's name as the broker accepts one (`^[a-z0-9][a-z0-9-]{0,39}$`): 1 to 40
/// characters, each a lowercase letter, a digit or a hyphen, the first not a hyphen. Checked
/// here too, wherever a name is taken, so a bad one is a usage error before anything is sent.
fn is_environment_name(s: &str) -> bool {
    hostside_client::recipe::is_environment_name(s)
}

fn chosen_name(s: &str) -> Result<String, String> {
    if is_environment_name(s) {
        Ok(s.to_string())
    } else {
        Err("a chosen sandbox name must match ^[a-z0-9][a-z0-9-]{0,39}$".into())
    }
}

fn environment_name(s: &str) -> Result<String, String> {
    if is_environment_name(s) {
        Ok(s.to_string())
    } else {
        Err("an environment's name is 1 to 40 of a-z, 0-9 and -, starting with a letter or a digit (the broker's rule: ^[a-z0-9][a-z0-9-]{0,39}$)".into())
    }
}

/// A sandbox's name as the broker accepts one (crates/broker/src/rules.rs, `valid_id`, whose
/// rule is `^[A-Za-z0-9_-]+$` and at most 128 characters). Mirrored here, as the task and the
/// environment names are, and checked by a test against the broker's own. Checked wherever a BOX
/// is taken, so that a bad one is a usage error before anything is sent.
pub(crate) fn is_sandbox_name(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The refusal of a BOX that is not a sandbox's name: what was given, its first 40 characters with
/// each control character shown as an escape (so that it is one line), and where the names are.
fn box_refusal(s: &str) -> String {
    let mut shown = String::new();
    for c in s.chars().take(40) {
        if c.is_control() {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    let more = if s.chars().count() > 40 { "..." } else { "" };
    format!("'{shown}{more}' is not a sandbox name (letters, digits, - and _); `hostside ls` lists them")
}

/// `K=V`, with K a plain name.
fn env_pair(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => {
            Ok((k.to_string(), v.to_string()))
        }
        _ => Err("write it as NAME=VALUE".into()),
    }
}

fn signal_number(s: &str) -> Result<i64, String> {
    signal(s).ok_or_else(|| "a number 1-64, or a name such as TERM, KILL, INT, HUP".into())
}

/// forward's TARGET: a port, or a socket's absolute path.
fn target(s: &str) -> Result<Target, String> {
    if s.starts_with('/') {
        return Ok(Target::Unix(s.to_string()));
    }
    match s.parse::<u16>() {
        Ok(p) if p > 0 => Ok(Target::Port(p)),
        _ => Err(format!("{s:?}: a port 1-65535, or a socket's absolute path in the sandbox")),
    }
}

/// A signal's number, from `15`, `TERM` or `SIGTERM`.
pub fn signal(s: &str) -> Option<i64> {
    if let Ok(n) = s.parse::<i64>() {
        return (1..=64).contains(&n).then_some(n);
    }
    let up = s.to_ascii_uppercase();
    let name = up.strip_prefix("SIG").unwrap_or(&up);
    Some(match name {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "KILL" => 9,
        "USR1" => 10,
        "USR2" => 12,
        "TERM" => 15,
        "CONT" => 18,
        "STOP" => 19,
        _ => return None,
    })
}

/// `BOX:PATH` is a sandbox's path when BOX is a word with no `/` (as scp
/// reads it); anything else is a local path.
pub fn loc(s: &str) -> Loc {
    match s.split_once(':') {
        Some((b, p)) if !b.is_empty() && !b.contains('/') => Loc::Remote { name: b.to_string(), path: p.to_string() },
        _ => Loc::Local(s.to_string()),
    }
}

// --- the tree, and the parse ---

/// The flags that need another flag beside them: (command, flag, what it needs), by clap's
/// ids. clap has no way to read a `requires` back from its tree, so the edges are declared
/// here once: they build the tree, and the schema reads them.
pub(crate) const REQUIRES: &[(&str, &str, &str)] = &[("new", "rev", "git"), ("new", "depth", "git")];

/// The tree [`Cli`] describes, ready to parse. `-h` and `--help` print the terse help, `--eli5`
/// the long one; they are clap's to read, so a `--eli5` that is an option's value or a word of
/// run's command is never taken for the flag. The first of them on the line is the one that
/// prints.
pub fn command() -> Command {
    let mut cmd = Cli::command()
        .help_template(TEMPLATE)
        // A repeated option or flag is no error: the last one wins, and a flag is idempotent, as
        // the hand-written parser had it. (A setting of the whole tree, every subcommand too.)
        .args_override_self(true);
    next_word_is_the_value(&mut cmd);
    // `grants` needs one of the three ways (which conflict pairwise already), or names to add and
    // take away (which go together, and with none of the three).
    let selection = ArgGroup::new("selection").required(true).multiple(true).args(["grant", "grant_set", "no_grants", "add", "remove"]);
    // The usage line names the sandbox first, as the command takes it (HS-163): clap would list the
    // group, which is required, before BOX.
    cmd = cmd.mut_subcommand("grants", |c| {
        c.group(selection).override_usage("hostside grants [OPTIONS] <BOX> <--grant <NAME>|--grant-set <NAME>|--no-grants|--add <NAME>|--remove <NAME>>")
    });
    // `profile` needs a network: profiles, host names, or both (HS-158), or host names to add
    // (HS-201, which goes with neither). A group, so that the usage and the error name them.
    let network = ArgGroup::new("network").required(true).multiple(true).args(["profiles", "allow", "add_allow"]);
    cmd = cmd.mut_subcommand("profile", |c| c.group(network).override_usage("hostside profile [OPTIONS] <BOX> <PROFILE|--allow <HOST>|--add-allow <HOST>>"));
    for (command, flag, needs) in REQUIRES {
        cmd = cmd.mut_subcommand(command, |c| c.mut_arg(*flag, |a| a.requires(*needs)));
    }
    cmd = cmd.mut_subcommands(|c| c.help_template(TEMPLATE).args_override_self(true));
    cmd = cmd.mut_subcommand("environment", |c| c.mut_subcommands(|c| c.help_template(TEMPLATE).args_override_self(true)));
    cmd = cmd.mut_subcommand("git", |c| c.mut_subcommands(|c| c.help_template(TEMPLATE).args_override_self(true)));
    terse_help_flag(&mut cmd);
    cmd
}

/// `-C PATH` of `git` sits before the verb. After it, clap's own refusal tells the user to write
/// `-- -C`, which is not what they meant: say where it goes. Any other error is returned as it is.
fn git_c_after_the_verb(root: &mut Command, words: &[OsString], e: clap::Error) -> clap::Error {
    use clap::error::ContextKind;
    let is_c = e.kind() == ErrorKind::UnknownArgument && e.get(ContextKind::InvalidArg).is_some_and(|a| a.to_string().starts_with("-C"));
    if !is_c {
        return e;
    }
    let words: Vec<&str> = words.iter().filter_map(|w| w.to_str()).collect();
    let verb = words.iter().position(|w| *w == "git").and_then(|g| words[g + 1..].iter().find(|w| matches!(**w, "push" | "fetch")));
    match verb {
        Some(verb) => usage_at(
            root,
            &["git", if *verb == "push" { "push" } else { "fetch" }],
            ErrorKind::UnknownArgument,
            &format!("unexpected argument '-C' found\n\n  tip: -C PATH goes before the verb: hostside git -C PATH {verb} BOX"),
        ),
        None => e,
    }
}

/// An option's value is the next word, whatever it looks like (`--task -WIP`, `--rev -foo`,
/// `--sock --`), for every option, as the hand-written parser read them. A flag takes none, so
/// it never swallows the word after it.
fn next_word_is_the_value(cmd: &mut Command) {
    *cmd = std::mem::take(cmd).mut_args(|a| {
        if !a.is_positional() && a.get_action().takes_values() && a.get_id() != "keep" {
            a.allow_hyphen_values(true)
        } else {
            a
        }
    });
    for sc in cmd.get_subcommands_mut() {
        next_word_is_the_value(sc);
    }
}

/// `-h` and `--help` both print the terse help: clap's own flag (whose `--help` prints the long
/// form) gives way, on every command, to [`Cli::help`], which is clap's short help in both
/// forms. The long form is `--eli5`'s alone.
fn terse_help_flag(cmd: &mut Command) {
    *cmd = std::mem::take(cmd).disable_help_flag(true);
    for sc in cmd.get_subcommands_mut() {
        terse_help_flag(sc);
    }
}

/// Parses `argv` (the program's name first) with the tree `cmd`, built by [`command`]. A
/// usage error is clap's: its text, and the exit status 2. With no command, `None`.
pub fn parse<S, I>(cmd: &mut Command, argv: I) -> Result<(Global, Option<Cmd>), clap::Error>
where
    S: Into<OsString>,
    I: IntoIterator<Item = S>,
{
    let argv: Vec<OsString> = argv.into_iter().map(Into::into).collect();
    let words = argv.get(1..).unwrap_or(&[]);
    // A `--` before the command word was never accepted: unknown option `--`.
    if head(words).word.is_some_and(|i| words[i].as_os_str() == "--") {
        return Err(cmd.error(ErrorKind::UnknownArgument, "unexpected argument '--' found"));
    }
    let m = match cmd.try_get_matches_from_mut(argv.clone()) {
        Ok(m) => m,
        Err(e) => return Err(git_c_after_the_verb(cmd, words, e)),
    };
    let cli = Cli::from_arg_matches(&m)?;
    let sub = match cli.cmd {
        Some(c) => {
            c.check_boxes(cmd)?;
            let c = c.into_cmd(&m, cmd)?;
            Some(c)
        }
        None => None,
    };
    Ok((cli.g, sub))
}

/// A sandbox name a command takes, with the path of the command that takes it.
fn box_of(path: &'static [&'static str], name: &str) -> (&'static [&'static str], String) {
    (path, name.to_string())
}

impl Commands {
    /// Every sandbox name this command takes (BOX, `--from BOX`, `environment save`'s BOX and
    /// the BOX side of each `cp` path), each with the path of the command it is taken by.
    fn boxes(&self) -> Vec<(&'static [&'static str], String)> {
        use Loc::Remote;
        match self {
            Commands::Ls { .. } | Commands::Status | Commands::Schema | Commands::Completions { .. } => Vec::new(),
            Commands::Show { name } => vec![box_of(&["show"], name)],
            Commands::New(n) => n.from.iter().map(|f| box_of(&["new"], f)).collect(),
            Commands::Up { .. } => Vec::new(),
            Commands::Run { exec, .. } => vec![box_of(&["run"], &exec.name)],
            Commands::Shell { exec, .. } => vec![box_of(&["shell"], &exec.name)],
            Commands::Cmds { name, .. } => vec![box_of(&["cmds"], name)],
            Commands::Logs { name, .. } => vec![box_of(&["logs"], name)],
            Commands::Console { name, .. } => vec![box_of(&["console"], name)],
            Commands::Network { name } => vec![box_of(&["network"], name)],
            Commands::Kill { name, .. } => vec![box_of(&["kill"], name)],
            Commands::Notices { name, .. } => name.iter().map(|n| box_of(&["notices"], n)).collect(),
            Commands::Cp { src, dst } => [src, dst]
                .into_iter()
                .filter_map(|s| match loc(s) {
                    Remote { name, .. } => Some(box_of(&["cp"], &name)),
                    _ => None,
                })
                .collect(),
            Commands::Profile { name, .. } => vec![box_of(&["profile"], name)],
            Commands::Grants { name, .. } => vec![box_of(&["grants"], name)],
            Commands::Renew { name, .. } => vec![box_of(&["renew"], name)],
            Commands::Capabilities { .. } => Vec::new(),
            Commands::Extend { name, .. } => vec![box_of(&["extend"], name)],
            Commands::Open { name, .. } => vec![box_of(&["open"], name)],
            Commands::Close { name, .. } => vec![box_of(&["close"], name)],
            Commands::Resume { name, .. } => vec![box_of(&["resume"], name)],
            Commands::Protect { name } => vec![box_of(&["protect"], name)],
            Commands::Unprotect { name } => vec![box_of(&["unprotect"], name)],
            Commands::Drain { .. } => Vec::new(),
            Commands::Stop { name } => vec![box_of(&["stop"], name)],
            Commands::Export { name, .. } => vec![box_of(&["export"], name)],
            Commands::Import(_) => Vec::new(),
            Commands::Rm { name } => vec![box_of(&["rm"], name)],
            Commands::Environment { cmd: EnvCommands::Save(save) } => vec![box_of(&["environment", "save"], &save.sandbox)],
            Commands::Environment { .. } => Vec::new(),
            Commands::Git { cmd: GitCommands::Push { name, .. }, .. } => vec![box_of(&["git", "push"], name)],
            Commands::Git { cmd: GitCommands::Fetch { name, .. }, .. } => vec![box_of(&["git", "fetch"], name)],
            Commands::Forward { name, .. } => vec![box_of(&["forward"], name)],
        }
    }

    /// Refuses the first sandbox name that is not one, as a usage error of the command that takes
    /// it, before anything is sent.
    fn check_boxes(&self, root: &mut Command) -> Result<(), clap::Error> {
        for (path, name) in self.boxes() {
            if !is_sandbox_name(&name) {
                return Err(usage_at(root, path, ErrorKind::InvalidValue, &box_refusal(&name)));
            }
        }
        Ok(())
    }

    /// The command as the rest of the program reads it. `root` is the built tree, for the
    /// usage line of an error; `m` its matches, for which of two flags came last.
    fn into_cmd(self, m: &ArgMatches, root: &mut Command) -> Result<Cmd, clap::Error> {
        use Loc::{Local, Remote};
        Ok(match self {
            Commands::Ls { quiet } => Cmd::Ls { quiet },
            Commands::Show { name } => Cmd::Show { name },
            Commands::Status => Cmd::Status,
            Commands::New(n) => Cmd::New(n.into_new(m.subcommand_matches("new").expect("new was matched"), root)?),
            Commands::Up { name, wait_ms, task, keep, no_keep, trust, allow_open_key_file, grant, for_ms, hold } => Cmd::Up { name, wait_ms, task, keep: keep_of(keep), no_keep, trust, allow_open_key_file, grant, for_ms, hold },
            Commands::Run { exec, detach, argv } => Cmd::Run(Run { detach, argv, ..exec.into_run() }),
            Commands::Shell { exec, argv } => Cmd::Shell(Run { detach: false, argv, ..exec.into_run() }),
            Commands::Cmds { name, id } => Cmd::Cmds { name, id },
            Commands::Logs { name, id, tail, no_follow } => Cmd::Logs { name, id, tail, no_follow },
            Commands::Console { name, tail } => Cmd::Console { name, tail },
            Commands::Network { name } => Cmd::Network { name },
            Commands::Kill { name, id, signal } => Cmd::Kill { name, id, signal },
            Commands::Notices { cmd: Some(NoticesCommands::Ack { ids }), .. } => Cmd::NoticesAck { ids },
            Commands::Notices { wait_ms, name, cmd: None } => Cmd::Notices { wait_ms, name },
            Commands::Cp { src, dst } => {
                let (from, to) = (loc(&src), loc(&dst));
                let mut error = |msg: &str| usage(root, "cp", ErrorKind::InvalidValue, msg);
                match (&from, &to) {
                    (Local(_), Remote { .. }) | (Remote { .. }, Local(_)) => {}
                    (Local(_), Local(_)) => return Err(error("one side must be BOX:PATH")),
                    _ => return Err(error("one side must be local: hostside does not copy between sandboxes")),
                }
                if let (Local(l), _) | (_, Local(l)) = (&from, &to) {
                    if l.is_empty() {
                        return Err(error("the local side is empty"));
                    }
                }
                Cmd::Cp { from, to }
            }
            Commands::Profile { name, add_allow, .. } if !add_allow.is_empty() => Cmd::ProfileAdd { name, hosts: add_allow },
            Commands::Profile { name, profiles, allow, .. } => Cmd::Profile { name, profiles, allow },
            Commands::Grants { name, add, remove, grants, .. } if !add.is_empty() || !remove.is_empty() => {
                Cmd::GrantsEdit { name, add, remove, for_ms: grants.for_ms }
            }
            Commands::Grants { name, grants, .. } => {
                let for_ms = grants.for_ms;
                Cmd::Grants { name, sel: grants.select().expect("clap required one of the five"), for_ms }
            }
            Commands::Renew { name, allow_open_key_file } => Cmd::Renew { name, allow_open_key_file },
            Commands::Capabilities { cmd: None } => Cmd::Capabilities,
            Commands::Capabilities { cmd: Some(CapabilitiesCommands::Import { file, trust }) } => Cmd::CapabilitiesImport { file, trust },
            Commands::Capabilities { cmd: Some(CapabilitiesCommands::Review { file }) } => Cmd::CapabilitiesReview { file },
            Commands::Extend { name, ms } => Cmd::Extend { name, ms },
            Commands::Open { name, grant, profiles, allow, for_ms, until } => Cmd::Open { name, grant, profiles, allow, for_ms, until },
            Commands::Close { name, grant } => Cmd::Close { name, grant },
            Commands::Resume { name, disk_mib, timeout_ms, wait_ms, grants, own } => {
                let for_ms = grants.for_ms;
                Cmd::Resume { name, disk_mib, timeout_ms, wait_ms, grants: grants.select(), for_ms, own }
            }
            Commands::Protect { name } => Cmd::Protect { name },
            Commands::Unprotect { name } => Cmd::Unprotect { name },
            Commands::Drain { for_ms, reason, wait, off } => {
                // Whole seconds, 1 s to a day: the broker's own rule, said here before anything is sent.
                let for_secs = match for_ms {
                    Some(ms) if ms % 1000 != 0 || !(1000..=86_400_000).contains(&ms) => {
                        return Err(usage(root, "drain", ErrorKind::InvalidValue, "--for is from 1s to 24h, in whole seconds"));
                    }
                    Some(ms) => Some(ms / 1000),
                    None => None,
                };
                Cmd::Drain { for_secs, reason, wait, off }
            }
            Commands::Stop { name } => Cmd::Stop { name },
            Commands::Export { name, file, with_caches, exclude, labels, force, max_size } => {
                Cmd::Export(ExportOpts { name, file, with_caches, exclude, labels, force, max_size })
            }
            Commands::Import(i) => Cmd::Import(i.into_import()),
            Commands::Rm { name } => Cmd::Rm { name },
            Commands::Environment { cmd } => match cmd {
                EnvCommands::Save(save) => Cmd::EnvironmentSave(save.into_save()),
                EnvCommands::Ls => Cmd::EnvironmentLs,
                EnvCommands::Show { name } => Cmd::EnvironmentShow { name },
                EnvCommands::Rm { name } => Cmd::EnvironmentRm { name },
                EnvCommands::Build { name, dir, if_changed, wait_ms, source, dry_run, trust, allow_open_key_file } => Cmd::EnvironmentBuild { name, dir, if_changed, wait_ms, source, dry_run, trust, allow_open_key_file },
            },
            Commands::Git { dir, cmd } => {
                let dir = dir.unwrap_or_else(|| ".".into());
                match cmd {
                    GitCommands::Push { name, refspec, history, force } => Cmd::GitPush(GitPush { name, dir, refspec, history, force }),
                    GitCommands::Fetch { name, refspec, force, uncommitted } => Cmd::GitFetch(GitFetch { name, dir, refspec, force, uncommitted }),
                }
            }
            Commands::Forward { name, target, listen_tcp, listen_unix } => {
                let listen = match (listen_tcp, listen_unix) {
                    (Some(a), None) => Listen::Tcp(a),
                    (None, Some(p)) => Listen::Unix(p),
                    (None, None) => match &target {
                        Target::Port(p) => Listen::Tcp(format!("127.0.0.1:{p}")),
                        Target::Unix(_) => {
                            return Err(usage(
                                root,
                                "forward",
                                ErrorKind::InvalidValue,
                                "a socket target needs --listen-unix PATH or --listen-tcp 127.0.0.1:PORT",
                            ));
                        }
                    },
                    (Some(_), Some(_)) => unreachable!("the two listeners conflict"),
                };
                Cmd::Forward { name, target, listen }
            }
            Commands::Schema => Cmd::Schema,
            Commands::Completions { shell } => Cmd::Completions { shell },
        })
    }
}

impl Exec {
    fn into_run(self) -> Run {
        let Exec { name, cwd, env, sudo, timeout_ms } = self;
        Run { name, cwd, env, sudo, timeout_ms, detach: false, argv: Vec::new() }
    }
}

impl NewOpts {
    /// [`New`], with the rule clap cannot see: given more than one of `--git`, `--from` and
    /// `--environment`, the one that came last wins; and `--rev` or `--depth` goes with `--git` alone, so beside a `--from`
    /// that wins it is a usage error, as it was.
    fn into_new(self, m: &ArgMatches, root: &mut Command) -> Result<New, clap::Error> {
        let NewOpts { name, own, task, create, no_keep, env, git, rev, depth, from, environment } = self;
        let CreateOpts { profiles, allow, keep, vcpus, mem_mib, disk_mib, timeout_ms, wait_ms, killed_first, grants } = create;
        let for_ms = grants.for_ms;
        // The source that came last wins: the last place each of the three was given.
        let last = |id: &str| m.indices_of(id).and_then(|mut i| i.next_back());
        let mut given: Vec<(usize, &str)> = ["git", "from", "environment"].into_iter().filter_map(|id| last(id).map(|i| (i, id))).collect();
        given.sort();
        let winner = given.last().map(|(_, id)| *id);
        if winner != Some("git") && (rev.is_some() || depth.is_some()) {
            return Err(usage(root, "new", ErrorKind::ArgumentConflict, "--rev and --depth go with --git"));
        }
        let source = match winner {
            Some("git") => git.map(|url| Source::Git { url, revision: rev, depth }),
            Some("from") => from.map(Source::From),
            Some("environment") => environment.map(Source::Environment),
            _ => None,
        };
        Ok(New { name, own, task, profiles, allow, keep: keep_of(keep), no_keep, vcpus, mem_mib, disk_mib, timeout_ms, wait_ms, killed_first, grants: grants.select(), for_ms, env, source })
    }
}

// --- --eli5, and `help`, where clap prints the help meant ---

/// The command words, clap's `help` among them: what tells [`normalise`] where the command
/// word is. A test keeps the list equal to the tree.
/// The words under `environment`, which `--eli5` and `help` must see past to reach their help.
const ENVIRONMENT_COMMANDS: &[&str] = &["save", "build", "ls", "show", "rm"];
/// The words under `git`, for the same.
const GIT_COMMANDS: &[&str] = &["push", "fetch"];
/// The word under `notices`, for the same.
const NOTICES_COMMANDS: &[&str] = &["ack"];

/// The visible aliases of commands (`start`, `resume`'s; `env`, `environment`'s): command words as the others are, tree
/// names only through clap's own lookup.
const ALIASES: &[&str] = &["start", "env"];

const COMMANDS: &[&str] = &[
    "ls", "show", "status", "new", "up", "run", "cmds", "logs", "console", "network", "kill", "notices", "cp", "profile", "grants", "open", "close", "renew", "extend", "resume", "protect", "unprotect", "drain", "stop",
    "export", "import", "rm", "environment", "git", "forward", "shell", "schema", "completions", "help", "capabilities",
];

/// `argv` (the program's name first) with `--eli5` where it prints the help meant: one before
/// the command word moves to just after it, so that it is that command's long help that prints,
/// as it is after it. `help CMD` becomes `CMD --help` (with `--eli5` anywhere before a `--`,
/// `CMD --eli5`), and `help` alone `--help`: what `help` printed before clap, and what --eli5
/// can reach. Nothing after `--` is touched, nor after the command word of run and shell: there
/// a `--eli5` is the command's own word, as is one that is the value of an option.
pub fn normalise(argv: &[OsString]) -> Vec<OsString> {
    let Some(name) = argv.first() else { return Vec::new() };
    let words = &argv[1..];
    let head = head(words);
    let is_command = |a: &OsString| a.to_str().is_some_and(|w| COMMANDS.contains(&w) || ALIASES.contains(&w));
    let command = head.word.filter(|&i| is_command(&words[i]));
    let out = match command {
        None => words.to_vec(),
        Some(w) if words[w] == "help" => {
            let rest = &words[w + 1..];
            let before_an_escape = rest.iter().take_while(|a| a.as_os_str() != "--");
            let eli5 = !head.eli5.is_empty() || before_an_escape.clone().any(|a| a == "--eli5");
            // `help`'s words without the flag; the first of them is the command meant, if it is one.
            let mut others = rest.iter().filter(|a| *a != "--eli5");
            let (meant, alone) = match others.next() {
                Some(c) if is_command(c) && c.as_os_str() != "help" => (Some(c), false),
                None => (None, true),
                Some(_) => (None, false),
            };
            // `help environment save`, `help git push`: the word under the noun is part of the command meant.
            let mut under = |noun: &str, words: &[&str]| {
                meant.filter(|c| *c == noun || (noun == "environment" && *c == "env")).and_then(|_| others.next()).filter(|a| a.to_str().is_some_and(|w| words.contains(&w)))
            };
            let under = under("environment", ENVIRONMENT_COMMANDS).or_else(|| under("git", GIT_COMMANDS)).or_else(|| under("notices", NOTICES_COMMANDS));
            // A word that is no command (`help frob`) is clap's to refuse, as it was hostside's.
            if meant.is_none() && !alone {
                words.to_vec()
            } else {
                let mut out = words[..w].iter().enumerate().filter(|(i, _)| !head.eli5.contains(i)).map(|(_, a)| a.clone()).collect::<Vec<_>>();
                if let Some(c) = meant {
                    out.push(c.clone());
                }
                if let Some(u) = under {
                    out.push(u.clone());
                }
                out.push(if eli5 { "--eli5".into() } else { "--help".into() });
                out
            }
        }
        // Every `--eli5` before the command word goes; one stands just after it.
        Some(w) if !head.eli5.is_empty() => {
            let mut out: Vec<OsString> = words.iter().enumerate().filter(|(i, _)| !head.eli5.contains(i)).map(|(_, a)| a.clone()).collect();
            let mut at = w - head.eli5.len() + 1;
            // Under `environment`, the help meant is its subcommand's: past that word too.
            let next = out.get(at).and_then(|a| a.to_str());
            if ((out[at - 1] == "environment" || out[at - 1] == "env") && next.is_some_and(|w| ENVIRONMENT_COMMANDS.contains(&w)))
                || (out[at - 1] == "git" && next.is_some_and(|w| GIT_COMMANDS.contains(&w)))
                || (out[at - 1] == "notices" && next.is_some_and(|w| NOTICES_COMMANDS.contains(&w)))
            {
                at += 1;
            }
            out.insert(at, "--eli5".into());
            out
        }
        Some(_) => words.to_vec(),
    };
    std::iter::once(name.clone()).chain(out).collect()
}

/// The options before the command word, in `words` (the program's name left out): where each
/// `--eli5` stands among them, and the first word that is none of them: a command word, `--`,
/// or a word clap refuses. `--sock` takes the next word as its value, whatever it looks like,
/// so a `--eli5` there is a socket path.
struct Head {
    eli5: Vec<usize>,
    word: Option<usize>,
}

fn head(words: &[OsString]) -> Head {
    let (mut eli5, mut i) = (Vec::new(), 0);
    while let Some(a) = words.get(i) {
        let w = a.as_os_str();
        if w == "--sock" {
            i += 2;
        } else if w == "--json" || w == "--eli5" || w.to_string_lossy().starts_with("--sock=") {
            if w == "--eli5" {
                eli5.push(i);
            }
            i += 1;
        } else {
            return Head { eli5, word: Some(i) };
        }
    }
    Head { eli5, word: None }
}

/// A usage error of the command `name`, as clap formats its own.
fn usage(root: &mut Command, name: &str, kind: ErrorKind, msg: &str) -> clap::Error {
    usage_at(root, &[name], kind, msg)
}

/// A usage error of the command at `path` (`["environment", "save"]`), as clap formats its own.
fn usage_at(root: &mut Command, path: &[&str], kind: ErrorKind, msg: &str) -> clap::Error {
    let mut c = root;
    for name in path {
        c = c.find_subcommand_mut(name).expect("a command of the tree");
    }
    c.error(kind, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    /// The line, as main reads it: normalised, then parsed by the tree.
    fn line(s: &str) -> Vec<OsString> {
        normalise(&std::iter::once("hostside".to_string()).chain(s.split_whitespace().map(String::from)).map(OsString::from).collect::<Vec<_>>())
    }
    fn p(s: &str) -> Result<(Global, Option<Cmd>), clap::Error> {
        let mut cmd = command();
        parse(&mut cmd, line(s))
    }
    fn cmd(s: &str) -> Cmd {
        p(s).unwrap_or_else(|e| panic!("{s}: {e}")).1.unwrap_or_else(|| panic!("{s}: no command"))
    }
    fn err(s: &str) -> String {
        match p(s) {
            Err(e) => e.render().to_string(),
            Ok(c) => panic!("{s} parsed: {c:?}"),
        }
    }
    fn help(s: &str) -> String {
        match p(s) {
            Err(e) if e.kind() == ErrorKind::DisplayHelp => e.render().to_string(),
            r => panic!("{s}: not help: {r:?}"),
        }
    }

    #[test]
    fn globals_anywhere_before_the_command_words() {
        let (g, c) = p("--sock /s --json ls").unwrap();
        assert_eq!((g.sock.as_deref(), g.json, c), (Some("/s"), true, Some(Cmd::Ls { quiet: false })));
        let (g, c) = p("ls --json --sock=/t").unwrap();
        assert_eq!((g.sock.as_deref(), g.json, c), (Some("/t"), true, Some(Cmd::Ls { quiet: false })));
        // Before the command word as well, a detached run keeps its globals.
        let (g, c) = p("--json run sw-a-1 --detach -- x").unwrap();
        assert_eq!((g.json, c), (true, Some(Cmd::Run(Run { name: "sw-a-1".into(), detach: true, argv: vec!["x".into()], ..Run::default() }))));
        assert_eq!(p("").unwrap().1, None, "hostside alone: the overview, and no command");
        let overview = help("--help");
        assert!(overview.starts_with("A client for hostsided"), "the first line says what it is: {overview}");
        assert!(overview.contains("`hostside CMD --eli5`") && overview.contains("`hostside schema`"), "the pointers: {overview}");
        assert!(help("help run").contains("Usage: hostside run"), "{}", help("help run"));
        assert!(help("help").contains("Usage: hostside [OPTIONS] [COMMAND]"), "{}", help("help"));
        assert!(matches!(p("--version"), Err(e) if e.kind() == ErrorKind::DisplayVersion));
        assert!(!err("frob").contains("a similar subcommand"), "{}", err("frob"));
        let e = err("sho");
        assert!(e.contains("similar subcommands exist:") && e.contains("'show'"), "{e}");
        assert!(err("--frob ls").contains("unexpected argument '--frob'"), "{}", err("--frob ls"));
        assert!(err("ls extra").contains("unexpected argument 'extra'"), "{}", err("ls extra"));
        assert!(err("--sock").contains("'--sock <PATH>' but none was supplied"), "{}", err("--sock"));
        assert!(err("ls --json -q").contains("cannot be used with"), "{}", err("ls --json -q"));
        assert!(err("help frob").contains("unrecognized subcommand"), "{}", err("help frob"));
    }

    #[test]
    fn a_repeated_option_or_flag_takes_the_last() {
        // The last one wins; a repeated flag is idempotent; none of it is an error.
        let (g, c) = p("--sock /a --sock /b ls").unwrap();
        assert_eq!((g.sock.as_deref(), c), (Some("/b"), Some(Cmd::Ls { quiet: false })));
        let (g, c) = p("--json --json --sock /c ls").unwrap();
        assert_eq!((g.json, g.sock.as_deref(), c), (true, Some("/c"), Some(Cmd::Ls { quiet: false })));
        match cmd("new --mem 512M --mem 1G --keep --keep --git https://example.com/a --git https://example.com/b") {
            Cmd::New(n) => assert_eq!((n.mem_mib, n.keep), (Some(1024), Some(0)), "{n:?}"),
            c => panic!("{c:?}"),
        }
        match cmd("new --git https://example.com/b --git https://example.com/a --rev main") {
            Cmd::New(n) => assert_eq!(n.source, Some(Source::Git { url: "https://example.com/a".into(), revision: Some("main".into()), depth: None })),
            c => panic!("{c:?}"),
        }
        assert_eq!(cmd("kill sw-a-1 c-1 --signal 9 --signal 15"), Cmd::Kill { name: "sw-a-1".into(), id: "c-1".into(), signal: Some(15) });
        match cmd("run sw-a-1 --cwd /a --cwd /b --detach --detach -- ls") {
            Cmd::Run(r) => assert_eq!((r.cwd.as_deref(), r.detach, r.argv), (Some("/b"), true, vec!["ls".into()])),
            c => panic!("{c:?}"),
        }
        // A repeated value is still checked as it comes: the first bad one fails, as it did.
        assert!(err("new --mem 100K --mem 1G").contains("100K"), "{}", err("new --mem 100K --mem 1G"));
        assert!(err("kill sw-a-1 c-1 --signal NOPE --signal KILL").contains("a number 1-64"));
        // The setting is on the root and on every subcommand once built; a list is still a list.
        let mut tree = command();
        tree.build();
        assert!(tree.is_args_override_self(), "the root");
        for sc in tree.get_subcommands() {
            assert!(sc.is_args_override_self(), "{}", sc.get_name());
        }
        assert_eq!(cmd("new --grant a --grant b"), Cmd::New(New { grants: Some(GrantSel::Grants(vec!["a".into(), "b".into()])), ..New::default() }));
    }

    #[test]
    fn rev_and_depth_go_with_git_even_beside_a_from_that_wins() {
        for line in ["new --git https://example.com/r --rev main --from sw-a-1", "new --git https://example.com/r --depth 1 --from sw-a-1", "new --from sw-a-1 --git https://example.com/r --depth 4 --from sw-b-1"] {
            let e = err(line);
            assert!(e.contains("--rev and --depth go with --git") && e.contains("Usage: hostside new"), "{line}: {e}");
        }
        // The other order is a clone with its revision: --git came last, so it wins.
        let of = |s: &str| match cmd(s) {
            Cmd::New(n) => n.source,
            c => panic!("{c:?}"),
        };
        assert_eq!(of("new --from a --git https://example.com/r --rev main"), Some(Source::Git { url: "https://example.com/r".into(), revision: Some("main".into()), depth: None }));
        assert_eq!(of("new --git https://example.com/r --rev main --from a --git https://example.com/s"), Some(Source::Git { url: "https://example.com/s".into(), revision: Some("main".into()), depth: None }));
        // A --from alone, with neither --rev nor --depth, is as it was.
        assert_eq!(of("new --git https://example.com/r --from a"), Some(Source::From("a".into())));
    }

    #[test]
    fn options_values_take_the_next_word_except_optional_keep_duration() {
        let n = |s: &str| match cmd(s) {
            Cmd::New(n) => n,
            c => panic!("{c:?}"),
        };
        // (A task has the broker's shape, so the hyphenated value is a lowercase one.)
        assert_eq!(n("new --task -wip").task.as_deref(), Some("-wip"));
        assert_eq!(n("new --git https://example.com/r --rev -foo").source, Some(Source::Git { url: "https://example.com/r".into(), revision: Some("-foo".into()), depth: None }));
        assert_eq!(n("new --profile --keep").profiles, ["--keep"]);
        assert_eq!(n("new --allow a.example.com --allow b.example.com").allow, ["a.example.com", "b.example.com"]);
        assert!(n("new --profile github").allow.is_empty());
        assert_eq!(n("new --keep --task t").keep, Some(0));
        // Bare, at the end, with `=`, and nothing else stands for bare (no sentinel word).
        assert_eq!(n("new --keep").keep, Some(0));
        assert_eq!(n("new --keep=2d").keep, Some(172_800_000));
        assert!(err("new --keep __bare_keep__").contains("is not a duration"), "{}", err("new --keep __bare_keep__"));
        // Repeated: the list in the order given.
        assert_eq!(n("new --profile github --profile deps-rust").profiles, ["github", "deps-rust"]);
        let (g, c) = p("--sock -x ls").unwrap();
        assert_eq!((g.sock.as_deref(), c), (Some("-x"), Some(Cmd::Ls { quiet: false })));
        let (g, c) = p("--sock -- ls").unwrap();
        assert_eq!((g.sock.as_deref(), c), (Some("--"), Some(Cmd::Ls { quiet: false })));
        let (g, c) = p("--sock --json ls").unwrap();
        assert_eq!((g.sock.as_deref(), g.json, c), (Some("--json"), false, Some(Cmd::Ls { quiet: false })));
        match cmd("run sw-a-1 --cwd -x --timeout 5m -- ls") {
            Cmd::Run(r) => assert_eq!((r.cwd.as_deref(), r.argv), (Some("-x"), vec!["ls".into()])),
            c => panic!("{c:?}"),
        }
        match cmd("run sw-a-1 --cwd -- ls") {
            Cmd::Run(r) => assert_eq!((r.cwd.as_deref(), r.argv), (Some("--"), vec!["ls".into()])),
            c => panic!("{c:?}"),
        }
        // The value is still read as its kind once it is there.
        assert!(err("new --vcpus -1").contains("a whole number above zero"), "{}", err("new --vcpus -1"));
        assert!(err("kill sw-a-1 c-1 --signal -9").contains("a number 1-64"));
        assert!(err("new --env -A=1").contains("NAME=VALUE"));
        // Bare keep does not swallow the next option; a hyphenated duration is refused clearly.
        assert!(err("new --keep -x").contains("unexpected argument '-x'"), "{}", err("new --keep -x"));
        assert!(err("run sw-a-1 --sudo --detach-x ls").contains("unexpected argument"), "{}", err("run sw-a-1 --sudo --detach-x ls"));
        match cmd("run sw-a-1 --sudo --json --detach -- ls") {
            Cmd::Run(r) => assert_eq!((r.sudo, r.detach, r.argv), (true, true, vec!["ls".into()])),
            c => panic!("{c:?}"),
        }
        // Positionals never took a hyphen: still an error.
        assert!(err("cp -x sw-a-1:/a").contains("unexpected argument '-x'"));
        assert!(err("extend sw-a-1 -5m").contains("unexpected argument '-5'"), "{}", err("extend sw-a-1 -5m"));
        assert!(err("forward sw-a-1 -1").contains("unexpected argument '-1'"));
        // Every option of the tree has it, and nothing else does.
        fn check(c: &Command) {
            for a in c.get_arguments() {
                assert_eq!(a.is_allow_hyphen_values_set(), !a.is_positional() && a.get_action().takes_values() && a.get_id() != "keep", "{} {}", c.get_name(), a.get_id().as_str());
            }
            for sc in c.get_subcommands() {
                check(sc);
            }
        }
        check(&command());
    }

    #[test]
    fn a_bare_escape_before_the_command_word_is_a_usage_error() {
        for line in ["--", "--json --", "--sock /a --", "-- ls", "-- --json", "--eli5 --"] {
            let e = err(line);
            assert!(e.contains("unexpected argument '--' found") && e.contains("Usage: hostside [OPTIONS] [COMMAND]"), "{line}: {e}");
        }
        // After the command word, `--` is clap's, as it was the parser's: nothing after it is an option.
        assert_eq!(cmd("ls --json --"), Cmd::Ls { quiet: false });
        assert!(err("ls -- --json").contains("unexpected argument '--json'"), "{}", err("ls -- --json"));
        // An option's value is a value, `--` included.
        let (g, c) = p("--sock -- ls").unwrap();
        assert_eq!((g.sock.as_deref(), c), (Some("--"), Some(Cmd::Ls { quiet: false })));
    }

    #[test]
    fn eli5_before_the_command_word_and_help_print_the_help_meant() {
        let n = |s: &str| line(s).iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>();
        let as_is = |s: &str| std::iter::once("hostside".to_string()).chain(s.split_whitespace().map(String::from)).collect::<Vec<_>>();
        // Before the command word, --eli5 moves to just after it: the command's help, as after it.
        assert_eq!(n("--eli5 run"), ["hostside", "run", "--eli5"]);
        assert_eq!(n("--json --eli5 ls"), ["hostside", "--json", "ls", "--eli5"]);
        assert_eq!(n("--sock /x --eli5 run sw-a-1 -- make"), ["hostside", "--sock", "/x", "run", "--eli5", "sw-a-1", "--", "make"]);
        assert_eq!(n("--eli5 --sock /x --json forward b 8080"), ["hostside", "--sock", "/x", "--json", "forward", "--eli5", "b", "8080"]);
        // `help CMD` with --eli5 anywhere is CMD's long help; `help` alone with it, the root's.
        assert_eq!(n("help run --eli5"), ["hostside", "run", "--eli5"]);
        assert_eq!(n("help --eli5 run"), ["hostside", "run", "--eli5"]);
        assert_eq!(n("help --eli5"), ["hostside", "--eli5"]);
        assert_eq!(n("--eli5 help run"), ["hostside", "run", "--eli5"]);
        assert_eq!(n("--eli5 help"), ["hostside", "--eli5"]);
        assert_eq!(n("--json --eli5 help run -- --eli5"), ["hostside", "--json", "run", "--eli5"]);
        // Without --eli5, `help CMD` is CMD's help, and `help` the root's, as before clap.
        assert_eq!(n("help run"), ["hostside", "run", "--help"]);
        assert_eq!(n("help run extra"), ["hostside", "run", "--help"]);
        assert_eq!(n("help"), ["hostside", "--help"]);
        assert_eq!(n("help run -- --eli5"), ["hostside", "run", "--help"]);
        // A word that is no command is left for clap to refuse.
        for untouched in ["help frob", "help --json run", "help help", "help -- run", "help --", "help --eli5 frob"] {
            assert_eq!(n(untouched), as_is(untouched), "{untouched}");
        }
        // Never touched: after `--`; run and shell's trailing command; an option's value; no command.
        for untouched in [
            "run sw-a-1 ls --eli5",
            "run sw-a-1 -- --eli5",
            "shell sw-a-1 -- --eli5",
            "--eli5 -- ls",
            "--eli5",
            "--eli5 --json",
            "--sock --eli5 ls",
            "--sock /x --eli5 -- run",
            "--eli5 frob",
            "-h --eli5 run",
            "run sw-a-1 --cwd --eli5 ls",
            "--eli5 eli5",
        ] {
            assert_eq!(n(untouched), as_is(untouched), "{untouched}");
        }
        assert_eq!(normalise(&[]), Vec::<OsString>::new());
        assert_eq!(normalise(&["hostside".into()]), vec![OsString::from("hostside")]);
        // And so the help printed is the command's: `hostside --eli5 run` says what `hostside run --eli5` does.
        assert!(help("--eli5 run").contains("Usage: hostside run"), "{}", help("--eli5 run"));
        assert!(help("help run --eli5").contains("Usage: hostside run"), "{}", help("help run --eli5"));
        assert!(help("help --eli5").contains("Usage: hostside [OPTIONS] [COMMAND]"));
        // `--sock --eli5` is a socket path: the line runs, it does not explain.
        let (g, c) = p("--sock --eli5 ls").unwrap();
        assert_eq!((g.sock.as_deref(), c), (Some("--eli5"), Some(Cmd::Ls { quiet: false })));
        match cmd("run sw-a-1 ls --eli5") {
            Cmd::Run(r) => assert_eq!(r.argv, vec!["ls".to_string(), "--eli5".to_string()]),
            c => panic!("{c:?}"),
        }
    }

    #[test]
    fn the_command_words_are_the_trees() {
        let mut tree = command();
        tree.build();
        let names: Vec<&str> = tree.get_subcommands().map(|c| c.get_name()).collect();
        for c in COMMANDS {
            assert!(names.contains(c), "{c} is no command of the tree");
        }
        for n in &names {
            assert!(COMMANDS.contains(n), "{n} is not among the command words");
        }
        for a in ALIASES {
            assert!(tree.find_subcommand(a).is_some(), "{a} is no alias of the tree");
        }
    }

    #[test]
    fn a_box_is_the_brokers_name_rule() {
        // The rule is the broker's own (`valid_id`): what it accepts, this accepts, and the refusal
        // shows the first 40 characters with each control character escaped, on one line.
        for s in ["sw-dev-1", "a_b", "A", "-", "0", &"x".repeat(128), "", "a.b", "a b", "a\nb", "\u{e9}", &"x".repeat(129)] {
            assert_eq!(is_sandbox_name(s), hostsided::rules::valid_id(s), "{s:?}");
        }
        assert_eq!(
            box_refusal("a\nb"),
            "'a\\nb' is not a sandbox name (letters, digits, - and _); `hostside ls` lists them"
        );
        assert!(box_refusal(&"y".repeat(45)).starts_with(&format!("'{}...' is not", "y".repeat(40))));
    }

    #[test]
    fn the_tree_passes_claps_own_checks() {
        // clap's debug assertions: ids unique, no arg both required and conflicting, groups that
        // hold, and so on, on the tree as it is parsed.
        command().debug_assert();
    }

    #[test]
    fn the_terse_help_stays_short() {
        // One line for the root, and the two global options that repeat on every command within
        // a line of their own.
        let tree = command();
        let about = tree.get_about().unwrap().to_string();
        assert!(!about.contains('\n') && about.len() <= 72, "{about}");
        assert!(tree.get_after_help().is_some_and(|h| h.to_string().contains("--eli5") && h.to_string().contains("hostside schema")));
        for a in tree.get_arguments().filter(|a| a.get_long().is_some_and(|l| l == "sock" || l == "json")) {
            let h = a.get_help().unwrap().to_string();
            assert!(h.len() <= 75, "--{}: {h}", a.get_long().unwrap());
        }
    }

    #[test]
    fn the_help_is_terse_by_default_and_long_with_eli5() {
        fn shown(args: &str) -> String {
            match p(args) {
                Err(e) if e.kind() == ErrorKind::DisplayHelp => e.render().to_string(),
                r => panic!("{args}: not help: {r:?}"),
            }
        }
        // -h and --help say the same: one line per command and flag, no long text.
        for args in ["", "run", "new", "cp", "forward", "schema", "completions"] {
            let short = shown(&format!("{args} -h"));
            assert_eq!(short, shown(&format!("{args} --help")), "{args}");
            assert!(short.contains(format!("hostside {args}").trim()), "{args}: {short}");
            assert!(!short.contains("Exit status"), "{args}: the long form leaked: {short}");
        }
        // --eli5: the long form; of it and -h/--help, the first on the line prints.
        let long = shown("run --eli5");
        let terse = shown("run -h");
        assert!(long.contains("Exit status: the command's own") && long.contains("npm test"), "{long}");
        // logs says in both forms that it exits with the command's status when the command ends.
        assert!(shown("logs -h").contains("exits with the command's status when it ends"), "{}", shown("logs -h"));
        assert!(shown("logs --eli5").contains("exits with the command's status when it ends"), "{}", shown("logs --eli5"));
        assert_eq!(shown("run --eli5 --help"), long);
        assert_eq!(shown("run --eli5 -h"), long);
        assert_eq!(shown("run --help --eli5"), terse);
        assert_eq!(shown("run -h --eli5"), terse);
        // Before the command word, once or more, and through `help`: the command's long help.
        for args in ["--eli5 run", "--eli5 --eli5 run", "--eli5 --json --eli5 run", "--eli5 --eli5 help run", "help run --eli5"] {
            assert_eq!(shown(args), long, "{args}");
        }
        // A --eli5 that is an option's value, or a word of run's command, is not the flag.
        assert_eq!(shown("run sw-a-1 -h -- --eli5"), terse);
        assert_eq!(shown("new --task --eli5 -h"), shown("new -h"));
        assert_eq!(shown("--sock --eli5 -h"), shown("-h"));
        assert_eq!(shown("--sock --eli5 help run"), terse);
        assert!(shown("--eli5").contains("The socket is the identity"), "{}", shown("--eli5"));
        assert!(shown("--help").contains("`hostside schema`"), "the root's help names the schema");
        // The root's list stays one line a command under --eli5, the long text belongs to each command's own page.
        let root = shown("--eli5");
        assert!(root.contains("\n  ls   ") || root.contains("\n  ls  "), "{root}");
        assert!(!root.contains("Lists your sandboxes, one line each"), "{root}");
    }

    #[test]
    fn run_takes_the_rest_as_the_command() {
        let c = cmd("run sw-a-1 --cwd /work --env A=1 --env B=x=y --sudo --timeout 5m ls -la --json");
        assert_eq!(
            c,
            Cmd::Run(Run {
                name: "sw-a-1".into(),
                cwd: Some("/work".into()),
                env: vec![("A".into(), "1".into()), ("B".into(), "x=y".into())],
                sudo: true,
                timeout_ms: Some(300_000),
                detach: false,
                argv: vec!["ls".into(), "-la".into(), "--json".into()],
            })
        );
        // A global between BOX and the command is still a global.
        match cmd("--json run sw-a-1 --cwd /x ls") {
            Cmd::Run(r) => assert!((r.cwd.as_deref() == Some("/x")) && r.argv == ["ls"], "{r:?}"),
            c => panic!("{c:?}"),
        }
        // After `--`, an option-looking word is the command's.
        match cmd("run sw-a-1 --detach -- --weird -x") {
            Cmd::Run(r) => assert_eq!((r.detach, r.argv), (true, vec!["--weird".into(), "-x".into()])),
            c => panic!("{c:?}"),
        }
        match cmd("run sw-a-1 ls -- x") {
            Cmd::Run(r) => assert_eq!(r.argv, vec!["ls", "--", "x"]),
            c => panic!("{c:?}"),
        }
        match cmd("run sw-a-1 -- echo -- x") {
            Cmd::Run(r) => assert_eq!(r.argv, vec!["echo", "--", "x"]),
            c => panic!("{c:?}"),
        }
        // An option-looking first word with no `--` is not the command's.
        assert!(err("run sw-a-1 -x").contains("unexpected argument '-x'"), "{}", err("run sw-a-1 -x"));
        assert!(err("run sw-a-1").contains("<CMD>..."), "{}", err("run sw-a-1"));
        assert!(err("run").contains("<BOX>") && err("run").contains("<CMD>..."), "{}", err("run"));
        assert!(err("run sw-a-1 --env =1 ls").contains("NAME=VALUE"), "{}", err("run sw-a-1 --env =1 ls"));
        assert!(err("run sw-a-1 --timeout soon ls").contains("\"soon\" is not a duration"), "{}", err("run sw-a-1 --timeout soon ls"));
        assert!(err("run sw-a-1 --sudo=yes ls").contains("unexpected value 'yes' for '--sudo'"), "{}", err("run sw-a-1 --sudo=yes ls"));
        assert!(err("run sw-a-1 --keep ls").contains("unexpected argument '--keep'"), "{}", err("run sw-a-1 --keep ls"));
    }

    #[test]
    fn shell_with_and_without_a_command() {
        match cmd("shell sw-a-1") {
            Cmd::Shell(r) => assert!(r.argv.is_empty()),
            c => panic!("{c:?}"),
        }
        match cmd("shell sw-a-1 --sudo -- top -d 1") {
            Cmd::Shell(r) => assert_eq!((r.sudo, r.detach, r.argv), (true, false, vec!["top".into(), "-d".into(), "1".into()])),
            c => panic!("{c:?}"),
        }
        match cmd("shell sw-a-1 --cwd /x -- sh") {
            Cmd::Shell(r) => assert!((r.cwd.as_deref() == Some("/x")) && r.argv == ["sh"], "{r:?}"),
            c => panic!("{c:?}"),
        }
        assert!(err("shell sw-a-1 --detach sh").contains("unexpected argument '--detach'"), "{}", err("shell sw-a-1 --detach sh"));
    }

    #[test]
    fn new_and_its_options() {
        for verb in ["new", "up"] {
            match cmd(&format!("{verb} --name my-project-1")) {
                Cmd::New(New { name, .. }) | Cmd::Up { name, .. } => assert_eq!(name.as_deref(), Some("my-project-1")),
                _ => unreachable!(),
            }
            assert!(err(&format!("{verb} --name No")).contains("chosen sandbox name"));
        }
        let c = cmd("new --task t --profile deps-npm --vcpus 2 --mem 1G --disk 4096 --timeout 30m --killed-first --grant-set work --env CI=1 --git https://example.com/r --rev main --depth 1");
        assert_eq!(
            c,
            Cmd::New(New {
                name: None,
                own: OwnArgs::default(),
                task: Some("t".into()),
                profiles: vec!["deps-npm".into()],
                allow: vec![],
                keep: None,
                no_keep: false,
                vcpus: Some(2),
                mem_mib: Some(1024),
                disk_mib: Some(4096),
                timeout_ms: Some(SessionTimeout::Ms(1_800_000)),
                wait_ms: None,
                killed_first: true,
                grants: Some(GrantSel::Set("work".into())),
                for_ms: None,
                env: vec![("CI".into(), "1".into())],
                source: Some(Source::Git { url: "https://example.com/r".into(), revision: Some("main".into()), depth: Some(1) }),
            })
        );
        match cmd("new --grant a --grant b") {
            Cmd::New(n) => assert_eq!(n.grants, Some(GrantSel::Grants(vec!["a".into(), "b".into()]))),
            c => panic!("{c:?}"),
        }
        match cmd("new --no-grants --from sw-a-1") {
            Cmd::New(n) => assert_eq!((n.grants, n.source), (Some(GrantSel::None), Some(Source::From("sw-a-1".into())))),
            c => panic!("{c:?}"),
        }
        // Both sources: the last one wins, as it did.
        let of = |s: &str| match cmd(s) {
            Cmd::New(n) => n.source,
            c => panic!("{c:?}"),
        };
        assert_eq!(of("new --from a --git https://example.com/r"), Some(Source::Git { url: "https://example.com/r".into(), revision: None, depth: None }));
        assert_eq!(of("new --git https://example.com/r --from a"), Some(Source::From("a".into())));
        assert!(err("new --grant a --grant-set b").contains("cannot be used with"), "{}", err("new --grant a --grant-set b"));
        assert!(err("new --no-grants --grant a").contains("cannot be used with"));
        assert!(err("new --rev main").contains("--git <URL>"), "{}", err("new --rev main"));
        assert!(err("new --depth 1").contains("--git <URL>"));
        assert!(err("new --vcpus 0").contains("a whole number above zero"), "{}", err("new --vcpus 0"));
        assert!(err("new --mem 100K").contains("a whole number of MiB"), "{}", err("new --mem 100K"));
        assert!(err("new --keep soon").contains("is not a duration"), "{}", err("new --keep soon"));
        for (word, ms) in [("10m", 600_000), ("90s", 90_000), ("1h", 3_600_000)] {
            match cmd(&format!("new --wait {word}")) {
                Cmd::New(n) => assert_eq!(n.wait_ms, Some(ms)),
                c => panic!("{c:?}"),
            }
        }
        assert!(err("new --wait 0").contains("a duration must be more than zero"));
        assert!(err("new --wait 2h").contains("a wait is at most 1h"));
        assert!(err("resume sw-a-1 --wait 2h").contains("a wait is at most 1h"));
        assert!(err("environment build rust-web env --wait 61m").contains("a wait is at most 1h"));
        assert!(!err("new --wait 2h").contains("wait_ms"));
        assert!(err("new --wait soon").contains("is not a duration"));
        assert!(err("new extra").contains("unexpected argument 'extra'"));
    }

    #[test]
    fn a_task_has_the_brokers_shape_or_is_a_usage_error() {
        // What the broker accepts, it accepts here too: the edge of the rule included (one
        // character, a hyphen alone, 64 characters).
        let with = |task: &str| parse(&mut command(), ["hostside", "new", "--task", task]);
        for good in ["review", "e2e-run-2", "-", "0", &"x".repeat(64)] {
            match with(good).unwrap().1 {
                Some(Cmd::New(n)) => assert_eq!(n.task.as_deref(), Some(good), "{good:?}"),
                c => panic!("{c:?}"),
            }
        }
        // Anything else is refused here, before anything is sent: a usage error (exit 2, as
        // clap's other bad values) whose line says the broker's rule, and the way to the help.
        for bad in ["", "Not OK", "a b", "a_b", "a.b", "\u{e9}", &"x".repeat(65)] {
            let e = with(bad).unwrap_err();
            let text = e.render().to_string();
            assert_eq!((e.kind(), e.exit_code()), (ErrorKind::ValueValidation, 2), "{bad:?}");
            assert!(text.contains("--task <TEXT>") && text.contains("1 to 64 of a-z, 0-9 and -") && text.contains("^[a-z0-9-]{1,64}$"), "{bad:?}: {text}");
            assert!(text.contains("try '--help'"), "{bad:?}: {text}");
        }
        // The rule is the broker's own: what it accepts, this accepts.
        for s in ["web", "e2e-run-2", "-", "0", &"x".repeat(64), "", "Web", "a_b", "a b", "\u{e9}", &"x".repeat(65)] {
            assert_eq!(is_task(s), hostsided::rules::valid_task(s), "{s:?}");
        }
        // The help says the rule, in both its forms.
        assert!(help("new -h").contains("a label of yours: 1 to 64 of a-z, 0-9 and -"), "{}", help("new -h"));
        assert!(help("new --eli5").contains("^[a-z0-9-]{1,64}$"), "{}", help("new --eli5"));
    }

    #[test]
    fn new_environment_and_no_keep_parse() {
        let new = |s: &str| match cmd(s) {
            Cmd::New(n) => n,
            c => panic!("{c:?}"),
        };
        // --no-keep: not with --keep, in either order.
        assert!(new("new --no-keep").no_keep && new("new --no-keep").keep.is_none());
        for bad in ["new --no-keep --keep", "new --keep --no-keep", "new --no-keep --keep 2d", "new --keep 2d --no-keep"] {
            assert!(err(bad).contains("cannot be used with"), "{bad}: {}", err(bad));
        }
        assert_eq!(new("new --keep 2d").keep, Some(172_800_000));
        assert_eq!(new("new --keep --task t").keep, Some(0));
        // --environment: a source of its own, the last of the three wins.
        assert_eq!(new("new --environment rust-base").source, Some(Source::Environment("rust-base".into())));
        let git = || Some(Source::Git { url: "https://example.com/r".into(), revision: None, depth: None });
        assert_eq!(new("new --git https://example.com/r --environment e").source, Some(Source::Environment("e".into())));
        assert_eq!(new("new --environment e --git https://example.com/r").source, git());
        assert_eq!(new("new --environment e --from b").source, Some(Source::From("b".into())));
        assert_eq!(new("new --from b --environment e").source, Some(Source::Environment("e".into())));
        assert_eq!(new("new --from b --git https://example.com/r --environment e --from c").source, Some(Source::From("c".into())));
        assert_eq!(new("new --environment a --environment b").source, Some(Source::Environment("b".into())));
        // --rev and --depth go with --git alone: a winning --environment leaves them an error.
        assert!(err("new --git https://example.com/r --rev main --environment e").contains("--rev and --depth go with --git"));
        assert_eq!(
            new("new --environment e --git https://example.com/r --rev main").source,
            Some(Source::Git { url: "https://example.com/r".into(), revision: Some("main".into()), depth: None })
        );
        // The name rule is the broker's: ^[a-z0-9][a-z0-9-]{0,39}$.
        for good in ["a", "0", "rust-web", "a-", &"x".repeat(40)] {
            assert!(is_environment_name(good), "{good}");
            assert_eq!(new(&format!("new --environment {good}")).source, Some(Source::Environment(good.into())));
        }
        for bad in ["", "-a", "-", "A", "a_b", "a.b", "a b", "\u{e9}", &"x".repeat(41)] {
            assert!(!is_environment_name(bad), "{bad:?}");
        }
        // And it is the broker's own rule: the same inputs through both, the same answers.
        for s in ["a", "0", "rust-web", "a-", &"x".repeat(40), "", "-a", "-", "A", "a_b", "a.b", "a b", "\u{e9}", &"x".repeat(41), "a\n", "ab\0"] {
            assert_eq!(is_environment_name(s), hostsided::rules::valid_env_name(s), "{s:?}");
        }
        for bad in ["new --environment Rust", "new --environment -x", "new --environment a_b", "environment show Rust", "environment rm a_b", "environment save Rust box"] {
            let e = p(bad).expect_err(bad);
            assert_eq!(e.exit_code(), 2, "{bad}");
            let text = e.render().to_string();
            assert!(text.contains("^[a-z0-9][a-z0-9-]{0,39}$") && text.contains("1 to 40"), "{bad}: {text}");
        }
        assert!(err("new --environment").contains("none was supplied"), "{}", err("new --environment"));
    }

    #[test]
    fn up_parses() {
        assert_eq!(cmd("up"), Cmd::Up { name: None, wait_ms: None, task: None, keep: None, no_keep: false, trust: None, allow_open_key_file: false, grant: vec![], for_ms: None, hold: vec![] });
        assert_eq!(cmd("up --wait 10m --task review-1"), Cmd::Up { name: None, wait_ms: Some(600_000), task: Some("review-1".into()), keep: None, no_keep: false, trust: None, allow_open_key_file: false, grant: vec![], for_ms: None, hold: vec![] });
        assert_eq!(cmd("up --keep"), Cmd::Up { name: None, wait_ms: None, task: None, keep: Some(0), no_keep: false, trust: None, allow_open_key_file: false, grant: vec![], for_ms: None, hold: vec![] });
        assert_eq!(cmd("up --keep 2h"), Cmd::Up { name: None, wait_ms: None, task: None, keep: Some(7_200_000), no_keep: false, trust: None, allow_open_key_file: false, grant: vec![], for_ms: None, hold: vec![] });
        assert_eq!(cmd("up --no-keep"), Cmd::Up { name: None, wait_ms: None, task: None, keep: None, no_keep: true, trust: None, allow_open_key_file: false, grant: vec![], for_ms: None, hold: vec![] });
        assert!(err("up --keep --no-keep").contains("cannot be used with"), "{}", err("up --keep --no-keep"));
        assert_eq!(cmd("up --task=a --wait=1h"), Cmd::Up { name: None, wait_ms: Some(3_600_000), task: Some("a".into()), keep: None, no_keep: false, trust: None, allow_open_key_file: false, grant: vec![], for_ms: None, hold: vec![] });
        // The task's rule is `new`'s, and so is the wait's.
        assert!(err("up --task Review").contains("a label is 1 to 64 of a-z, 0-9 and -"), "{}", err("up --task Review"));
        assert!(err("up --wait 2h").contains("at most 1h"), "{}", err("up --wait 2h"));
        // It takes no sandbox and no other word.
        assert!(err("up box-1").contains("unexpected argument 'box-1'"), "{}", err("up box-1"));
        // --json is taken, before and after the word.
        for line in ["--json up", "up --json"] {
            let (g, c) = p(line).unwrap();
            assert!(g.json && matches!(c, Some(Cmd::Up { .. })), "{line}");
        }
        // The socket is a global, as everywhere.
        assert_eq!(p("up --sock /x").unwrap().0.sock.as_deref(), Some("/x"));
    }

    #[test]
    fn the_caller_s_own_capabilities_on_the_command_line() {
        // A start takes --grant and --hold, and no file (proposal 0016, `R-95`, `R-101`).
        assert_eq!(
            cmd("up --grant a.read --grant b.write --hold c --trust sha256:d --allow-open-key-file"),
            Cmd::Up { name: None, wait_ms: None, task: None, keep: None, no_keep: false, trust: Some("sha256:d".into()), allow_open_key_file: true, grant: vec!["a.read".into(), "b.write".into()], for_ms: None, hold: vec!["c".into()] }
        );
        for line in ["new --own caps.toml", "resume sw-a-1 --own caps.toml", "renew sw-a-1 --own caps.toml", "up --own caps.toml"] {
            assert!(err(line).contains("unexpected argument '--own'"), "{line}: {}", err(line));
        }
        match cmd("new --hold c --trust sha256:d") {
            Cmd::New(n) => assert_eq!(n.own, OwnArgs { trust: Some("sha256:d".into()), allow_open_key_file: false, hold: vec!["c".into()] }),
            c => panic!("{c:?}"),
        }
        // Renew needs no file: the sandbox's names are looked up in the caller's own.
        assert_eq!(cmd("renew sw-a-1"), Cmd::Renew { name: "sw-a-1".into(), allow_open_key_file: false });
        assert!(err("renew sw-a-1 --hold c").contains("unexpected argument '--hold'"), "{}", err("renew sw-a-1 --hold c"));
        // `capabilities`, its import and its review, each with --json too.
        assert_eq!(cmd("capabilities"), Cmd::Capabilities);
        assert_eq!(cmd("capabilities import team.toml --trust sha256:d"), Cmd::CapabilitiesImport { file: "team.toml".into(), trust: Some("sha256:d".into()) });
        assert_eq!(cmd("capabilities review team.toml"), Cmd::CapabilitiesReview { file: "team.toml".into() });
        assert!(err("capabilities import").contains("<FILE>"), "{}", err("capabilities import"));
        for line in ["--json capabilities", "capabilities review f --json"] {
            assert!(p(line).unwrap().0.json, "{line}");
        }
        // The build takes --trust for its own list, not with --dry-run.
        match cmd("environment build e env --trust sha256:d") {
            Cmd::EnvironmentBuild { trust, .. } => assert_eq!(trust.as_deref(), Some("sha256:d")),
            c => panic!("{c:?}"),
        }
        assert!(err("environment build e env --dry-run --trust sha256:d").contains("cannot be used with"));
    }

    #[test]
    fn env_is_the_environment_command_and_the_flag_is_untouched() {
        assert_eq!(cmd("env ls"), cmd("environment ls"));
        assert_eq!(cmd("env show rust-base"), cmd("environment show rust-base"));
        assert_eq!(cmd("env rm rust-base"), cmd("environment rm rust-base"));
        assert_eq!(cmd("env save e b --no-keep"), cmd("environment save e b --no-keep"));
        assert_eq!(cmd("env build e dir --if-changed"), cmd("environment build e dir --if-changed"));
        // The bare word is what `environment` is: a usage error that names the command it is.
        assert!(err("env").contains("Usage: hostside environment"), "{}", err("env"));
        assert!(err("env frob").contains("unrecognized subcommand"), "{}", err("env frob"));
        // The help and the long help, by any route, are `environment`'s.
        assert_eq!(help("env --help"), help("environment --help"));
        assert_eq!(help("env --eli5"), help("environment --eli5"));
        assert_eq!(help("help env --eli5"), help("environment --eli5"));
        assert_eq!(help("help env save"), help("environment save --help"));
        assert_eq!(help("--eli5 env save"), help("environment save --eli5"));
        // `--env` is still a variable, and `--environment` still a source.
        match cmd("new --env A=b --environment rust-base") {
            Cmd::New(n) => assert_eq!((n.env, n.source), (vec![("A".to_string(), "b".to_string())], Some(Source::Environment("rust-base".into())))),
            c => panic!("{c:?}"),
        }
        assert!(err("new --env rust-base").contains("NAME=VALUE"), "{}", err("new --env rust-base"));
        // Nothing else was `env`.
        assert!(command().get_subcommands().filter(|c| c.get_name() == "env" || c.get_visible_aliases().any(|a| a == "env")).count() == 1);
    }

    #[test]
    fn environment_commands_parse() {
        assert_eq!(cmd("environment ls"), Cmd::EnvironmentLs);
        assert_eq!(cmd("environment show rust-base"), Cmd::EnvironmentShow { name: "rust-base".into() });
        assert_eq!(cmd("environment rm rust-base"), Cmd::EnvironmentRm { name: "rust-base".into() });
        assert_eq!(
            cmd("environment build rust-web ./env/rust-web"),
            Cmd::EnvironmentBuild { name: "rust-web".into(), dir: "./env/rust-web".into(), if_changed: false, wait_ms: None, source: None, dry_run: false, trust: None, allow_open_key_file: false }
        );
        assert_eq!(
            cmd("environment build rust-web env --if-changed"),
            Cmd::EnvironmentBuild { name: "rust-web".into(), dir: "env".into(), if_changed: true, wait_ms: None, source: None, dry_run: false, trust: None, allow_open_key_file: false }
        );
        assert_eq!(
            cmd("environment build rust-web env --wait 1h"),
            Cmd::EnvironmentBuild { name: "rust-web".into(), dir: "env".into(), if_changed: false, wait_ms: Some(3_600_000), source: None, dry_run: false, trust: None, allow_open_key_file: false }
        );
        assert_eq!(
            cmd("environment build rust-web env --source ../.."),
            Cmd::EnvironmentBuild { name: "rust-web".into(), dir: "env".into(), if_changed: false, wait_ms: None, source: Some("../..".into()), dry_run: false, trust: None, allow_open_key_file: false }
        );
        assert_eq!(
            cmd("environment build x env --dry-run --source s"),
            Cmd::EnvironmentBuild { name: "x".into(), dir: "env".into(), if_changed: false, wait_ms: None, source: Some("s".into()), dry_run: true, trust: None, allow_open_key_file: false }
        );
        for bad in ["--if-changed", "--wait 1m"] {
            assert!(err(&format!("environment build x env --dry-run {bad}")).contains("cannot be used with"), "{bad}");
        }
        assert!(err("environment build Rust env").contains("invalid value 'Rust'"));
        assert!(err("environment build rust-web").contains("<DIR>"), "{}", err("environment build rust-web"));
        assert!(err("environment build").contains("<NAME>"), "{}", err("environment build"));
        assert_eq!(cmd("--json environment build rust-web env"), cmd("environment build rust-web env"));
        for (line, usage) in [
            ("environment build --eli5", "Usage: hostside environment build"),
            ("--eli5 environment build", "Usage: hostside environment build"),
            ("help environment build", "Usage: hostside environment build"),
            ("help environment build --eli5", "Usage: hostside environment build"),
        ] {
            assert!(help(line).contains(usage), "{line}");
        }
        assert_eq!(help("--eli5 environment build"), help("environment build --eli5"));
        assert_ne!(help("environment build -h"), help("environment build --eli5"));
        assert_eq!(
            cmd("environment save rust-base sw-dev-1"),
            Cmd::EnvironmentSave(EnvSave { name: "rust-base".into(), sandbox: "sw-dev-1".into(), ..EnvSave::default() })
        );
        assert_eq!(
            cmd("environment save rust-base sw-dev-1 --profile deps-rust --vcpus 2 --mem 1536M --timeout 30m --keep 7d"),
            Cmd::EnvironmentSave(EnvSave {
                name: "rust-base".into(),
                sandbox: "sw-dev-1".into(),
                profiles: vec!["deps-rust".into()],
                vcpus: Some(2),
                mem_mib: Some(1536),
                timeout_ms: Some(1_800_000),
                keep: Some(604_800_000),
                ..EnvSave::default()
            })
        );
        // HS-158: `--allow` repeated, beside profiles or alone; none given is none.
        assert_eq!(
            cmd("environment save e b --allow a.example.com --allow b.example.com"),
            Cmd::EnvironmentSave(EnvSave { name: "e".into(), sandbox: "b".into(), allow: vec!["a.example.com".into(), "b.example.com".into()], ..EnvSave::default() })
        );
        assert_eq!(
            cmd("environment save e b --profile github --allow a.example.com"),
            Cmd::EnvironmentSave(EnvSave { name: "e".into(), sandbox: "b".into(), profiles: vec!["github".into()], allow: vec!["a.example.com".into()], ..EnvSave::default() })
        );
        assert_eq!(
            cmd("environment save e b --no-keep"),
            Cmd::EnvironmentSave(EnvSave { name: "e".into(), sandbox: "b".into(), no_keep: true, ..EnvSave::default() })
        );
        assert!(err("environment save e b --keep --no-keep").contains("cannot be used with"), "{}", err("environment save e b --keep --no-keep"));
        assert!(err("environment save e b --no-keep --keep 1d").contains("cannot be used with"));
        let bad_keep = err("environment save --keep rust-base sw-dev-1");
        assert!(bad_keep.contains("rust-base") && bad_keep.contains("not a duration"), "{bad_keep}");
        // Proposal 0016, `R-106`: save takes no list of capabilities; a global is taken anywhere.
        for flag in ["--grant a", "--grant-set work", "--no-grants"] {
            assert!(err(&format!("environment save e b {flag}")).contains("unexpected argument"), "{flag}: {}", err(&format!("environment save e b {flag}")));
        }
        let (g, c) = p("environment ls --json").unwrap();
        assert_eq!((g.json, c), (true, Some(Cmd::EnvironmentLs)));
        // A subcommand is needed, and a stranger is not one.
        assert!(err("environment").contains("Usage: hostside environment"), "{}", err("environment"));
        assert!(err("environment frob").contains("unrecognized subcommand"), "{}", err("environment frob"));
        assert!(err("environment save e").contains("<BOX>"), "{}", err("environment save e"));
        assert!(err("environment ls extra").contains("unexpected argument 'extra'"));
        // Each has its help, terse and long, by `--eli5` anywhere and by `help`.
        for (line, usage) in [
            ("environment save --eli5", "Usage: hostside environment save"),
            ("--eli5 environment save", "Usage: hostside environment save"),
            ("help environment save", "Usage: hostside environment save"),
            ("help environment save --eli5", "Usage: hostside environment save"),
            ("--eli5 help environment ls", "Usage: hostside environment ls"),
            ("notices ack --eli5", "Usage: hostside notices ack"),
            ("--eli5 notices ack", "Usage: hostside notices ack"),
            ("help notices ack", "Usage: hostside notices ack"),
            ("notices --eli5", "Usage: hostside notices [OPTIONS]"),
            ("help notices", "Usage: hostside notices [OPTIONS]"),
            ("environment --eli5", "Usage: hostside environment [OPTIONS] <COMMAND>"),
            ("--eli5 environment", "Usage: hostside environment [OPTIONS] <COMMAND>"),
            ("help environment", "Usage: hostside environment [OPTIONS] <COMMAND>"),
        ] {
            assert!(help(line).contains(usage), "{line}: {}", help(line));
        }
        let long = help("environment save --eli5");
        assert_eq!(help("--eli5 environment save"), long);
        assert_eq!(help("help environment save --eli5"), long);
        assert!(long.contains("Exit status:") && long.contains("sealed nothing"), "{long}");
        assert_ne!(help("environment save -h"), long, "terse is not long");
        assert!(!help("environment save -h").contains("Exit status"));
    }

    #[test]
    fn the_others() {
        assert_eq!(cmd("show sw-a-1"), Cmd::Show { name: "sw-a-1".into() });
        assert_eq!(cmd("cmds sw-a-1"), Cmd::Cmds { name: "sw-a-1".into(), id: None });
        assert_eq!(cmd("cmds sw-a-1 c-2"), Cmd::Cmds { name: "sw-a-1".into(), id: Some("c-2".into()) });
        assert_eq!(cmd("logs sw-a-1 c-2 --tail 4K"), Cmd::Logs { name: "sw-a-1".into(), id: Some("c-2".into()), tail: Some(4096), no_follow: false });
        assert_eq!(cmd("logs sw-a-1 c-2 --no-follow --tail 4K"), Cmd::Logs { name: "sw-a-1".into(), id: Some("c-2".into()), tail: Some(4096), no_follow: true });
        assert_eq!(cmd("logs sw-a-1 c-2 --no-follow"), Cmd::Logs { name: "sw-a-1".into(), id: Some("c-2".into()), tail: None, no_follow: true });
        assert_eq!(cmd("console sw-a-1"), Cmd::Console { name: "sw-a-1".into(), tail: None });
        assert_eq!(cmd("console sw-a-1 --tail 1M"), Cmd::Console { name: "sw-a-1".into(), tail: Some(1 << 20) });
        assert_eq!(cmd("console sw-a-1 --tail 300"), Cmd::Console { name: "sw-a-1".into(), tail: Some(300) });
        assert_eq!(cmd("network sw-a-1"), Cmd::Network { name: "sw-a-1".into() });
        assert_eq!(cmd("kill sw-a-1 c-2 --signal KILL"), Cmd::Kill { name: "sw-a-1".into(), id: "c-2".into(), signal: Some(9) });
        assert_eq!(cmd("kill sw-a-1 c-2"), Cmd::Kill { name: "sw-a-1".into(), id: "c-2".into(), signal: None });
        assert_eq!(cmd("notices"), Cmd::Notices { wait_ms: None, name: None });
        assert_eq!(cmd("notices --wait 90s"), Cmd::Notices { wait_ms: Some(90_000), name: None });
        assert_eq!(cmd("notices --wait 2m"), Cmd::Notices { wait_ms: Some(120_000), name: None });
        assert_eq!(cmd("notices ack 412"), Cmd::NoticesAck { ids: vec![412] });
        assert_eq!(cmd("notices ack 412 413 9"), Cmd::NoticesAck { ids: vec![412, 413, 9] });
        // A wait past the broker's 120 s is a usage error naming the most; so is none, a word, or an ack of nothing.
        assert!(err("notices --wait 121s").contains("at most 2m"), "{}", err("notices --wait 121s"));
        assert!(err("notices --wait 3m").contains("at most 2m"));
        assert!(err("notices --wait soon").contains("not a duration"));
        assert!(err("notices --wait 0").contains("--wait"));
        assert_eq!(cmd("notices --box sw-a-1"), Cmd::Notices { wait_ms: None, name: Some("sw-a-1".into()) });
        assert_eq!(cmd("notices --box sw-a-1 --wait 5s"), Cmd::Notices { wait_ms: Some(5_000), name: Some("sw-a-1".into()) });
        assert!(err("notices --box a/b").contains("is not a sandbox name"));
        assert!(err("notices ack 1 --box sw-a-1").contains("--box"));
        for verb in ["push", "fetch"] {
            let e = err(&format!("git {verb} sw-a-1 -C /tmp/x"));
            assert!(e.contains(&format!("tip: -C PATH goes before the verb: hostside git -C PATH {verb} BOX")), "{e}");
            assert!(!e.contains("-- -C"), "{e}");
        }
        assert!(matches!(cmd("git -C /tmp/x push sw-a-1"), Cmd::GitPush(_)));
        assert!(err("notices ack").contains("<ID>"), "{}", err("notices ack"));
        assert!(err("notices ack x").contains("invalid value"), "{}", err("notices ack x"));
        assert!(err("notices ack 1 --wait 5s").contains("--wait"), "{}", err("notices ack 1 --wait 5s"));
        assert!(err("kill sw-a-1 c-2 --signal FOO").contains("--signal"), "{}", err("kill sw-a-1 c-2 --signal FOO"));
        assert!(err("kill sw-a-1 c-2 --signal FOO").contains("a number 1-64"));
        assert_eq!(cmd("profile sw-a-1 deny-all"), Cmd::Profile { name: "sw-a-1".into(), profiles: vec!["deny-all".into()], allow: vec![] });
        match cmd("environment save e b --profile a --profile b") {
            Cmd::EnvironmentSave(e) => assert_eq!(e.profiles, ["a", "b"]),
            other => panic!("{other:?}"),
        }
        assert_eq!(cmd("profile sw-a-1 github deps-rust"), Cmd::Profile { name: "sw-a-1".into(), profiles: vec!["github".into(), "deps-rust".into()], allow: vec![] });
        // None is a usage error.
        let e = err("profile sw-a-1");
        assert!(e.contains("PROFILE") && e.contains("--allow"), "the error names both: {e}");
        assert!(help("profile -h").contains("[PROFILE]...") || help("profile -h").contains("PROFILE"), "{}", help("profile -h"));
        // `--allow` is at least one of the two, repeated, beside profiles or alone.
        assert_eq!(
            cmd("profile sw-a-1 github --allow api.example.com --allow b.example.com"),
            Cmd::Profile { name: "sw-a-1".into(), profiles: vec!["github".into()], allow: vec!["api.example.com".into(), "b.example.com".into()] }
        );
        assert_eq!(cmd("profile sw-a-1 --allow a.example.com"), Cmd::Profile { name: "sw-a-1".into(), profiles: vec![], allow: vec!["a.example.com".into()] });

        assert_eq!(p("profile sw-a-1").unwrap_err().exit_code(), 2);
        // HS-201: `--add-allow` alone, repeated; beside a PROFILE or `--allow` it is refused.
        assert_eq!(cmd("profile sw-a-1 --add-allow a.example.com --add-allow b.example.com"), Cmd::ProfileAdd { name: "sw-a-1".into(), hosts: vec!["a.example.com".into(), "b.example.com".into()] });
        for line in ["profile sw-a-1 github --add-allow a.example.com", "profile sw-a-1 --allow a.example.com --add-allow b.example.com"] {
            assert_eq!(p(line).unwrap_err().exit_code(), 2, "{line}");
            assert!(err(line).contains("cannot be used with"), "{}", err(line));
        }
        assert_eq!(cmd("extend sw-a-1"), Cmd::Extend { name: "sw-a-1".into(), ms: None });
        assert_eq!(cmd("extend sw-a-1 10m"), Cmd::Extend { name: "sw-a-1".into(), ms: Some(600_000) });
        assert!(err("extend sw-a-1 soon").contains("is not a duration"), "{}", err("extend sw-a-1 soon"));
        assert_eq!(cmd("resume sw-a-1 --disk 8G"), Cmd::Resume { name: "sw-a-1".into(), disk_mib: Some(8192), timeout_ms: None, wait_ms: None, grants: None, for_ms: None, own: OwnArgs::default() });
        assert_eq!(cmd("resume sw-a-1 --grant a"), Cmd::Resume { name: "sw-a-1".into(), disk_mib: None, timeout_ms: None, wait_ms: None, grants: Some(GrantSel::Grants(vec!["a".into()])), for_ms: None, own: OwnArgs::default() });
        assert_eq!(cmd("resume sw-a-1 --wait 90s"), Cmd::Resume { name: "sw-a-1".into(), disk_mib: None, timeout_ms: None, wait_ms: Some(90_000), grants: None, for_ms: None, own: OwnArgs::default() });
        assert_eq!(cmd("resume sw-a-1 --timeout 2h"), Cmd::Resume { name: "sw-a-1".into(), disk_mib: None, timeout_ms: Some(SessionTimeout::Ms(7_200_000)), wait_ms: None, grants: None, for_ms: None, own: OwnArgs::default() });
        assert_eq!(cmd("start sw-a-1 --timeout 30m"), Cmd::Resume { name: "sw-a-1".into(), disk_mib: None, timeout_ms: Some(SessionTimeout::Ms(1_800_000)), wait_ms: None, grants: None, for_ms: None, own: OwnArgs::default() });
        assert_eq!(cmd("grants sw-a-1 --no-grants"), Cmd::Grants { name: "sw-a-1".into(), sel: GrantSel::None, for_ms: None });
        // `--for` (proposal 0016, `R-101`): taken beside a name on `grants`, `up`, `new` and `resume`;
        // whether a command has a name to limit is checked by the client's run, not here.
        assert_eq!(
            cmd("grants sw-a-1 --add a.read --for 5m"),
            Cmd::GrantsEdit { name: "sw-a-1".into(), add: vec!["a.read".into()], remove: vec![], for_ms: Some(300_000) }
        );
        assert_eq!(
            cmd("grants sw-a-1 --grant a.read --for 30s"),
            Cmd::Grants { name: "sw-a-1".into(), sel: GrantSel::Grants(vec!["a.read".into()]), for_ms: Some(30_000) }
        );
        match cmd("up --grant a.read --for 2h") {
            Cmd::Up { grant, for_ms, .. } => assert_eq!((grant, for_ms), (vec!["a.read".into()], Some(7_200_000))),
            c => panic!("{c:?}"),
        }
        match cmd("new --grant a --for 1h") {
            Cmd::New(n) => assert_eq!((n.grants, n.for_ms), (Some(GrantSel::Grants(vec!["a".into()])), Some(3_600_000))),
            c => panic!("{c:?}"),
        }
        match cmd("resume sw-a-1 --grant a --for 1m") {
            Cmd::Resume { grants, for_ms, .. } => assert_eq!((grants, for_ms), (Some(GrantSel::Grants(vec!["a".into()])), Some(60_000))),
            c => panic!("{c:?}"),
        }
        // A limit is a duration: 0 and a word are the parser's usage errors.
        assert!(err("grants sw-a-1 --add a.read --for 0s").contains("more than zero"), "{}", err("grants sw-a-1 --add a.read --for 0s"));
        assert!(err("up --grant a --for soon").contains("--for"), "{}", err("up --grant a --for soon"));
        assert!(err("grants sw-a-1").contains("--grant"), "{}", err("grants sw-a-1"));
        assert!(err("grants sw-a-1").contains("Usage: hostside grants"), "{}", err("grants sw-a-1"));
        assert_eq!(cmd("protect sw-a-1"), Cmd::Protect { name: "sw-a-1".into() });
        assert_eq!(cmd("unprotect sw-a-1"), Cmd::Unprotect { name: "sw-a-1".into() });
        assert_eq!(cmd("stop sw-a-1"), Cmd::Stop { name: "sw-a-1".into() });
        assert_eq!(cmd("rm sw-a-1"), Cmd::Rm { name: "sw-a-1".into() });
        assert_eq!(cmd("status"), Cmd::Status);
        assert_eq!(cmd("ls -q"), Cmd::Ls { quiet: true });
        assert_eq!(cmd("ls --quiet"), Cmd::Ls { quiet: true });
        assert!(err("logs sw-a-1 c-2 --tail soon").contains("is not a size"), "{}", err("logs sw-a-1 c-2 --tail soon"));
        assert!(err("console sw-a-1 --tail soon").contains("is not a size"), "{}", err("console sw-a-1 --tail soon"));
        assert!(err("cp").contains("<SRC> <DST>"), "{}", err("cp"));
    }

    #[test]
    fn git_commands_parse() {
        use std::path::PathBuf;
        let push = |s: &str| match cmd(s) {
            Cmd::GitPush(p) => p,
            c => panic!("{c:?}"),
        };
        assert_eq!(push("git push sw-a-1"), GitPush { name: "sw-a-1".into(), dir: ".".into(), refspec: None, history: None, force: false });
        assert_eq!(push("git push sw-a-1 HEAD"), GitPush { refspec: Some("HEAD".into()), ..push("git push sw-a-1") });
        assert_eq!(
            push("git -C ~/src push sw-a-1 feature:refs/heads/wip --history 3 -f"),
            GitPush { name: "sw-a-1".into(), dir: PathBuf::from("~/src"), refspec: Some("feature:refs/heads/wip".into()), history: Some(3), force: true }
        );
        // The current directory as given, relative or absolute: the push makes it absolute.
        assert_eq!(push("git -C /abs push sw-a-1").dir, PathBuf::from("/abs"));
        assert_eq!(push("git -C ../r push sw-a-1").dir, PathBuf::from("../r"));
        // --history: 0 to 10000, the edges included; anything else is a usage error naming the range.
        assert_eq!(push("git push sw-a-1 --history 0").history, Some(0));
        assert_eq!(push("git push sw-a-1 --history 10000").history, Some(10000));
        for bad in ["10001", "-1", "x"] {
            let e = err(&format!("git push sw-a-1 --history {bad}"));
            assert!(e.contains("a whole number from 0 to 10000") && e.contains("try '--help'"), "{bad}: {e}");
        }
        // BOX is needed; a second positional, or an option after it that is none, is clap's error.
        assert!(err("git push").contains("--help"), "{}", err("git push"));
        assert!(err("git push sw-a-1 main extra").contains("unexpected argument 'extra'"), "{}", err("git push sw-a-1 main extra"));
        // Globals as everywhere: before or after the command words.
        let (g, c) = p("--sock /s --json git push sw-a-1").unwrap();
        assert_eq!((g.sock.as_deref(), g.json), (Some("/s"), true));
        assert!(matches!(c, Some(Cmd::GitPush(_))));
        let fetch = |s: &str| match cmd(s) {
            Cmd::GitFetch(f) => f,
            c => panic!("{c:?}"),
        };
        assert_eq!(fetch("git fetch sw-a-1"), GitFetch { name: "sw-a-1".into(), dir: ".".into(), refspec: None, force: false, uncommitted: false });
        assert_eq!(fetch("git -C r fetch sw-a-1 +main:from-box"), GitFetch { name: "sw-a-1".into(), dir: "r".into(), refspec: Some("+main:from-box".into()), force: false, uncommitted: false });
        assert_eq!(fetch("git fetch sw-a-1 main --force --uncommitted"), GitFetch { name: "sw-a-1".into(), dir: ".".into(), refspec: Some("main".into()), force: true, uncommitted: true });
        assert!(fetch("git fetch sw-a-1 -f").force);
        assert!(help("git fetch -h").contains("-f, --force"));
        assert!(fetch("git fetch sw-a-1 --uncommitted").uncommitted);
        assert!(err("git fetch").contains("--help"), "{}", err("git fetch"));
        // The noun alone, or an unknown word under it: a usage error.
        let e = err("git");
        assert!(e.contains("Usage: hostside git [OPTIONS] <COMMAND>"), "{e}");
        assert!(!err("git frob").contains("a similar subcommand"), "{}", err("git frob"));
        // The help of each, terse and long, through the noun and `help`.
        for args in ["git push -h", "git push --help", "help git push", "git -h", "help git", "git fetch --help", "help git fetch"] {
            let h = help(args);
            assert!(!h.contains("Exit status"), "{args}: the long form leaked: {h}");
        }
        assert!(help("git push -h").contains("Usage: hostside git push [OPTIONS] <BOX> [REFSPEC]"), "{}", help("git push -h"));
        assert!(help("git -h").contains("-C <PATH>"), "{}", help("git -h"));
        for args in ["git push --eli5", "--eli5 git push", "help git push --eli5", "--json --eli5 git push"] {
            let h = help(args);
            assert!(h.contains("Usage: hostside git push") && h.contains("Exit status: 0 pushed, or already up to date"), "{args}: {h}");
            assert!(h.contains("would discard the sandbox's commits"), "{args}: {h}");
        }
        assert!(help("git --eli5").contains("Usage: hostside git [OPTIONS] <COMMAND>"), "{}", help("git --eli5"));
        assert!(help("help --eli5 git").contains("Exit status: 0 done, or already up to date") && help("help --eli5 git").contains("130 Ctrl-C"), "{}", help("help --eli5 git"));
        assert!(help("git fetch --eli5").contains("Exit status: 0 fetched, or already up to date"), "{}", help("git fetch --eli5"));
        // -C's value is the next word, whatever it looks like; a flag takes none.
        assert_eq!(push("git -C --json push sw-a-1").dir, PathBuf::from("--json"));
        assert!(err("git push sw-a-1 -f -x").contains("unexpected argument '-x'"), "{}", err("git push sw-a-1 -f -x"));
    }

    #[test]
    fn copies() {
        assert_eq!(
            cmd("cp ./a.txt sw-a-1:/work/sandbox/"),
            Cmd::Cp { from: Loc::Local("./a.txt".into()), to: Loc::Remote { name: "sw-a-1".into(), path: "/work/sandbox/".into() } }
        );
        assert_eq!(
            cmd("cp sw-a-1:out.log -"),
            Cmd::Cp { from: Loc::Remote { name: "sw-a-1".into(), path: "out.log".into() }, to: Loc::Local("-".into()) }
        );
        // A colon after a slash is a local path's.
        assert_eq!(loc("./x:y"), Loc::Local("./x:y".into()));
        assert_eq!(loc("/tmp/a:b"), Loc::Local("/tmp/a:b".into()));
        assert!(err("cp a b").contains("one side must be BOX:PATH"), "{}", err("cp a b"));
        assert!(err("cp x:a y:b").contains("between sandboxes"), "{}", err("cp x:a y:b"));
        assert!(err("cp x:a y:b").contains("Usage: hostside cp"), "{}", err("cp x:a y:b"));
        let e = parse(&mut command(), ["hostside", "cp", "", "x:/a"]).unwrap_err().render().to_string();
        assert!(e.contains("the local side is empty"), "{e}");
    }

    #[test]
    fn forwards() {
        assert_eq!(
            cmd("forward sw-a-1 8080"),
            Cmd::Forward { name: "sw-a-1".into(), target: Target::Port(8080), listen: Listen::Tcp("127.0.0.1:8080".into()) }
        );
        assert_eq!(
            cmd("forward sw-a-1 /work/app.sock --listen-unix /tmp/app.sock"),
            Cmd::Forward {
                name: "sw-a-1".into(),
                target: Target::Unix("/work/app.sock".into()),
                listen: Listen::Unix("/tmp/app.sock".into())
            }
        );
        assert_eq!(
            cmd("forward sw-a-1 8080 --listen-tcp localhost:0"),
            Cmd::Forward { name: "sw-a-1".into(), target: Target::Port(8080), listen: Listen::Tcp("localhost:0".into()) }
        );
        assert!(err("forward sw-a-1 /work/app.sock").contains("--listen-unix"), "{}", err("forward sw-a-1 /work/app.sock"));
        assert!(err("forward sw-a-1 http").contains("a port"), "{}", err("forward sw-a-1 http"));
        assert!(err("forward sw-a-1 0").contains("a port"), "{}", err("forward sw-a-1 0"));
        assert!(err("forward sw-a-1 70000").contains("a port"), "{}", err("forward sw-a-1 70000"));
        let e = err("forward sw-a-1 8080 --listen-tcp 127.0.0.1:1 --listen-unix /tmp/a.sock");
        assert!(e.contains("cannot be used with '--listen-unix <PATH>'"), "{e}");
    }

    #[test]
    fn signals() {
        assert_eq!(signal("15"), Some(15));
        assert_eq!(signal("term"), Some(15));
        assert_eq!(signal("SIGKILL"), Some(9));
        assert_eq!(signal("0"), None);
        assert_eq!(signal("BOGUS"), None);
    }

    #[test]
    fn export_and_import_parse() {
        use std::path::PathBuf;
        assert_eq!(
            cmd("export sw-dev-4 dev.hsb --with-caches --exclude /work/big --label why=trip --force --max-size 2G"),
            Cmd::Export(ExportOpts {
                name: "sw-dev-4".into(),
                file: PathBuf::from("dev.hsb"),
                with_caches: true,
                exclude: vec!["/work/big".into()],
                labels: vec![("why".into(), "trip".into())],
                force: true,
                max_size: Some(2 << 30),
            })
        );
        // Invalid exclude paths and zero max-size are usage errors.
        for bad in ["relative", "/", "/work", "/work/.sb", "/work/.sb/x", "/work/../etc", "/work//a"] {
            assert_eq!(p(&format!("export sw-dev-4 out.hsb --exclude {bad}")).unwrap_err().exit_code(), 2, "{bad}");
        }
        assert_eq!(p("export sw-dev-4 out.hsb --max-size 0").unwrap_err().exit_code(), 2);
        assert_eq!(p("export sw-dev-4 out.hsb --label noequals").unwrap_err().exit_code(), 2);
        assert_eq!(p("export bad/name out.hsb").unwrap_err().exit_code(), 2);

        assert_eq!(
            cmd("import dev.hsb --profile deps-npm --allow api.example.com --grant gh.read --for 5m --vcpus 2 --mem 1G --disk 8G --timeout 30m --keep 2d --wait 10m --killed-first"),
            Cmd::Import(ImportOpts {
                file: PathBuf::from("dev.hsb"),
                profiles: vec!["deps-npm".into()],
                allow: vec!["api.example.com".into()],
                keep: Some(172_800_000),
                vcpus: Some(2),
                mem_mib: Some(1024),
                disk_mib: Some(8192),
                timeout_ms: Some(SessionTimeout::Ms(1_800_000)),
                wait_ms: Some(600_000),
                killed_first: true,
                grants: Some(GrantSel::Grants(vec!["gh.read".into()])),
                for_ms: Some(300_000),
            })
        );
        // --label, --no-keep, --env, --task are NOT on import.
        for bad_flag in ["--label a=b", "--no-keep", "--env A=1", "--task foo", "--hold x", "--trust abc", "--other-base"] {
            assert_eq!(p(&format!("import dev.hsb {bad_flag}")).unwrap_err().exit_code(), 2, "{bad_flag}");
        }
        // Help and --eli5 work for both.
        assert!(!help("export -h").contains("Exit status"));
        assert!(help("export --eli5").contains("Exit status:"));
        assert!(!help("import -h").contains("Exit status"));
        assert!(help("import --eli5").contains("Exit status:"));
    }
}

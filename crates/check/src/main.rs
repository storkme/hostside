//! The `hostside-check` binary: the broker's, the runner's and the gateway's
//! configs read together, as root (the three files have three owners).
//!
//! - `hostside-check [--broker PATH] [--runner PATH] [--gateway PATH]
//!   [--gateway-user NAME]`: each file's own check first, through its
//!   program's own loader (the gateway's file judged by its user's uid, as
//!   the gateway's own `--check-config` judges it, but without its credential
//!   files: as root that would be the wrong user's answer, and
//!   `scripts/install.sh --check` reads them as its user), then the three
//!   compared ([`hostside_check::check`]). One line per problem, in the
//!   daemons' own form (`error: <file>: <key>: <sentence>`), then a one-line
//!   summary. A runner or gateway file that is not there is no error: the
//!   checks that need it are skipped, and a note says which.
//! - `--off-host`: the same on a machine that is not the host (a laptop, a CI job): what only
//!   the host can answer is not asked (who the users are, what is at each path, `/etc/subuid`),
//!   each kind said in a `note:`, and the last line says the check was partial. Everything
//!   inside the files and between them is checked as it is on the host. A gateway file with a
//!   `conf_dir` is not checked at all there, unless `--gateway-conf-dir DIR` gives its fragments
//!   from this machine.
//! - With `--off-host` only the files whose flags are given are read, at least one is needed, and
//!   the last line names each file that was not checked at all.
//! - Exit 0 with no error (a warning is none), 1 with one, 2 for a file that
//!   cannot be read or is not TOML, or for a wrong argument.

use std::io::ErrorKind;
use std::path::Path;

use hostside_check::{check, subordinate_ranges, Files, Level, Users};
use hostside_gateway::config::Config as GatewayConfig;
use hostside_runner::config::{access_error, Config as RunnerConfig, OffHost};
use hostsided::config::Config as BrokerConfig;

const USAGE: &str = "usage: hostside-check --version
       hostside-check [--broker PATH] [--runner PATH] [--gateway PATH] [--gateway-user NAME] [--json]
       hostside-check --off-host (--broker PATH | --runner PATH | --gateway PATH)... [--gateway-conf-dir DIR] [--json]
       hostside-check --tmpfiles [--broker PATH] [--broker-user NAME]";

/// The broker's user (deploy/hostsided.service's `User=`): the owner of each directory
/// `--tmpfiles` prints.
const DEFAULT_BROKER_USER: &str = "hostside";

/// The user the gateway runs as (deploy/hostside-gateway.service's `User=`): its config is
/// judged by its uid, as the gateway's own check judges it.
const DEFAULT_GATEWAY_USER: &str = "hostside-gateway";
/// The subordinate id ranges, read where the system keeps them (shadow-utils). Read when present:
/// a file that is not there is no finding.
const SUBUID: &str = "/etc/subuid";
const SUBGID: &str = "/etc/subgid";
/// The installed runner's directory (scripts/install.sh puts `hostside-runner` and
/// `hostside-gateway-front` there; hostside-check itself is in /opt/hostside): where the runner's
/// `cap_front` default is resolved, since the running binary here is hostside-check.
const INSTALLED_RUNNER_DIR: &str = "/opt/hostside-runner";

const HELP: &str = "hostside-check: the broker's, the runner's and the gateway's configs read together (docs/config-map.md)

  hostside-check [--broker PATH] [--runner PATH] [--gateway PATH] [--gateway-user NAME]    run it as root

Each file's own check runs first, through its program's own loader (the gateway's credential
files are its own user's to read: scripts/install.sh --check reads them there), then the
three are compared, and the runner's uids and gids against /etc/subuid and /etc/subgid when
they are there (a warning for a range that covers one of them). Every grant is on the gateway's menu and within its judgement; a client
with grants is on a runner with capabilities on; the runner's capability sockets are the
gateway's; the broker names the runner's socket; each client's bundle, memory, disk, vCPUs and
longest timeout are within the runner's. A runner or gateway file that is not there is no
error: the checks that need it are skipped, and a note says which.
The runner's `cap_front`, when left out, defaults to hostside-gateway-front in the installed
runner's directory, /opt/hostside-runner, not in this program's own; set cap_front in the
runner's file if the front is elsewhere.

  --broker PATH        /etc/hostside/config.toml by default; it must be there
  --runner PATH        /etc/hostside/runner.toml by default
  --gateway PATH       /etc/hostside-gateway/config.toml by default
  --gateway-user NAME  the gateway's user, hostside-gateway by default (a name or a uid): its
                       file, its conf_dir and the fragments are judged that user's, as the
                       gateway's own check judges them. A user that is not there: a note, and
                       root's alone.
  --off-host           for a machine that is not the host (a laptop, a CI job): the files are
                       read and compared as above, and what only the host can answer is not asked:
                       whether a user exists (a name stands for itself: two names are two users),
                       whether a kernel, image, binary, bundle or state directory is there, whose it
                       is, its mode and its filesystem, and /etc/subuid and /etc/subgid. With a conf_dir in the gateway's
                       file its fragments are not read, so that file is not checked at all (its own rules, the
                       grants against its menu, the capability sockets): one note, counted on the last line,
                       unless --gateway-conf-dir gives the fragments.
                       Only the files named are read: a file whose flag is not given is not read,
                       whatever is at its installed path, and a note says so and names the flag that
                       would give it. At least one of --broker, --runner and --gateway is needed. A
                       file that was not checked at all, whether it was not given or is the gateway's
                       with a conf_dir and no --gateway-conf-dir, is named on the last line, after
                       the count of notes (not checked at all: the runner's file, the gateway's
                       file). Without the broker's file the files are not compared.
                       Each kind is a note, with a count. The check is partial, and the last line
                       says so: the host's own run of hostside-check, without --off-host, is still
                       owed. Every other problem is found and is an error as it is on the host.
                       Not with --tmpfiles, which asks the host for each user's group, nor with
                       --gateway-user, which names who judges files this does not look at.
  --gateway-conf-dir DIR
                       with --off-host alone: the gateway's fragments are read from DIR on this
                       machine, in place of the directory the gateway's file names as its conf_dir
                       (on the host, that conf_dir is what is read). The file is then checked whole,
                       as a file with no conf_dir is: its own rules and every comparison that needs
                       its menu. The fragments are chosen and folded in as the gateway does it
                       (the .toml files of DIR, in the order of their names; a name defined twice is
                       an error), but their owner and mode are not looked at, and a note says so.
                       It is an error if the file names no conf_dir, or if DIR cannot be read.
                       Not with --tmpfiles.
  --json               one JSON object on stdout in place of the lines, with the same exit:
                       {\"ok\": true, \"findings\": [{\"level\": \"note\", \"file\": null, \"message\": \"...\"}]}.
                       ok is false with an error, and level is error, warning or note. file is the
                       file the finding is in, null when it is in none. A file that cannot be read or
                       is not TOML (exit 2) is an error in it too, and is still said on stderr. A
                       wrong argument prints no object. Not with --tmpfiles.

Exit 0 with no error (a warning is none), 1 with an error, 2 for a file that cannot be read
or is not TOML, or for a wrong argument.

  hostside-check --tmpfiles [--broker PATH] [--broker-user NAME]

Prints the lines the broker's file needs in /etc/tmpfiles.d/hostside-clients.conf and nothing
else on stdout: one `d <directory> 2750 <broker user> <group> -` per client (the group is the
primary group of its listen.uid; a client with no listen.path is in /run/hostside/<name>), and
`d <directory> 0750 <broker user> root -` for [control]. It reads the broker's file alone, and
only the rules the broker's own loader holds; the runner's and the gateway's files are not
read. A problem (a file the broker refuses, a listen.uid that is no user of this host, two
listeners in one directory that disagree) is `error: ...` on stderr, and the lines that can be
made are still printed. Exit 0 with no problem, 1 with one, 2 for a file that cannot be read
or is not TOML, or for a wrong argument. --runner, --gateway and --gateway-user are refused
with it, as --broker-user is without it.

  --broker-user NAME   the broker's user, hostside by default: the owner on each line

  hostside-check --version

Says `hostside-check <version>`, with ` (<commit>)` after the version when this build was stamped
with its commit, and nothing else: no file is read and no root is needed. `-V` is the same. It is
taken as the only argument: beside another it is an unknown argument (exit 2).
";

fn main() {
    std::process::exit(run(std::env::args().skip(1).collect()));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flag {
    Broker,
    Runner,
    Gateway,
    /// The gateway's user: a name or a uid.
    GatewayUser,
    /// The broker's user, for `--tmpfiles`: a name.
    BrokerUser,
    /// The directory the gateway's fragments are read from, with `--off-host`.
    GatewayConfDir,
}

/// Who reads each file in service, for a "Permission denied" to say (deploy/*.service): the
/// broker is `hostside`, the runner is root, the gateway is `hostside-gateway`.
const BROKER_CHECKS: &str = "the broker's own rules and every comparison between the files";
const RUNNER_CHECKS: &str = "capabilities at the runner, the capability sockets, bundles, sizes and timeouts";
const GATEWAY_CHECKS: &str = "grants against the menu, their scope and limits, and the capability sockets";
const BROKER_READER: &str = "the broker (user hostside)";
const RUNNER_READER: &str = "the runner (root)";
const GATEWAY_READER: &str = "the gateway (its own user)";

impl Flag {
    fn word(self) -> &'static str {
        match self {
            Flag::Broker => "--broker",
            Flag::Runner => "--runner",
            Flag::Gateway => "--gateway",
            Flag::GatewayUser => "--gateway-user",
            Flag::BrokerUser => "--broker-user",
            Flag::GatewayConfDir => "--gateway-conf-dir",
        }
    }

    /// What it takes: a path, or a user.
    fn needs(self) -> &'static str {
        match self {
            Flag::GatewayUser | Flag::BrokerUser => "a user",
            Flag::GatewayConfDir => "a directory",
            _ => "a path",
        }
    }
}

fn run(args: Vec<String>) -> i32 {
    // Each flag's value, in `Flag`'s order: three paths, the two users and the fragments' directory.
    // `--version` is taken as the sole argument only: beside another it is an unknown argument.
    if let [flag] = args.as_slice() {
        if hostside_check::build_stamp::is_version_flag(flag) {
            println!("{}", hostside_check::build_stamp::version_line("hostside-check"));
            return 0;
        }
    }
    let mut values: [Option<String>; 6] = [None, None, None, None, None, None];
    let mut tmpfiles = false;
    let mut off_host = false;
    let mut json = false;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = match arg.as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return 0;
            }
            "--broker" => Flag::Broker,
            "--runner" => Flag::Runner,
            "--gateway" => Flag::Gateway,
            "--gateway-user" => Flag::GatewayUser,
            "--broker-user" => Flag::BrokerUser,
            "--gateway-conf-dir" => Flag::GatewayConfDir,
            "--json" => {
                if std::mem::replace(&mut json, true) {
                    usage("--json is given twice");
                }
                continue;
            }
            "--off-host" => {
                if std::mem::replace(&mut off_host, true) {
                    usage("--off-host is given twice");
                }
                continue;
            }
            "--tmpfiles" => {
                if std::mem::replace(&mut tmpfiles, true) {
                    usage("--tmpfiles is given twice");
                }
                continue;
            }
            other => usage(&format!("unknown argument {other:?}")),
        };
        let Some(value) = it.next().filter(|v| !v.is_empty()) else {
            usage(&format!("{} needs {}", flag.word(), flag.needs()))
        };
        if values[flag as usize].replace(value).is_some() {
            usage(&format!("{} is given twice", flag.word()));
        }
    }
    let [broker, runner, gateway, gateway_user, broker_user, gateway_conf_dir] = values;
    if tmpfiles && off_host {
        usage("--off-host is not read with --tmpfiles: it asks the host for each user's group");
    }
    if tmpfiles && json {
        usage("--json is not read with --tmpfiles: it prints lines for a file");
    }
    if off_host && gateway_user.is_some() {
        usage("--gateway-user is not read with --off-host: it names who judges the files' owners, and none is looked at");
    }
    if tmpfiles {
        for (flag, value) in [
            (Flag::Runner, &runner),
            (Flag::Gateway, &gateway),
            (Flag::GatewayUser, &gateway_user),
            (Flag::GatewayConfDir, &gateway_conf_dir),
        ] {
            if value.is_some() {
                usage(&format!("{} is not read with --tmpfiles", flag.word()));
            }
        }
        let broker = broker.unwrap_or_else(|| hostsided::config::DEFAULT_PATH.to_string());
        let user = broker_user.unwrap_or_else(|| DEFAULT_BROKER_USER.to_string());
        return print_tmpfiles(&broker, &user);
    }
    if broker_user.is_some() {
        usage("--broker-user is read with --tmpfiles alone");
    }
    if gateway_conf_dir.is_some() && !off_host {
        usage("--gateway-conf-dir is read with --off-host alone: on the host, the conf_dir the gateway's file names is what is read");
    }
    if off_host && broker.is_none() && runner.is_none() && gateway.is_none() {
        usage("--off-host reads only the files it is given, and none is: give at least one of --broker, --runner and --gateway");
    }
    // On the host, the default paths are the two programs' own;
    // the gateway takes no default, and its unit's is this one
    // (deploy/hostside-gateway.service). Off the host, a file whose flag is not given has no path:
    // it is not read, whatever is at the installed one.
    let (broker, runner, gateway) = if off_host {
        (broker, runner, gateway)
    } else {
        let broker = broker.unwrap_or_else(|| hostsided::config::DEFAULT_PATH.to_string());
        let runner = runner.unwrap_or_else(|| hostside_runner::config::DEFAULT_PATH.to_string());
        let gateway = gateway.unwrap_or_else(|| hostside_gateway::config::DEFAULT_PATH.to_string());
        (Some(broker), Some(runner), Some(gateway))
    };

    let users = Users::new();
    if off_host {
        // Every number the files write, before any name is numbered: none is given to a name.
        for path in [&broker, &runner, &gateway].into_iter().flatten() {
            if let Ok(text) = std::fs::read_to_string(path) {
                users.avoid_in(&text);
            }
        }
    }
    let mut report = Report { users: off_host.then_some(&users), json, ..Report::default() };
    if !off_host && !hostside_runner::os::is_root() {
        report.note(None, "not run as root: the three files have three owners, and the runner's check judges its files by theirs. Run it as root".to_string());
    }
    let gateway_uid = if off_host {
        0
    } else {
        gateway_uid_of(
            &gateway_user.unwrap_or_else(|| DEFAULT_GATEWAY_USER.to_string()),
            &mut report,
        )
    };
    fn path_of(p: &Option<String>) -> &Path {
        p.as_deref().map_or(Path::new(""), Path::new)
    }
    let files = Files {
        broker: path_of(&broker),
        runner: path_of(&runner),
        gateway: path_of(&gateway),
        subuid: Path::new(SUBUID),
        subgid: Path::new(SUBGID),
    };
    let broker_given = broker.is_some();
    let broker = match &broker {
        Some(path) => own_check_broker(path, gateway_conf_dir.as_deref(), &mut report),
        None => {
            report.not_given(Flag::Broker, "the broker's file", BROKER_CHECKS);
            Loaded::Missing
        }
    };
    let runner = match &runner {
        Some(path) => own_check_runner(path, gateway_conf_dir.as_deref(), &mut report),
        None => {
            report.not_given(Flag::Runner, "the runner's file", RUNNER_CHECKS);
            Loaded::Missing
        }
    };
    let gateway = match &gateway {
        Some(path) => own_check_gateway(path, gateway_uid, gateway_conf_dir.as_deref(), &mut report),
        None => {
            report.not_given(Flag::Gateway, "the gateway's file", GATEWAY_CHECKS);
            if let Some(flag) = gateway_conf_dir.as_deref() {
                report.note(None, format!("--gateway-conf-dir {flag} was not used: --gateway was not given"));
            }
            Loaded::Missing
        }
    };
    if let Some(broker) = broker.there() {
        if off_host {
            report.mixed = hostside_check::mixed_users(broker, gateway.there());
        }
        for finding in if off_host {
            hostside_check::check_with_user(broker, runner.there(), gateway.there(), &|name| {
                if name == "root" { Ok(0) } else { name.parse().map_err(|_| "user unknown off host".into()) }
            })
        } else {
            check(broker, runner.there(), gateway.there())
        } {
            report.line(finding.level, Some(&finding.file_path(&files)), finding.line(&files));
        }
    } else if broker_given {
        report.skipped_note(
            None,
            "the three configs were not compared: the broker's did not pass its own check"
                .to_string(),
        );
    }
    if let (Some(_), true) = (runner.there(), off_host) {
        report.subids = vec![SUBUID.to_string(), SUBGID.to_string()];
    } else if let Some(runner) = runner.there() {
        let subuid = read_subids(SUBUID, &mut report);
        let subgid = read_subids(SUBGID, &mut report);
        for finding in subordinate_ranges(subuid.as_deref(), subgid.as_deref(), runner) {
            report.line(finding.level, Some(&finding.file_path(&files)), finding.line(&files));
        }
    }
    report.summary();
    if report.errors == 0 {
        0
    } else {
        1
    }
}

/// `--tmpfiles`: the lines on stdout, the problems on stderr.
fn print_tmpfiles(broker: &str, user: &str) -> i32 {
    if user.chars().any(|c| c.is_whitespace() || c == '%') {
        usage("--broker-user must be a user name, as one word");
    }
    let text = read_required(broker, BROKER_READER, None, &mut Report::default());
    let cfg = match BrokerConfig::parse_all(&text) {
        Ok(cfg) => cfg,
        Err(problems) => {
            for p in problems {
                eprintln!("error: {broker}: {p}");
            }
            return 1;
        }
    };
    let found = hostside_check::tmpfiles(&cfg, user, group_name_of);
    for line in &found.lines {
        println!("{line}");
    }
    for p in &found.problems {
        eprintln!("error: {broker}: {p}");
    }
    if found.problems.is_empty() {
        0
    } else {
        1
    }
}

/// The name of a uid's primary group (`getpwuid_r`, `getgrgid_r`); the number when the group has
/// no name, which tmpfiles takes as it is. A uid that is no user is the error.
fn group_name_of(uid: u32) -> Result<String, String> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe {
        libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut out)
    };
    if r != 0 {
        return Err(format!("uid {uid}: {}", std::io::Error::from_raw_os_error(r)));
    }
    if out.is_null() {
        return Err(format!("uid {uid} is not a user of this host: its group is not known"));
    }
    let gid = pw.pw_gid;
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut gbuf = vec![0u8; 16384];
    let mut gout: *mut libc::group = std::ptr::null_mut();
    let r = unsafe {
        libc::getgrgid_r(gid, &mut gr, gbuf.as_mut_ptr() as *mut libc::c_char, gbuf.len(), &mut gout)
    };
    if r != 0 || gout.is_null() {
        return Ok(gid.to_string());
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(gr.gr_name) }.to_string_lossy().into_owned())
}

/// `/etc/subuid` or `/etc/subgid`: its text when it is there. Not there is no note (most hosts
/// have both); one there that cannot be read is said, and its ranges are not checked.
fn read_subids(path: &str, report: &mut Report) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            report.skipped_note(Some(path), format!(
                "{path}: cannot be read ({e}): the ranges it gives were not checked against the runner's ids"
            ));
            None
        }
    }
}

/// The uid of the gateway's user, for its file to be judged by. A user that is not there: said
/// in a note, and root's alone.
fn gateway_uid_of(user: &str, report: &mut Report) -> u32 {
    match hostside_runner::os::resolve_uid(user) {
        Ok(uid) => uid,
        Err(e) => {
            report.note(None, format!(
                "--gateway-user {user}: {e}: the gateway's file is judged as root's alone, so a file of its own user's is refused"
            ));
            0
        }
    }
}

fn usage(msg: &str) -> ! {
    eprintln!("hostside-check: {msg}\n{USAGE}");
    std::process::exit(2);
}

/// What was found, for the summary and the exit: errors, warnings, and the notes that said
/// checks were skipped. With `--off-host`, `users` numbers the names that were not looked up, and
/// `paths` and `subids` are what else was passed over, in the order it was met.
#[derive(Default)]
struct Report<'a> {
    /// `--json`: nothing is printed as it comes; `findings` is, at the end.
    json: bool,
    findings: Vec<serde_json::Value>,
    errors: usize,
    warnings: usize,
    skipped: usize,
    users: Option<&'a Users>,
    paths: Vec<String>,
    subids: Vec<String>,
    /// The files that were not checked at all, off the host: not given, or a gateway file whose
    /// fragments were not read. Named on the last line.
    unchecked: Vec<&'static str>,
    /// Users written as numbers and as names where the checks compare them.
    mixed: Option<(Vec<String>, Vec<String>)>,
}

impl Report<'_> {
    /// One line, begun by its level's word: printed, or with `--json` kept as a finding in `file`,
    /// its message the line without the level and the file.
    fn say(&mut self, level: &str, file: Option<&str>, line: &str) {
        if !self.json {
            println!("{line}");
            return;
        }
        let message = line.strip_prefix(level).and_then(|l| l.strip_prefix(": ")).unwrap_or(line);
        // The runner's own parse error has the path in quotes.
        let message = file
            .and_then(|f| message.strip_prefix(f).or_else(|| message.strip_prefix(&format!("{f:?}")))?.strip_prefix(": "))
            .unwrap_or(message);
        self.findings.push(serde_json::json!({"level": level, "file": file, "message": message}));
    }

    /// A file's `ok:` line: no finding, so not in `--json`.
    fn passed(&self, line: String) {
        if !self.json {
            println!("ok: {line}");
        }
    }

    fn line(&mut self, level: Level, file: Option<&str>, line: String) {
        let line = match self.users {
            Some(users) => users.named(&line),
            None => line,
        };
        self.say(level.word(), file, &line);
        match level {
            Level::Error => self.errors += 1,
            Level::Warning => self.warnings += 1,
        }
    }

    fn error(&mut self, file: &str, line: String) {
        self.line(Level::Error, Some(file), format!("error: {line}"));
    }

    fn warning(&mut self, file: &str, line: String) {
        self.line(Level::Warning, Some(file), format!("warning: {line}"));
    }

    fn note(&mut self, file: Option<&str>, line: String) {
        self.say("note", file, &format!("note: {line}"));
    }

    /// A note that says checks were skipped, counted for the summary.
    fn skipped_note(&mut self, file: Option<&str>, line: String) {
        self.note(file, line);
        self.skipped += 1;
    }

    /// `--json`'s object. `ok` is an exit of 0.
    fn print_json(&mut self) {
        let findings = std::mem::take(&mut self.findings);
        println!("{}", serde_json::json!({"ok": self.errors == 0, "findings": findings}));
    }

    /// The end of a run on a file that cannot be read or is not TOML: exit 2.
    fn unreadable(&mut self, path: &str, why: &str) -> ! {
        if self.json {
            self.error(path, format!("{path}: {why}"));
            self.print_json();
        }
        eprintln!("hostside-check: {path}: {why}");
        std::process::exit(2);
    }

    /// Off the host, a file whose flag was not given: not read, and said, with the flag that gives it.
    fn not_given(&mut self, flag: Flag, what: &'static str, checks: &str) {
        self.skipped_note(None, format!(
            "{} was not given: {what} was not read, and the checks that need it were skipped ({checks}); {} PATH gives it",
            flag.word(),
            flag.word()
        ));
        self.unchecked.push(what);
    }

    /// What `--off-host` passed over: one note for each kind, with its count and the first few
    /// names.
    fn off_host_notes(&mut self) {
        let Some(users) = self.users else { return };
        let shown = |items: &[String]| {
            let more = if items.len() > 4 { ", …" } else { "" };
            format!("{}{more}", items.iter().take(4).map(String::as_str).collect::<Vec<_>>().join(", "))
        };
        let plural = |n: usize, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
        let names = users.names();
        if !names.is_empty() {
            self.note(None, format!("off-host: {} not looked up ({})", plural(names.len(), "user"), shown(&names)));
        }
        if let Some((numbers, names)) = self.mixed.take() {
            self.note(None, format!(
                "off-host: {} written as numbers ({}) and {} as names ({}): whether a name is one of those numbers was not judged",
                plural_users(numbers.len()),
                shown(&numbers),
                names.len(),
                shown(&names)
            ));
        }
        let paths = std::mem::take(&mut self.paths);
        if !paths.is_empty() {
            self.note(None, format!(
                "off-host: {} not looked at ({}): whether each is there, whose it is, its mode and its filesystem",
                plural(paths.len(), "path"),
                shown(&paths)
            ));
        }
        let subids = std::mem::take(&mut self.subids);
        if !subids.is_empty() {
            self.note(None, format!(
                "off-host: {} not read ({}): the runner's uids and gids were not set against the host's ranges",
                plural(subids.len(), "subordinate id file"),
                shown(&subids)
            ));
        }
    }

    fn summary(&mut self) {
        self.off_host_notes();
        if self.json {
            self.print_json();
            return;
        }
        let (errors, warnings) = (
            counted(self.errors, "error"),
            counted(self.warnings, "warning"),
        );
        let skipped = if self.skipped == 0 {
            String::new()
        } else {
            format!(
                "; {} said what was not checked",
                counted(self.skipped, "note")
            )
        };
        let unchecked = if self.users.is_some() && !self.unchecked.is_empty() {
            format!("; not checked at all: {}", self.unchecked.join(", "))
        } else {
            String::new()
        };
        let partial = if self.users.is_some() {
            "; partial (--off-host): what only the host can answer was not looked at, and the host's own run of hostside-check, without --off-host, is still owed"
        } else {
            ""
        };
        println!("hostside-check: {errors}, {warnings}{skipped}{unchecked}{partial}");
    }
}

fn plural_users(n: usize) -> String {
    if n == 1 { "1 user is".to_string() } else { format!("{n} users are") }
}

fn counted(n: usize, what: &str) -> String {
    match n {
        0 => format!("no {what}s"),
        1 => format!("1 {what}"),
        _ => format!("{n} {what}s"),
    }
}

/// What became of reading a file.
enum Read {
    Text(String),
    /// Nothing at the path (a dangling link is nothing here too).
    Missing,
    Unreadable(String),
    NotToml(String),
}

fn read(path: &str, reader: &str) -> Read {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Read::Missing,
        Err(e) => return Read::Unreadable(format!("cannot be read: {}", access_error(&e, reader))),
    };
    match text.parse::<toml::Table>() {
        Ok(_) => Read::Text(text),
        Err(e) => Read::NotToml(format!("not TOML: {e}")),
    }
}

/// A file that must be there: the run ends with 2 if it is not, cannot be read or is not TOML.
///
/// `unused`: `--gateway-conf-dir`'s value, said in a note when the run ends here, before the
/// gateway's fragments were reached.
fn read_required(path: &str, reader: &str, unused: Option<&str>, report: &mut Report) -> String {
    match read(path, reader) {
        Read::Text(text) => text,
        Read::Missing => {
            ended_before_fragments(unused, report);
            report.unreadable(path, &format!("not there{}", old_default_note(path)))
        }
        Read::Unreadable(why) | Read::NotToml(why) => {
            ended_before_fragments(unused, report);
            report.unreadable(path, &why)
        }
    }
}

/// Each program's own words for a config left at its old default path, for whichever of the
/// three `path` is; nothing for any other path.
fn old_default_note(path: &str) -> String {
    let mut note = hostsided::config::old_default_note(path);
    note += &hostside_runner::config::old_default_note(Path::new(path));
    note += &hostside_gateway::config::old_default_note(Path::new(path));
    note
}

/// The note for a `--gateway-conf-dir` that a run ending early never used.
fn ended_before_fragments(flag: Option<&str>, report: &mut Report) {
    if let Some(flag) = flag {
        report.note(None, format!("--gateway-conf-dir {flag} was not used: the check ended before the gateway's fragments were read, as the error below says"));
    }
}

/// A file that may be absent: `None` then, and a note says what is skipped. One that is there
/// and cannot be read, or is not TOML, ends the run with 2, as the broker's does.
///
/// `unused`: a flag that this file's loading would have used, said in a note when the file ends the
/// run (a file that cannot be read, or is not TOML) without being loaded.
fn read_optional(path: &str, reader: &str, what: &'static str, checks: &str, unused: Option<&str>, report: &mut Report) -> Option<String> {
    match read(path, reader) {
        Read::Text(text) => Some(text),
        Read::Missing => {
            // A file left at the old default is not an absent file: the program that reads
            // this one would not start. Off the host, this machine's files say nothing.
            let note = if report.users.is_none() { old_default_note(path) } else { String::new() };
            if !note.is_empty() {
                report.error(path, format!("{path}: not there{note}"));
            }
            report.skipped_note(Some(path), format!(
                "{path}: not there: the checks that need {what} were skipped ({checks})"
            ));
            report.unchecked.push(what);
            None
        }
        Read::Unreadable(why) | Read::NotToml(why) => {
            ended_before_fragments(unused, report);
            report.unreadable(path, &why)
        }
    }
}

/// A config that passed its own check, or why there is none to compare.
enum Loaded<T> {
    There(T),
    /// Its file is not there; said, as the checks skipped with it.
    Missing,
    /// Its own check refused it; its problems are said.
    Failed,
}

impl<T> Loaded<T> {
    fn there(&self) -> Option<&T> {
        match self {
            Loaded::There(t) => Some(t),
            _ => None,
        }
    }
}

/// The broker's file: its own rules, then what its `--check-config` asks of the host. The
/// config when both hold, for the comparison; `Failed` when either did not.
fn own_check_broker(path: &str, unused: Option<&str>, report: &mut Report) -> Loaded<BrokerConfig> {
    let text = read_required(path, BROKER_READER, unused, report);
    let cfg = match BrokerConfig::parse_all(&text) {
        Ok(cfg) => cfg,
        Err(problems) => {
            for p in problems {
                report.error(path, format!("{path}: {p}"));
            }
            return Loaded::Failed;
        }
    };
    // Off the host a name is not looked up: it is numbered, so the control socket's uid is still
    // compared with each client's by name.
    let problems = match report.users {
        Some(users) => cfg.host_problems_with(&|name| hostsided::config::user_cstring(name).map(|_| users.uid(name))),
        None => cfg.host_problems(),
    };
    if !problems.is_empty() {
        for p in problems {
            report.error(path, format!("{path}: {p}"));
        }
        return Loaded::Failed;
    }
    report.passed(format!(
        "{path}: the broker's own rules hold ({} client(s), {} runner(s))",
        cfg.clients.len(),
        cfg.runners.len()
    ));
    for line in cfg
        .old_name_lines(path)
        .into_iter()
        .chain(match report.users {
            // A user that no client has is not said when a name and a number are both written
            // among the control socket's and the clients': the numbers could be the same user.
            Some(users) => cfg.check_config_warnings_with(
                path,
                &|name| hostsided::config::user_cstring(name).map(|_| users.uid(name)),
                hostside_check::mixed_users(&cfg, None).is_none(),
            ),
            None => cfg.check_config_warnings(path),
        })
    {
        report.warning(path, line);
    }
    Loaded::There(cfg)
}

/// The runner's file, through its own `load_and_check`: the config with its capability defaults
/// filled in, as its service takes it.
fn own_check_runner(path: &str, unused: Option<&str>, report: &mut Report) -> Loaded<RunnerConfig> {
    if read_optional(
        path,
        RUNNER_READER,
        "the runner's file",
        RUNNER_CHECKS,
        unused,
        report,
    )
    .is_none()
    {
        return Loaded::Missing;
    }
    // Off the host: a name is numbered (a number written is itself, as the runner takes it) and no
    // path is looked at.
    let loaded = match report.users {
        Some(users) => {
            let user = |name: &str| -> std::io::Result<u32> {
                match name.parse() {
                    Ok(n) => Ok(n),
                    Err(_) => hostside_runner::os::user_cstring(name).map(|_| users.uid(name)),
                }
            };
            let off = OffHost { user: &user, unlooked: Default::default() };
            let loaded = RunnerConfig::load_and_check_off_host(Path::new(path), Path::new(INSTALLED_RUNNER_DIR), &off);
            report.paths.extend(off.unlooked.into_inner());
            loaded
        }
        None => RunnerConfig::load_and_check_beside(Path::new(path), Path::new(INSTALLED_RUNNER_DIR)),
    };
    match loaded {
        Ok((cfg, lines)) => {
            report.passed(format!("{path}: the runner's own rules hold"));
            // Its report's `warning:` lines (the state filesystem), as its `--check-config` prints them.
            for line in lines
                .iter()
                .filter_map(|l| l.strip_prefix("warning: ").map(|w| format!("{path}: {w}")))
            {
                report.warning(path, line);
            }
            Loaded::There(cfg)
        }
        Err(problems) => {
            let front = problems
                .iter()
                .any(|p| p.starts_with("cap_front is not set:"));
            for p in problems {
                report.error(path, with_path(path, &p));
            }
            if front {
                report.note(Some(path), format!(
                    "{path}: cap_front's default was looked for in the installed runner's directory, {INSTALLED_RUNNER_DIR} (hostside-check is not the runner and does not look beside itself); set cap_front to name the file if it is elsewhere"
                ));
            }
            report.skipped_note(Some(path), format!("{path}: the checks that need the runner's file were skipped: it did not pass its own check"));
            Loaded::Failed
        }
    }
}

/// The gateway's file, through its own `load_for` with its user's uid (its `conf_dir` fragments
/// included): owned by root or by that user, as the gateway's own `--check-config` takes it. The
/// credential files are not read: as root that would be the wrong user's answer (the gateway's
/// own `--check-config`, as its user, is `scripts/install.sh --check`'s).
fn own_check_gateway(path: &str, gateway_uid: u32, conf_dir_flag: Option<&str>, report: &mut Report) -> Loaded<GatewayConfig> {
    let Some(text) = read_optional(
        path,
        GATEWAY_READER,
        "the gateway's file",
        GATEWAY_CHECKS,
        conf_dir_flag,
        report,
    ) else {
        if let Some(flag) = conf_dir_flag {
            report.note(None, format!("--gateway-conf-dir {flag} was not used: the gateway's file is not there"));
        }
        return Loaded::Missing;
    };
    let loaded = match report.users {
        Some(users) => {
            // A conf_dir's fragments are not read off the host, so the menu is not whole, and
            // nothing is judged against it: the file is not loaded, and the checks that need
            // the gateway's menu are skipped as a block. Its text is still held to what the host
            // refuses from the text alone (a NUL).
            let table = text.parse::<toml::Table>().ok();
            let key = table.as_ref().and_then(|t| t.get("conf_dir"));
            let dir = key.and_then(|v| v.as_str().map(String::from));
            if let Some(dir) = &dir {
                if dir.contains('\0') {
                    // What the host's own check says of it: its metadata call refuses a NUL at once.
                    let why = std::fs::symlink_metadata(dir).err().map_or_else(String::new, |e| e.to_string());
                    report.error(path, format!("{path}: {dir}: {why}"));
                    report.skipped_note(Some(path), format!("{path}: the checks that need the gateway's file were skipped: it did not pass its own check"));
                    if let Some(flag) = conf_dir_flag {
                        report.note(None, format!("--gateway-conf-dir {flag} was not used: the file's conf_dir is refused before any fragment is read"));
                    }
                    return Loaded::Failed;
                }
            }
            let user = |name: &str| hostside_gateway::config::user_cstring(name).map(|_| users.uid(name));
            match (&dir, conf_dir_flag) {
                (Some(dir), Some(flag)) => {
                    let mut listed = false;
                    let loaded = GatewayConfig::load_off_host_with_fragments(Path::new(path), Path::new(flag), &mut listed, &user);
                    // Said when the directory could be listed, whether or not a fragment then failed:
                    // nothing is said of a directory that could not be.
                    if listed {
                        report.note(Some(path), format!(
                            "{path}: the gateway's fragments are taken from {flag} (--gateway-conf-dir), in place of the conf_dir {dir} the file names; their owner and mode are not looked at"
                        ));
                        report.paths.push("the gateway's file (owner) and its fragments (owner and mode)".to_string());
                    } else {
                        report.paths.push("the gateway's file (owner and mode)".to_string());
                    }
                    loaded
                }
                (Some(dir), None) => {
                    report.skipped_note(Some(path), format!(
                        "{path}: conf_dir {dir}: its fragments were not read off-host, so this file was not checked at all: its own rules and every comparison that needs it (the grants against its menu, the capability sockets) were skipped"
                    ));
                    report.paths.push("the gateway's file's conf_dir".to_string());
                    report.unchecked.push("the gateway's file");
                    return Loaded::Missing;
                }
                (None, flag) => {
                    if let Some(flag) = flag {
                        if table.is_some() && key.is_none() {
                            report.error(path, format!("{path}: --gateway-conf-dir {flag}: the file names no conf_dir, so there is nothing for the directory to stand in for"));
                        } else {
                            // Not TOML, or a conf_dir that is no string: the file's own error is the one.
                            report.note(None, format!("--gateway-conf-dir {flag} was not used: the gateway's file is not TOML with a conf_dir that is a string"));
                        }
                    }
                    report.paths.push("the gateway's file (owner and mode)".to_string());
                    GatewayConfig::load_off_host(Path::new(path), &user)
                }
            }
        }
        None => GatewayConfig::load_for(Path::new(path), gateway_uid),
    };
    match loaded {
        Ok(cfg) => {
            report.passed(format!(
                "{path}: the gateway's own rules hold ({} capabilities, {} upstreams)",
                cfg.capabilities.len(),
                cfg.upstreams.len()
            ));
            for line in &cfg.warnings {
                report.warning(path, line.clone());
            }
            // The two warnings its `--check-config` prints from here: said shorter.
            for name in hostside_gateway::net::Net::private(&cfg.upstreams) {
                report.warning(path, format!("{path}: upstreams.{name} sets allow_private: reached without the address rule, and perhaps without TLS"));
            }
            for name in cfg.pulls_without_head_key() {
                report.warning(path, format!("{path}: capabilities.{name} opens pull requests without github_pull_head_key: a caller may open one from any branch"));
            }
            Loaded::There(cfg)
        }
        Err(problems) => {
            for p in problems {
                report.error(path, with_path(path, &p));
            }
            report.skipped_note(Some(path), format!("{path}: the checks that need the gateway's file were skipped: it did not pass its own check"));
            Loaded::Failed
        }
    }
}

/// A program's own problem with its file, naming the file once: the programs' problems begin
/// with the path, or with the path as Rust quotes it, or with neither (the runner's and the
/// gateway's rules name a key alone, as their `--check-config` prints them).
fn with_path(path: &str, problem: &str) -> String {
    let starts = [format!("{path}:"), format!("{path:?}:")];
    if starts.iter().any(|p| problem.starts_with(p.as_str())) {
        problem.to_string()
    } else {
        format!("{path}: {problem}")
    }
}

//! `hostside-check --off-host` (HS-171), the binary end to end: the repository's own configs pass
//! it with none of their users on this machine, what lives between the files is still found, a
//! name is still one user however often it is written, and without the flag nothing changed.
//! The test never depends on which users or files this machine has: no name here is a user, and
//! no path of a config is looked at.

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// stdout, stderr and the exit of the binary, run in `dir`.
fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hostside-check")).args(args).current_dir(dir).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `--off-host` on the three files `dir` (of the repository) holds, relative to the repository's root.
fn off_host(dir: &str) -> (Option<i32>, String, String) {
    let g = format!("{dir}/hostside-gateway.toml");
    let (b, r) = (format!("{dir}/config.toml"), format!("{dir}/runner.toml"));
    run(&root(), &["--off-host", "--broker", &b, "--runner", &r, "--gateway", &g])
}

/// The last line says the check was partial, in the words a person greps for.
fn assert_partial(out: &str) {
    let last = out.lines().last().unwrap();
    assert!(
        last.starts_with("hostside-check: ") && last.contains("partial") && last.contains("--off-host") && last.contains("still owed"),
        "{last}"
    );
}

#[test]
fn the_examples_and_deploy_pass_off_host_with_none_of_their_users_here() {
    for dir in [
        "examples/01-run-commands",
        "examples/02-install-dependencies",
        "examples/03-open-a-pull-request",
        "examples/04-model-cli",
        "deploy",
    ] {
        let (code, out, err) = off_host(dir);
        assert_eq!(code, Some(0), "{dir}: {out}{err}");
        assert!(!out.contains("error:") && !out.contains("no such user"), "{dir}: {out}");
        assert_partial(&out);
        // Every kind said, once, with its count: the users the files name, the runner's paths.
        assert_eq!(out.matches("note: off-host: ").count(), 3, "{dir}: {out}");
        assert!(out.contains(" users not looked up (") || out.contains(" user not looked up ("), "{dir}: {out}");
        assert!(out.contains(" paths not looked at (jailer, firecracker, proxy, kernel"), "{dir}: {out}");
        assert!(out.contains("2 subordinate id files not read (/etc/subuid, /etc/subgid)"), "{dir}: {out}");
    }
}

#[test]
fn what_off_host_says_of_deploy_is_pinned() {
    let (code, out, _) = off_host("deploy");
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        out,
        "ok: deploy/config.toml: the broker's own rules hold (3 client(s), 1 runner(s))\n\
         ok: deploy/runner.toml: the runner's own rules hold\n\
         note: deploy/hostside-gateway.toml: conf_dir /etc/hostside-gateway/conf.d: its fragments were not read off-host, so this file was not checked at all: its own rules and every comparison that needs it (the grants against its menu, the capability sockets) were skipped\n\
         note: off-host: 3 users not looked up (assistant-watch, chatbot, hostside)\n\
         note: off-host: 7 paths not looked at (jailer, firecracker, proxy, kernel, …): whether each is there, whose it is, its mode and its filesystem\n\
         note: off-host: 2 subordinate id files not read (/etc/subuid, /etc/subgid): the runner's uids and gids were not set against the host's ranges\n\
         hostside-check: no errors, no warnings; 1 note said what was not checked; not checked at all: the gateway's file; partial (--off-host): what only the host can answer was not looked at, and the host's own run of hostside-check, without --off-host, is still owed\n"
    );
}

/// The three files of an example, copied to a temp directory, one text changed in one of them.
struct Trio {
    dir: tempfile::TempDir,
}

impl Trio {
    fn of(example: &str) -> Trio {
        let dir = tempfile::tempdir().unwrap();
        for f in ["config.toml", "runner.toml", "hostside-gateway.toml"] {
            std::fs::copy(root().join(example).join(f), dir.path().join(f)).unwrap();
        }
        Trio { dir }
    }

    fn change(&self, file: &str, from: &str, to: &str) {
        let p = self.dir.path().join(file);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains(from), "{from:?} is not in {file}");
        std::fs::write(&p, text.replacen(from, to, 1)).unwrap();
    }

    fn append(&self, file: &str, text: &str) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(self.dir.path().join(file)).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn run(&self, flag: &[&str]) -> (Option<i32>, String, String) {
        let mut args = flag.to_vec();
        args.extend(["--broker", "config.toml", "--runner", "runner.toml", "--gateway", "hostside-gateway.toml"]);
        run(self.dir.path(), &args)
    }
}

#[test]
fn a_finding_between_the_files_is_found_and_is_an_error_off_host() {
    const EXAMPLE: &str = "examples/03-open-a-pull-request";
    // The files as they are: nothing found.
    let (code, out, err) = Trio::of(EXAMPLE).run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}{err}");
    // A misspelt grant.
    let t = Trio::of(EXAMPLE);
    t.change("config.toml", "[clients.assistant.grants.\"git.push\"]", "[clients.assistant.grants.\"git.puush\"]");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("error: config.toml: clients.assistant.grants.\"git.puush\": not on the gateway's menu (has: "),
        "{out}"
    );
    assert_partial(&out);
    // A size over the runner's.
    let t = Trio::of(EXAMPLE);
    t.append("runner.toml", "\n[limits]\nmem_mib_max = 64\n");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("error: config.toml: clients.assistant.mem_mib_max: "), "{out}");
    assert!(out.contains("more than the runner's limits.mem_mib_max (64)"), "{out}");
    // A socket that is not the other file's.
    let t = Trio::of(EXAMPLE);
    t.change("hostside-gateway.toml", "front_sock = \"/run/hostside-gateway/front.sock\"", "front_sock = \"/run/hostside-gateway/other.sock\"");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("error: runner.toml: cap_front_sock: /run/hostside-gateway/front.sock is not the gateway's listen.front_sock (/run/hostside-gateway/other.sock)"), "{out}");
    // A rule inside one file: the runner's firecracker is not named `firecracker`.
    let t = Trio::of(EXAMPLE);
    t.change("runner.toml", "firecracker = \"/opt/hostside-runner/firecracker\"", "firecracker = \"/opt/hostside-runner/fc\"");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("firecracker: /opt/hostside-runner/fc is not a file named `firecracker`"), "{out}");
}

#[test]
fn without_the_flag_an_unknown_user_is_still_an_error_and_with_it_a_note() {
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("config.toml", "uid = \"assistant\"", "uid = \"no-such-user-hs171\"");
    let (code, out, _) = t.run(&[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("error: config.toml: client assistant: no such user \"no-such-user-hs171\""), "{out}");
    assert!(!out.contains("off-host") && !out.contains("partial"), "no flag, no new words: {out}");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("note: off-host: 3 users not looked up (no-such-user-hs171, hostside, hostside-gateway)"), "{out}");
}

#[test]
fn off_host_a_name_is_one_user_and_two_names_are_two() {
    const CONTROL: &str = "\n[control]\nlisten = { path = \"/run/hostside/control/api.sock\", uid = \"%\" }\n";
    // The control socket on a client's uid, by one name: refused, naming the user and not a number.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", &CONTROL.replace('%', "assistant"));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("error: config.toml: control: user \"assistant\" is also the uid of client assistant: anything on that uid could reach the control socket"),
        "{out}"
    );
    assert!(!out.contains("4026531840") && !out.contains("uid 40"), "no number of ours in a line: {out}");
    // Another name: nothing.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", &CONTROL.replace('%', "operator"));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    // The same, on the host's side: root is 0 anywhere, so `root` is no client's.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", &CONTROL.replace('%', "root"));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    // The gateway's host callers: two callers on one name are one uid; two names are two; root is refused.
    let caller = |name: &str, uid: &str| format!("\n[host_callers.{name}]\nlisten = {{ path = \"/run/hostside-gateway/{name}.sock\", uid = \"{uid}\" }}\n");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("hostside-gateway.toml", &(caller("a", "tickets") + &caller("b", "tickets")));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("host_callers.b.listen.uid: host caller a has it"), "{out}");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("hostside-gateway.toml", &(caller("a", "tickets") + &caller("b", "billing")));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("note: off-host: 5 users not looked up (assistant, hostside, hostside-gateway, tickets, …)"), "{out}");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("hostside-gateway.toml", &caller("a", "root"));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("host_callers.a.listen.uid: not root"), "{out}");
}

#[test]
fn off_host_never_looks_at_a_path_or_an_owner() {
    // A runner whose every path is nowhere, and a gateway file that is writable by others (the
    // gateway's own check refuses that on its host): neither is looked at.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("runner.toml", "kernel = \"/var/lib/hostside-runner/images/vmlinux-6.18.62\"", "kernel = \"/nonexistent-hs171/vmlinux\"");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(t.dir.path().join("hostside-gateway.toml"), std::fs::Permissions::from_mode(0o666)).unwrap();
    let (code, out, err) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("note: off-host: 8 paths not looked at (jailer, firecracker, proxy, kernel, …)"), "{out}");
    // Without it, the same files are refused: the kernel is not there, the gateway's file is open.
    let (code, out, _) = t.run(&["--gateway-user", "0"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("kernel: /nonexistent-hs171/vmlinux: "), "{out}");
}

#[test]
fn off_host_is_refused_beside_the_flags_it_would_ignore() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["--off-host", "--tmpfiles"][..],
        &["--tmpfiles", "--off-host"][..],
        &["--off-host", "--off-host"][..],
        &["--off-host", "--gateway-user", "x"][..],
    ] {
        let (code, out, err) = run(dir.path(), args);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}: {err}");
        assert!(err.contains("usage:") && err.contains("--off-host"), "{err}");
    }
    // The usage line and --help name it.
    let (_, out, _) = run(dir.path(), &["--help"]);
    assert!(out.contains("  --off-host "), "{out}");
}

#[test]
fn a_file_that_is_not_there_is_still_exit_2_off_host() {
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(dir.path(), &["--off-host", "--broker", "missing.toml"]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("missing.toml: not there"), "{err}");
}

/// A kernel behind a directory this user cannot enter: the runner's check says who tried and who
/// reads it in service. Not root: root enters any directory.
#[test]
fn a_denied_path_says_who_tried_and_who_reads_it() {
    use std::os::unix::fs::PermissionsExt;
    let id = Command::new("id").arg("-u").output().unwrap();
    let uid = String::from_utf8_lossy(&id.stdout).trim().to_string();
    if uid == "0" {
        return;
    }
    let t = Trio::of("examples/03-open-a-pull-request");
    let locked = t.dir.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    t.change("runner.toml", "kernel = \"/var/lib/hostside-runner/images/vmlinux-6.18.62\"", &format!("kernel = \"{}/vmlinux\"", locked.display()));
    let (_, out, _) = t.run(&["--gateway-user", &uid]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        out.contains(&format!("Permission denied (os error 13): this check ran as uid {uid}; in service the runner (root) reads it, so run the check as that user")),
        "{out}"
    );
}

#[test]
fn a_name_the_daemons_refuse_from_its_text_alone_is_refused_off_host() {
    // A NUL cannot go to getpwnam: every daemon refuses it without a look at the host.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("config.toml", "uid = \"assistant\"", "uid = \"bad\\u0000name\"");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("error: config.toml: client assistant: bad user name \"bad\\0name\""), "{out}");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("hostside-gateway.toml", "\n[host_callers.dev]\nlisten = { path = \"/run/hostside-gateway/dev.sock\", uid = \"bad\\u0000name\" }\n");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("host_callers.dev.listen.uid: user \"bad\\0name\": a NUL in it"), "{out}");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("runner.toml", "cap_service_uid = \"hostside-gateway\"", "cap_service_uid = \"bad\\u0000name\"");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("cap_service_uid: bad\u{0}name: a NUL in the user name"), "{out}");
    // And a path with a NUL, which the host's stat refuses from its bytes alone.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("runner.toml", "kernel = \"/var/lib/hostside-runner/images/vmlinux-6.18.62\"", "kernel = \"/var/lib/bad\\u0000path\"");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("kernel: /var/lib/bad\u{0}path: a path with a NUL byte"), "{out}");
}

#[test]
fn a_number_written_in_a_file_is_never_taken_for_a_name() {
    // The control socket's uid is the number a name would have been given first: no clash.
    let t = Trio::of("examples/03-open-a-pull-request");
    let first = hostside_check::Users::FIRST;
    t.append("config.toml", &format!("\n[control]\nlisten = {{ path = \"/run/hostside/control/api.sock\", uid = {first} }}\n"));
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains("error:"), "{out}");
}

#[test]
fn users_written_as_numbers_and_as_names_where_they_are_compared_are_said() {
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", "\n[control]\nlisten = { path = \"/run/hostside/control/api.sock\", uid = 12345 }\n");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("note: off-host: 1 user is written as numbers (12345) and 1 as names (assistant): whether a name is one of those numbers was not judged\n"),
        "{out}"
    );
    // root is the number 0, and a host caller's name beside it makes the gateway's set mixed.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("hostside-gateway.toml", "\n[host_callers.a]\nlisten = { path = \"/run/hostside-gateway/a.sock\", uid = 1234 }\n[host_callers.b]\nlisten = { path = \"/run/hostside-gateway/b.sock\", uid = \"tickets\" }\n");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("note: off-host: 1 user is written as numbers (1234) and 1 as names (tickets): whether"), "{out}");
    // Only names, or only numbers: no note. The example as it is has one client and no control.
    let (code, out, _) = Trio::of("examples/03-open-a-pull-request").run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains("written as numbers"), "{out}");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", "\n[control]\nlisten = { path = \"/run/hostside/control/api.sock\", uid = \"operator\" }\n");
    let (_, out, _) = t.run(&["--off-host"]);
    assert!(!out.contains("written as numbers"), "{out}");
}

const CONF_NOTE: &str = "its fragments were not read off-host, so this file was not checked at all: its own rules and every comparison that needs it (the grants against its menu, the capability sockets) were skipped";

/// The example's gateway file with a `conf_dir` line on top and `extra` at the end.
fn with_conf_dir(t: &Trio, dir: &str, extra: &str) {
    let gw = t.dir.path().join("hostside-gateway.toml");
    let text = std::fs::read_to_string(&gw).unwrap();
    std::fs::write(&gw, format!("conf_dir = \"{dir}\"\n{text}{extra}")).unwrap();
}

#[test]
fn with_a_conf_dir_the_gateways_menu_is_not_compared_at_all_off_host() {
    // One note, exit 0, no line about a grant, no `ok:` that claims the gateway's rules hold; and
    // the directory is not read, here or not.
    let t = Trio::of("examples/03-open-a-pull-request");
    let conf = t.dir.path().join("conf.d");
    std::fs::create_dir(&conf).unwrap();
    with_conf_dir(&t, conf.to_str().unwrap(), "");
    t.append("config.toml", "\n[clients.assistant.grants.\"notes.read\"]\n");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains(&format!("note: hostside-gateway.toml: conf_dir {}: {CONF_NOTE}", conf.display())), "{out}");
    assert!(!out.contains("notes.read") && !out.contains("ok: hostside-gateway.toml"), "{out}");
    // Codex's reproductions: an upstream no fragment is read for, a name no fragment could define,
    // and a capability the main file alone could refuse: none is judged, none is an error.
    let extra = "\n[capabilities.\"notes.read\"]\nkind = \"backend\"\nupstream = \"Bad!\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/read\"]\n[capabilities.\"p.push\"]\nkind = \"git_push\"\nupstream = \"fragment\"\npermissions = { contents = \"read\" }\n";
    let t = Trio::of("examples/03-open-a-pull-request");
    with_conf_dir(&t, "/nonexistent-hs171/conf.d", extra);
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(out.matches("conf_dir /nonexistent-hs171/conf.d").count(), 1, "{out}");
    assert!(!out.contains("ok: hostside-gateway.toml") && !out.contains("error:"), "{out}");
    // The same files without the conf_dir line are fully judged: the capabilities are errors, and a misspelt grant is.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("config.toml", "[clients.assistant.grants.\"git.push\"]", "[clients.assistant.grants.\"git.puush\"]");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("clients.assistant.grants.\"git.puush\": not on the gateway's menu"), "{out}");
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("hostside-gateway.toml", extra);
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("no upstream"), "{out}");
}

#[test]
fn with_a_conf_dir_nothing_of_the_gateways_file_is_judged_and_the_last_line_counts_it() {
    // Codex's: a relative db_path and two listeners on one path pass off-host with a conf_dir (the
    // file is not checked at all, said so), and are errors without it.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.change("hostside-gateway.toml", "db_path = \"/var/lib/hostside-gateway/audit.db\"", "db_path = \"relative\"");
    t.change("hostside-gateway.toml", "register_sock = \"/run/hostside-gateway/register.sock\"", "register_sock = \"/run/hostside-gateway/front.sock\"");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("db_path: not an absolute path") && out.contains("is another listener's path"), "{out}");
    with_conf_dir(&t, "/nonexistent-hs171/conf.d", "");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains(&format!("conf_dir /nonexistent-hs171/conf.d: {CONF_NOTE}")), "{out}");
    assert!(out.lines().last().unwrap().contains("1 note said what was not checked"), "{out}");
}

#[test]
fn a_conf_dir_with_a_nul_is_refused_off_host_as_the_host_refuses_it() {
    let t = Trio::of("examples/03-open-a-pull-request");
    with_conf_dir(&t, "/bad\\u0000path", "");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("error: hostside-gateway.toml: /bad\u{0}path: file name contained an unexpected NUL byte"), "{out}");
}

#[test]
fn a_user_no_client_has_is_not_said_when_names_and_numbers_are_compared() {
    // Codex's fourth: the broker's "no client has uid 12345" would come from made-up numbers.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", "\n[control]\nlisten = { path = \"/run/hostside/control/api.sock\", uid = 12345 }\nshare_client_uid = true\n");
    let (code, out, _) = t.run(&["--off-host"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains("no client has"), "{out}");
    assert!(out.contains("written as numbers (12345)"), "{out}");
    // With names alone the message is true and is said.
    let t = Trio::of("examples/03-open-a-pull-request");
    t.append("config.toml", "\n[control]\nlisten = { path = \"/run/hostside/control/api.sock\", uid = \"operator\" }\nshare_client_uid = true\n");
    let (_, out, _) = t.run(&["--off-host"]);
    assert!(out.contains("no client has"), "{out}");
}

// --- `--gateway-conf-dir DIR`: the gateway's fragments, read from this machine. ---

/// A fragment that adds a capability and its upstream, as a tool that ships its own menu entry does.
const NOTES_FRAGMENT: &str = "[upstreams.notes]\nkind = \"unix\"\nsocket = \"/run/example-tool/cap.sock\"\ntimeout_secs = 30\n\n[capabilities.\"notes.read\"]\nkind = \"backend\"\nupstream = \"notes\"\ndescription = \"Read this workspace's notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/notes\"]\nceiling = { per_day = 2000, per_minute = 60, concurrent = 4, body_max_bytes = 1024, response_max_bytes = 1048576 }\n";

/// A trio whose gateway names `conf.d` (next to it, with `fragments` written to it, as (file, text)), and
/// the directory.
fn trio_with_fragments(fragments: &[(&str, &str)]) -> (Trio, PathBuf) {
    let t = Trio::of("examples/03-open-a-pull-request");
    let conf = t.dir.path().join("conf.d");
    std::fs::create_dir(&conf).unwrap();
    for (name, text) in fragments {
        std::fs::write(conf.join(name), text).unwrap();
    }
    with_conf_dir(&t, "/etc/hostside-gateway/conf.d", "");
    (t, conf)
}

#[test]
fn the_fragments_given_make_the_gateways_file_whole_off_host() {
    let (t, conf) = trio_with_fragments(&[("notes.toml", NOTES_FRAGMENT)]);
    t.append("config.toml", "\n[clients.assistant.grants.\"notes.read\"]\n");
    let (code, out, err) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{out}{err}");
    // The file is checked: its rules hold, with the capability the fragment defines counted.
    assert!(out.contains("ok: hostside-gateway.toml: the gateway's own rules hold (4 capabilities, 2 upstreams)"), "{out}");
    assert!(!out.contains("not checked at all") && !out.contains("error:"), "{out}");
    // The note names both directories, and says what was not looked at.
    assert!(
        out.contains(&format!(
            "note: hostside-gateway.toml: the gateway's fragments are taken from {} (--gateway-conf-dir), in place of the conf_dir /etc/hostside-gateway/conf.d the file names; their owner and mode are not looked at",
            conf.display()
        )),
        "{out}"
    );
    assert_partial(&out);
    // The directory is counted with the other paths not looked at: one more than without the flag.
    assert!(out.contains("off-host: 8 paths not looked at ("), "{out}");
    // A grant of a capability no fragment and no file defines is found, as a missing one is without a conf_dir.
    let (t, conf) = trio_with_fragments(&[("notes.toml", NOTES_FRAGMENT)]);
    t.append("config.toml", "\n[clients.assistant.grants.\"notes.missing\"]\n");
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("clients.assistant.grants.\"notes.missing\": not on the gateway's menu"), "{out}");
    // Without the fragments, the same grant of the fragment's capability is not on the menu.
    let (t, conf) = trio_with_fragments(&[]);
    t.append("config.toml", "\n[clients.assistant.grants.\"notes.read\"]\n");
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("clients.assistant.grants.\"notes.read\": not on the gateway's menu"), "{out}");
}

#[test]
fn an_empty_directory_of_fragments_is_a_whole_menu_of_the_files_own_entries() {
    let (t, conf) = trio_with_fragments(&[]);
    let (code, out, err) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("ok: hostside-gateway.toml: the gateway's own rules hold (3 capabilities, 1 upstreams)"), "{out}");
}

#[test]
fn a_fragment_that_breaks_a_folding_rule_fails_as_it_does_on_the_host() {
    // A capability the file defines already.
    let dup = "[capabilities.\"git.push\"]\nkind = \"backend\"\nupstream = \"github\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/x\"]\n";
    let (t, conf) = trio_with_fragments(&[("dup.toml", dup)]);
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("dup.toml: capabilities.git.push is defined already"), "{out}");
    // A capability two fragments define.
    let (t, conf) = trio_with_fragments(&[("a.toml", NOTES_FRAGMENT), ("b.toml", NOTES_FRAGMENT)]);
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("b.toml: capabilities.notes.read is defined already"), "{out}");
    // A key a fragment may not hold, and a fragment that is not TOML.
    let (t, conf) = trio_with_fragments(&[("c.toml", "db_path = \"/x\"\n")]);
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("c.toml: a fragment holds [upstreams.*] and [capabilities.*] alone"), "{out}");
    let (t, conf) = trio_with_fragments(&[("d.toml", "= not toml")]);
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("d.toml: "), "{out}");
    // A file that does not end in .toml is not a fragment.
    let (t, conf) = trio_with_fragments(&[("notes.toml.bak", NOTES_FRAGMENT)]);
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("(3 capabilities, 1 upstreams)"), "{out}");
}

#[test]
fn a_directory_that_cannot_be_read_is_an_error_naming_it_and_never_a_skip() {
    let (t, conf) = trio_with_fragments(&[]);
    let missing = conf.join("not-here");
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", missing.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains(&format!("error: hostside-gateway.toml: {}: ", missing.display())), "{out}");
    assert!(out.contains("No such file or directory"), "{out}");
    // Nothing was read, so no note says it was.
    assert!(!out.contains("the gateway's fragments are taken from"), "{out}");
    // A file in place of a directory.
    let file = t.dir.path().join("config.toml");
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", file.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains(&format!("error: hostside-gateway.toml: {}: ", file.display())), "{out}");
    assert!(!out.contains("the gateway's fragments are taken from"), "{out}");
}

#[test]
fn a_gateway_file_that_is_not_toml_or_has_a_conf_dir_that_is_no_string_has_its_own_error_alone() {
    // Not TOML: the check stops at once with its own exit 2, as it does without the flag.
    // A conf_dir that is no string: the file's own error is the only one, and the note says the flag was not used.
    for (text, why, exit) in [("conf_dir = [\n", "not toml", 2), ("conf_dir = 5\n", "no string", 1)] {
        let t = Trio::of("examples/03-open-a-pull-request");
        let conf = t.dir.path().join("conf.d");
        std::fs::create_dir(&conf).unwrap();
        std::fs::write(t.dir.path().join("hostside-gateway.toml"), text).unwrap();
        let (code, out, err) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
        assert_eq!(code, Some(exit), "{why}: {out}{err}");
        assert!(!out.contains("names no conf_dir") && !err.contains("names no conf_dir"), "{why}: {out}{err}");
        if exit == 2 {
            // The note comes before the exit, and the file's own error after it.
            assert!(out.contains("was not used: the check ended before the gateway's fragments were read, as the error below says"), "{why}: {out}");
        }
        if exit == 1 {
            assert!(out.contains("error: hostside-gateway.toml"), "{why}: {out}");
            assert!(out.contains("was not used: the gateway's file is not TOML with a conf_dir that is a string"), "{why}: {out}");
            assert_eq!(out.matches("error:").count(), 1, "{why}: {out}");
        } else {
            assert!(err.contains("not TOML"), "{why}: {err}");
        }
    }
}

#[test]
fn a_file_with_no_conf_dir_is_an_error_when_a_directory_is_given() {
    let t = Trio::of("examples/03-open-a-pull-request");
    let conf = t.dir.path().join("conf.d");
    std::fs::create_dir(&conf).unwrap();
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("error: hostside-gateway.toml: --gateway-conf-dir "), "{out}");
    assert!(out.contains("the file names no conf_dir"), "{out}");
}

#[test]
fn with_no_gateway_file_the_directory_given_is_said_not_to_be_used() {
    let t = Trio::of("examples/03-open-a-pull-request");
    std::fs::remove_file(t.dir.path().join("hostside-gateway.toml")).unwrap();
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", "/nonexistent-hs174"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("note: --gateway-conf-dir /nonexistent-hs174 was not used: the gateway's file is not there"), "{out}");
}

#[test]
fn the_directory_flag_is_refused_where_it_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    for (args, says) in [
        (&["--gateway-conf-dir", "/x"][..], "on the host, the conf_dir the gateway's file names is what is read"),
        (&["--tmpfiles", "--gateway-conf-dir", "/x"][..], "--gateway-conf-dir is not read with --tmpfiles"),
        (&["--off-host", "--gateway-conf-dir", "/x", "--gateway-conf-dir", "/y"][..], "--gateway-conf-dir is given twice"),
        (&["--off-host", "--gateway-conf-dir"][..], "--gateway-conf-dir needs a directory"),
    ] {
        let (code, out, err) = run(dir.path(), args);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}: {err}");
        assert!(err.contains("usage:") && err.contains(says), "{args:?}: {err}");
    }
    let (_, out, _) = run(dir.path(), &["--help"]);
    assert!(out.contains("  --gateway-conf-dir DIR"), "{out}");
}

#[test]
fn a_nul_in_the_conf_dir_is_refused_with_the_flag_as_without_it() {
    let t = Trio::of("examples/03-open-a-pull-request");
    let conf = t.dir.path().join("conf.d");
    std::fs::create_dir(&conf).unwrap();
    with_conf_dir(&t, "/bad\\u0000path", "");
    let (_, plain, _) = t.run(&["--off-host"]);
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    // The error and the skip note are as without the flag; one note more says the flag was not used.
    let said = "note: --gateway-conf-dir ";
    assert_eq!(out.matches(said).count(), 1, "{out}");
    assert!(out.contains("was not used: the file's conf_dir is refused before any fragment is read"), "{out}");
    let without: String = out.lines().filter(|l| !l.starts_with(said)).map(|l| format!("{l}\n")).collect();
    assert_eq!(without, plain);
}

#[test]
fn a_broker_or_runner_file_that_ends_the_run_early_says_the_flag_was_not_used() {
    for file in ["config.toml", "runner.toml"] {
        let t = Trio::of("examples/03-open-a-pull-request");
        let conf = t.dir.path().join("conf.d");
        std::fs::create_dir(&conf).unwrap();
        std::fs::write(t.dir.path().join(file), "x = [\n").unwrap();
        let (code, out, err) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
        assert_eq!(code, Some(2), "{file}: {out}{err}");
        assert!(out.contains("was not used: the check ended before the gateway's fragments were read"), "{file}: {out}");
        assert!(err.contains("not TOML"), "{file}: {err}");
    }
}

#[test]
fn a_fragment_that_is_not_a_regular_file_is_refused_as_on_the_host_and_never_waited_on() {
    use std::os::unix::fs::symlink;
    let (t, conf) = trio_with_fragments(&[]);
    symlink("/dev/null", conf.join("null.toml")).unwrap();
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains(&format!("error: hostside-gateway.toml: {}: not a regular file", conf.join("null.toml").display())), "{out}");
    // The directory is listed, so the note is there; the fragment's own error follows it.
    assert!(out.contains("the gateway's fragments are taken from"), "{out}");

    let (t, conf) = trio_with_fragments(&[]);
    std::fs::create_dir(conf.join("d.toml")).unwrap();
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains(&format!("{}: not a regular file", conf.join("d.toml").display())), "{out}");

    let (t, conf) = trio_with_fragments(&[]);
    let fifo = conf.join("x.toml");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let (code, out, _) = t.run(&["--off-host", "--gateway-conf-dir", conf.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains(&format!("{}: not a regular file", fifo.display())), "{out}");
}

const FILES: [(&str, &str, &str, &str); 3] = [
    ("--broker", "config.toml", "the broker's file", "the broker's own rules and every comparison between the files"),
    ("--runner", "runner.toml", "the runner's file", "capabilities at the runner, the capability sockets, bundles, sizes and timeouts"),
    ("--gateway", "hostside-gateway.toml", "the gateway's file", "grants against the menu, their scope and limits, and the capability sockets"),
];

/// The note for a file whose flag was not given, as it reads.
fn not_given_note(flag: &str, what: &str, checks: &str) -> String {
    format!("note: {flag} was not given: {what} was not read, and the checks that need it were skipped ({checks}); {flag} PATH gives it\n")
}

#[test]
fn off_host_reads_only_the_files_given_and_says_each_one_it_did_not_read() {
    // Whatever this machine has at /etc/hostside, /etc/hostside-gateway or an old default path, no
    // run here reads it: every output below is the same on a machine with none and on one with
    // unreadable files there (the compiled-in default paths cannot be pointed elsewhere, so the
    // property is that no output or exit depends on them).
    for mask in 1u8..8 {
        let given: Vec<_> = (0..3).filter(|i| mask & (1 << i) != 0).collect();
        let t = Trio::of("examples/03-open-a-pull-request");
        let mut args = vec!["--off-host"];
        for &i in &given {
            args.extend([FILES[i].0, FILES[i].1]);
        }
        let (code, out, err) = run(t.dir.path(), &args);
        assert_eq!(code, Some(0), "{args:?}: {out}{err}");
        assert_eq!(err, "", "{args:?}");
        assert!(!out.contains("/etc/hostside"), "{args:?}: {out}");
        let mut named = vec![];
        for (i, (flag, _, what, checks)) in FILES.iter().enumerate() {
            let note = not_given_note(flag, what, checks);
            if given.contains(&i) {
                assert!(!out.contains(&format!("note: {flag} was not given")), "{args:?}: {out}");
            } else {
                assert_eq!(out.matches(&note).count(), 1, "{args:?}: {out}");
                named.push(*what);
            }
        }
        let last = out.lines().last().unwrap();
        assert_eq!(last.contains("not checked at all: "), !named.is_empty(), "{args:?}: {last}");
        if !named.is_empty() {
            let said = format!("; {} said what was not checked; not checked at all: {}; partial (--off-host)", counted_notes(&out, named.len()), named.join(", "));
            assert!(last.starts_with("hostside-check: no errors, no warnings") && last.contains(&said), "{args:?}: {last}");
        }
        assert_partial(&out);
        // The files given are checked as before: the broker's own rules hold line is there.
        assert_eq!(out.contains("ok: config.toml: the broker's own rules hold"), given.contains(&0), "{args:?}: {out}");
        assert_eq!(out.contains("ok: runner.toml: the runner's own rules hold"), given.contains(&1), "{args:?}: {out}");
        assert_eq!(out.contains("ok: hostside-gateway.toml: the gateway's own rules hold"), given.contains(&2), "{args:?}: {out}");
    }
}

/// The count the last line gives for the notes that said what was not checked: the notes for the
/// files not given, and the gateway's conf_dir note when it is there.
fn counted_notes(out: &str, not_given: usize) -> String {
    let n = not_given + out.matches("so this file was not checked at all").count();
    if n == 1 { "1 note".to_string() } else { format!("{n} notes") }
}

#[test]
fn off_host_with_none_of_the_three_files_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&["--off-host"][..], &["--off-host", "--gateway-conf-dir", "/x"][..]] {
        let (code, out, err) = run(dir.path(), args);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}");
        assert!(
            err.starts_with("hostside-check: --off-host reads only the files it is given, and none is: give at least one of --broker, --runner and --gateway\nusage:"),
            "{err}"
        );
    }
}

#[test]
fn a_file_given_and_missing_is_still_exit_2_and_a_file_not_given_is_never_looked_for() {
    let t = Trio::of("examples/03-open-a-pull-request");
    let (code, out, err) = run(t.dir.path(), &["--off-host", "--runner", "config.toml", "--gateway", "nothere.toml"]);
    // The runner's file is the broker's text: its own rules refuse it; the gateway's is not there.
    // Exit 1: an error found, not a file that cannot be read. The runner failed its own check, so
    // it has its error; the broker was not given and the gateway is not there: both are named.
    assert_eq!(code, Some(1), "{out}{err}");
    assert_eq!(
        out.lines().last().unwrap(),
        "hostside-check: 1 error, no warnings; 3 notes said what was not checked; not checked at all: the broker's file, the gateway's file; partial (--off-host): what only the host can answer was not looked at, and the host's own run of hostside-check, without --off-host, is still owed"
    );
    let (code, out, err) = run(t.dir.path(), &["--off-host", "--broker", "missing.toml", "--runner", "runner.toml"]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("missing.toml: not there"), "{err}");
}

#[test]
fn the_conf_dir_flag_without_the_gateway_is_said_not_to_be_used() {
    let t = Trio::of("examples/03-open-a-pull-request");
    let (code, out, err) = run(t.dir.path(), &["--off-host", "--broker", "config.toml", "--gateway-conf-dir", "/nonexistent-hs182"]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("note: --gateway-conf-dir /nonexistent-hs182 was not used: --gateway was not given\n"), "{out}");
}

#[test]
fn the_last_line_names_what_was_not_checked() {
    const PARTIAL: &str = "; partial (--off-host): what only the host can answer was not looked at, and the host's own run of hostside-check, without --off-host, is still owed\n";
    let all = ["--broker", "config.toml", "--runner", "runner.toml", "--gateway", "hostside-gateway.toml"];
    let last = |t: &Trio, extra: &[&str], args: &[&str]| {
        let mut a = vec!["--off-host"];
        a.extend(extra);
        a.extend(args);
        let (code, out, err) = run(t.dir.path(), &a);
        assert_eq!(code, Some(0), "{out}{err}");
        format!("{}\n", out.lines().last().unwrap())
    };
    // All three checked: the last line is as before.
    let t = Trio::of("examples/03-open-a-pull-request");
    assert_eq!(last(&t, &[], &all), format!("hostside-check: no errors, no warnings{PARTIAL}"));
    // The gateway's file with a conf_dir and no fragments.
    with_conf_dir(&t, "/nonexistent-hs182/conf.d", "");
    assert_eq!(
        last(&t, &[], &all),
        format!("hostside-check: no errors, no warnings; 1 note said what was not checked; not checked at all: the gateway's file{PARTIAL}")
    );
    // The fragments given: the file is checked, so nothing is named.
    let conf = t.dir.path().join("conf.d");
    std::fs::create_dir(&conf).unwrap();
    let with_dir = last(&t, &["--gateway-conf-dir", conf.to_str().unwrap()], &all);
    assert!(!with_dir.contains("not checked at all"), "{with_dir}");
    // The runner's flag not given.
    let t = Trio::of("examples/03-open-a-pull-request");
    assert_eq!(
        last(&t, &[], &["--broker", "config.toml", "--gateway", "hostside-gateway.toml"]),
        format!("hostside-check: no errors, no warnings; 1 note said what was not checked; not checked at all: the runner's file{PARTIAL}")
    );
    // Given and not there: the runner's, then the gateway's.
    let t2 = Trio::of("examples/03-open-a-pull-request");
    std::fs::remove_file(t2.dir.path().join("runner.toml")).unwrap();
    std::fs::remove_file(t2.dir.path().join("hostside-gateway.toml")).unwrap();
    let line = last(&t2, &[], &all);
    assert!(line.starts_with("hostside-check: no errors, no warnings; 2 notes said what was not checked; not checked at all: the runner's file, the gateway's file; partial (--off-host)"), "{line}");
    // Both.
    with_conf_dir(&t, "/nonexistent-hs182/conf.d", "");
    assert_eq!(
        last(&t, &[], &["--broker", "config.toml", "--gateway", "hostside-gateway.toml"]),
        format!("hostside-check: no errors, no warnings; 2 notes said what was not checked; not checked at all: the runner's file, the gateway's file{PARTIAL}")
    );
}

/// `--json`: every finding of the text, in its order, and nothing else on stdout; the exit is the
/// text's. A finding put back together is its line.
#[test]
fn json_has_the_findings_of_the_text() {
    const EXAMPLE: &str = "examples/03-open-a-pull-request";
    let grant = Trio::of(EXAMPLE);
    grant.change("config.toml", "[clients.assistant.grants.\"git.push\"]", "[clients.assistant.grants.\"git.puush\"]");
    let own = Trio::of(EXAMPLE);
    own.append("config.toml", "\nno_such_key = \"a\\u001b[31m\"\n");
    own.append("runner.toml", "\nno_such_key = 1\n");
    own.append("hostside-gateway.toml", "\nno_such_key = 1\n");
    let gone = Trio::of(EXAMPLE);
    std::fs::remove_file(gone.dir.path().join("runner.toml")).unwrap();
    let not_toml = Trio::of(EXAMPLE);
    not_toml.append("runner.toml", "\n[[[\n");
    let mut exits = Vec::new();
    for (t, flags) in [
        (&Trio::of(EXAMPLE), &["--off-host"][..]),
        (&grant, &["--off-host"]),
        (&own, &["--off-host"]),
        (&own, &[]),
        (&gone, &["--off-host"]),
        (&not_toml, &["--off-host", "--gateway-conf-dir", "nowhere"]),
    ] {
        let (code, text, err) = t.run(flags);
        let (json_code, out, json_err) = t.run(&[flags, &["--json"]].concat());
        assert_eq!((json_code, &json_err), (code, &err), "{out}");
        assert_eq!(out.lines().count(), 1, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        assert_eq!(v["ok"], code == Some(0), "{out}");
        let lines: Vec<String> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| match f["file"].as_str() {
                Some(file) => format!("{}: {file}: {}", f["level"].as_str().unwrap(), f["message"].as_str().unwrap()),
                None => format!("{}: {}", f["level"].as_str().unwrap(), f["message"].as_str().unwrap()),
            })
            .collect();
        // A message of several lines (a TOML error's) is compared joined.
        let mut said: String = text.split_inclusive('\n').filter(|l| !l.starts_with("ok: ") && !l.starts_with("hostside-check: ")).collect();
        if code == Some(2) {
            // The file that ended the run: on stderr in the text, an error in the object too.
            said += &err.replacen("hostside-check: ", "error: ", 1);
        }
        // The runner's own parse error has its path in quotes.
        let said = said.replace("error: \"runner.toml\": ", "error: runner.toml: ");
        assert_eq!(lines.join("\n").trim_end(), said.trim_end());
        exits.push(code);
    }
    assert_eq!(exits, [Some(0), Some(1), Some(1), Some(1), Some(0), Some(2)]);
    let (code, out, err) = run(&root(), &["--tmpfiles", "--json"]);
    assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("--json is not read with --tmpfiles"), "{err}");
}

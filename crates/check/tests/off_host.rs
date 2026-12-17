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
         hostside-check: no errors, no warnings; 1 note said what was not checked; partial (--off-host): what only the host can answer was not looked at, and the host's own run of hostside-check, without --off-host, is still owed\n"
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

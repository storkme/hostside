//! The `hostside-check` binary, end to end, on files of its own: the exit codes, the lines in
//! the daemons' form, and what is said of a file that is not there. As any user: the files are
//! this one's, so the runner's own check (which judges the jail's files root's) refuses them
//! when it is not root, and that is asserted as what it is. The gateway's file is this one's
//! too, so the gateway's user is named as this one (`run`): the default, `hostside-gateway`,
//! is another user's on a host that has it.

use std::path::Path;
use std::process::{Command, Output};

fn test_dir() -> tempfile::TempDir {
    if hostside_runner::linux::is_root() { tempfile::tempdir_in("/root").unwrap() } else { tempfile::tempdir().unwrap() }
}

/// The first line of stdout when the run is not root's: taken off before a test looks, as
/// whether it is there is the host's, not the test's.
const NOT_ROOT: &str =
    "note: not run as root: the three files have three owners, and the runner's check judges its files by theirs. Run it as root\n";

/// The binary's exit, stdout and stderr, the gateway's user being this one.
fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    use std::os::unix::fs::MetadataExt;
    let user = std::fs::metadata(dir).unwrap().uid().to_string();
    let mut all = vec!["--gateway-user", user.as_str()];
    all.extend_from_slice(args);
    run_as(dir, &all)
}

/// [`run`] with the arguments as they are given.
fn run_as(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out: Output = Command::new(env!("CARGO_BIN_EXE_hostside-check"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stdout = stdout.strip_prefix(NOT_ROOT).unwrap_or(&stdout).to_string();
    (
        out.status.code(),
        stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const BROKER: &str = r#"
db_path = ":memory:"
[runners.main]
socket = "/run/hostside-runner/api.sock"
[clients.assistant]
listen = { path = "/run/hostside/assistant/api.sock", uid = 1001 }
[clients.assistant.grants."notes.read"]
"#;

const GATEWAY: &str = r#"
db_path = "/tmp/hostside-gateway/audit.db"
[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
[upstreams.notes]
kind = "unix"
socket = "/run/notes/cap.sock"
[capabilities."notes.read"]
kind = "backend"
upstream = "notes"
methods = ["GET"]
allow_prefixes = ["/read"]
ceiling = { per_day = 100, per_minute = 10, concurrent = 2, body_max_bytes = 1024, response_max_bytes = 65536 }
"#;

const RUNNER_SKIPPED: &str =
    "note: none.toml: not there: the checks that need the runner's file were skipped (capabilities at the runner, the capability sockets, bundles, sizes and timeouts)\n";
const GATEWAY_SKIPPED: &str =
    "note: none.toml: not there: the checks that need the gateway's file were skipped (grants against the menu, their scope and limits, and the capability sockets)\n";
/// Said when the gateway's file is there and its own check refused it.
const GATEWAY_REFUSED: &str =
    "note: gateway.toml: the checks that need the gateway's file were skipped: it did not pass its own check\n";

/// The runner's file, naming files under `dir` for the jail, and a `[limits]` too small for any
/// state filesystem to be warned about.
fn runner_text(dir: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    for name in ["jailer", "firecracker", "hostside-proxy"] {
        let p = bin.join(name);
        std::fs::write(&p, b"#!").unwrap();
        let mut m = std::fs::metadata(&p).unwrap().permissions();
        m.set_mode(0o755);
        std::fs::set_permissions(&p, m).unwrap();
    }
    let img = dir.join("img");
    std::fs::create_dir(&img).unwrap();
    for name in ["vmlinux", "sandbox-base.ext4"] {
        std::fs::write(img.join(name), b"img").unwrap();
    }
    let state = dir.join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    format!(
        "listen = {{ path = \"/run/hostside-runner/api.sock\", uid = \"hostside\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 2\n[limits]\ndisks_max_bytes = 1\nstate_reserve_bytes = 1\n",
        state.display(),
        bin.join("jailer").display(),
        bin.join("firecracker").display(),
        bin.join("hostside-proxy").display(),
        img.join("vmlinux").display(),
        img.join("sandbox-base.ext4").display(),
    )
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    std::fs::write(dir.join(name), text).unwrap();
    name.to_string()
}

#[test]
fn help_and_a_wrong_argument() {
    let dir = test_dir();
    let (code, out, err) = run(dir.path(), &["--help"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.starts_with(
            "hostside-check: the broker's, the runner's and the gateway's configs read together"
        ),
        "{out}"
    );
    assert!(
        out.contains("[--broker PATH] [--runner PATH] [--gateway PATH] [--gateway-user NAME]"),
        "{out}"
    );
    assert!(out.contains("Exit 0 with no error (a warning is none), 1 with an error, 2 for a file that cannot be read"), "{out}");
    for args in [
        vec!["--broke"],
        vec!["--runner"],
        vec!["--broker", ""],
        vec!["--broker", "a", "--broker", "b"],
    ] {
        let (code, _, err) = run(dir.path(), &args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
        assert!(
            err.starts_with("hostside-check: ") && err.contains("usage: hostside-check"),
            "{args:?}: {err}"
        );
    }
    for (args, said) in [
        (vec!["--gateway-user"], "--gateway-user needs a user"),
        (
            vec!["--gateway-user", "a", "--gateway-user", "b"],
            "--gateway-user is given twice",
        ),
    ] {
        let (code, _, err) = run_as(dir.path(), &args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
        assert!(
            err.starts_with(&format!("hostside-check: {said}")),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn a_file_that_is_not_there_or_not_toml_ends_the_run_with_2() {
    let dir = test_dir();
    let (code, out, err) = run(dir.path(), &["--broker", "none.toml"]);
    assert_eq!(code, Some(2));
    assert_eq!(err, "hostside-check: none.toml: not there\n");
    assert!(out.is_empty(), "{out}");
    write(
        dir.path(),
        "broken.toml",
        "db_path = \":memory:\"\n[clients.a\n",
    );
    let (code, out, err) = run(dir.path(), &["--broker", "broken.toml"]);
    assert_eq!(code, Some(2));
    assert!(
        err.starts_with("hostside-check: broken.toml: not TOML: "),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");
    // A runner's or gateway's file that is there and is not TOML is as bad.
    let broker = write(dir.path(), "config.toml", BROKER);
    let (code, _, err) = run(
        dir.path(),
        &[
            "--broker",
            &broker,
            "--runner",
            "none.toml",
            "--gateway",
            "broken.toml",
        ],
    );
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.starts_with("hostside-check: broken.toml: not TOML: "),
        "{err}"
    );
}

#[test]
fn a_config_that_fails_its_own_check_is_not_compared() {
    let dir = test_dir();
    let broker = write(dir.path(), "config.toml", "db_path = \":memory:\"\n[runners.r]\nsocket = \"runner.sock\"\n[clients.a]\nlisten = { path = \"/x/a.sock\", uid = 1 }\n");
    let gateway = write(dir.path(), "gateway.toml", GATEWAY);
    let (code, out, err) = run(
        dir.path(),
        &[
            "--broker",
            &broker,
            "--runner",
            "none.toml",
            "--gateway",
            &gateway,
        ],
    );
    assert!(err.is_empty(), "{err}");
    assert_eq!(
        out,
        format!(
            "error: config.toml: runner r: socket must be an absolute path\n\
             {RUNNER_SKIPPED}\
             ok: gateway.toml: the gateway's own rules hold (1 capabilities, 1 upstreams)\n\
             note: the three configs were not compared: the broker's did not pass its own check\n\
             hostside-check: 1 error, no warnings; 2 notes said what was not checked\n"
        )
    );
    assert_eq!(code, Some(1));
}

#[test]
fn the_grants_are_judged_against_the_menu_without_a_runner() {
    let dir = test_dir();
    let broker = write(dir.path(), "config.toml", BROKER);
    let gateway = write(dir.path(), "gateway.toml", GATEWAY);
    // On the menu: nothing to say, with the runner's file not there.
    let (code, out, err) = run(
        dir.path(),
        &[
            "--broker",
            &broker,
            "--runner",
            "none.toml",
            "--gateway",
            &gateway,
        ],
    );
    assert!(err.is_empty(), "{err}");
    assert_eq!(
        out,
        format!(
            "ok: config.toml: the broker's own rules hold (1 client(s), 1 runner(s))\n\
             {RUNNER_SKIPPED}\
             ok: gateway.toml: the gateway's own rules hold (1 capabilities, 1 upstreams)\n\
             hostside-check: no errors, no warnings; 1 note said what was not checked\n"
        )
    );
    assert_eq!(code, Some(0), "{out}");
    // A grant over the ceiling, and one off the menu: the daemons' line, with the key between.
    let off = BROKER.replace(
        "[clients.assistant.grants.\"notes.read\"]",
        "[clients.assistant.grants.\"notes.read\"]\nlimits = { per_day = 101 }\n[clients.assistant.grants.\"notes.wrie\"]",
    );
    let broker = write(dir.path(), "config.toml", &off);
    let (code, out, err) = run(
        dir.path(),
        &[
            "--broker",
            &broker,
            "--runner",
            "none.toml",
            "--gateway",
            &gateway,
        ],
    );
    assert!(err.is_empty(), "{err}");
    assert_eq!(
        out,
        format!(
            "ok: config.toml: the broker's own rules hold (1 client(s), 1 runner(s))\n\
             {RUNNER_SKIPPED}\
             ok: gateway.toml: the gateway's own rules hold (1 capabilities, 1 upstreams)\n\
             error: config.toml: clients.assistant.grants.\"notes.read\".limits.per_day: over_ceiling: per_day = 101, and the capability's ceiling is 100\n\
             error: config.toml: clients.assistant.grants.\"notes.wrie\": not on the gateway's menu (has: notes.read)\n\
             hostside-check: 2 errors, no warnings; 1 note said what was not checked\n"
        )
    );
    assert_eq!(code, Some(1));
}

#[test]
fn the_runners_own_check_runs_as_its_program_does() {
    use std::os::unix::fs::MetadataExt;
    let dir = test_dir();
    let runner = write(dir.path(), "runner.toml", &runner_text(dir.path()));
    let broker = write(dir.path(), "config.toml", BROKER);
    let (code, out, err) = run(
        dir.path(),
        &[
            "--broker",
            &broker,
            "--runner",
            &runner,
            "--gateway",
            "none.toml",
        ],
    );
    assert!(err.is_empty(), "{err}");
    assert!(
        out.contains("ok: config.toml: the broker's own rules hold"),
        "{out}"
    );
    assert!(out.contains(GATEWAY_SKIPPED), "{out}");
    if hostside_runner::linux::is_root() {
        // The files are root's, as the runner's check wants them: the runner passes, and the
        // comparison runs. The runner has no cap_service_uid, and the client has a grant.
        assert!(
            out.contains("ok: runner.toml: the runner's own rules hold\n"),
            "{out}"
        );
        assert!(out.contains("error: config.toml: clients.assistant.grants: every create of assistant with grants fails"), "{out}");
        assert!(
            out.ends_with(
                "hostside-check: 1 error, no warnings; 1 note said what was not checked\n"
            ),
            "{out}"
        );
    } else {
        // The files are this user's: the runner's own check refuses the five files and state directory, each
        // in the daemons' form with the file named, and the runner is not compared.
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        assert!(
            out.contains(&format!(
                "error: runner.toml: jailer: {} is owned by uid {uid}, not root\n",
                dir.path().join("bin/jailer").display()
            )),
            "{out}"
        );
        assert!(out.contains("error: runner.toml: image: "), "{out}");
        assert!(out.contains("note: runner.toml: the checks that need the runner's file were skipped: it did not pass its own check\n"), "{out}");
        assert!(out.contains("state_dir:") && out.contains("not root"), "{out}");
        assert!(out.contains("errors, no warnings; 2 notes said what was not checked"), "{out}");
    }
    assert_eq!(code, Some(1));
}

#[test]
fn the_gateways_file_is_judged_by_its_users() {
    use std::os::unix::fs::MetadataExt;
    let dir = test_dir();
    let broker = write(dir.path(), "config.toml", BROKER);
    let gateway = write(dir.path(), "gateway.toml", GATEWAY);
    // The file is the gateway's user's: root gives it to a uid of its own (an install's gateway
    // has one); without root it stays this test's, which is the user named then.
    let gateway_user = if hostside_runner::linux::is_root() {
        let uid = 930_000;
        hostside_runner::linux::chown(&dir.path().join("gateway.toml"), uid, uid).unwrap();
        uid
    } else {
        std::fs::metadata(dir.path()).unwrap().uid()
    };
    fn args<'a>(broker: &'a str, gateway: &'a str, user: &'a str) -> Vec<&'a str> {
        vec![
            "--broker",
            broker,
            "--runner",
            "none.toml",
            "--gateway",
            gateway,
            "--gateway-user",
            user,
        ]
    }
    // Judged as its user's: taken, and the grants are judged against its menu.
    let user = gateway_user.to_string();
    let (code, out, err) = run_as(dir.path(), &args(&broker, &gateway, &user));
    assert!(err.is_empty(), "{err}");
    assert!(
        out.contains(
            "ok: gateway.toml: the gateway's own rules hold (1 capabilities, 1 upstreams)\n"
        ),
        "{out}"
    );
    assert!(
        out.ends_with("hostside-check: no errors, no warnings; 1 note said what was not checked\n"),
        "{out}"
    );
    assert_eq!(code, Some(0), "{out}");
    // A user that is not there: a note, and root's alone, by which the file is another user's:
    // refused by its owner, and the checks that need the gateway's file skipped.
    let nobody = "hostside-check-no-such-user";
    let (code, out, err) = run_as(dir.path(), &args(&broker, &gateway, nobody));
    assert!(err.is_empty(), "{err}");
    assert!(out.contains(&format!("note: --gateway-user {nobody}: no user named {nobody}: the gateway's file is judged as root's alone, so a file of its own user's is refused\n")), "{out}");
    assert!(out.contains(&format!("error: gateway.toml: owned by uid {gateway_user}, neither root nor the gateway's own\n")), "{out}");
    assert!(out.contains(GATEWAY_REFUSED), "{out}");
    assert!(
        out.ends_with("hostside-check: 1 error, no warnings; 2 notes said what was not checked\n"),
        "{out}"
    );
    assert_eq!(code, Some(1), "{out}");
}

#[test]
fn the_runners_cap_front_default_is_the_installed_runners_not_hostside_checks() {
    let dir = test_dir();
    // `cap_service_uid` is a top-level key: before the [limits] table.
    let text = runner_text(dir.path()).replace(
        "[limits]",
        "cap_service_uid = \"root\"\ncap_uid_base = 920000\n[limits]",
    );
    let runner = write(dir.path(), "runner.toml", &text);
    let broker = write(dir.path(), "config.toml", BROKER);
    let (_, out, _) = run(
        dir.path(),
        &[
            "--broker",
            &broker,
            "--runner",
            &runner,
            "--gateway",
            "none.toml",
        ],
    );
    // Before HS-63 the default was looked for beside the running binary, which here is
    // hostside-check in cargo's target dir: the check named that path (missing, or not root's)
    // whoever ran it. It must not now.
    let own = Path::new(env!("CARGO_BIN_EXE_hostside-check"))
        .parent()
        .unwrap()
        .join("hostside-gateway-front");
    assert!(!out.contains(&own.display().to_string()), "{out}");
    // It is looked for in the installed runner's directory. Where no runner is installed (CI),
    // that file is missing and the check says so, with the way out. On an installed host it
    // is root's and passes, and the runner's check says nothing of it on a failure.
    if !Path::new("/opt/hostside-runner/hostside-gateway-front").exists() {
        assert!(
            out.contains("cap_front: /opt/hostside-runner/hostside-gateway-front: "),
            "{out}"
        );
        assert!(
            out.contains("in the runner's directory (/opt/hostside-runner)"),
            "{out}"
        );
        assert!(
            out.contains("looked for in the installed runner's directory, /opt/hostside-runner"),
            "{out}"
        );
    }
}

/// The current user's uid and the name of its primary group, as `id` says them.
fn me() -> (String, String) {
    let id = |flag: &str| {
        let o = Command::new("id").arg(flag).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    (id("-u"), id("-gn"))
}

#[test]
fn tmpfiles_prints_one_line_per_client_and_the_control_line() {
    let dir = test_dir();
    let (uid, group) = me();
    let broker = write(
        dir.path(),
        "broker.toml",
        &format!(
            "db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n\
             [clients.assistant]\nlisten = {{ uid = {uid} }}\n\
             [clients.chatbot-a]\nlisten = {{ path = \"/run/hostside/chatbot-a/api.sock\", uid = {uid} }}\n\
             [control]\nlisten = {{ path = \"/run/hostside/control/api.sock\", uid = 0 }}\n"
        ),
    );
    let (code, out, err) = run_as(dir.path(), &["--tmpfiles", "--broker", &broker]);
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert_eq!(
        out,
        format!(
            "d /run/hostside/assistant 2750 hostside {group} -\n\
             d /run/hostside/chatbot-a 2750 hostside {group} -\n\
             d /run/hostside/control 0750 hostside root -\n"
        )
    );
    // The broker's user is named by a flag; no [control] is no control line.
    let no_control = write(
        dir.path(),
        "nc.toml",
        &format!("db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n[clients.a]\nlisten = {{ uid = {uid} }}\n"),
    );
    let (code, out, err) = run_as(
        dir.path(),
        &["--tmpfiles", "--broker", &no_control, "--broker-user", "bk"],
    );
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert_eq!(out, format!("d /run/hostside/a 2750 bk {group} -\n"));
}

#[test]
fn tmpfiles_for_the_example_config_is_what_config_map_asks_for() {
    let dir = test_dir();
    let (uid, group) = me();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join("deploy/config.toml")).unwrap();
    // The example's users are not on this host: the one uid stands in for each.
    let text = text
        .replace("\"assistant-watch\"", &uid)
        .replace("uid = \"chatbot\"", &format!("uid = {uid}"));
    let broker = write(dir.path(), "broker.toml", &text);
    let (code, out, err) = run_as(dir.path(), &["--tmpfiles", "--broker", &broker]);
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    // docs/config-map.md: `d /run/hostside/<client> 2750 hostside <group> -` per client; the
    // example's three clients, the first with no path written.
    assert_eq!(
        out,
        format!(
            "d /run/hostside/assistant 2750 hostside {group} -\n\
             d /run/hostside/chatbot-a 2750 hostside {group} -\n\
             d /run/hostside/chatbot-b 2750 hostside {group} -\n"
        )
    );
}

#[test]
fn tmpfiles_problems_are_on_stderr_and_end_the_run_with_1() {
    let dir = test_dir();
    let (uid, group) = me();
    // A uid that is no user (and no name): its line is not made, the other still is.
    let broker = write(
        dir.path(),
        "broker.toml",
        &format!("db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n[clients.a]\nlisten = {{ uid = 4294967290 }}\n[clients.b]\nlisten = {{ uid = {uid} }}\n"),
    );
    let (code, out, err) = run_as(dir.path(), &["--tmpfiles", "--broker", &broker]);
    assert_eq!(code, Some(1));
    assert_eq!(out, format!("d /run/hostside/b 2750 hostside {group} -\n"));
    assert!(err.contains("error:") && err.contains("client a: uid 4294967290 is not a user"), "{err}");
    // A name that is no user: said as the broker's own check says it.
    let named = write(
        dir.path(),
        "named.toml",
        "db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n[clients.a]\nlisten = { uid = \"no-such-user-xyz\" }\n",
    );
    let (code, out, err) = run_as(dir.path(), &["--tmpfiles", "--broker", &named]);
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(err.contains("client a: no such user \"no-such-user-xyz\""), "{err}");
    // A config the broker refuses (control with no path): nothing printed, exit 1.
    let bad = write(
        dir.path(),
        "bad.toml",
        &format!("db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n[clients.a]\nlisten = {{ uid = {uid} }}\n[control]\nlisten = {{ uid = 0 }}\n"),
    );
    let (code, out, err) = run_as(dir.path(), &["--tmpfiles", "--broker", &bad]);
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(err.contains("control: listen: missing field `path`"), "{err}");
}

#[test]
fn tmpfiles_refuses_the_flags_it_would_ignore_and_a_missing_file_is_2() {
    let dir = test_dir();
    for args in [
        &["--tmpfiles", "--runner", "x"][..],
        &["--tmpfiles", "--gateway", "x"][..],
        &["--tmpfiles", "--gateway-user", "x"][..],
        &["--broker-user", "x"][..],
        &["--tmpfiles", "--tmpfiles"][..],
    ] {
        let (code, out, err) = run_as(dir.path(), args);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}: {err}");
        assert!(err.contains("usage:"), "{err}");
    }
    let (code, out, err) = run_as(dir.path(), &["--tmpfiles", "--broker", "missing.toml"]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("missing.toml: not there"), "{err}");
}

/// A file with a table or key of before the rename stops the check, each in one line naming the
/// file, the old name and the new one. Catches `hostside-check` passing a config that the
/// programs would refuse, or refusing it without saying what to write.
#[test]
fn the_names_from_before_the_rename_are_errors_naming_the_new_ones() {
    let dir = test_dir();
    let old = BROKER.replace("[clients.", "[agents.")
        + "[control]\nlisten = { path = \"/run/hostside/control.sock\", uid = 1002 }\nshare_agent_uid = true\n";
    let broker = write(dir.path(), "config.toml", &old);
    let gateway = write(dir.path(), "gateway.toml", &format!("{GATEWAY}[agents.a]\nlisten = {{ path = \"/run/hostside-gateway/a.sock\", uid = 1003 }}\n"));
    let (code, out, err) = run(dir.path(), &["--broker", &broker, "--runner", "none.toml", "--gateway", &gateway]);
    assert_eq!(code, Some(1), "{out}{err}");
    for line in [
        format!("{broker}: `agents` is now `clients`, and the old name is not read: rename it"),
        format!("{broker}: control: `share_agent_uid` is now `share_client_uid`, and the old name is not read: rename it"),
        format!("{gateway}: `agents` is now `host_callers`, and the old name is not read: rename it"),
    ] {
        assert!(out.lines().any(|l| l.ends_with(&line)), "{line}\n{out}{err}");
    }
}

//! `hostside-runner --check-config` on a file, end to end: the binary's exit and its lines for the
//! capability keys (the unit tests in src/config.rs cover the rules; this is the program). The
//! files a jail is built from must be root's, so the full report is asserted as root alone;
//! the refusals a value settles are asserted on any host, before any file is looked at.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// The files a jail is built from and the state directory under `dir`, and the TOML that names
/// them. `[limits]` follows in the caller's text, as a table comes last.
fn base_with_files(dir: &Path) -> String {
    let bin = dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    for name in ["jailer", "firecracker", "hostside-proxy", "hostside-gateway-front"] {
        let p = bin.join(name);
        std::fs::write(&p, b"#!").unwrap();
        let mut m = std::fs::metadata(&p).unwrap().permissions();
        m.set_mode(0o755);
        std::fs::set_permissions(&p, m).unwrap();
    }
    let img = dir.join("img");
    std::fs::create_dir(&img).unwrap();
    let kernel = img.join("vmlinux");
    let image = img.join("sandbox-base.ext4");
    for p in [&kernel, &image] {
        std::fs::write(p, b"img").unwrap();
        let mut m = std::fs::metadata(p).unwrap().permissions();
        m.set_mode(0o644);
        std::fs::set_permissions(p, m).unwrap();
    }
    let state = dir.join("state");
    std::fs::create_dir(&state).unwrap();
    format!(
        "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 8\n",
        state,
        bin.join("jailer"),
        bin.join("firecracker"),
        bin.join("hostside-proxy"),
        kernel,
        image
    )
}

/// `[limits]` too small for the state filesystem to be warned about: no `warning:` line.
const QUIET_LIMITS: &str = "[limits]\ndisks_max_bytes = 1\nstate_reserve_bytes = 1\n";

/// Whether a directory and a file made under `dir` are on one filesystem as `--check-config`
/// judges it: the binary compares the device number `stat(2)` reports for the kernel and the image
/// with the state directory's, and the files above are under one directory with it. `false`,
/// after saying why, where they are not: the host's temporary directory is then on an overlay
/// filesystem whose upper and lower layers are on two filesystems, where a directory and a file
/// beside it report different device numbers though a hard link from one to the other holds, so
/// the check says of every kernel and image that it is not on one filesystem with the state
/// directory, however they are laid out. These tests assert the whole of the check's output as
/// root alone (as non-root the files' owners are said first, and that is all they look at), so as
/// root they skip there; `TMPDIR` on another filesystem runs them.
fn one_filesystem_for_the_check(dir: &Path) -> bool {
    let probe = dir.join("probe");
    std::fs::create_dir(&probe).unwrap();
    let file = probe.join("file");
    std::fs::write(&file, b"").unwrap();
    let (of_dir, of_file) = (hostside_runner::linux::stat(&probe).unwrap().dev, hostside_runner::linux::stat(&file).unwrap().dev);
    if of_dir == of_file {
        return true;
    }
    eprintln!(
        "skipping: under {} a directory reports device number {} and a file beside it {}, so --check-config says of every kernel and image that it is not on one filesystem with the state directory, however they are laid out: an overlay filesystem whose layers are on two filesystems is like this. This test's output cannot be had here; set TMPDIR to a directory on another filesystem to run it",
        dir.display(),
        of_dir,
        of_file
    );
    false
}

/// Runs `hostside-runner --check-config` on `text` written to `runner.toml` under `dir`: the exit
/// code, stdout and stderr.
fn check(dir: &Path, text: &str) -> (Option<i32>, String, String) {
    let file = dir.join("runner.toml");
    std::fs::write(&file, text).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hostside-runner")).arg("--check-config").arg(&file).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn check_config_refuses_the_capability_keys_on_any_host() {
    let dir = tempfile::tempdir().unwrap();
    // The first case asserts the whole of the check's output as root: that needs the kernel and
    // the state directory on one filesystem for the check. As non-root, nothing here needs it.
    if hostside_runner::linux::is_root() && !one_filesystem_for_the_check(dir.path()) {
        return;
    }
    let base = base_with_files(dir.path());
    let front = dir.path().join("bin/hostside-gateway-front");

    // `cap_service_uid` alone turns capabilities on, and `cap_uid_base` is 920000 by default:
    // nothing is refused for want of it. As root the one problem of this file is the name that
    // is no user; as non-root the files' owners are said first, and no line speaks of `cap_uid_base`.
    let (code, out, err) = check(dir.path(), &format!("{base}cap_service_uid = \"hostside-no-such-user\"\n{QUIET_LIMITS}"));
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(!err.contains("cap_uid_base"), "{err}");
    if hostside_runner::linux::is_root() {
        assert_eq!(err, "hostside-runner: cap_service_uid: hostside-no-such-user: no user named hostside-no-such-user\n");
    }

    // The default gets the checks a given one gets: with the guests' range over it, one line on
    // any host, saying it is the default and naming the key; the same number given, the same line
    // without that.
    let over_guests = base.replace("vm_uid_base = 900000", "vm_uid_base = 919996");
    assert_ne!(over_guests, base);
    let (code, out, err) = check(dir.path(), &format!("{over_guests}cap_service_uid = \"root\"\n{QUIET_LIMITS}"));
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert_eq!(
        err,
        "hostside-runner: cap_uid_base and vm_uid_base: the two ranges of slots overlap (920000 is the default: set cap_uid_base to `slots` uids that overlap neither the guests' nor the proxies', and not 0)\n"
    );
    let (code, _, err) = check(dir.path(), &format!("{over_guests}cap_service_uid = \"root\"\ncap_uid_base = 920000\n{QUIET_LIMITS}"));
    assert_eq!(code, Some(1));
    assert_eq!(err, "hostside-runner: cap_uid_base and vm_uid_base: the two ranges of slots overlap\n");

    // Any of the other four without `cap_service_uid`: refused, naming them.
    let (code, _, err) = check(dir.path(), &format!("{base}cap_uid_base = 920000\n{QUIET_LIMITS}"));
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "hostside-runner: cap_uid_base: set without cap_service_uid, which alone turns capabilities on (the gateway's uid: a number or a user's name); set it too, or omit cap_uid_base\n"
    );
    let (code, _, err) = check(
        dir.path(),
        &format!("{base}cap_front = {front:?}\ncap_uid_base = 920000\ncap_front_sock = \"/run/hostside-gateway/front.sock\"\ncap_register_sock = \"/run/hostside-gateway/register.sock\"\n{QUIET_LIMITS}"),
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "hostside-runner: cap_front, cap_uid_base, cap_front_sock, cap_register_sock: set without cap_service_uid, which alone turns capabilities on (the gateway's uid: a number or a user's name); set it too, or omit cap_front, cap_uid_base, cap_front_sock, cap_register_sock\n"
    );

    // A `cap_service_uid` that is neither a number nor a name does not parse.
    let (code, out, err) = check(dir.path(), &format!("{base}cap_service_uid = true\n{QUIET_LIMITS}"));
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(err.contains("cap_service_uid") && err.contains("a uid: a number or a user's name"), "{err}");
}

#[test]
fn check_config_prints_the_capability_settings_in_force_as_root() {
    if !hostside_runner::linux::is_root() {
        eprintln!("skipping: the files a jail is built from are judged against root, and this test's are not");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    if !one_filesystem_for_the_check(dir.path()) {
        return;
    }
    let base = base_with_files(dir.path());
    let front = dir.path().join("bin/hostside-gateway-front");
    // The last `n` lines of the report, as `--check-config` printed them (two spaces in front).
    let tail = |out: &str, n: usize| -> Vec<String> {
        let lines: Vec<&str> = out.lines().collect();
        lines[lines.len() - n..].iter().map(|l| l.to_string()).collect()
    };

    // None of the five: off.
    let (code, out, err) = check(dir.path(), &format!("{base}{QUIET_LIMITS}"));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert_eq!(tail(&out, 1), ["  capabilities: off"]);

    // The name of a user, `cap_uid_base` and `cap_front` given, the two sockets by default.
    let (code, out, err) = check(dir.path(), &format!("{base}cap_service_uid = \"root\"\ncap_uid_base = 920000\ncap_front = {front:?}\n{QUIET_LIMITS}"));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert_eq!(tail(&out, 6), [
        "  capabilities: on".to_string(),
        "  cap_service_uid: root is uid 0 (given)".to_string(),
        format!("  cap_front: {} (given)", front.display()),
        "  cap_uid_base: 920000 (given)".to_string(),
        "  cap_front_sock: /run/hostside-gateway/front.sock (default)".to_string(),
        "  cap_register_sock: /run/hostside-gateway/register.sock (default)".to_string(),
    ]);

    // `cap_uid_base` left out, with the name and `cap_front` given: 920000 by default.
    let (code, out, err) = check(dir.path(), &format!("{base}cap_service_uid = \"root\"\ncap_front = {front:?}\n{QUIET_LIMITS}"));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert_eq!(tail(&out, 6), [
        "  capabilities: on".to_string(),
        "  cap_service_uid: root is uid 0 (given)".to_string(),
        format!("  cap_front: {} (given)", front.display()),
        "  cap_uid_base: 920000 (default)".to_string(),
        "  cap_front_sock: /run/hostside-gateway/front.sock (default)".to_string(),
        "  cap_register_sock: /run/hostside-gateway/register.sock (default)".to_string(),
    ]);

    // The old shape, all five given with a number: nothing is marked `default`, and no warning.
    let (code, out, err) = check(
        dir.path(),
        &format!(
            "{base}cap_service_uid = 950\ncap_uid_base = 920000\ncap_front = {front:?}\ncap_front_sock = \"/run/hostside-gateway/front.sock\"\ncap_register_sock = \"/run/hostside-gateway/register.sock\"\n{QUIET_LIMITS}"
        ),
    );
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert_eq!(tail(&out, 6), [
        "  capabilities: on".to_string(),
        "  cap_service_uid: 950 (given)".to_string(),
        format!("  cap_front: {} (given)", front.display()),
        "  cap_uid_base: 920000 (given)".to_string(),
        "  cap_front_sock: /run/hostside-gateway/front.sock (given)".to_string(),
        "  cap_register_sock: /run/hostside-gateway/register.sock (given)".to_string(),
    ]);
    assert!(!out.contains("warning:"), "{out}");

    // A name that is no user stops the check with that one line.
    let (code, out, err) = check(dir.path(), &format!("{base}cap_service_uid = \"hostside-no-such-user\"\ncap_uid_base = 920000\ncap_front = {front:?}\n{QUIET_LIMITS}"));
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert_eq!(err, "hostside-runner: cap_service_uid: hostside-no-such-user: no user named hostside-no-such-user\n");
}

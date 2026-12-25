//! The uids lock at the binary: `hostside-runner` refuses to start when another runner holds
//! its range of capability uids, and `--check-config` never takes the lock. The lock itself
//! (the ranges, the release, the child, the refusals of a link and a missing directory) is the
//! unit tests in src/uids_lock.rs. The refusal of a start is said only as root, which a
//! non-root runner never reaches (main.rs, *the runner is root's work*); that the check-config
//! prints no lock line holds on any host.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn test_dir() -> tempfile::TempDir {
    if !hostside_runner::os::is_root() {
        return tempfile::tempdir().unwrap();
    }
    if !cfg!(target_os = "macos") {
        return tempfile::tempdir_in("/root").unwrap();
    }
    // Root's on a Mac, and everybody's to walk through, as a guest's uid must (root's home is not).
    let dir = tempfile::tempdir_in("/private/var/db").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
    dir
}

/// The files a jail is built from, the state directory under `dir`, and the TOML that names
/// them, with capabilities on over `gateway_dir/register.sock` and `slots` slots.
fn config_with_capabilities(dir: &Path, gateway_dir: &Path, slots: u16) -> String {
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
    for p in [img.join("vmlinux"), img.join("sandbox-base.ext4")] {
        std::fs::write(&p, b"img").unwrap();
        let mut m = std::fs::metadata(&p).unwrap().permissions();
        m.set_mode(0o644);
        std::fs::set_permissions(&p, m).unwrap();
    }
    let state = dir.join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let linux = format!(
        "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = {slots}\ncap_service_uid = \"root\"\ncap_uid_base = 920000\ncap_front = {:?}\ncap_front_sock = {:?}\ncap_register_sock = {:?}\n[limits]\ndisks_max_bytes = 1048576\nstate_reserve_bytes = 1\n",
        state,
        bin.join("jailer"),
        bin.join("firecracker"),
        bin.join("hostside-proxy"),
        img.join("vmlinux"),
        img.join("sandbox-base.ext4"),
        bin.join("hostside-gateway-front"),
        gateway_dir.join("front.sock"),
        gateway_dir.join("register.sock"),
    );
    if !cfg!(target_os = "macos") {
        return linux;
    }
    // One program in the place of two.
    linux.lines().filter(|l| !l.starts_with("jailer = ")).map(|l| l.replace("firecracker = ", "vm_helper = ") + "\n").collect()
}

#[test]
fn a_runner_whose_uid_range_is_held_refuses_to_start_before_anything_else() {
    if !hostside_runner::os::is_root() {
        eprintln!("skipping: the runner refuses a non-root start before it reaches the lock");
        return;
    }
    let dir = test_dir();
    let gateway = dir.path().join("gateway");
    std::fs::create_dir(&gateway).unwrap();
    let text = config_with_capabilities(dir.path(), &gateway, 8);
    let file = dir.path().join("runner.toml");
    std::fs::write(&file, text).unwrap();
    // Another runner holds the whole range [920000, 920008):
    let _held = hostside_runner::uids_lock::lock_range(&gateway, 920000, 8).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hostside-runner")).arg("--config").arg(&file).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains(&format!(
            "refusing to start: capability uids 920000-920007 (cap_uid_base) are held by another runner ({})", gateway.join("runner-uids.lock").display()
        )),
        "{err}"
    );
    // The start said nothing else: no socket bound, no state reconciled (the lock comes first).
    assert!(!err.contains("hostside-runner starts"), "{err}");
}

#[test]
fn check_config_takes_no_lock() {
    let dir = test_dir();
    let gateway = dir.path().join("gateway");
    std::fs::create_dir(&gateway).unwrap();
    // Valid as root; elsewhere the files' owner alone is what is wrong with it.
    let text = config_with_capabilities(dir.path(), &gateway, 8);
    let file = dir.path().join("runner.toml");
    std::fs::write(&file, &text).unwrap();
    // The range the start would want, held by another runner the whole time:
    let _held = hostside_runner::uids_lock::lock_range(&gateway, 920000, 8).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hostside-runner")).arg("--check-config").arg(&file).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.success(), hostside_runner::os::is_root(), "{err}");
    assert!(!err.contains("runner-uids.lock"), "{err}");
}

//! A client's `listen = { uid }` with no `path` (proposal 0014, `R-70`): the binary's
//! `--check-config` takes it, refuses a path two listeners would share (a derived one with a
//! written one included) and a `[control]` listener with no path. The derived path itself
//! (`/run/hostside/<name>/api.sock`) is asserted in `config.rs`'s tests: binding it needs a
//! root-made `/run/hostside`, which a test does not have.

use std::path::Path;

/// A directory of this test's own, removed when it is dropped.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("sbx-derived-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check(dir: &Path, text: &str) -> (Option<i32>, String, String) {
    let path = dir.join("config.toml");
    std::fs::write(&path, text).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .arg("--check-config")
        .arg(&path)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const HEAD: &str = "db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n";

#[test]
fn check_config_takes_a_client_with_no_path() {
    let dir = Dir::new("takes");
    let (code, out, err) = check(
        dir.path(),
        &format!("{HEAD}[clients.a]\nlisten = {{ uid = 0 }}\n[clients.b]\nlisten = {{ path = \"/run/hostside/b/api.sock\", uid = 0 }}\n"),
    );
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("config OK"), "{out}");
}

#[test]
fn check_config_refuses_a_path_two_listeners_share() {
    let dir = Dir::new("shared");
    // A written path on another client's derived one, both ways round.
    let (code, _, err) = check(
        dir.path(),
        &format!("{HEAD}[clients.a]\nlisten = {{ uid = 0 }}\n[clients.b]\nlisten = {{ path = \"/run/hostside/a/api.sock\", uid = 0 }}\n"),
    );
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("client b: listener reused (client a has /run/hostside/a/api.sock)"), "{err}");
    // A control listener on a client's derived path.
    let (code, _, err) = check(
        dir.path(),
        &format!("{HEAD}[clients.a]\nlisten = {{ uid = 0 }}\n[control]\nlisten = {{ path = \"/run/hostside/a/api.sock\", uid = 0 }}\nshare_client_uid = true\n"),
    );
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("control: listener reused (/run/hostside/a/api.sock is a client's listen.path)"), "{err}");
}

#[test]
fn check_config_refuses_a_control_listener_with_no_path() {
    let dir = Dir::new("control");
    let (code, _, err) = check(
        dir.path(),
        &format!("{HEAD}[clients.a]\nlisten = {{ uid = 0 }}\n[control]\nlisten = {{ uid = 0 }}\nshare_client_uid = true\n"),
    );
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("control: listen: missing field `path`"), "{err}");
}

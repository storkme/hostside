//! `ssh://` addresses against the real broker, through a stand-in for `ssh`: a script that keeps
//! a "login" as a file and runs the far command on this machine. It shows what `hostside` asks of
//! ssh and what it makes of each way that fails; ssh itself is not tested here.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::*;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// The last argument of a session is the far command; `case` picks how the far side goes.
const SSH: &str = r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$*" >> "$d/log"
for last; do :; done
case " $* " in
*" -G "*) echo "hostname x"; echo "controlmaster false"; echo "serveraliveinterval 0"; echo "connecttimeout none"; exit 0;;
*" -O check "*) test -e "$d/up"; exit;;
*" -O stop "*) rm -f "$d/up"; exit 0;;
*" -fN "*) test "$(cat "$d/case")" = nologin && { echo "Permission denied (publickey)." >&2; exit 255; }; touch "$d/up"; exit 0;;
esac
case "$(cat "$d/case")" in
ok) PATH="$d/far:$PATH" HOSTSIDE_SOCK=$(cat "$d/sock") exec sh -c "$last";;
nosock) PATH="$d/far:$PATH" HOSTSIDE_SOCK="$d/none.sock" exec sh -c "$last";;
missing) echo "sh: hostside: not found" >&2; exit 127;;
old) echo "error: unrecognized subcommand 'dial-stdio'" >&2; exit 2;;
noisy) printf 'Welcome \033[2Jback\n'; exec sleep 5;;
lost) echo "Connection closed by remote host" >&2; exit 255;;
cut) printf 'hostside-dial 1 ok\n\000\000\000\377HTTP/1.1 200'; exit 255;;
huge) printf 'hostside-dial 1 ok\n\377\377\377\377'; exec sleep 5;;
newer) echo 'hostside-dial 2 ok'; exec sleep 5;;
esac
"#;

struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str, sock: &Path) -> Lab {
        let dir = std::env::temp_dir().join(format!("hs-ssh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("far")).unwrap();
        std::fs::DirBuilder::new().mode(0o700).create(dir.join("run")).unwrap();
        std::fs::write(dir.join("ssh"), SSH).unwrap();
        std::fs::set_permissions(dir.join("ssh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hostside"), dir.join("far/hostside")).unwrap();
        std::fs::write(dir.join("sock"), sock.to_str().unwrap()).unwrap();
        Lab { dir }
    }

    async fn hs(&self, case: &str, addr: &str, args: &[&str]) -> (i32, String, String) {
        std::fs::write(self.dir.join("case"), case).unwrap();
        let path = format!("{}:{}", self.dir.display(), std::env::var("PATH").unwrap());
        let mut c = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostside"));
        c.args(args).env("PATH", path).env("HOSTSIDE_SOCK", addr).env("XDG_RUNTIME_DIR", self.dir.join("run")).env("HOME", &self.dir);
        c.env("XDG_CONFIG_HOME", self.dir.join("config")).env("XDG_STATE_HOME", self.dir.join("state"));
        c.stdin(Stdio::null()).kill_on_drop(true);
        let o = tokio::time::timeout(Duration::from_secs(60), c.output()).await.expect("ended within a minute").unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_go_through_one_login() {
    let h = start().await;
    let lab = Lab::new("ok", &h.sock("assistant"));
    let (code, out, err) = lab.hs("ok", "ssh://proj@box:2222", &["status"]).await;
    assert!(code == 0 && out.contains("assistant"), "{code} {out} {err}");
    let (code, out, err) = lab.hs("ok", "ssh://proj@box:2222", &["new"]).await;
    assert_eq!(code, 0, "{err}");
    let name = out.trim().to_string();
    h.fake.lock().unwrap().programs.insert("prog".into(), Program::Instant { stderr: vec![b"e\n".to_vec()], stdout: vec![vec![b'x'; 3000]], exit: 3 });
    let (code, out, err) = lab.hs("ok", "ssh://proj@box:2222", &["run", &name, "prog"]).await;
    assert_eq!((code, out.len(), err.as_str()), (3, 3000, "e\n"));
    // Calls in a row go over one session, the ones whose answer is streamed too.
    let sessions = |log: &str| log.lines().filter(|l| l.ends_with(" dial-stdio")).count();
    let before = sessions(&lab.log());
    let (code, out, err) = lab.hs("ok", "ssh://proj@box:2222", &["logs", &name]).await;
    assert_eq!((code, out.len()), (3, 3000), "{err}");
    assert_eq!(sessions(&lab.log()) - before, 1, "{}", lab.log());

    let log = lab.log();
    assert_eq!(log.lines().filter(|l| l.contains(" -fN ")).count(), 1, "one login for all: {log}");
    for l in log.lines() {
        assert!(l.contains("-l proj -p 2222 ") && l.contains(" -- box"), "{l}");
        assert!(!l.contains("StrictHostKeyChecking") && !l.contains("UserKnownHostsFile"), "{l}");
    }
    let session = log.lines().find(|l| l.ends_with("-- box hostside dial-stdio")).expect("a session");
    assert!(session.contains("BatchMode=yes") && session.contains("ControlMaster=no") && session.contains("ControlPath=\""), "{session}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failure_names_its_side() {
    let h = start().await;
    let lab = Lab::new("fail", &h.sock("assistant"));
    for (case, words) in [
        ("missing", "there is no hostside on box's PATH"),
        ("old", "the hostside on box is too old for ssh:// addresses"),
        ("noisy", "box printed something before hostside could answer: \"Welcome "),
        ("lost", "ssh could not connect to box, or lost the connection: Connection closed by remote host"),
        ("nosock", "on box: cannot connect to the broker at "),
        ("newer", "another version of this connection"),
        // An end that was not said is a lost link, never a short answer.
        ("cut", "the ssh connection to ssh://box may have been lost"),
        ("huge", "the broker did not answer"),
    ] {
        let (code, out, err) = lab.hs(case, "ssh://box", &["status"]).await;
        assert!(code == 1 && out.is_empty() && err.contains(words), "{case}: {code} {out} {err}");
        assert!(!err.contains('\u{1b}'), "{case}: {err:?}");
    }
    std::fs::remove_file(lab.dir.join("up")).unwrap();
    let (code, _, err) = lab.hs("nologin", "ssh://box", &["status"]).await;
    assert!(code == 1 && err.contains("Permission denied (publickey).") && err.contains("ssh could not log in to box"), "{code} {err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_odd_address_starts_nothing() {
    let h = start().await;
    let lab = Lab::new("odd", &h.sock("assistant"));
    for a in ["ssh://-oProxyCommand=id", "ssh://-x@box", "ssh://box;id", "ssh://u:p@box", "ssh://box/run/x.sock", "ssh://"] {
        let (code, _, err) = lab.hs("ok", a, &["status"]).await;
        assert!(code == 1 && err.contains("the form is ssh://[user@]host[:port]"), "{a}: {code} {err}");
    }
    assert_eq!(lab.log(), "");
    // The far end takes a socket there, not another hop.
    let (code, out, _) = lab.hs("ok", "ssh://box", &["dial-stdio"]).await;
    assert!(code == 1 && out.starts_with("hostside-dial 1 err ") && out.lines().count() == 1, "{code} {out}");
}

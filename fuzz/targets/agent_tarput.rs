//! An upload (crates/agent, tarput.rs): the three passes as `files.rs` runs them, into a
//! destination the sandbox's own code has filled first.
//!
//! - Nothing outside the destination is made, changed or removed, links in it or not.
//! - Refused by the first pass, it is refused by the second; what both count is the same.
//! - In the tree unpacked, no link leads out of it.
#![no_main]
#![allow(dead_code, unused_imports)]

// The agent is a program and no library, and tarput.rs names its files.rs, which names the rest.
#[path = "../../crates/agent/src/bridge.rs"]
mod bridge;
#[path = "../../crates/agent/src/cap.rs"]
mod cap;
#[path = "../../crates/agent/src/cmdline.rs"]
mod cmdline;
#[path = "../../crates/agent/src/cmd.rs"]
mod cmd;
#[path = "../../crates/agent/src/cmdlog.rs"]
mod cmdlog;
#[path = "../../crates/agent/src/conn.rs"]
mod conn;
#[path = "../../crates/agent/src/connect.rs"]
mod connect;
#[path = "../../crates/agent/src/exec.rs"]
mod exec;
#[path = "../../crates/agent/src/files.rs"]
mod files;
#[path = "../../crates/agent/src/halt.rs"]
mod halt;
#[path = "../../crates/agent/src/init.rs"]
mod init;
#[path = "../../crates/agent/src/log.rs"]
mod log;
#[path = "../../crates/agent/src/serve.rs"]
mod serve;
#[path = "../../crates/agent/src/state.rs"]
mod state;
#[path = "../../crates/agent/src/relay.rs"]
mod relay;
#[path = "../../crates/agent/src/tarput.rs"]
mod tarput;
#[path = "../../crates/agent/src/tunnel.rs"]
mod tunnel;
#[path = "../../crates/agent/src/vsock.rs"]
mod vsock;

/// As main.rs has it.
const BUILD: Option<&'static str> = None;

use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::Path;

use hostside_fuzz::{me, picture, scratch, tarball, wipe, Src};
use libfuzzer_sys::fuzz_target;

/// No link under `at` leads out of `root`, as the kernel follows it.
fn stays(root: &Path, at: &Path) {
    // A directory of no mode is its owner's doing, and hides nothing from this process's check.
    let Ok(list) = std::fs::read_dir(at) else { return };
    for entry in list {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            stays(root, &entry.path());
        } else if kind.is_symlink() {
            if let Ok(to) = std::fs::canonicalize(entry.path()) {
                assert!(to.starts_with(root), "{:?} leads to {to:?}", entry.path());
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let (how, work_root) = (s.u8(), s.u8() & 1 == 0);
    let tar = if how == 0xff {
        s.0.to_vec()
    } else {
        let mut made = tarball::Made { tar: Vec::new(), plain: true };
        tarball::entries(&mut s, &mut made, me(), false);
        made.tar.resize(made.tar.len() + 1024, 0);
        made.tar
    };

    let base = scratch("tarput");
    let (stage, dest) = (base.join("stage"), base.join("dest"));
    std::fs::create_dir(&stage).unwrap();
    std::fs::create_dir_all(dest.join("dir/b")).unwrap();
    std::fs::create_dir(base.join("outside")).unwrap();
    std::fs::write(base.join("outside/file"), b"untouched").unwrap();
    if how & 1 == 0 {
        symlink("../outside", dest.join("a")).unwrap();
        symlink("/", dest.join("b")).unwrap();
        symlink("../../outside/file", dest.join("dir/a")).unwrap();
        std::fs::hard_link(base.join("outside/file"), dest.join("c")).unwrap();
        std::fs::write(dest.join("d"), b"a file").unwrap();
    }
    let outside = |links| {
        let mut p = picture(&base.join("outside"));
        // The hard link in the destination may be replaced: that changes the file's own ctime.
        if links {
            p = p.into_iter().map(|(path, said)| (path, said.split(' ').skip(4).collect())).collect();
        }
        p
    };
    let before = outside(how & 1 == 0);

    let judged = tarput::validate(tar::Archive::new(&tar[..]), work_root);
    let done = tarput::extract(tar::Archive::new(&tar[..]), &stage, me(), work_root);
    match (&judged, &done) {
        (Ok(judged), Ok(done)) => assert_eq!(judged, done, "the passes differ"),
        (Err(why), Ok(_)) => panic!("unpacked what was refused: {why:?}"),
        _ => {}
    }
    if done.is_ok() {
        stays(&stage, &stage);
        assert!(!(work_root && stage.join(".sb").symlink_metadata().is_ok()), "the agent's own directory");
        let fd = OwnedFd::from(std::fs::File::open(&dest).unwrap());
        let _ = tarput::merge(&stage, fd);
    }
    assert_eq!(outside(how & 1 == 0), before, "written outside");
    let mut names: Vec<_> = std::fs::read_dir(&base).unwrap().map(|e| e.unwrap().file_name()).collect();
    names.sort();
    names.retain(|n| n != "stage");
    assert_eq!(names, ["dest", "outside"]);
    wipe(&base);
});

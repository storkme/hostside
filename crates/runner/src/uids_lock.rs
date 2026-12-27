//! The runner's locks on its ranges of uids: how a second `hostside-runner` over any uid of
//! the first is refused at its start. There are two, both the same lock of one byte a uid:
//! [`take_slots`], on all the ranges, in [`HOST_LOCK_NAME`] in one place for the host; and
//! [`take`], on the capability uids, in the gateway's directory, so that the second
//! never registers under uids the first one's guests still run as (docs/cap.md,
//! *`register.sock`*, *One runner at a time*). What follows is [`take`]'s.
//!
//! The gateway knows a caller by its uid, and a guest's front runs as its slot's uid whichever
//! runner started it: once a first runner's registration connection has ended (the runner
//! died, or the gateway restarted and both reconnect), a second runner over the same range of
//! uids can `claim` and `set` what the first one's guests still run as, and the gateway serves
//! them the second runner's grants. The gateway's `instance` rule holds a registration only
//! while its connection stands, and no registration can close the gap. So the runner holds a
//! lock of its own: taken at the start, before the registry connects, before the reconcile of
//! what a dead runner left and before any guest, and held to the exit — an exclusive
//! open-file-description lock on one byte per uid of its range
//! (`[cap_uid_base, cap_uid_base + slots)`), in [`LOCK_NAME`] in the directory of
//! `cap_register_sock`. Runners that share a gateway share that directory, so ranges that
//! overlap in part conflict and ranges apart do not, and a second runner over an overlapping
//! range refuses to start with one line naming the range and the file.
//!
//! What this does not hold: runners in different mount namespaces (a container's and the
//! host's) have their own [`take_slots`] file each and see each other only through a gateway
//! directory they share; and the gateway's own uid owns the
//! directory and can remove the file — a lock is of the file's inode, and a file made after
//! it locks nothing. The rule an operator must keep is still **one runner for one range of
//! uids**; the lock catches the two in one place, as the API socket's bind catches the same
//! configuration started twice.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Config;

/// The file's name, in the directory of `cap_register_sock`: not `/run` itself, which the
/// shipped unit cannot write (`ProtectSystem=strict`, and `ReadWritePaths` has the gateway's
/// directory, `-/run/hostside-gateway`, not `/run`), and the right scope: runners that share a
/// gateway share that directory.
pub const LOCK_NAME: &str = "runner-uids.lock";

/// The name of the host-wide file of [`take_slots`]. Not [`LOCK_NAME`]: a config may put the
/// gateway's sockets in the host's directory, and one file locked through two descriptors
/// would refuse the runner its own second lock.
pub const HOST_LOCK_NAME: &str = "host-uids.lock";

/// How long [`take`] asks again for a range another holds before it refuses.
const HELD_WAIT: Duration = Duration::from_secs(2);

/// Why the runner refuses to start over the lock. The line of each (`Display`) is the one the
/// start prints, and pins nothing else: no path of the config but the lock's, no number but
/// the range's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakeError {
    /// Another runner holds some of the range: a different open file description has an
    /// exclusive lock over a byte of it in the same file.
    Held { path: PathBuf, base: u32, slots: u16 },
    /// The file could not be made, opened, judged or locked, for another reason: read-only
    /// directory, missing directory, a link there, a file that is not a regular one, a
    /// filesystem that does not take the lock. The cause is the error's own words.
    Failed { path: PathBuf, cause: String },
}

impl TakeError {
    /// The range as an operator reads it: `920000-920007` for the eight uids from 920000.
    fn range(base: u32, slots: u16) -> String {
        let last = base as u64 + slots as u64 - 1;
        format!("{base}-{last}")
    }
}

impl std::fmt::Display for TakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TakeError::Held { path, base, slots } => write!(
                f,
                "refusing to start: capability uids {} (cap_uid_base) are held by another runner ({}); one runner for one range of uids (docs/cap.md, One runner at a time)",
                Self::range(*base, *slots),
                path.display()
            ),
            TakeError::Failed { path, cause } => write!(
                f,
                "refusing to start: {} cannot be made or locked ({cause}): the gateway's socket directory must exist and be writable for the runner",
                path.display()
            ),
        }
    }
}

/// The lock: the descriptor is the lock, and the runner forgets the value once it has it, so
/// that it is held to the end of the process. Nothing reads the fields; they are
/// what a log or a test may want of it.
#[derive(Debug)]
pub struct UidsLock {
    /// The file locked: `runner-uids.lock` in the directory of `cap_register_sock`.
    pub path: PathBuf,
    /// The range held: `[base, base + slots)`, one byte a uid, whatever the file's length is
    /// (the file stays empty).
    pub base: u32,
    pub slots: u16,
    /// The file the open file description is on. `std` opens it `O_CLOEXEC`: no child the
    /// runner spawns (every one of them execs, through [`crate::spawner::Spawner`]) carries it
    /// past its exec, so a child that outlives the runner keeps no lock ([`take`] waits out one
    /// between its fork and its exec), and the next runner over the range starts. Held for its `Drop` alone, which releases the lock.
    #[allow(dead_code)] // never read: the descriptor is the lock, and closing it releases it
    file: File,
}

/// The lock the runner holds on its range of capability uids, from before it registers
/// anything to its exit. `None` when capabilities are off: `cap_uid_base` and the gateway's
/// two sockets unset is no range to hold and no gateway's directory to hold it in. (A valid
/// configuration has either all of them, under `cap_service_uid`, or none — config.rs, *the
/// capability keys*.)
pub fn take(config: &Config) -> Result<Option<UidsLock>, TakeError> {
    if config.cap_uid_base.is_none() || config.cap_register_sock.is_none() || config.cap_front_sock.is_none() {
        return Ok(None);
    }
    let sock = config.cap_register_sock.as_ref().expect("checked: set");
    let base = config.cap_uid_base.expect("checked: set");
    let dir = sock.parent().unwrap_or_else(|| Path::new("."));
    asked_again(dir, LOCK_NAME, base, config.slots).map(Some)
}

/// Where a host's runners meet, whatever their configs say: a fixed place, so that no
/// `state_dir`, socket path or other key of one runner's puts it out of another's sight.
///
/// Linux: the shipped unit's `StateDirectory=`, root's and nobody else's to write (0700), which
/// the unit can write under `ProtectSystem=strict` and which stays when the unit stops. Not the
/// `RuntimeDirectory=`, which systemd removes at a stop with another runner's lock in it (a file
/// made anew locks nothing), and not `/run/lock`, where any user may make the file first.
#[cfg(target_os = "linux")]
const HOST_DIR: &str = "/var/lib/hostside-runner";

/// Emptied at each start of the Mac.
#[cfg(target_os = "macos")]
const HOST_DIR: &str = "/private/var/run";

/// Where [`take_slots`] and [`take_added`] keep the host's file.
pub fn host_dir() -> &'static Path {
    Path::new(HOST_DIR)
}

/// The lock on every uid a slot has (the guest's, the proxy's, and with capabilities on the
/// front's), among all the runners of a host, capabilities on or off. A second runner over any of
/// them would run its guests and proxies under the first one's uids, and on a Mac, where there is
/// no cgroup to say whose a process is, would end the first one's guests. Taken before anything
/// is swept, and held to the exit.
pub fn take_slots(config: &Config) -> Result<Vec<UidsLock>, String> {
    take_slots_in(Path::new(HOST_DIR), config)
}

/// [`take_slots`] with the directory named: the tests', which never touch the host's own.
pub(crate) fn take_slots_in(dir: &Path, config: &Config) -> Result<Vec<UidsLock>, String> {
    // Made for a runner started by hand on a host the unit never ran on; one that is there is
    // left as it is.
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| {
        format!("refusing to start: {} cannot be made ({e}): the runner keeps the lock on its uids there", dir.display())
    })?;
    let bases = [("vm_uid_base", Some(config.vm_uid_base)), ("proxy_uid_base", Some(config.proxy_uid_base)), ("cap_uid_base", config.cap_uid_base)];
    let lock = |(key, base): (&str, u32)| {
        asked_again(dir, HOST_LOCK_NAME, base, config.slots).map_err(|e| match e {
            TakeError::Held { path, base, slots } => {
                format!("refusing to start: another runner holds uids of {} ({key}, {}): each runner needs uids of its own", TakeError::range(base, slots), path.display())
            }
            TakeError::Failed { path, cause } => format!(
                "refusing to start: {} cannot be made or locked ({cause}): the runner keeps the lock on its uids there, and must be able to write it",
                path.display()
            ),
        })
    };
    // A refusal drops what was taken before it.
    bases.into_iter().filter_map(|(key, base)| Some((key, base?))).map(lock).collect()
}

/// The locks a reload takes before it opens slots `from..to`: the added uids of every pool in
/// the host's file, and the added capability uids in the gateway's directory. `from` is the
/// most slots this runner has ever locked, never the slots in force: a lock over bytes this
/// process already holds, on a new open file, is refused as another runner's would be. So
/// slots closed by a shrink and opened again take nothing, and uids once locked stay locked to
/// the exit. A refusal drops what this call took, and names the uids and the file.
pub fn take_added(config: &Config, from: u16, to: u16) -> Result<Vec<UidsLock>, String> {
    take_added_in(Path::new(HOST_DIR), config, from, to)
}

/// [`take_added`] with the host's directory named: the tests'.
pub fn take_added_in(dir: &Path, config: &Config, from: u16, to: u16) -> Result<Vec<UidsLock>, String> {
    if to <= from {
        return Ok(Vec::new());
    }
    let n = to - from;
    let said = |key: &str, e: TakeError| match e {
        TakeError::Held { path, base, slots } => format!(
            "slots: another runner holds uids {} ({key}, {}): each runner needs uids of its own",
            TakeError::range(base, slots),
            path.display()
        ),
        TakeError::Failed { path, cause } => format!("slots: {} cannot be made or locked ({cause})", path.display()),
    };
    let mut taken = Vec::new();
    let bases = [("vm_uid_base", Some(config.vm_uid_base)), ("proxy_uid_base", Some(config.proxy_uid_base)), ("cap_uid_base", config.cap_uid_base)];
    for (key, base) in bases.into_iter().filter_map(|(key, base)| Some((key, base?))) {
        taken.push(asked_again(dir, HOST_LOCK_NAME, base + u32::from(from), n).map_err(|e| said(key, e))?);
    }
    // The gateway's directory, as `take` locks it at the start.
    if let (Some(base), Some(sock), Some(_)) = (config.cap_uid_base, config.cap_register_sock.as_ref(), config.cap_front_sock.as_ref()) {
        let gw = sock.parent().unwrap_or_else(|| Path::new("."));
        taken.push(asked_again(gw, LOCK_NAME, base + u32::from(from), n).map_err(|e| said("cap_uid_base", e))?);
    }
    Ok(taken)
}

fn asked_again(dir: &Path, name: &str, base: u32, slots: u16) -> Result<UidsLock, TakeError> {
    // A child of a runner that was killed carries a copy of the descriptor from its fork to its
    // exec, and the lock with it: a range held is asked for again for a moment before the refusal,
    // so a restart is not refused by the last of its own predecessor.
    let until = Instant::now() + HELD_WAIT;
    loop {
        match lock_file(dir.join(name), base, slots) {
            Err(TakeError::Held { .. }) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            r => return r,
        }
    }
}

/// Opens (or makes) [`LOCK_NAME`] under `dir` and locks the byte range `[base, base + slots)`
/// of it, exclusive, non-blocking, one byte a uid. The file is never written, truncated,
/// chowned or followed through a link: the directory is the gateway's uid's, not root's, and
/// nothing in it is trusted.
pub fn lock_range(dir: &Path, base: u32, slots: u16) -> Result<UidsLock, TakeError> {
    lock_file(dir.join(LOCK_NAME), base, slots)
}

/// [`lock_range`] on the file at `path`.
pub(crate) fn lock_file(path: PathBuf, base: u32, slots: u16) -> Result<UidsLock, TakeError> {
    let failed = |cause: String| TakeError::Failed { path: path.clone(), cause };
    // O_RDWR (the lock wants it), O_CREAT (made when the gateway's directory has none yet),
    // O_NOFOLLOW (a link there is a refusal, never a file opened through it), O_NONBLOCK (a
    // FIFO there cannot hang the start), O_CLOEXEC (std sets it), mode 0600 when made. Never
    // O_TRUNC: nothing is written, and the file stays empty (locks past its end are allowed).
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|e| failed(e.to_string()))?;
    // fstat on the descriptor, not the path: what was opened is judged, not what is there now.
    if !file
        .metadata()
        .map_err(|e| failed(e.to_string()))?
        .is_file()
    {
        return Err(failed("it is not a regular file".to_string()));
    }
    let lck = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: base as libc::off_t,
        l_len: slots as libc::off_t,
        l_pid: 0,
    };
    // SAFETY: `file`'s descriptor is open, and `fcntl` reads the `flock` at `lck` for the
    // length of the call and keeps no pointer to it.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lck) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            // An open file description of the same file holds a byte of the range: EAGAIN,
            // or the EACCES some filesystems still answer with.
            Some(libc::EAGAIN) | Some(libc::EACCES) => TakeError::Held { path: path.clone(), base, slots },
            _ => failed(e.to_string()),
        });
    }
    Ok(UidsLock { path, base, slots, file })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn temp_dir() -> tempfile::TempDir {
        if crate::os::is_root() {
            tempfile::tempdir_in("/root").unwrap()
        } else {
            tempfile::tempdir().unwrap()
        }
    }

    /// The child of the child test: lives until its stdin ends, which is the test's to do, so
    /// that it still runs when the test drops the lock and takes it again. It must not hold the
    /// lock for it.
    #[test]
    #[ignore]
    fn the_child_lives_until_its_stdin_ends() {
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("stdin is read");
    }

    #[test]
    fn two_takes_of_one_range_conflict_and_the_line_names_the_range_the_file_and_the_other_runner() {
        let dir = temp_dir();
        let first = lock_range(dir.path(), 920000, 8).unwrap();
        let second = lock_range(dir.path(), 920000, 8).unwrap_err();
        assert_eq!(
            second,
            TakeError::Held { path: dir.path().join(LOCK_NAME), base: 920000, slots: 8 }
        );
        assert_eq!(
            second.to_string(),
            format!(
                "refusing to start: capability uids 920000-920007 (cap_uid_base) are held by another runner ({}); one runner for one range of uids (docs/cap.md, One runner at a time)",
                dir.path().join(LOCK_NAME).display()
            )
        );
        drop(first);
        // Released with the first one: the range is free, whatever the second take said.
        assert!(lock_range(dir.path(), 920000, 8).is_ok());
    }

    #[test]
    fn a_range_overlapping_by_one_uid_conflicts_and_two_ranges_apart_both_hold() {
        let dir = temp_dir();
        let _first = lock_range(dir.path(), 100, 10).unwrap();
        // The last uid of the first's range: one byte shared.
        assert!(matches!(
            lock_range(dir.path(), 109, 10).unwrap_err(),
            TakeError::Held { .. }
        ));
        // One uid past it: no byte shared, both hold.
        let second = lock_range(dir.path(), 110, 10).unwrap();
        assert_eq!((second.base, second.slots), (110, 10));
    }

    #[test]
    fn adjacent_ranges_both_hold() {
        let dir = temp_dir();
        let _first = lock_range(dir.path(), 200, 4).unwrap();
        let _second = lock_range(dir.path(), 204, 4).unwrap();
    }

    #[test]
    fn the_lock_is_released_on_drop() {
        let dir = temp_dir();
        drop(lock_range(dir.path(), 300, 4).unwrap());
        let again = lock_range(dir.path(), 300, 4).unwrap();
        drop(again);
        let once_more = lock_range(dir.path(), 300, 4).unwrap();
        assert_eq!(once_more.base, 300);
    }

    #[test]
    fn a_child_spawned_while_the_lock_is_held_does_not_keep_it() {
        let dir = temp_dir();
        let first = lock_range(dir.path(), 400, 4).unwrap();
        // A child of this test's own binary, exec'd the way the spawner's children are: with
        // the descriptor closed on the exec (std opens O_CLOEXEC), it holds nothing of the
        // lock. It stays alive until the test ends it, so a kept descriptor would show.
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "uids_lock::tests::the_child_lives_until_its_stdin_ends", "--ignored", "--test-threads", "1"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("the child starts");
        drop(first);
        // While the child still runs: a fresh open file description takes the whole range.
        // Had the child inherited the descriptor, its copy would hold the lock for it, to its
        // end. Asked again for a while: a child that another test of this process spawns holds
        // a copy from its fork to its exec (HS-266).
        let until = Instant::now() + Duration::from_secs(10);
        let second = loop {
            match lock_range(dir.path(), 400, 4) {
                Err(TakeError::Held { .. }) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                r => break r.expect("the range is free while the child runs"),
            }
        };
        assert!(child.try_wait().expect("the child is asked").is_none(), "the child ended before the range was taken: nothing was shown");
        drop(second);
        drop(child.stdin.take());
        let gone_at = Instant::now();
        loop {
            match child.try_wait().expect("the child is asked") {
                Some(status) => {
                    assert!(status.success(), "the child ended with {status}");
                    break;
                }
                None if gone_at.elapsed() >= Duration::from_secs(10) => {
                    let _ = child.kill();
                    panic!("the child did not end in 10 s");
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    #[test]
    fn a_symlink_there_is_refused_not_followed() {
        let dir = temp_dir();
        let elsewhere = dir.path().join("elsewhere.lock");
        std::fs::write(&elsewhere, b"not the runner's file").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(LOCK_NAME)).unwrap();
        let e = lock_range(dir.path(), 500, 4).unwrap_err();
        let TakeError::Failed { path, cause } = &e else {
            panic!("a symlink is a refusal, not a lock: {e:?}");
        };
        assert_eq!(*path, dir.path().join(LOCK_NAME));
        assert!(cause.contains("symbolic link"), "{cause}");
        assert!(e.to_string().contains("must exist and be writable"), "{}", e);
        // The link's file is not touched: nothing was locked through it, nothing written.
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"not the runner's file");
    }

    #[test]
    fn a_missing_directory_is_refused() {
        let dir = temp_dir();
        let e = lock_range(&dir.path().join("no-such-directory"), 600, 4).unwrap_err();
        assert!(matches!(e, TakeError::Failed { .. }), "{e:?}");
        assert!(e.to_string().contains("must exist and be writable"), "{}", e);
    }

    #[test]
    fn the_file_is_made_empty_and_never_truncated_or_written() {
        let dir = temp_dir();
        let path = dir.path().join(LOCK_NAME);
        std::fs::write(&path, b"left there by something else").unwrap();
        let lock = lock_range(dir.path(), 700, 4).unwrap();
        assert_eq!(lock.path, path);
        // Not truncated by the open, not written by the lock:
        assert_eq!(std::fs::read(&path).unwrap(), b"left there by something else");
        drop(lock);
        // And the file a fresh take finds is still what it was, never made anew.
        assert_eq!(std::fs::read(&path).unwrap(), b"left there by something else");
    }

    #[test]
    fn take_holds_nothing_when_capabilities_are_off_and_the_range_when_on() {
        let dir = temp_dir();
        let mut cfg = crate::config::Config::for_tests(dir.path().join("state"), dir.path().join("api.sock"), Default::default());
        assert!(take(&cfg).unwrap().is_none(), "capabilities are off: nothing is held");
        cfg.cap_uid_base = Some(920000);
        cfg.cap_front_sock = Some(dir.path().join("front.sock"));
        cfg.cap_register_sock = Some(dir.path().join("register.sock"));
        let lock = take(&cfg).unwrap().expect("capabilities are on: the lock is taken");
        assert_eq!(lock.base, 920000);
        assert_eq!(lock.slots, 2, "for_tests gives slots = 2");
        assert_eq!(lock.path, dir.path().join(LOCK_NAME));
        // A second runner over the same config: the range is held.
        let asked = Instant::now();
        assert!(matches!(take(&cfg).unwrap_err(), TakeError::Held { .. }));
        assert!(asked.elapsed() >= HELD_WAIT, "it asked again before it refused");
        // One that lets go in that time (a dead runner's child, at its exec) is waited out.
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(lock);
        });
        assert!(take(&cfg).unwrap().is_some());
        holder.join().unwrap();
    }

    /// Two slots from `vm`, two from `proxy`, capabilities off.
    fn slots_config(dir: &Path, vm: u32, proxy: u32) -> Config {
        let mut cfg = Config::for_tests(dir.join("state"), dir.join("api.sock"), Default::default());
        cfg.vm_uid_base = vm;
        cfg.proxy_uid_base = proxy;
        cfg.cap_uid_base = None;
        cfg
    }

    #[test]
    fn one_uid_of_the_proxy_range_refuses_a_second_runner_with_capabilities_off_and_the_first_keeps_its_own() {
        let dir = temp_dir();
        let host = dir.path().join("made-by-the-take");
        let first = take_slots_in(&host, &slots_config(dir.path(), 1000, 2000)).unwrap();
        assert_eq!(first.len(), 2, "capabilities off: the guests' and the proxies' ranges");
        // 2001 is the first's last proxy uid.
        let said = take_slots_in(&host, &slots_config(dir.path(), 3000, 2001)).unwrap_err();
        assert_eq!(
            said,
            format!("refusing to start: another runner holds uids of 2001-2002 (proxy_uid_base, {}): each runner needs uids of its own", host.join(HOST_LOCK_NAME).display())
        );
        // The refused one kept nothing, not even its guests' range, taken before the refusal.
        drop(lock_file(host.join(HOST_LOCK_NAME), 3000, 2).expect("the refused runner holds nothing"));
        // The first holds what it held.
        for base in [1000, 2000] {
            assert!(matches!(lock_file(host.join(HOST_LOCK_NAME), base, 2), Err(TakeError::Held { .. })), "{base}");
        }
    }

    #[test]
    fn every_range_refuses_and_across_keys() {
        let dir = temp_dir();
        let mut cfg = slots_config(dir.path(), 1000, 2000);
        cfg.cap_uid_base = Some(4000);
        let _first = take_slots_in(dir.path(), &cfg).unwrap();
        // One uid of the first's guests', as a guest's, a proxy's and a front's.
        for (key, vm, proxy, cap) in [("vm_uid_base", 1001, 6000, None), ("proxy_uid_base", 5000, 1001, None), ("cap_uid_base", 5000, 6000, Some(1001))] {
            let mut second = slots_config(dir.path(), vm, proxy);
            second.cap_uid_base = cap;
            let said = take_slots_in(dir.path(), &second).unwrap_err();
            assert!(said.contains(&format!("uids of 1001-1002 ({key}, ")), "{said}");
        }
        // And one of the first's fronts'.
        let said = take_slots_in(dir.path(), &slots_config(dir.path(), 4001, 6000)).unwrap_err();
        assert!(said.contains("uids of 4001-4002 (vm_uid_base, "), "{said}");
        // Apart from all three: both run.
        take_slots_in(dir.path(), &slots_config(dir.path(), 5000, 6000)).unwrap();
    }

    #[test]
    fn a_directory_that_cannot_be_made_is_refused() {
        let dir = temp_dir();
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"").unwrap();
        let said = take_slots_in(&file.join("under"), &slots_config(dir.path(), 1000, 2000)).unwrap_err();
        assert!(said.starts_with(&format!("refusing to start: {} cannot be made (", file.join("under").display())), "{said}");
    }

    #[test]
    fn a_gateway_directory_that_is_the_hosts_gives_a_runner_both_its_locks() {
        let dir = temp_dir();
        let mut cfg = slots_config(dir.path(), 1000, 2000);
        cfg.cap_uid_base = Some(4000);
        cfg.cap_front_sock = Some(dir.path().join("front.sock"));
        cfg.cap_register_sock = Some(dir.path().join("register.sock"));
        let gateway = take(&cfg).unwrap().expect("capabilities are on");
        let host = take_slots_in(dir.path(), &cfg).unwrap();
        assert_eq!(gateway.path, dir.path().join("runner-uids.lock"));
        assert_eq!(host.len(), 3);
        assert!(host.iter().all(|l| l.path == dir.path().join("host-uids.lock")));
    }
}

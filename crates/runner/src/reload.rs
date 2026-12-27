//! Changing the runner's limits and `slots` while its guests run (docs/runner.md, *Changing
//! the limits without a restart*).
//!
//! `hostside-runner --reload` checks the whole file as `--check-config` does. Only a good file
//! is sent on: SIGHUP to the runner. The runner reads the file again and checks it again. It
//! applies it only when no key that needs a restart differs from what is in force. Either the
//! whole file is in force, or nothing changed. The runner says which in its in-force file,
//! `in-force.json` beside its socket. `--reload` waits for that answer, matched by the sha256
//! of the bytes it checked.
//!
//! What a reload never does: end, slow or re-limit a running guest. A lower budget or fewer
//! slots refuse new boots only. A boot already admitted keeps the numbers it was admitted with.

use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::meta::{now_ms, State};
use crate::runtime::Runtime;

/// How a file is read and checked: [`Config::load_and_check_hashed`], or a test's.
pub type Loader = fn(&Path) -> crate::config::Hashed;

/// SIGHUP's disposition set to ignore: the runner's first line, so that a HUP while it starts
/// ends nothing. `serve` then catches it, and tokio's handler stays to the exit.
pub fn ignore_hangup() {
    // SAFETY: signal(2) with SIG_IGN installs no handler, so no code of this process runs at a
    // signal; the runner calls it before it starts any thread of its own.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

/// The in-force file's name, in the directory of `listen.path`.
pub const IN_FORCE_NAME: &str = "in-force.json";

/// How long `--reload` waits for the runner's answer. A reload takes the uid locks (asked
/// again for 2 s each when held), looks up the new uids' accounts (3 s at most) and, on a Mac,
/// sweeps the added uids (5 s a slot at most): well under this, and under systemd's 90 s for
/// an `ExecReload=`.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// What the runner has in force, and what came of the last reload it was asked for. Written
/// whole, by a rename, at the start once the runner serves, and after each reload.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct InForce {
    /// The runner's pid: what `--reload` signals.
    pub pid: u32,
    /// When that process started (`process_start`): with the pid, it names the process, so a
    /// pid reused since is not taken for the runner.
    pub started: u64,
    /// The host's boot that `started` counts from (`boot_id`): a record left by a runner of an
    /// earlier boot names no process of this one.
    pub boot: String,
    /// 1 at the start, and one more at each reload that applied.
    pub generation: u64,
    /// The file the runner reads at a reload: the one it started with.
    pub path: PathBuf,
    /// The sha256 of the bytes in force.
    pub sha256: String,
    /// When this generation came in force, in ms since the epoch.
    pub since_ms: i64,
    pub slots: u16,
    /// Every `[limits]` key in force.
    pub limits: serde_json::Value,
    /// How many reloads the runner has been asked for since its start.
    pub attempts: u64,
    /// The last of them; none before the first.
    pub last: Option<Attempt>,
}

/// What one reload came to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Attempt {
    /// Its number, from 1: `InForce::attempts` when it was made.
    pub n: u64,
    pub at_ms: i64,
    /// The sha256 of the bytes the runner read; none when the file could not be read.
    pub sha256: Option<String>,
    pub outcome: Outcome,
    /// Why it was refused: every problem, one line each. Empty when applied.
    pub problems: Vec<String>,
    /// The live keys the file changes, `slots: 8 -> 12`: applied, or not applied with a refusal.
    pub changes: Vec<String>,
    /// What an operator should see of a file that was applied.
    pub warnings: Vec<String>,
    /// The guests not stopped at that moment. A reload touches none of them.
    pub running: usize,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Applied,
    Refused,
}

/// Where the in-force file of a runner of `cfg` is: beside its socket.
pub fn in_force_path(cfg: &Config) -> PathBuf {
    cfg.listen.path.parent().unwrap_or_else(|| Path::new("/")).join(IN_FORCE_NAME)
}

/// Writes `record` at `path`, whole, by a rename: a reader finds the old record or the new one.
/// 0644: it holds no secret, and an operator reads it without root.
pub fn write(path: &Path, record: &InForce) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".{IN_FORCE_NAME}.{}.tmp", std::process::id()));
    let text = serde_json::to_vec_pretty(record).expect("the in-force record serializes");
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        // The unit's umask (0077) is applied at the create: the mode is set again.
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(&text)?;
        f.write_all(b"\n")?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

pub fn read(path: &Path) -> io::Result<InForce> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The warning a budget over the runner's own `memory.max` gets. Not a refusal: a budget may
/// promise more than there is, on purpose.
pub fn budget_over_memory_max(cfg: &Config, memory_max: Option<u64>) -> Option<String> {
    let max = memory_max?;
    let budget = u64::from(cfg.limits.mem_budget_mib) << 20;
    (budget > max).then(|| {
        format!(
            "limits.mem_budget_mib: {} MiB is more than the runner's own cgroup memory.max ({} MiB, the unit's MemoryMax): guests can be killed for memory before the budget is full; raise MemoryMax with it (systemctl set-property hostside-runner MemoryMax=…), which ends nothing",
            cfg.limits.mem_budget_mib,
            max >> 20
        )
    })
}

/// The runner's side: one at a time, in its own task ([`serve`]).
pub struct Reloader {
    rt: Arc<Runtime>,
    /// The file the runner started with, read again at each reload.
    path: PathBuf,
    /// The in-force file.
    out: PathBuf,
    /// The directory of the host's uid lock file.
    host_dir: PathBuf,
    /// The most slots this runner ever locked the uids of: the start's, or a reload's. A shrink
    /// never lowers it. A grow locks only past it.
    locked_to: u16,
    record: InForce,
    load: Loader,
}

impl Reloader {
    /// The reloader of a runner that started from `path`, whose bytes had `sha256`. `host_dir`
    /// is where its uid locks are (`uids_lock::host_dir`, or a test's).
    pub fn new(rt: Arc<Runtime>, path: PathBuf, sha256: String, host_dir: PathBuf) -> Reloader {
        let cfg = rt.cfg();
        let record = InForce {
            pid: std::process::id(),
            started: process_start(std::process::id()).unwrap_or(0),
            boot: boot_id(),
            generation: 1,
            path: path.clone(),
            sha256,
            since_ms: now_ms(),
            slots: cfg.slots,
            limits: serde_json::to_value(cfg.limits).expect("the limits serialize"),
            attempts: 0,
            last: None,
        };
        Reloader { out: in_force_path(&cfg), locked_to: cfg.slots, rt, path, host_dir, record, load: Config::load_and_check_hashed }
    }

    /// Files are read and checked by `load`: a test's, where the whole check cannot pass.
    pub fn with_loader(mut self, load: Loader) -> Reloader {
        self.load = load;
        self
    }

    /// The start locked the uids of `n` slots, more than `slots` where a record named a higher
    /// slot: a grow locks only past it.
    pub fn with_locked_to(mut self, n: u16) -> Reloader {
        self.locked_to = self.locked_to.max(n);
        self
    }

    /// The in-force file is put elsewhere: a test's.
    pub fn with_out(mut self, out: PathBuf) -> Reloader {
        self.out = out;
        self
    }

    pub fn record(&self) -> &InForce {
        &self.record
    }

    /// Writes the in-force file. A failure is logged: `--reload` then waits in vain, and says so.
    pub fn publish(&self) {
        if let Err(e) = write(&self.out, &self.record) {
            tracing::error!(path = %self.out.display(), error = %e, "the in-force file was not written: a reload's answer cannot be read");
        }
    }

    /// One reload: the file read and checked, compared, applied whole or not at all, and the
    /// answer written. It blocks (the file, the account lookups, the uid locks, a Mac's sweep):
    /// never on an async thread.
    pub fn attempt(&mut self) -> &Attempt {
        self.record.attempts += 1;
        let n = self.record.attempts;
        let at_ms = now_ms();
        let (sha256, outcome, problems, changes, warnings) = self.judge_and_apply();
        let running = self.rt.guests().iter().filter(|g| g.state() != State::Stopped).count();
        let attempt = Attempt { n, at_ms, sha256, outcome, problems, changes, warnings, running };
        match attempt.outcome {
            Outcome::Applied => {
                tracing::info!(generation = self.record.generation, sha256 = %self.record.sha256, running, "reload: {} is in force", self.path.display());
                for line in &attempt.changes {
                    tracing::info!("reload: {line}");
                }
                for line in &attempt.warnings {
                    tracing::warn!("reload: {line}");
                }
            }
            Outcome::Refused => {
                for line in &attempt.problems {
                    tracing::warn!("reload: {line}");
                }
                tracing::warn!(generation = self.record.generation, not_applied = ?attempt.changes, "reload: {}: refused, nothing changed", self.path.display());
            }
        }
        self.record.last = Some(attempt);
        self.publish();
        self.record.last.as_ref().expect("just set")
    }

    #[allow(clippy::type_complexity)]
    fn judge_and_apply(&mut self) -> (Option<String>, Outcome, Vec<String>, Vec<String>, Vec<String>) {
        let refused = |sha: Option<String>, problems: Vec<String>, changes: Vec<String>| (sha, Outcome::Refused, problems, changes, Vec::new());
        if self.rt.is_stopping() {
            return refused(None, vec!["the runner is stopping".into()], Vec::new());
        }
        let (new, sha) = match (self.load)(&self.path) {
            Ok((new, _report, sha)) => (new, sha),
            Err((problems, sha)) => return refused(sha, problems, Vec::new()),
        };
        let cur = self.rt.cfg();
        let changes = cur.live_changes(&new);
        let restart = cur.restart_keys_changed(&new);
        if !restart.is_empty() {
            return refused(Some(sha), restart, changes);
        }
        // The uids of slots never locked, before they are opened. Held only by this attempt
        // until it applies: a refusal from here drops them.
        let added = if new.slots > self.locked_to {
            match crate::uids_lock::take_added_in(&self.host_dir, &cur, self.locked_to, new.slots) {
                Ok(locks) => locks,
                Err(e) => return refused(Some(sha), vec![e], changes),
            }
        } else {
            Vec::new()
        };
        if new.slots > self.locked_to {
            // Slots this runner never opened, and nobody holds: what runs under their uids is
            // ended where the start would end it (a Mac).
            let fresh = self.rt.slots_unheld(self.locked_to, new.slots);
            if let Err(e) = self.rt.launcher.slots_added(&fresh) {
                return refused(Some(sha), vec![format!("slots: {e}")], changes);
            }
        }
        // The last look: a stop that began during the checks is not reloaded under.
        if self.rt.is_stopping() {
            return refused(Some(sha), vec!["the runner is stopping".into()], changes);
        }
        self.rt.apply_live(&new);
        // Held to the exit, as the start's are: a shutdown still has threads at work after
        // `serve` has returned.
        for lock in added {
            std::mem::forget(lock);
        }
        self.locked_to = self.locked_to.max(new.slots);
        let mut warnings = new.warnings();
        warnings.extend(budget_over_memory_max(&new, self.rt.launcher.memory_max()));
        let in_force = self.rt.cfg();
        self.record.generation += 1;
        self.record.sha256 = sha.clone();
        self.record.since_ms = now_ms();
        self.record.slots = in_force.slots;
        self.record.limits = serde_json::to_value(in_force.limits).expect("the limits serialize");
        (Some(sha), Outcome::Applied, Vec::new(), changes, warnings)
    }
}

/// The reload task: the in-force file written once, then one reload per SIGHUP, one at a
/// time. Signals that come during a reload are one more reload after it. Each runs on a
/// blocking thread; the reloader goes there and comes back, so no lock is held across it.
pub async fn serve(reloader: Reloader, mut hup: tokio::signal::unix::Signal) {
    let mut reloader = Some(reloader);
    let publish = |r: Reloader| {
        tokio::task::spawn_blocking(move || {
            r.publish();
            r
        })
    };
    reloader = match publish(reloader.take().expect("there")).await {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!(error = %e, "the in-force file's first write failed: no reload can be answered");
            None
        }
    };
    while hup.recv().await.is_some() {
        let Some(r) = reloader.take() else {
            tracing::error!("SIGHUP: the reloader was lost to an earlier failure: a reload needs a restart now");
            continue;
        };
        reloader = match tokio::task::spawn_blocking(move || {
            let mut r = r;
            r.attempt();
            r
        })
        .await
        {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::error!(error = %e, "a reload failed without an answer: a reload needs a restart now");
                None
            }
        };
    }
}

/// The SIGHUPs of a runner that does not hold the in-force lock: caught, and answered by a line.
pub async fn refuse_all(mut hup: tokio::signal::unix::Signal) {
    while hup.recv().await.is_some() {
        tracing::warn!("SIGHUP: another runner holds the in-force lock beside this one's socket: no reload here");
    }
}

// ------------------------------------------------------------------ the command line's side

/// What `--reload` found, as its lines and its exit status.
#[derive(Debug, PartialEq, Eq)]
pub struct Said {
    pub out: Vec<String>,
    pub err: Vec<String>,
    pub code: i32,
}

impl Said {
    fn refused(mut err: Vec<String>, line: String) -> Said {
        err.push(line);
        Said { out: Vec::new(), err, code: 1 }
    }
}

/// How the command line reaches the runner: the tests' stand-in signals nothing.
pub trait Signaller {
    /// A handle on the process at `pid` now, opened before anything about it is checked: the
    /// signal goes to that process or to nobody. An error is the system's words.
    fn open(&self, pid: u32) -> Result<Box<dyn Target>, String>;
}

/// A process opened by a [`Signaller`].
pub trait Target {
    /// SIGHUP to it. An error is the system's words.
    fn hangup(&self) -> Result<(), String>;
    /// When it started, read once it is opened, so it is that process's (`process_start`).
    fn started(&self) -> Result<u64, String>;
}

/// The real one: a pidfd on Linux, a pid and its start time on a Mac (`os::Pidfd`).
pub struct Kill;

impl Signaller for Kill {
    fn open(&self, pid: u32) -> Result<Box<dyn Target>, String> {
        crate::os::Pidfd::open(pid).map(|p| Box::new(p) as Box<dyn Target>).map_err(|e| e.to_string())
    }
}

impl Target for crate::os::Pidfd {
    fn hangup(&self) -> Result<(), String> {
        crate::os::Pidfd::hangup(self).map_err(|e| e.to_string())
    }

    /// Linux: `/proc/<pid>/stat` read, then the pidfd asked whether its process is still
    /// unreaped: if it is, the pid is still its own, and what was read is its start.
    #[cfg(target_os = "linux")]
    fn started(&self) -> Result<u64, String> {
        let started = process_start(self.pid()).map_err(|e| e.to_string())?;
        if !self.unreaped() {
            return Err("it has ended".into());
        }
        Ok(started)
    }

    /// A Mac: the start the open read.
    #[cfg(target_os = "macos")]
    fn started(&self) -> Result<u64, String> {
        match self.started {
            (0, 0) => Err("it has ended".into()),
            (sec, usec) => Ok(sec * 1_000_000 + usec),
        }
    }
}

/// When process `pid` started. Linux: field 22 of `/proc/<pid>/stat`, in clock ticks since
/// the boot. A Mac: its start time as `Pidfd` reads it, in microseconds.
pub fn process_start(pid: u32) -> io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        // The name, field 2, is in parentheses and may hold anything: fields 3 on follow the last `)`.
        let rest = stat.rsplit_once(')').map(|(_, r)| r).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no ) in stat"))?;
        rest.split_whitespace().nth(22 - 3).and_then(|f| f.parse().ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no field 22 in stat"))
    }
    #[cfg(target_os = "macos")]
    {
        match crate::os::Pidfd::open(pid)?.started {
            (0, 0) => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            (sec, usec) => Ok(sec * 1_000_000 + usec),
        }
    }
}

/// Which boot of the host this is: Linux's `boot_id`. Empty on a Mac, where a process's start is
/// a time of day and needs none; empty on Linux only where it cannot be read, and then no
/// record is taken for this boot's (`same_boot`).
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

/// Whether a record of the boot `then` is of this one, `now`.
fn same_boot(then: &str, now: &str) -> bool {
    then == now && (cfg!(target_os = "macos") || !now.is_empty())
}

/// The name of the runner's lock file, beside the in-force file. The runner holds an exclusive
/// lock on it for its whole life; `--reload` signals only while somebody holds it.
pub const LOCK_NAME: &str = "in-force.lock";

/// Where the lock file of a runner whose in-force file is at `in_force` is.
pub fn lock_path(in_force: &Path) -> PathBuf {
    in_force.with_file_name(LOCK_NAME)
}

/// How long a starting runner asks again for its lock: a `--reload` that looks holds a shared
/// lock on it for an instant.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);

/// The runner's lock: the file opened (or made, 0644, never removed) and locked exclusive, asked
/// again for `wait` while it is held. The file is opened close-on-exec, so no child keeps it.
/// The caller keeps the file for its whole life. An error names the file: another runner holds
/// it, or it cannot be had.
pub fn take_runner_lock(path: &Path, wait: Duration) -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !file.metadata().map_err(|e| format!("{}: {e}", path.display()))?.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let until = std::time::Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            Err(std::fs::TryLockError::WouldBlock) => return Err(format!("{}: another runner holds it: this one answers no reload, and leaves that runner's in-force file as it is", path.display())),
            Err(std::fs::TryLockError::Error(e)) => return Err(format!("{}: {e}", path.display())),
        }
    }
}

/// Removes the in-force file at `at` when it is this process's own: a runner that ends never
/// removes another's.
pub fn remove_if_ours(at: &Path) -> io::Result<()> {
    let bytes = match std::fs::read(at) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match serde_json::from_slice::<InForce>(&bytes) {
        Ok(r) if r.pid == std::process::id() => std::fs::remove_file(at),
        _ => Ok(()),
    }
}

/// Opens a file `--reload` takes the word of: not through a link, a regular file, owned by root
/// or by the caller, and writable by nobody else. An error names the file.
fn open_trusted(path: &Path) -> Result<std::fs::File, (io::ErrorKind, String)> {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    let m = file.metadata().map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    let bad = |why: &str| (io::ErrorKind::PermissionDenied, format!("{}: {why}: not taken", path.display()));
    if !m.is_file() {
        return Err(bad("not a regular file"));
    }
    if m.uid() != 0 && m.uid() != crate::os::euid() {
        return Err(bad(&format!("owned by uid {}, neither root nor this user", m.uid())));
    }
    if m.mode() & 0o022 != 0 {
        return Err(bad(&format!("writable by group or others (mode {:o})", m.mode() & 0o7777)));
    }
    Ok(file)
}

/// The in-force file, as `--reload` reads it: through [`open_trusted`].
fn read_trusted(path: &Path) -> Result<InForce, (io::ErrorKind, String)> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    open_trusted(path)?.read_to_end(&mut bytes).map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    serde_json::from_slice(&bytes).map_err(|e| (io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))
}

/// Whether somebody holds the runner's lock at `path`: a shared lock asked for, and let go at
/// once when it is had.
fn lock_held(path: &Path) -> Result<bool, String> {
    let file = open_trusted(path).map_err(|(_, e)| e)?;
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

/// `hostside-runner --reload`: the file at `path` checked whole, then the runner of its
/// in-force file signalled, then its answer waited for, `wait` at most. `pid`, when given
/// (systemd's `$MAINPID`), must be the in-force file's. Nothing is signalled unless the file
/// passes and a runner of that file has said it serves.
pub fn cli(path: &Path, pid: Option<u32>, signaller: &dyn Signaller, wait: Duration) -> Said {
    cli_with(path, pid, signaller, wait, Config::load_and_check_hashed)
}

/// [`cli`] with the file read and checked by `load`.
pub fn cli_with(path: &Path, pid: Option<u32>, signaller: &dyn Signaller, wait: Duration, load: Loader) -> Said {
    let (cfg, sha) = match load(path) {
        Ok((cfg, _report, sha)) => (cfg, sha),
        Err((problems, _)) => {
            // What is in force, where the file still names its socket and the runner answers.
            let in_force = listen_path_of(path)
                .and_then(|listen| read_trusted(&listen.parent().unwrap_or_else(|| Path::new("/")).join(IN_FORCE_NAME)).ok())
                .map(|r| format!("; in force: generation {} (sha256 {})", r.generation, r.sha256))
                .unwrap_or_default();
            let line = format!("{}: refused, nothing changed, the runner was not asked{in_force}", path.display());
            return Said::refused(problems, line);
        }
    };
    let at = in_force_path(&cfg);
    let before = match read_trusted(&at) {
        Ok(r) => r,
        Err((io::ErrorKind::NotFound, _)) => {
            return Said::refused(Vec::new(), format!(
                "{}: not reloaded: no {} (the runner is still starting, is not running, or is older than --reload; or listen.path changed, which needs a restart); nothing was signalled",
                path.display(),
                at.display()
            ));
        }
        Err((_, e)) => return Said::refused(Vec::new(), format!("{}: not reloaded: {e}; nothing was signalled", path.display())),
    };
    if let Some(pid) = pid {
        if pid != before.pid {
            return Said::refused(Vec::new(), format!(
                "{}: not reloaded: the runner (pid {pid}) is still starting ({} is pid {}'s); nothing was signalled",
                path.display(),
                at.display(),
                before.pid
            ));
        }
    }
    if !same_file(&before.path, path) {
        return Said::refused(Vec::new(), format!(
            "{}: not reloaded: the runner reads {}, not this file; nothing was signalled",
            path.display(),
            before.path.display()
        ));
    }
    // The process first, then the checks, then the signal through what was opened: a pid that
    // changes hands after the open is not the process the signal goes to. On Linux that is a
    // pidfd. On a Mac it is the pid and its start time, looked at again just before `kill`: the
    // window left there is the instant between that look and the kill.
    let target = match signaller.open(before.pid) {
        Ok(t) => t,
        Err(e) => return Said::refused(Vec::new(), format!("{}: not reloaded: pid {} of {}: {e}; nothing was signalled", path.display(), before.pid, at.display())),
    };
    // The opened process is the record's, by its start: a pid reused since a runner died is not.
    match target.started() {
        Ok(started) if started == before.started && same_boot(&before.boot, &boot_id()) => {}
        Ok(_) => return Said::refused(Vec::new(), format!("{}: not reloaded: pid {} is not the process {} names (it started at another time); nothing was signalled", path.display(), before.pid, at.display())),
        Err(e) => return Said::refused(Vec::new(), format!("{}: not reloaded: the start of pid {} cannot be read ({e}); nothing was signalled", path.display(), before.pid)),
    }
    let lock = lock_path(&at);
    match lock_held(&lock) {
        Ok(true) => {}
        Ok(false) => {
            return Said::refused(Vec::new(), format!(
                "{}: not reloaded: nobody holds {}, so the runner of {} (pid {}) is gone; nothing was signalled",
                path.display(),
                lock.display(),
                at.display(),
                before.pid
            ));
        }
        Err(e) => return Said::refused(Vec::new(), format!("{}: not reloaded: {e}; nothing was signalled", path.display())),
    }
    match read_trusted(&at) {
        Ok(now) if now.pid == before.pid => {}
        Ok(now) => return Said::refused(Vec::new(), format!("{}: not reloaded: {} names pid {} now, not {}; nothing was signalled", path.display(), at.display(), now.pid, before.pid)),
        Err((_, e)) => return Said::refused(Vec::new(), format!("{}: not reloaded: {e}; nothing was signalled", path.display())),
    }
    if let Err(e) = target.hangup() {
        return Said::refused(Vec::new(), format!("{}: not reloaded: SIGHUP to pid {}: {e}", path.display(), before.pid));
    }
    let until = std::time::Instant::now() + wait;
    loop {
        if let Ok(now) = read_trusted(&at) {
            if now.pid != before.pid {
                return Said::refused(Vec::new(), format!("{}: the runner restarted under this reload (pid {} is now {}): see its log", path.display(), before.pid, now.pid));
            }
            if let Some(last) = now.last.as_ref().filter(|l| l.n > before.attempts) {
                let on_disk = std::fs::read(path).map(|b| crate::config::sha256_hex(&b)).ok();
                if last.sha256.as_deref() == Some(sha.as_str()) {
                    let mut said = answer(path, &now, last);
                    // Written again after the runner read it: what it answered of is no longer the file.
                    if on_disk.as_deref() != Some(sha.as_str()) {
                        said.err.insert(0, format!("{}: the file changed again after the runner read it: reload again; what the runner said of the file before:", path.display()));
                        said.code = 1;
                    }
                    return said;
                }
                // Another file than this one: an attempt begun before this signal came, which
                // one more follows, or a file written again since it was checked here.
                if on_disk.as_deref() != Some(sha.as_str()) {
                    let mut said = answer(path, &now, last);
                    said.err.insert(0, format!("{}: the file changed again under this reload; what the runner said of the newer file:", path.display()));
                    said.code = 1;
                    return said;
                }
            }
        }
        if std::time::Instant::now() >= until {
            return Said::refused(Vec::new(), format!(
                "{}: no answer from the runner (pid {}) within {} s: it may still apply the file; see its log and {}",
                path.display(),
                before.pid,
                wait.as_secs(),
                at.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The runner's answer, as `--reload` says it.
fn answer(path: &Path, now: &InForce, last: &Attempt) -> Said {
    match last.outcome {
        Outcome::Applied => {
            let mut out = vec![format!("{} is in force (generation {}, sha256 {})", path.display(), now.generation, now.sha256)];
            if last.changes.is_empty() {
                out.push("  no limit and no slot count changed".into());
            }
            out.extend(last.changes.iter().map(|c| format!("  {c}")));
            out.push(format!("  {} guests running, none touched", last.running));
            out.extend(last.warnings.iter().map(|w| format!("  warning: {w}")));
            Said { out, err: Vec::new(), code: 0 }
        }
        Outcome::Refused => {
            let not_applied = if last.changes.is_empty() { String::new() } else { format!(" ({} not applied either)", last.changes.join("; ")) };
            Said::refused(
                last.problems.clone(),
                format!("{}: refused, nothing changed{not_applied}; in force: generation {} (sha256 {})", path.display(), now.generation, now.sha256),
            )
        }
    }
}

/// `listen.path` of a file that may not be a valid config: none where it is not to be read.
fn listen_path_of(path: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    value.get("listen")?.get("path")?.as_str().map(PathBuf::from)
}

/// Whether two paths name one file: by their canonical forms, else as written.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::FakeLauncher;
    use std::sync::Mutex;

    /// The whole check but what only the runner's host can answer (who owns each file): the
    /// tests do not run as root. Every rule inside the file holds.
    fn off_host(path: &Path) -> crate::config::Hashed {
        let sha = std::fs::read(path).ok().map(|b| crate::config::sha256_hex(&b));
        let user = |name: &str| name.parse::<u32>().or(Ok(4242));
        let off = crate::config::OffHost { user: &user, unlooked: Default::default() };
        match Config::load_and_check_off_host(path, Path::new("/opt/hostside-runner"), &off) {
            Ok((cfg, report)) => Ok((cfg, report, sha.expect("read"))),
            Err(problems) => Err((problems, sha)),
        }
    }

    /// The programs that run a guest, as this system's file names them.
    #[cfg(target_os = "linux")]
    const VMM: &str = "jailer = \"/opt/fc/jailer\"\nfirecracker = \"/opt/fc/firecracker\"\n";
    #[cfg(target_os = "macos")]
    const VMM: &str = "vm_helper = \"/opt/hostside-runner/hostside-vm\"\n";

    /// A runner's file under `dir`, with `slots` and `extra` lines before `[limits]`, and
    /// `limits` in it.
    fn text(dir: &Path, slots: u16, extra: &str, limits: &str) -> String {
        format!(
            "listen = {{ path = {:?}, uid = \"0\" }}\nstate_dir = {:?}\n{VMM}proxy = \"/opt/hostside-runner/hostside-proxy\"\nkernel = \"/var/lib/hostside/vmlinux\"\nimage = \"/var/lib/hostside/sandbox-base.ext4\"\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = {slots}\n{extra}\n[limits]\ndisks_max_bytes = 1048576\nstate_reserve_bytes = 1\n{limits}",
            dir.join("run").join("api.sock"),
            dir.join("state"),
        )
    }

    struct Runner {
        dir: tempfile::TempDir,
        file: PathBuf,
        rt: Arc<Runtime>,
        reloader: Arc<Mutex<Reloader>>,
        /// The host's uid lock directory, with the start's locks held.
        host: PathBuf,
        _start_locks: Vec<crate::uids_lock::UidsLock>,
        /// The runner's lock beside the in-force file, held as the runner holds it.
        lock: Option<std::fs::File>,
    }

    /// A runner started from a file of 2 slots, its in-force file written.
    fn started() -> Runner {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("run")).unwrap();
        std::fs::create_dir_all(dir.path().join("state").join("vms")).unwrap();
        let file = dir.path().join("runner.toml");
        std::fs::write(&file, text(dir.path(), 2, "", "")).unwrap();
        let (cfg, _, sha) = off_host(&file).unwrap();
        let host = dir.path().join("host");
        let start_locks = crate::uids_lock::take_slots_in(&host, &cfg).unwrap();
        let rt = Runtime::new(Arc::new(cfg), Arc::new(FakeLauncher::new()));
        let reloader = Reloader::new(rt.clone(), file.clone(), sha, host.clone()).with_loader(off_host);
        let lock = take_runner_lock(&lock_path(&in_force_path(&rt.cfg())), Duration::ZERO).unwrap();
        reloader.publish();
        Runner { file, rt, reloader: Arc::new(Mutex::new(reloader)), host, _start_locks: start_locks, dir, lock: Some(lock) }
    }

    impl Runner {
        fn write(&self, slots: u16, extra: &str, limits: &str) {
            std::fs::write(&self.file, text(self.dir.path(), slots, extra, limits)).unwrap();
        }
        fn in_force(&self) -> InForce {
            read(&self.dir.path().join("run").join(IN_FORCE_NAME)).unwrap()
        }
        fn attempt(&self) -> Attempt {
            self.reloader.lock().unwrap().attempt().clone()
        }
        fn cli(&self, sig: &dyn Signaller) -> Said {
            cli_with(&self.file, None, sig, Duration::from_secs(10), off_host)
        }
    }

    /// The runner in this process: `on_open` when its pid is opened, and a SIGHUP is a reload
    /// at once, after `before` and before `after`.
    #[derive(Clone)]
    struct InProcess {
        reloader: Arc<Mutex<Reloader>>,
        hups: Arc<std::sync::atomic::AtomicUsize>,
        before: Arc<dyn Fn() + Send + Sync>,
        after: Arc<dyn Fn() + Send + Sync>,
        on_open: Arc<dyn Fn() + Send + Sync>,
    }

    impl InProcess {
        fn of(r: &Runner) -> InProcess {
            InProcess { reloader: r.reloader.clone(), hups: Default::default(), before: Arc::new(|| {}), after: Arc::new(|| {}), on_open: Arc::new(|| {}) }
        }
        fn hups(&self) -> usize {
            self.hups.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Signaller for InProcess {
        fn open(&self, pid: u32) -> Result<Box<dyn Target>, String> {
            assert_eq!(pid, std::process::id());
            (self.on_open)();
            Ok(Box::new(self.clone()))
        }
    }

    impl Target for InProcess {
        fn started(&self) -> Result<u64, String> {
            process_start(std::process::id()).map_err(|e| e.to_string())
        }
        fn hangup(&self) -> Result<(), String> {
            self.hups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (self.before)();
            self.reloader.lock().unwrap().attempt();
            (self.after)();
            Ok(())
        }
    }

    #[test]
    fn a_good_file_is_put_in_force_whole_and_said() {
        let r = started();
        r.write(4, "", "mem_budget_mib = 8192\n");
        let sig = InProcess::of(&r);
        let said = r.cli(&sig);
        assert_eq!(said.code, 0, "{said:?}");
        let sha = crate::config::sha256_hex(&std::fs::read(&r.file).unwrap());
        assert_eq!(said.out, vec![
            format!("{} is in force (generation 2, sha256 {sha})", r.file.display()),
            "  slots: 2 -> 4".to_string(),
            "  limits.mem_budget_mib: 3584 -> 8192".to_string(),
            "  0 guests running, none touched".to_string(),
        ]);
        assert_eq!((r.rt.cfg().slots, r.rt.cfg().limits.mem_budget_mib), (4, 8192));
        let f = r.in_force();
        assert_eq!((f.generation, f.sha256.as_str(), f.slots, f.limits["mem_budget_mib"].as_u64()), (2, sha.as_str(), 4, Some(8192)));
        // The added uids are locked: another runner is refused them.
        let held = crate::uids_lock::lock_file(r.host.join(crate::uids_lock::HOST_LOCK_NAME), 900003, 1);
        assert!(matches!(held, Err(crate::uids_lock::TakeError::Held { .. })), "{held:?}");
    }

    #[test]
    fn nobody_holding_the_lock_is_a_runner_gone_and_nothing_is_signalled() {
        // The record of a runner that died without removing it: its pid may be anybody's now.
        let mut r = started();
        drop(r.lock.take());
        r.write(3, "", "");
        let sig = InProcess::of(&r);
        let said = r.cli(&sig);
        assert_eq!((said.code, sig.hups()), (1, 0), "{said:?}");
        assert!(said.err[0].contains(&format!("nobody holds {}", r.dir.path().join("run").join(LOCK_NAME).display())), "{said:?}");
        assert_eq!(r.rt.cfg().slots, 2);
    }

    #[test]
    fn a_record_that_names_another_pid_once_the_process_is_opened_is_not_signalled() {
        let r = started();
        r.write(3, "", "");
        let at = r.dir.path().join("run").join(IN_FORCE_NAME);
        let mut sig = InProcess::of(&r);
        sig.on_open = Arc::new(move || {
            let mut f = read(&at).unwrap();
            f.pid += 1;
            write(&at, &f).unwrap();
        });
        let said = r.cli(&sig);
        assert_eq!((said.code, sig.hups()), (1, 0), "{said:?}");
        assert!(said.err[0].contains(&format!("names pid {} now, not {}", std::process::id() + 1, std::process::id())), "{said:?}");
    }

    #[test]
    fn a_record_whose_process_started_at_another_time_names_another_process_and_is_not_signalled() {
        // A runner that died, its pid reused, and a new runner holding the lock before it wrote
        // its own record.
        let r = started();
        r.write(3, "", "");
        let at = r.dir.path().join("run").join(IN_FORCE_NAME);
        let mut f = read(&at).unwrap();
        assert_eq!(f.started, process_start(std::process::id()).unwrap());
        f.started += 1;
        write(&at, &f).unwrap();
        let sig = InProcess::of(&r);
        let said = r.cli(&sig);
        assert_eq!((said.code, sig.hups()), (1, 0), "{said:?}");
        assert!(said.err[0].contains("it started at another time"), "{said:?}");
        assert_eq!(r.rt.cfg().slots, 2);
    }

    #[test]
    fn a_record_of_an_earlier_boot_is_not_signalled() {
        let r = started();
        let at = r.dir.path().join("run").join(IN_FORCE_NAME);
        let mut f = r.in_force();
        assert_eq!(f.boot, boot_id());
        #[cfg(target_os = "linux")]
        assert!(!f.boot.is_empty() && !same_boot("", ""), "an unreadable one is nobody's");
        f.boot = "an earlier boot".into();
        write(&at, &f).unwrap();
        let sig = InProcess::of(&r);
        let said = r.cli(&sig);
        assert_eq!((said.code, sig.hups()), (1, 0), "{said:?}");
        assert!(said.err[0].contains("nothing was signalled"), "{said:?}");
    }

    #[test]
    fn a_pidfds_start_is_its_process() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let fd = crate::os::Pidfd::open(child.id()).unwrap();
        assert_eq!(Target::started(&fd).unwrap(), process_start(child.id()).unwrap());
        assert_ne!(process_start(child.id()).unwrap(), 0);
        child.kill().unwrap();
        child.wait().unwrap();
        // A Mac keeps the start read at the open, and looks again just before the signal.
        #[cfg(target_os = "linux")]
        assert!(Target::started(&fd).is_err(), "an ended process has no start to compare");
        assert!(Target::hangup(&fd).is_err(), "an ended process is not signalled");
    }

    #[test]
    fn a_record_or_lock_that_is_not_to_be_trusted_is_refused_by_name() {
        use std::os::unix::fs::PermissionsExt as _;
        let r = started();
        r.write(3, "", "");
        let at = r.dir.path().join("run").join(IN_FORCE_NAME);
        let lock = r.dir.path().join("run").join(LOCK_NAME);
        let sig = InProcess::of(&r);
        for (file, how) in [(&at, "writable"), (&lock, "writable"), (&at, "link"), (&lock, "link")] {
            let kept = r.dir.path().join("kept");
            std::fs::rename(file, &kept).unwrap();
            match how {
                "writable" => {
                    std::fs::copy(&kept, file).unwrap();
                    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o666)).unwrap();
                }
                _ => std::os::unix::fs::symlink(&kept, file).unwrap(),
            }
            let said = r.cli(&sig);
            assert_eq!((said.code, sig.hups()), (1, 0), "{how} {}: {said:?}", file.display());
            assert!(said.err.last().unwrap().contains(&file.display().to_string()), "{said:?}");
            std::fs::remove_file(file).unwrap();
            std::fs::rename(&kept, file).unwrap();
        }
        // Put back as it was: taken.
        assert_eq!(r.cli(&sig).code, 0);
    }

    #[test]
    fn a_second_runner_beside_the_first_does_not_have_the_lock() {
        let r = started();
        let lock = lock_path(&r.dir.path().join("run").join(IN_FORCE_NAME));
        let e = take_runner_lock(&lock, Duration::from_millis(100)).unwrap_err();
        assert!(e.contains("another runner holds it"), "{e}");
        assert!(std::fs::metadata(&lock).is_ok(), "the lock file is never removed");
    }

    #[test]
    fn a_runner_that_ends_removes_only_its_own_record() {
        let r = started();
        let at = r.dir.path().join("run").join(IN_FORCE_NAME);
        let mut other = read(&at).unwrap();
        other.pid = std::process::id() + 1;
        write(&at, &other).unwrap();
        remove_if_ours(&at).unwrap();
        assert!(at.exists(), "another runner's record stays");
        other.pid = std::process::id();
        write(&at, &other).unwrap();
        remove_if_ours(&at).unwrap();
        assert!(!at.exists());
    }

    #[test]
    fn uids_the_start_locked_past_slots_take_no_lock_again_at_a_grow() {
        // A record named slot 3 at the start, so its uids were locked with the start's.
        let r = started();
        let cfg = r.rt.cfg();
        let extra = crate::uids_lock::take_added_in(&r.host, &cfg, 2, 4).unwrap();
        let reloader = std::mem::replace(&mut *r.reloader.lock().unwrap(), Reloader::new(r.rt.clone(), r.file.clone(), String::new(), r.host.clone()));
        *r.reloader.lock().unwrap() = reloader.with_locked_to(4);
        r.write(4, "", "");
        let a = r.attempt();
        assert_eq!(a.outcome, Outcome::Applied, "{:?}", a.problems);
        drop(extra);
    }

    #[test]
    fn a_restart_key_refuses_the_whole_file_and_names_it() {
        let r = started();
        r.write(2, "own_addresses = [\"192.0.2.0/24\"]", "mem_budget_mib = 8192\n");
        let sig = InProcess::of(&r);
        let said = r.cli(&sig);
        assert_eq!(said.code, 1);
        assert_eq!(said.err, vec![
            "own_addresses: changed, needs a restart (each guest's proxy was given it at its boot); a restart ends every guest".to_string(),
            format!("{}: refused, nothing changed (limits.mem_budget_mib: 3584 -> 8192 not applied either); in force: generation 1 (sha256 {})", r.file.display(), r.in_force().sha256),
        ]);
        assert_eq!(r.rt.cfg().limits.mem_budget_mib, 3584, "the budget is not applied either");
        assert_eq!(r.in_force().generation, 1);
        assert_eq!(r.in_force().last.unwrap().outcome, Outcome::Refused);
    }

    #[test]
    fn every_restart_key_is_named() {
        let r = started();
        r.write(2, "tls_name_check = \"log\"\nbundles = { tools = \"/var/lib/hostside/tools.ext4\" }", "");
        let a = r.attempt();
        assert_eq!(a.outcome, Outcome::Refused);
        assert_eq!(a.problems.len(), 2, "{:?}", a.problems);
        assert!(a.problems[0].starts_with("tls_name_check: changed, needs a restart"), "{:?}", a.problems);
        assert!(a.problems[1].starts_with("bundles: changed, needs a restart"), "{:?}", a.problems);
    }

    #[test]
    fn a_bad_file_is_refused_with_the_checks_lines_and_the_runner_is_never_signalled() {
        let r = started();
        r.write(2000, "", "mem_budget_mib = 1000\n");
        let sig = InProcess::of(&r);
        let said = r.cli(&sig);
        assert_eq!(said.code, 1);
        assert_eq!(sig.hups(), 0, "never signalled");
        assert_eq!(said.err[0], "slots: 2000 (1 to 1024)");
        assert_eq!(said.err[1], "limits.mem_budget_mib: 1000 is less than one guest of mem_mib_max (2048 + 128 + 64 + 0 = 2240 MiB)");
        assert_eq!(said.err[2], format!("{}: refused, nothing changed, the runner was not asked; in force: generation 1 (sha256 {})", r.file.display(), r.in_force().sha256));
        // A TOML error too.
        std::fs::write(&r.file, "slots = \"lots\"\n").unwrap();
        let said = r.cli(&sig);
        assert_eq!((said.code, sig.hups()), (1, 0));
        // The runner's own check refuses it as well, if it is signalled all the same.
        let a = r.attempt();
        assert_eq!(a.outcome, Outcome::Refused);
        assert!(!a.problems.is_empty());
        assert_eq!(r.rt.cfg().slots, 2);
    }

    #[test]
    fn no_runner_that_serves_this_file_is_never_signalled() {
        let r = started();
        r.write(3, "", "");
        let sig = InProcess::of(&r);
        // systemd's $MAINPID is another pid: that runner is still starting.
        let said = cli_with(&r.file, Some(std::process::id() + 1), &sig, Duration::from_secs(1), off_host);
        assert_eq!(said.code, 1);
        assert!(said.err[0].contains("is still starting"), "{said:?}");
        // The runner reads another file.
        let other = r.dir.path().join("other.toml");
        std::fs::copy(&r.file, &other).unwrap();
        let said = cli_with(&other, None, &sig, Duration::from_secs(1), off_host);
        assert!(said.err[0].contains(&format!("the runner reads {}, not this file", r.file.display())), "{said:?}");
        // No in-force file: a runner that is starting, gone, or older than --reload.
        std::fs::remove_file(r.dir.path().join("run").join(IN_FORCE_NAME)).unwrap();
        let said = r.cli(&sig);
        assert!(said.err[0].contains("is older than --reload"), "{said:?}");
        assert_eq!(sig.hups(), 0);
        assert_eq!(r.rt.cfg().slots, 2);
    }

    #[test]
    fn a_file_written_again_under_the_reload_is_said() {
        let r = started();
        r.write(3, "", "");
        let dir = r.dir.path().to_path_buf();
        let file = r.file.clone();
        let mut sig = InProcess::of(&r);
        sig.before = Arc::new(move || std::fs::write(&file, text(&dir, 4, "", "")).unwrap());
        let said = r.cli(&sig);
        assert_eq!(said.code, 1);
        assert!(said.err[0].ends_with("the file changed again under this reload; what the runner said of the newer file:"), "{said:?}");
        assert_eq!(r.rt.cfg().slots, 4, "the newer file is what the runner applied");
    }

    #[test]
    fn a_file_written_again_after_the_runner_read_it_is_not_a_success() {
        let r = started();
        r.write(3, "", "");
        let dir = r.dir.path().to_path_buf();
        let file = r.file.clone();
        let mut sig = InProcess::of(&r);
        sig.after = Arc::new(move || std::fs::write(&file, text(&dir, 4, "", "")).unwrap());
        let said = r.cli(&sig);
        assert_eq!(said.code, 1);
        assert!(said.err[0].contains("the file changed again after the runner read it: reload again"), "{said:?}");
        assert_eq!(r.rt.cfg().slots, 3, "what the runner read is in force");
    }

    #[test]
    fn an_attempt_of_an_older_file_is_waited_past() {
        // A reload of the file before this one's write, under way when this one signals: one
        // more follows, of this file, and that is the answer.
        let r = started();
        r.write(3, "", "");
        let reloader = r.reloader.clone();
        #[derive(Clone)]
        struct Late(Arc<Mutex<Reloader>>);
        impl Signaller for Late {
            fn open(&self, _pid: u32) -> Result<Box<dyn Target>, String> {
                Ok(Box::new(self.clone()))
            }
        }
        impl Target for Late {
            fn started(&self) -> Result<u64, String> {
                process_start(std::process::id()).map_err(|e| e.to_string())
            }
            fn hangup(&self) -> Result<(), String> {
                let mut older = self.0.lock().unwrap();
                older.record.attempts += 1;
                older.record.last = Some(Attempt { n: older.record.attempts, at_ms: now_ms(), sha256: Some("0".repeat(64)), outcome: Outcome::Refused, problems: vec!["an older file".into()], changes: vec![], warnings: vec![], running: 0 });
                older.publish();
                drop(older);
                let r = self.0.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(100));
                    r.lock().unwrap().attempt();
                });
                Ok(())
            }
        }
        let said = r.cli(&Late(reloader));
        assert_eq!(said.code, 0, "{said:?}");
        assert_eq!(r.rt.cfg().slots, 3);
    }

    #[test]
    fn grow_shrink_grow_locks_only_past_the_most_ever_locked() {
        let r = started();
        for (slots, want) in [(4, 4), (2, 2), (4, 4), (5, 5)] {
            r.write(slots, "", "");
            let a = r.attempt();
            assert_eq!(a.outcome, Outcome::Applied, "slots = {slots}: {:?}", a.problems);
            assert_eq!(r.rt.cfg().slots, want);
        }
        // Why the most ever locked is kept: this process's own lock on a new open file, over
        // uids it holds already, is refused as another runner's would be.
        let cfg = r.rt.cfg();
        let again = crate::uids_lock::take_added_in(&r.host, &cfg, 2, 4);
        assert!(again.unwrap_err().contains("another runner holds uids 900002-900003"));
        // Shrunk again: nothing is let go.
        r.write(1, "", "");
        assert_eq!(r.attempt().outcome, Outcome::Applied);
        let held = crate::uids_lock::lock_file(r.host.join(crate::uids_lock::HOST_LOCK_NAME), 900004, 1);
        assert!(matches!(held, Err(crate::uids_lock::TakeError::Held { .. })), "uids once locked stay locked: {held:?}");
    }

    #[test]
    fn a_grow_over_another_runners_uid_is_refused_and_keeps_nothing() {
        let r = started();
        let other = crate::uids_lock::lock_file(r.host.join(crate::uids_lock::HOST_LOCK_NAME), 910003, 1).unwrap();
        r.write(4, "", "mem_budget_mib = 8192\n");
        let a = r.attempt();
        assert_eq!(a.outcome, Outcome::Refused);
        assert_eq!(a.problems, vec![format!("slots: another runner holds uids 910002-910003 (proxy_uid_base, {}): each runner needs uids of its own", r.host.join(crate::uids_lock::HOST_LOCK_NAME).display())]);
        assert_eq!((r.rt.cfg().slots, r.rt.cfg().limits.mem_budget_mib), (2, 3584), "nothing changed");
        assert_eq!(r.in_force().generation, 1);
        // The guests' uids it took before the refusal are let go.
        drop(crate::uids_lock::lock_file(r.host.join(crate::uids_lock::HOST_LOCK_NAME), 900002, 2).expect("the refused reload holds nothing"));
        // Once the other is gone, the same file applies.
        drop(other);
        assert_eq!(r.attempt().outcome, Outcome::Applied);
        assert_eq!(r.rt.cfg().slots, 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reload_while_the_runner_stops_is_refused() {
        let r = started();
        r.write(2, "", "mem_budget_mib = 8192\n");
        assert!(r.rt.stop_all(Duration::from_secs(1)).await.is_empty());
        let reloader = r.reloader.clone();
        let a = tokio::task::spawn_blocking(move || reloader.lock().unwrap().attempt().clone()).await.unwrap();
        assert_eq!(a.outcome, Outcome::Refused);
        assert_eq!(a.problems, vec!["the runner is stopping".to_string()]);
        assert_eq!(r.rt.cfg().limits.mem_budget_mib, 3584);
    }

    #[test]
    fn a_budget_over_the_runners_memory_max_is_a_warning_not_a_refusal() {
        let r = started();
        let cfg = r.rt.cfg();
        assert_eq!(budget_over_memory_max(&cfg, None), None);
        assert_eq!(budget_over_memory_max(&cfg, Some(3584 << 20)), None);
        let w = budget_over_memory_max(&cfg, Some(3583 << 20)).unwrap();
        assert!(w.starts_with("limits.mem_budget_mib: 3584 MiB is more than the runner's own cgroup memory.max (3583 MiB"), "{w}");
    }

    #[test]
    fn the_in_force_file_is_everyones_to_read_and_whole() {
        let r = started();
        let path = r.dir.path().join("run").join(IN_FORCE_NAME);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let f = r.in_force();
        assert_eq!((f.pid, f.generation, f.attempts, f.last), (std::process::id(), 1, 0, None));
        assert_eq!(f.path, r.file);
        assert!(std::fs::read_dir(r.dir.path().join("run")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")), "no temporary file is left");
    }
}

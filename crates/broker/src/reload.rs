//! Changing the broker's config while it serves (proposal 0020; docs/config-cookbook.md, *Changing the
//! config without a restart*). The pattern is the runner's (crates/runner/src/reload.rs), copied
//! rather than shared: the runner's is bound to its own config, its runtime and its `os` module,
//! and what the two have alike is the shape, which is here again in the broker's words.
//!
//! `hostsided --reload` checks the whole file as `--check-config` does. Only a good file is sent
//! on: SIGHUP to the broker. The broker reads the file again and checks it again, then compares it
//! with what is in force ([`crate::config_diff`]). It applies it only when no key that needs a
//! restart differs: either the whole file is in force, or nothing changed. It says which in its
//! in-force file, `in-force.json` beside its database. `--reload` waits for that answer, matched
//! by the sha256 of the bytes it checked.
//!
//! What a reload does to a sandbox that exists is what a restart on the same file does (SPEC.md,
//! *Changing the config*), and it cuts no open call: the new version judges each decision from
//! here on, and running sandboxes with named network grants are sent their new hosts at once, as
//! at a start (`grant_time`).

use std::collections::HashSet;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{error, info, warn};

use crate::audit::kind;
use crate::config::Config;
use crate::sweep::Due;
use crate::{now, now_ms, App};

/// SIGHUP's disposition set to ignore: the broker's first line, so that a HUP while it starts, or
/// at any time before the reload task catches it, ends nothing. The reload task then catches it,
/// and tokio's handler stays to the exit.
pub fn ignore_hangup() {
    // SAFETY: signal(2) with SIG_IGN installs no handler, so no code of this process runs at a
    // signal; main calls it first, before it starts any thread of its own.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

/// The in-force file's name, in the directory of `db_path`.
pub const IN_FORCE_NAME: &str = "in-force.json";

/// The broker's lock file, beside the in-force file: held exclusive for the broker's whole life,
/// and never removed. `--reload` signals only while somebody holds it.
pub const LOCK_NAME: &str = "in-force.lock";

/// The client word of a `config` audit row.
pub const AUDIT_CLIENT: &str = "(config)";

/// How long `--reload` waits for the broker's answer. A reload reads and checks a file, and then
/// waits [`SEND_WAIT`] at most for the new hosts to reach sandboxes with named grants: well under
/// this, and under systemd's 90 s for an `ExecReload=`.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// How long a reload that applied waits for the new hosts to reach the running sandboxes with
/// named network grants before it answers. Those not reached by then are said, and reached after.
pub const SEND_WAIT: Duration = Duration::from_secs(10);

/// How long a starting broker asks again for its lock: a `--reload` that looks holds a shared
/// lock on it for an instant.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);

/// What the broker has in force, and what came of the last reload. Written whole, by a rename,
/// 0600, once the broker serves and after each reload.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct InForce {
    /// The broker's pid: what `--reload` signals.
    pub pid: u32,
    /// When that process started (clock ticks since the boot, `/proc/<pid>/stat`): with the pid,
    /// it names the process, so a pid reused since is not taken for the broker.
    pub started: u64,
    /// The host's boot that `started` counts from (`boot_id`).
    pub boot: String,
    /// 1 at the start, and one more at each reload that applied.
    pub generation: u64,
    /// The file the broker reads at a reload: the one it started with.
    pub path: PathBuf,
    /// The sha256 of the bytes in force.
    pub sha256: String,
    /// When this generation came in force, in ms since the epoch.
    pub since_ms: i64,
    /// How many reloads the broker has been asked for since its start.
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
    /// The sha256 of the bytes the broker read; none when the file could not be read.
    pub sha256: Option<String>,
    pub outcome: Outcome,
    /// Why it was refused: every problem, one line each. Empty when applied.
    pub problems: Vec<String>,
    /// The live keys the file changes, one line each: applied, or not applied with a refusal.
    pub changes: Vec<String>,
    /// What `--check-config` would warn of in the file applied.
    pub warnings: Vec<String>,
    /// The sandboxes running when it was judged, before anything was applied.
    pub running: usize,
    /// Applied: what the next sweep would do by the new file, and by the old one.
    pub due: Option<Due>,
    pub due_before: Option<Due>,
    /// Applied: the running sandboxes without named network grants that hold a host the new file
    /// no longer gives them, until their next change of network, their resume, or the end of
    /// their window.
    pub hosts_kept: usize,
    /// Applied: the running sandboxes with named network grants that were sent their new hosts
    /// before the answer, and those still to be.
    pub hosts_sent: u64,
    pub hosts_to_come: usize,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Applied,
    Refused,
}

/// Where the in-force file of a broker of `cfg` is: beside its database, the one directory that
/// is the broker's own under its unit's sandboxing (`StateDirectory=`, 0700), and named by a key
/// that needs a restart.
pub fn in_force_path(cfg: &Config) -> PathBuf {
    let dir = cfg.db_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    dir.join(IN_FORCE_NAME)
}

/// Where the lock file of a broker whose in-force file is at `in_force` is.
pub fn lock_path(in_force: &Path) -> PathBuf {
    in_force.with_file_name(LOCK_NAME)
}

/// Writes `record` at `path`, whole, by a rename: a reader finds the old record or the new one.
/// 0600: it names every client, and what the last reload changed.
pub fn write(path: &Path, record: &InForce) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".{IN_FORCE_NAME}.{}.tmp", std::process::id()));
    let text = serde_json::to_vec_pretty(record).expect("the in-force record serializes");
    let _ = std::fs::remove_file(&tmp);
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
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

/// The sha256 of a config's bytes, as the in-force file and the audit give it.
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::hex(&crate::sha256(bytes))
}

/// A file read once and checked whole, as `--check-config` checks it: its config and the
/// warnings `--check-config` would print, and the sha256 of the bytes read. Refused: every
/// problem, and the sha256 where the file could be read.
pub type Loaded = Result<(Config, Vec<String>, String), (Vec<String>, Option<String>)>;

/// How a file is read and checked: [`load`], or a test's.
pub type Loader = fn(&Path) -> Loaded;

/// The file at `path` read once, its bytes hashed, and checked as `--check-config` checks them:
/// the file's own rules and then the host's (each listener's uid, the control socket's).
pub fn load(path: &Path) -> Loaded {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| (vec![format!("{shown}: {e}")], None))?;
    let sha = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|e| (vec![format!("{shown}: {e}")], Some(sha.clone())))?;
    let cfg = Config::parse_all(&text).map_err(|p| (p, Some(sha.clone())))?;
    let problems = cfg.host_problems();
    if !problems.is_empty() {
        return Err((problems, Some(sha)));
    }
    let mut warnings = cfg.old_name_lines(&shown);
    warnings.extend(cfg.check_config_warnings(&shown));
    Ok((cfg, warnings, sha))
}

/// The broker's side: one reload at a time, in its own task ([`serve`]).
pub struct Reloader {
    app: Arc<App>,
    /// The file the broker started with, read again at each reload.
    path: PathBuf,
    /// The in-force file.
    out: PathBuf,
    record: InForce,
    load: Loader,
    send_wait: Duration,
}

impl Reloader {
    /// The reloader of a broker that started from `path`, whose bytes had `sha256`.
    pub fn new(app: Arc<App>, path: PathBuf, sha256: String) -> Reloader {
        let out = in_force_path(&app.cfg());
        let record = InForce {
            pid: std::process::id(),
            started: process_start(std::process::id()).unwrap_or(0),
            boot: boot_id(),
            generation: 1,
            path: path.clone(),
            sha256,
            since_ms: now_ms(),
            attempts: 0,
            last: None,
        };
        Reloader { app, path, out, record, load, send_wait: SEND_WAIT }
    }

    /// Files are read and checked by `load`: a test's.
    pub fn with_loader(mut self, load: Loader) -> Reloader {
        self.load = load;
        self
    }

    /// The wait for the new hosts to reach sandboxes with named grants: a test's.
    pub fn with_send_wait(mut self, wait: Duration) -> Reloader {
        self.send_wait = wait;
        self
    }

    pub fn record(&self) -> &InForce {
        &self.record
    }

    pub fn out(&self) -> &Path {
        &self.out
    }

    /// Writes the in-force file, off the async threads. A failure is logged: `--reload` then
    /// waits in vain, and says so.
    pub async fn publish(&self) {
        let (out, record) = (self.out.clone(), self.record.clone());
        let written = tokio::task::spawn_blocking(move || write(&out, &record)).await.unwrap_or_else(|e| Err(io::Error::other(e)));
        if let Err(e) = written {
            error!(path = %self.out.display(), error = %e, "the in-force file was not written: a reload's answer cannot be read");
        }
    }

    /// One reload: the file read and checked, compared, applied whole or not at all, and the
    /// answer written. The log has key names alone, never a value of the file.
    pub async fn attempt(&mut self) -> Attempt {
        self.record.attempts += 1;
        let (n, at_ms) = (self.record.attempts, now_ms());
        let (mut a, restart_keys, keys) = self.judge_and_apply().await;
        a.n = n;
        a.at_ms = at_ms;
        match a.outcome {
            Outcome::Applied => {
                info!(generation = self.record.generation, sha256 = %self.record.sha256, keys = ?keys, running = a.running,
                      hosts_sent = a.hosts_sent, hosts_to_come = a.hosts_to_come, "reload: {} is in force", self.path.display());
            }
            Outcome::Refused => {
                // A problem of the file's own may quote it: counted, never logged.
                warn!(generation = self.record.generation, restart_keys = ?restart_keys, not_applied = ?keys, problems = a.problems.len(), "reload: {}: refused, nothing changed (hostsided --reload says why)", self.path.display());
            }
        }
        self.record.last = Some(a.clone());
        self.publish().await;
        a
    }

    /// The attempt, the keys that need a restart and refused it, and the live keys it changed
    /// or would have: what the log may say of it.
    async fn judge_and_apply(&mut self) -> (Attempt, Vec<String>, Vec<String>) {
        let refused = |sha: Option<String>, problems: Vec<String>, changes: Vec<String>, running: usize| Attempt {
            n: 0,
            at_ms: 0,
            sha256: sha,
            outcome: Outcome::Refused,
            problems,
            changes,
            warnings: Vec::new(),
            running,
            due: None,
            due_before: None,
            hosts_kept: 0,
            hosts_sent: 0,
            hosts_to_come: 0,
        };
        let running = || self.app.db().rows("status = 'running'", rusqlite::params![]).map_or(0, |r| r.len());
        let (load, path) = (self.load, self.path.clone());
        let loaded = tokio::task::spawn_blocking(move || load(&path)).await.unwrap_or_else(|e| Err((vec![format!("the file was not read: {e}")], None)));
        let (new, warnings, sha) = match loaded {
            Ok(x) => x,
            Err((problems, sha)) => return (refused(sha, problems, Vec::new(), running()), Vec::new(), Vec::new()),
        };
        let old = self.app.cfg();
        let diff = crate::config_diff::compare(&old, &new);
        let changes: Vec<String> = diff.live.iter().map(|c| c.line.clone()).collect();
        let keys: Vec<String> = diff.live.iter().map(|c| c.key.clone()).collect();
        if !diff.restart.is_empty() {
            let restart_keys = diff.restart.iter().map(|c| c.key.clone()).collect();
            let problems = diff.restart.into_iter().map(|c| c.line).collect();
            return (refused(Some(sha), problems, changes, running()), restart_keys, keys);
        }
        let at = now();
        let running = running();
        let due_before = crate::sweep::due(&self.app, &old, at);
        let sent_before = self.app.net_sent();
        let resend = self.app.put_in_force(new);
        let cfg = self.app.cfg();
        let due = crate::sweep::due(&self.app, &cfg, at);
        let hosts_kept = hosts_kept(&self.app, &old, &cfg);
        let to_come = self.wait_for_sends(&resend).await;
        self.record.generation += 1;
        self.record.since_ms = now_ms();
        let from = std::mem::replace(&mut self.record.sha256, sha.clone());
        self.app.audit(AUDIT_CLIENT, None, kind::CONFIG, None, json!({"by": "reload", "from": from, "to": sha, "keys": keys}));
        let applied = Attempt {
            n: 0,
            at_ms: 0,
            sha256: Some(sha),
            outcome: Outcome::Applied,
            problems: Vec::new(),
            changes,
            warnings,
            running,
            due: Some(due),
            due_before: Some(due_before),
            hosts_kept,
            hosts_sent: self.app.net_sent().saturating_sub(sent_before),
            hosts_to_come: to_come,
        };
        (applied, Vec::new(), keys)
    }

    /// Waits, `send_wait` at most, until the grant timer has sent every row of `rows` that is
    /// to have new hosts: those running or starting with named grants, and those a call holds
    /// the lock of (it may be giving some). The timer goes on with those left, whose count is
    /// returned.
    async fn wait_for_sends(&self, rows: &HashSet<i64>) -> usize {
        let until = tokio::time::Instant::now() + self.send_wait;
        loop {
            let unsent = self.app.net_unsent_of(rows);
            let left = match unsent.is_empty() {
                true => 0,
                false => {
                    let named: HashSet<i64> = self.app.db().rows("status IN ('running', 'starting') AND net_grants IS NOT NULL", rusqlite::params![]).unwrap_or_default().iter().map(|r| r.id).collect();
                    unsent.iter().filter(|id| named.contains(id) || self.app.is_locked(**id)).count()
                }
            };
            if left == 0 || tokio::time::Instant::now() >= until {
                return left;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The running sandboxes without named network grants whose hosts under `old` include one that
/// `new` no longer gives them: they keep it until their next change of network, their resume or
/// the end of their window, as after a restart. One with named grants is sent its new hosts.
fn hosts_kept(app: &App, old: &Config, new: &Config) -> usize {
    let rows = app.db().rows("status = 'running' AND net_grants IS NULL", rusqlite::params![]).unwrap_or_default();
    rows.iter()
        .filter(|row| {
            let before = crate::net_grants::now(old, row).union;
            let after = crate::net_grants::now(new, row).union;
            crate::net_grants::closing(&before, &after).is_none_or(|h| !h.is_empty())
        })
        .count()
}

/// Where a reload's SIGHUPs come from: the signal, or a test's channel.
pub trait Hups: Send {
    fn recv(&mut self) -> impl std::future::Future<Output = Option<()>> + Send;
}

impl Hups for tokio::signal::unix::Signal {
    fn recv(&mut self) -> impl std::future::Future<Output = Option<()>> + Send {
        tokio::signal::unix::Signal::recv(self)
    }
}

impl Hups for tokio::sync::mpsc::UnboundedReceiver<()> {
    fn recv(&mut self) -> impl std::future::Future<Output = Option<()>> + Send {
        tokio::sync::mpsc::UnboundedReceiver::recv(self)
    }
}

/// The reload task: the in-force file written once, then one reload per SIGHUP, one at a time.
/// Signals that come during a reload are one more reload after it.
pub async fn serve(mut reloader: Reloader, mut hups: impl Hups) {
    reloader.publish().await;
    while hups.recv().await.is_some() {
        reloader.attempt().await;
    }
}

/// The SIGHUPs of a broker that does not hold the in-force lock: caught, and answered by a line.
pub async fn refuse_all(mut hups: impl Hups) {
    while hups.recv().await.is_some() {
        warn!("SIGHUP: another broker holds the in-force lock beside this one's database: no reload here");
    }
}

/// The broker's lock: the file opened (or made, 0600, never removed) and locked exclusive, asked
/// again for `wait` while it is held. The caller keeps the file for its whole life. An error names
/// the file: another broker holds it, or it cannot be had.
pub fn take_lock(path: &Path, wait: Duration) -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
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
            Err(std::fs::TryLockError::WouldBlock) => return Err(format!("{}: another broker holds it: this one answers no reload, and leaves that broker's in-force file as it is", path.display())),
            Err(std::fs::TryLockError::Error(e)) => return Err(format!("{}: {e}", path.display())),
        }
    }
}

/// The reloads of a broker that serves, from here to its end: its lock taken beside the in-force
/// file, then [`serve`] on `hups` (the in-force file written first); without the lock, every
/// SIGHUP is answered by a line in the log. `sha256` is of the bytes the broker started on.
pub async fn start(app: Arc<App>, path: PathBuf, sha256: String, hups: tokio::signal::unix::Signal) {
    let lock = lock_path(&in_force_path(&app.cfg()));
    match tokio::task::spawn_blocking(move || take_lock(&lock, LOCK_WAIT)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(file) => {
            // Held to the exit: the broker's end lets it go.
            std::mem::forget(file);
            tokio::spawn(serve(Reloader::new(app, path, sha256), hups));
        }
        Err(e) => {
            error!("{e}");
            tokio::spawn(refuse_all(hups));
        }
    }
}

/// At a start: a `config` row in the audit when the bytes differ from the last row's, or there is
/// none (the audit keeps `retention_days`). Which keys changed is not known across a restart.
pub fn note_start(app: &App, sha256: &str) {
    let last: Option<String> = app
        .db()
        .conn
        .query_row("SELECT details FROM audit WHERE kind = ?1 ORDER BY id DESC LIMIT 1", [kind::CONFIG], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok())
        .and_then(|d| d["to"].as_str().map(str::to_string));
    if last.as_deref() != Some(sha256) {
        app.audit(AUDIT_CLIENT, None, kind::CONFIG, None, json!({"by": "start", "from": last, "to": sha256}));
    }
}

// ------------------------------------------------------------------ the process

/// When process `pid` started: field 22 of `/proc/<pid>/stat`, in clock ticks since the boot.
#[cfg(target_os = "linux")]
pub fn process_start(pid: u32) -> io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The name, field 2, is in parentheses and may hold anything: fields 3 on follow the last `)`.
    let rest = stat.rsplit_once(')').map(|(_, r)| r).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no ) in stat"))?;
    rest.split_whitespace().nth(22 - 3).and_then(|f| f.parse().ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no field 22 in stat"))
}

/// A Mac: not read (`--reload` is Linux's for now).
#[cfg(not(target_os = "linux"))]
pub fn process_start(_pid: u32) -> io::Result<u64> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "a process's start is read on Linux alone"))
}

/// The real uid of process `pid`: the `Uid:` line of `/proc/<pid>/status`.
#[cfg(target_os = "linux")]
fn process_uid(pid: u32) -> io::Result<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|u| u.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no Uid: in status"))
}

/// Which boot of the host this is: Linux's `boot_id`; empty where it cannot be read, and then no
/// record is taken for this boot's.
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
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

/// How the command line reaches the broker: the tests' stand-in signals in the process.
pub trait Signaller {
    /// A handle on the process at `pid` now, opened before anything about it is checked: the
    /// signal goes to that process or to nobody. An error is the system's words.
    fn open(&self, pid: u32) -> Result<Box<dyn Target>, String>;
}

/// A process opened by a [`Signaller`].
pub trait Target {
    /// SIGHUP to it. An error is the system's words.
    fn hangup(&self) -> Result<(), String>;
    /// When it started and its real uid, read once it is opened, so they are that process's.
    fn started(&self) -> Result<(u64, u32), String>;
    /// Whether it has not ended.
    fn alive(&self) -> bool;
}

/// The real one: a pidfd on Linux. A Mac has none, and its `--reload` is not built yet.
pub struct Kill;

impl Signaller for Kill {
    #[cfg(target_os = "linux")]
    fn open(&self, pid: u32) -> Result<Box<dyn Target>, String> {
        Pidfd::open(pid).map(|p| Box::new(p) as Box<dyn Target>).map_err(|e| e.to_string())
    }

    #[cfg(not(target_os = "linux"))]
    fn open(&self, _pid: u32) -> Result<Box<dyn Target>, String> {
        Err("--reload signals the broker on Linux alone for now: restart it to change its config".into())
    }
}

/// A process's descriptor (`pidfd_open(2)`): a signal sent through it reaches the process it was
/// opened for or nobody, never one that took its pid after it ended. The runner's
/// (crates/runner/src/linux.rs), with what `--reload` uses of it.
#[cfg(target_os = "linux")]
struct Pidfd(std::os::fd::OwnedFd, u32);

#[cfg(target_os = "linux")]
impl Pidfd {
    fn open(pid: u32) -> io::Result<Pidfd> {
        use std::os::fd::FromRawFd as _;
        // SAFETY: a system call on two numbers; its answer is checked before it is used.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by pidfd_open, is open, and nothing else owns it.
        Ok(Pidfd(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as std::os::fd::RawFd) }, pid))
    }

    fn signal(&self, sig: libc::c_int) -> io::Result<()> {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the descriptor is this value's and open; no siginfo is passed.
        let r = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, self.0.as_raw_fd(), sig, std::ptr::null::<libc::siginfo_t>(), 0 as libc::c_uint) };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
impl Target for Pidfd {
    fn hangup(&self) -> Result<(), String> {
        self.signal(libc::SIGHUP).map_err(|e| e.to_string())
    }

    /// `/proc/<pid>` read, then the pidfd asked whether its process is still unreaped: if it is,
    /// the pid is still its own, and what was read is its.
    fn started(&self) -> Result<(u64, u32), String> {
        let started = process_start(self.1).map_err(|e| e.to_string())?;
        let uid = process_uid(self.1).map_err(|e| e.to_string())?;
        if !self.alive() {
            return Err("it has ended".into());
        }
        Ok((started, uid))
    }

    fn alive(&self) -> bool {
        self.signal(0).is_ok()
    }
}

/// Whether `dir` and every directory above it is safe from any user but root and `owner`: each
/// owned by one of them, and writable by nobody else, but a sticky one (`/tmp`), where nobody
/// else can rename or remove what is in it. `dir` canonical. An error says which is not.
fn trusted_dirs(dir: &Path, owner: u32) -> Result<(), String> {
    for d in dir.ancestors() {
        let m = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if m.uid() != 0 && m.uid() != owner {
            return Err(format!("{}: owned by uid {}, neither root nor the broker's user", d.display(), m.uid()));
        }
        if m.mode() & 0o022 != 0 && (d == dir || m.mode() & 0o1000 == 0) {
            return Err(format!("{}: writable by group or others (mode {:o})", d.display(), m.mode() & 0o7777));
        }
    }
    Ok(())
}

/// Opens a file `--reload` takes the word of, at `path` in the broker's directory: that directory
/// canonical and safe ([`trusted_dirs`]), its owner the broker's user, the file not through a
/// link, a regular file, owned by that user or by root, and open to nobody else (the broker
/// writes its own 0600). The file and the broker's uid; an error names the file.
fn open_trusted(path: &Path) -> Result<(std::fs::File, u32), (io::ErrorKind, String)> {
    let bad = |why: String| (io::ErrorKind::PermissionDenied, format!("{}: {why}: not taken", path.display()));
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(bad("no directory".into()));
    };
    let dir = std::fs::canonicalize(if dir.as_os_str().is_empty() { Path::new(".") } else { dir }).map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    let owner = std::fs::metadata(&dir).map_err(|e| (e.kind(), format!("{}: {e}", dir.display())))?.uid();
    trusted_dirs(&dir, owner).map_err(bad)?;
    let at = dir.join(name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&at)
        .map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    let m = file.metadata().map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    if !m.is_file() {
        return Err(bad("not a regular file".into()));
    }
    if m.uid() != 0 && m.uid() != owner {
        return Err(bad(format!("owned by uid {}, neither root nor the owner of its directory", m.uid())));
    }
    if m.mode() & 0o077 != 0 {
        return Err(bad(format!("open to group or others (mode {:o}), where the broker writes its own 0600", m.mode() & 0o7777)));
    }
    Ok((file, owner))
}

/// The in-force file, as `--reload` reads it: through [`open_trusted`]. With the broker's uid.
fn read_trusted(path: &Path) -> Result<(InForce, u32), (io::ErrorKind, String)> {
    let mut bytes = Vec::new();
    let (mut file, owner) = open_trusted(path)?;
    file.read_to_end(&mut bytes).map_err(|e| (e.kind(), format!("{}: {e}", path.display())))?;
    let record = serde_json::from_slice(&bytes).map_err(|e| (io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))?;
    Ok((record, owner))
}

/// Whether somebody holds the broker's lock at `path`: a shared lock asked for, and let go at once
/// when it is had.
fn lock_held(path: &Path) -> Result<bool, String> {
    let (file, _) = open_trusted(path).map_err(|(_, e)| e)?;
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

/// `db_path` of a file that may not be a valid config: none where it is not to be read.
fn db_path_of(path: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    value.get("db_path")?.as_str().map(PathBuf::from)
}

/// Whether two paths name one file: by their canonical forms, else as written.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// `hostsided --reload`: the file at `path` checked whole, then the broker of its in-force file
/// signalled, then its answer waited for, `wait` at most. `pid`, when given (systemd's
/// `$MAINPID`), must be the in-force file's. Nothing is signalled unless the file passes and a
/// broker of that file has said it serves.
pub fn cli(path: &Path, pid: Option<u32>, signaller: &dyn Signaller, wait: Duration) -> Said {
    cli_with(path, pid, signaller, wait, load)
}

/// [`cli`] with the file read and checked by `load`.
pub fn cli_with(path: &Path, pid: Option<u32>, signaller: &dyn Signaller, wait: Duration, load: Loader) -> Said {
    let sha = match load(path) {
        Ok((_, _, sha)) => sha,
        Err((problems, _)) => {
            // What is in force, where the file still names the database and the broker answers.
            let in_force = db_path_of(path)
                .and_then(|db| read_trusted(&db.parent().unwrap_or_else(|| Path::new(".")).join(IN_FORCE_NAME)).ok())
                .map(|(r, _)| format!("; in force: generation {} (sha256 {})", r.generation, r.sha256))
                .unwrap_or_default();
            return Said::refused(problems, format!("{}: refused, nothing changed, the broker was not asked{in_force}", path.display()));
        }
    };
    let Some(at) = db_path_of(path).map(|db| db.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")).join(IN_FORCE_NAME)) else {
        return Said::refused(Vec::new(), format!("{}: not reloaded: the file changed as it was read; nothing was signalled", path.display()));
    };
    let nothing = |why: String| Said::refused(Vec::new(), format!("{}: not reloaded: {why}; nothing was signalled", path.display()));
    let (before, owner) = match read_trusted(&at) {
        Ok(r) => r,
        Err((io::ErrorKind::NotFound, _)) => {
            return nothing(format!("no {} (the broker is still starting, is not running, or is older than --reload; or db_path changed, which needs a restart)", at.display()));
        }
        Err((_, e)) => return nothing(e),
    };
    if let Some(pid) = pid {
        if pid != before.pid {
            return nothing(format!("the broker (pid {pid}) is still starting ({} is pid {}'s)", at.display(), before.pid));
        }
    }
    if !same_file(&before.path, path) {
        return nothing(format!("the broker reads {}, not this file", before.path.display()));
    }
    // The process first, then the checks, then the signal through what was opened: a pid that
    // changes hands after the open is not the process the signal goes to.
    let target = match signaller.open(before.pid) {
        Ok(t) => t,
        Err(e) => return nothing(format!("pid {} of {}: {e}", before.pid, at.display())),
    };
    match target.started() {
        Ok((started, uid)) if started == before.started && before.boot == boot_id() && !before.boot.is_empty() => {
            if uid != owner {
                return nothing(format!("pid {} runs as uid {uid}, not as uid {owner}, whose {} names it", before.pid, at.display()));
            }
        }
        Ok(_) => return nothing(format!("pid {} is not the process {} names (it started at another time)", before.pid, at.display())),
        Err(e) => return nothing(format!("the start of pid {} cannot be read ({e})", before.pid)),
    }
    let lock = lock_path(&at);
    match lock_held(&lock) {
        Ok(true) => {}
        Ok(false) => return nothing(format!("nobody holds {}, so the broker of {} (pid {}) is gone", lock.display(), at.display(), before.pid)),
        Err(e) => return nothing(e),
    }
    match read_trusted(&at) {
        Ok((now, _)) if now.pid == before.pid => {}
        Ok((now, _)) => return nothing(format!("{} names pid {} now, not {}", at.display(), now.pid, before.pid)),
        Err((_, e)) => return nothing(e),
    }
    if let Err(e) = target.hangup() {
        return Said::refused(Vec::new(), format!("{}: not reloaded: SIGHUP to pid {}: {e}", path.display(), before.pid));
    }
    let until = std::time::Instant::now() + wait;
    loop {
        if let Ok((now, _)) = read_trusted(&at) {
            if now.pid != before.pid {
                return Said::refused(Vec::new(), format!("{}: the broker restarted under this reload (pid {} is now {}): it reads the file at its start; see its log", path.display(), before.pid, now.pid));
            }
            if let Some(last) = now.last.as_ref().filter(|l| l.n > before.attempts) {
                let on_disk = std::fs::read(path).map(|b| sha256_hex(&b)).ok();
                if last.sha256.as_deref() == Some(sha.as_str()) {
                    let mut said = answer(path, &now, last);
                    // Written again after the broker read it: what it answered of is no longer the file.
                    if on_disk.as_deref() != Some(sha.as_str()) {
                        said.err.insert(0, format!("{}: the file changed again after the broker read it: reload again; what the broker said of the file before:", path.display()));
                        said.code = 1;
                    }
                    return said;
                }
                // Another file than this one: an attempt begun before this signal came, which one
                // more follows, or a file written again since it was checked here.
                if on_disk.as_deref() != Some(sha.as_str()) {
                    let mut said = answer(path, &now, last);
                    said.err.insert(0, format!("{}: the file changed again under this reload; what the broker said of the newer file:", path.display()));
                    said.code = 1;
                    return said;
                }
            }
        }
        // A broker that ends under the reload (a stop, a crash) answers nothing: its next start
        // reads the file on disk.
        if !target.alive() || lock_held(&lock) == Ok(false) {
            return Said::refused(Vec::new(), format!("{}: the broker (pid {}) ended before it answered: whether it applied the file is not known; the next start reads the file", path.display(), before.pid));
        }
        if std::time::Instant::now() >= until {
            return Said::refused(Vec::new(), format!(
                "{}: no answer from the broker (pid {}) within {} s: it may still apply the file; see its log and {}",
                path.display(),
                before.pid,
                wait.as_secs(),
                at.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The broker's answer, as `--reload` says it.
fn answer(path: &Path, now: &InForce, last: &Attempt) -> Said {
    match last.outcome {
        Outcome::Applied => {
            let mut out = vec![format!("{} is in force (generation {}, sha256 {})", path.display(), now.generation, now.sha256)];
            if last.changes.is_empty() {
                out.push("  no key changed".into());
            }
            out.extend(last.changes.iter().map(|c| format!("  {c}")));
            if let (Some(d), Some(b)) = (last.due, last.due_before) {
                out.push(format!(
                    "  the next sweep, by this file: stops {}, deletes {}, cuts the network of {} (by the file before: {}, {}, {})",
                    d.stop, d.delete, d.cut, b.stop, b.delete, b.cut
                ));
            }
            if last.hosts_kept > 0 {
                out.push(format!("  {} running without named network grants keep a host this file no longer gives, until their next change of network, resume or end of window", last.hosts_kept));
            }
            if last.hosts_sent > 0 || last.hosts_to_come > 0 {
                let mut line = format!("  named network grants: new hosts sent to {} running", last.hosts_sent);
                if last.hosts_to_come > 0 {
                    line += &format!(", {} still to come (busy, starting, or its runner not answering): the broker goes on trying", last.hosts_to_come);
                }
                out.push(line);
            }
            out.push(format!("  {} running, no open call cut", last.running));
            out.extend(last.warnings.iter().map(|w| format!("  warning: {w}")));
            Said { out, err: Vec::new(), code: 0 }
        }
        Outcome::Refused => {
            let not_applied = if last.changes.is_empty() { String::new() } else { format!(" ({} not applied either)", last.changes.join("; ")) };
            Said::refused(last.problems.clone(), format!("{}: refused, nothing changed{not_applied}; in force: generation {} (sha256 {})", path.display(), now.generation, now.sha256))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_in_force_file_is_the_brokers_alone_and_whole() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join(IN_FORCE_NAME);
        let r = InForce { pid: 1, started: 2, boot: "b".into(), generation: 1, path: "/x".into(), sha256: "s".into(), since_ms: 3, attempts: 0, last: None };
        write(&at, &r).unwrap();
        assert_eq!(std::fs::metadata(&at).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read(&at).unwrap(), r);
        let (back, owner) = read_trusted(&at).unwrap();
        assert_eq!((back, owner), (r, std::fs::metadata(dir.path()).unwrap().uid()));
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")), "no temporary file is left");
    }

    #[test]
    fn a_file_open_to_others_or_a_link_or_in_an_open_directory_is_not_taken() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join(IN_FORCE_NAME);
        let r = InForce { pid: 1, started: 2, boot: "b".into(), generation: 1, path: "/x".into(), sha256: "s".into(), since_ms: 3, attempts: 0, last: None };
        write(&at, &r).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = read_trusted(&at).unwrap_err().1;
        assert!(e.contains("open to group or others (mode 644)"), "{e}");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&at, &link).unwrap();
        assert!(read_trusted(&link).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = read_trusted(&at).unwrap_err().1;
        assert!(e.contains("writable by group or others (mode 777)"), "{e}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_trusted(&at).is_ok());
    }

    #[test]
    fn a_second_broker_beside_the_first_does_not_have_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK_NAME);
        let held = take_lock(&lock, Duration::ZERO).unwrap();
        assert_eq!(lock_held(&lock), Ok(true));
        let e = take_lock(&lock, Duration::from_millis(100)).unwrap_err();
        assert!(e.contains("another broker holds it"), "{e}");
        drop(held);
        assert_eq!(lock_held(&lock), Ok(false));
        assert!(lock.exists(), "the lock file is never removed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_pidfds_start_and_uid_are_its_process() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let fd = Pidfd::open(child.id()).unwrap();
        let (started, uid) = fd.started().unwrap();
        assert_eq!(started, process_start(child.id()).unwrap());
        assert_eq!(uid, process_uid(std::process::id()).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(fd.started().is_err(), "an ended process has no start to compare");
        assert!(fd.hangup().is_err(), "an ended process is not signalled");
        assert!(!fd.alive());
    }
}

//! What boots a guest: the launcher. The runtime (turns, deadlines, the
//! API) is written against the [`Launcher`] and [`GuestHandle`] traits, so
//! that everything but the jailer can be tested with a fake. The real one
//! is docs/runner.md's *Starting a guest*, in its order, and its *Ending a
//! guest*'s last part (the proxy's last counters and shutdown, `cpu.stat`,
//! the disk taken back, the jail and the cgroups removed).

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::agent;
use crate::config::Slot;
use crate::console;
use crate::image::{Ident, Linked};
use crate::proxy::{Counters, Policy};
use crate::records::Collected;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How long a halt's connection to the agent may take, before its ack is waited for.
pub const HALT_CONNECT: Duration = Duration::from_secs(2);
/// How long a finish waits for the console's task to write what it has.
pub const CONSOLE_DRAIN_WAIT: Duration = Duration::from_secs(5);

/// Everything a boot needs, from the runtime.
pub struct BootRequest<'a> {
    pub id: &'a str,
    pub slot: Slot,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub policy: &'a Policy,
    /// The limits the guest was admitted with: one snapshot, the one its cost was taken from.
    /// The launcher caps the guest with these and never with its own copy of the config, so a
    /// reload between the admission and the boot cannot cap a guest at another cost.
    pub limits: crate::config::Limits,
    /// `vms/<id>/work.ext4`.
    pub disk: &'a Path,
    /// The admitted length, also the VMM's maximum file size.
    pub disk_size_bytes: u64,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<&'a Path>,
    pub cap_enabled: bool,
    /// The session's setting (HS-111): the proxy's recording is turned on when its `ready`
    /// says it keeps records; the guest object says what came of it.
    pub audit_connections: bool,
    /// The guest's console lock: the console's reader takes it for each write.
    pub console_lock: console::Lock,
    /// The image file the jail links as `rootfs.ext4`: the configured one (`cfg.image`), or,
    /// with `shared_root`, the client's own copy of it (`shared_image.rs`).
    pub image: &'a Path,
    /// The root is `image` as a read-only virtio-pmem device with DAX (`share_base_image`).
    /// Only ever asked of a launcher whose `shares_base_image` is true.
    pub shared_root: bool,
    /// `guest_cache_keep_mib`: the balloon device with free page reporting, and the agent told
    /// to keep the guest's file cache near this many MiB. Only ever asked of a launcher whose
    /// `keeps_guest_cache` is true.
    pub cache_keep_mib: Option<u32>,
    /// `killed_first`: the guest's Firecracker is the first its host's OOM killer takes
    /// (`oom_score_adj` 1000 where the others are at 0). Only ever asked of a launcher whose
    /// `kills_first` is true.
    pub killed_first: bool,
    /// A create's boot: the console starts empty. A start's goes on after the last boot's.
    pub fresh_console: bool,
    pub new_workspace: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootKind {
    Io,
    Jailer,
    Proxy,
    CapFront,
    Ready,
    Exited,
}

/// What a boot hands back: the handle, and what the launcher alone knows.
pub struct Booted {
    pub handle: Box<dyn GuestHandle>,
    /// The run's start on the runner's monotonic clock: the jailer's start (the moment the
    /// process was forked), so that a session's duration and `boot_ms` are the process's.
    pub started: Instant,
    /// From that start to the `ready` frame.
    pub boot_ms: u64,
    /// The workspace's outcome as the agent said it (`rw`, `ro` or `none`), a closed word.
    pub work: Option<&'static str>,
    /// The image the jail linked, by identity: the runtime compares it with the one it hashed
    /// and hashes the link again if they differ (docs/runner.md, *The image*). None when the
    /// launcher could not read it: the runtime then goes by the configured path.
    pub image: Option<Linked>,
    /// The setting the session runs with (HS-111): what the boot was asked for, when the
    /// proxy said it keeps records and turned its recording on; false otherwise.
    pub audit_connections: bool,
}

/// A boot that failed: everything it made is removed before this comes back, unless its
/// process survived SIGKILL (`survives`): then nothing is removed under it, and its slot is the
/// caller's to keep taken.
#[derive(Debug)]
pub struct BootError {
    pub kind: BootKind,
    /// The host's words: never a byte of the console.
    pub message: String,
    pub survives: bool,
}

impl BootError {
    pub(crate) fn new(kind: BootKind, message: impl Into<String>) -> BootError {
        BootError { kind, message: message.into(), survives: false }
    }

    pub(crate) fn after_abort(kind: BootKind, message: impl Into<String>, ended: bool) -> BootError {
        BootError { kind, message: message.into(), survives: !ended }
    }
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind_name(), self.message)
    }
}

impl BootError {
    fn kind_name(&self) -> &'static str {
        match self.kind {
            BootKind::Io => "io",
            BootKind::Jailer => "jailer",
            BootKind::Proxy => "proxy",
            BootKind::CapFront => "cap_front",
            BootKind::Ready => "ready",
            BootKind::Exited => "exited",
        }
    }
}

/// What the end of a guest collects before the jail and the cgroups go.
#[derive(Clone, Debug, Default)]
pub struct Final {
    pub cpu_usec: Option<u64>,
    /// The wait for a core, read with it; None where there is no such reading.
    pub cpu_wait_usec: Option<u64>,
    /// The proxy's last counters: `None` when it never gave any (killed, ended or deaf before
    /// its first counters answer; or taken already by an end that stopped half-way), so the
    /// session's names were never read.
    pub counters: Option<Counters>,
    /// The session's connection records as the proxy's shutdown gave them (HS-111): a
    /// session that ran off has none, and is not lost.
    pub connections: Collected,
    pub cap_front_survived: bool,
    pub proxy_survived: bool,
    /// `guests/<id>` still held a process after its `cgroup.kill`: something the guest's
    /// process left behind under the slot's uid, which the slot's next guest must not meet.
    pub guest_survived: bool,
    /// `oom_kill` of the guest's cgroup's `memory.events`, read before the cgroup goes: how
    /// many of its processes an OOM killer of the host killed. None where it was not read
    /// (no cgroups, a Mac; a file gone or not readable): then the end is never `out_of_memory`.
    pub oom_kills: Option<u64>,
}

/// What a wait for a guest's process found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waited {
    /// It still ran (at the wait's limit).
    Running,
    /// It ended: its status, or None where the wait gave none (it has ended all the same).
    Exited(Option<ExitStatus>),
}

impl Waited {
    pub fn exited(self) -> bool {
        matches!(self, Waited::Exited(_))
    }
}

/// A process's end as its waiter's watch has it, now.
pub(crate) fn waited_now(exit: &watch::Receiver<Option<Option<ExitStatus>>>) -> Waited {
    match *exit.borrow() {
        None => Waited::Running,
        Some(status) => Waited::Exited(status),
    }
}

/// A process's end as its waiter's watch has it, waited for `limit` at most. A watch whose
/// waiter is gone without a word is an end without a status, never a wait that returns at once
/// with nothing (which a caller would take for "still running" and ask again, without end).
pub(crate) async fn wait_on(exit: &watch::Receiver<Option<Option<ExitStatus>>>, limit: Duration) -> Waited {
    match tokio::time::timeout(limit, exit.clone().wait_for(|s| s.is_some())).await {
        Ok(Ok(s)) => Waited::Exited((*s).flatten()),
        Ok(Err(_)) => Waited::Exited(None),
        Err(_) => Waited::Running,
    }
}

/// A guest that runs: what the runtime may ask of it.
pub trait GuestHandle: Send + Sync {
    /// `halt` to the agent; `halting` awaited for `ack`, and the peak memory it names, the
    /// guest's word. An error is the host's words.
    fn halt(&self, ack: Duration) -> BoxFut<'_, Result<Option<u64>, String>>;
    /// Whether the process has ended within `limit`, and its status where there is one.
    fn wait_exit(&self, limit: Duration) -> BoxFut<'_, Waited>;
    /// SIGKILL.
    fn kill(&self) -> io::Result<()>;
    /// Whether the process has ended, now.
    fn exit_now(&self) -> Waited;
    /// The proxy's policy swapped; `ok` awaited.
    fn set_policy<'a>(&'a self, policy: &'a Policy) -> BoxFut<'a, Result<(), String>>;
    /// Aborts active guest tunnels on `hostside-gateway-front` (`TUNNEL_RST`).
    fn revoke_cap_front(&self) -> BoxFut<'_, Result<(), String>>;
    /// `hostside-gateway-front` killed with whatever else runs in its place, the guest left as it is: whether nothing of
    /// it is left. False where the launcher cannot say.
    fn kill_cap_front(&self) -> BoxFut<'_, bool> {
        Box::pin(async { false })
    }
    /// Whatever still runs in the side processes' places killed once more, after `shutdown_sides`:
    /// for an end whose guest survived SIGKILL. Nothing where the launcher has no such places.
    fn kill_sides(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
    fn counters(&self) -> BoxFut<'_, Result<Counters, String>>;
    /// The guest's cgroup `cpu.stat`, if the cgroup is still there.
    fn cpu_usec(&self) -> Option<u64>;
    /// How long its threads waited for a core of the host (the cgroup's `cpu.pressure`). None where the
    /// launcher has no such reading (a Mac), and on a kernel without PSI.
    fn cpu_wait_usec(&self) -> Option<u64> {
        None
    }
    /// Where the agent answers, and who must be listening there, for `open`.
    fn agent_endpoint(&self) -> Option<agent::Endpoint>;
    /// Shuts down side processes (`hostside-proxy` and `hostside-gateway-front`) and `cgroup.kill`s their cgroups
    /// without removing the guest's jail or cgroups (used when the guest process survived SIGKILL).
    /// The proxy's last counters, and its connection records (HS-111).
    fn shutdown_sides(&self) -> BoxFut<'_, (Option<Counters>, Collected)>;
    /// The proxy's last counters and shutdown; `cgroup.kill` to the guest's own cgroup;
    /// `cpu.stat` once more; the disk taken back; the jail and the cgroups removed. Once the
    /// process is gone.
    fn finish(&self) -> BoxFut<'_, Final>;
}

pub trait Launcher: Send + Sync {
    /// Whether this launcher can boot a guest whose root is a shared read-only pmem device
    /// (`BootRequest::shared_root`). The health says it; a request for it is refused otherwise.
    fn shares_base_image(&self) -> bool {
        false
    }
    /// Whether this launcher can boot a guest with the balloon's free page reporting and the
    /// agent's cache word (`BootRequest::cache_keep_mib`). The health says it; a request for it
    /// is refused otherwise.
    fn keeps_guest_cache(&self) -> bool {
        false
    }
    /// Whether this launcher can boot a guest the host's OOM killer takes first
    /// (`BootRequest::killed_first`). The health says it; a request for it is refused otherwise.
    fn kills_first(&self) -> bool {
        false
    }
    fn boot<'a>(&'a self, req: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>>;
    /// Clears what a boot that stopped half-way (its task gone, so nothing undid it) left of a
    /// guest, or what a session left whose process would not die when it ended (asked again at
    /// a `delete`): whatever still runs in its three cgroups is killed through them, then its
    /// jail and its cgroups go. False when a process is still there or something would not go:
    /// nothing more is removed then, and the slot is the caller's to keep taken.
    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool>;
    /// At the runner's start: whatever the last runner's guests left running is killed. None
    /// where the launcher keeps no such account.
    fn reconcile(&self) -> Option<Stale> {
        None
    }
    /// Puts a guest's disk on the drive once its session has ended (docs/runner.md, *What a
    /// power cut leaves*). It blocks for as long as the drive takes. The launchers share this
    /// one; the tests' fake has its own.
    fn sync_disk(&self, disk: &Path) -> io::Result<()> {
        crate::os::sync_disk(disk)
    }
    /// What the runner's own bounds leave of the host's memory, in bytes, where it has any.
    fn memory_available(&self) -> Option<u64> {
        None
    }
    /// The runner's own cgroup `memory.max` in bytes (the unit's `MemoryMax`), where one is set.
    /// A reload warns when the budget is over it. It blocks on a file read.
    fn memory_max(&self) -> Option<u64> {
        None
    }
    /// One past the highest slot any record under `state_dir` names, 0 when none does: the start
    /// locks and sweeps up to it as well as up to `slots`. It blocks.
    fn slots_named(&self, state_dir: &Path) -> u16 {
        crate::runtime::slots_named_by_records(state_dir)
    }
    /// Before a reload opens `slots`, which this runner never opened and nobody holds: whatever
    /// runs under their uids is ended, as the start does for every slot where it has to. An error
    /// names what still runs, and the reload is refused. Nothing to do where the start does not
    /// sweep (Linux: a guest is known by its cgroup, and the reconcile kept every slot a stale one
    /// holds). It blocks.
    fn slots_added(&self, _slots: &[u16]) -> Result<(), String> {
        Ok(())
    }
}

/// What a reconcile found: how many guests' leftovers it cleared, and those (by id, their pids)
/// that would not go.
pub type Stale = (usize, Vec<(String, Vec<u32>)>);

// ------------------------------------------------------------------ the fake

/// What a fake guest does, set by a test before it boots.
#[derive(Clone, Debug, Default)]
pub struct FakeBehaviours {
    pub boot_delay: Duration,
    pub fail_boot: bool,
    /// A failed boot's process survives its SIGKILL (with `fail_boot`).
    pub fail_boot_survives: bool,
    /// What a boot leaves on the guest's console, there by the time the boot answers (as the
    /// real one's reader has it). None: no console file.
    pub boot_console: Option<Vec<u8>>,
    /// The guest ends on its own after this (a crash); the status is `exit_status` or 127.
    pub exit_after: Option<Duration>,
    pub exit_status: Option<i32>,
    /// That end comes with no status (as a real guest's whose wait failed).
    pub exit_without_status: bool,
    /// `halt` does nothing: the grace and SIGKILL are what ends the guest.
    pub ignore_halt: bool,
    /// `revoke_cap_front` fails.
    pub revoke_fails: bool,
    /// How long `set_policy` takes.
    pub policy_takes: Duration,
    /// As `ignore_halt`, for the one guest of this id.
    pub ignore_halt_of: Option<String>,
    /// SIGKILL does nothing either: an uninterruptible process; the slot must stay taken.
    pub ignore_kill: bool,
    /// `hostside-gateway-front` survives SIGKILL at finish, quarantining the slot (`H-11`).
    pub cap_front_survives: bool,
    /// `hostside-proxy` survives SIGKILL at finish, quarantining the slot (`Q-1`).
    pub proxy_survives: bool,
    /// The guest's own cgroup will not empty at finish: something its process left behind.
    pub guest_cgroup_survives: bool,
    pub halt_takes: Duration,
    /// The wait for a core the guest's cgroup says; None: a kernel without PSI.
    pub cpu_wait_usec: Option<u64>,
    /// The peak memory the agent names as it is halted.
    pub mem_peak_bytes: Option<u64>,
    /// The agent's socket is served by another process than the guest's (a planted socket):
    /// the pid the guest's process is said to have.
    pub agent_peer_pid: Option<u32>,
    /// The proxy never gave its counters (killed, or deaf to every question): the end has none.
    pub no_counters: bool,
    /// The identity a boot reports for the image its jail linked, instead of the configured
    /// file's own (an image replaced between its hash and its link).
    pub linked_ident: Option<Ident>,
    /// A file that is not the configured one is what the jail links: its identity and path are
    /// reported (an image replaced after the link; the configured path is not the linked file).
    pub linked_path: Option<PathBuf>,
    /// The fake's proxy does not keep connection records (HS-111): a proxy from before them,
    /// whose `ready` says nothing of `connections`, asked for none.
    pub proxy_lacks_records: bool,
    /// The sync of a disk fails.
    pub sync_fails: bool,
    /// The sync of a disk goes on for as long as this is true: a slow drive.
    pub sync_waits: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// What a fake guest's end hands back of its connection records (HS-111): the default is
    /// a session that ran off.
    pub connections: Collected,
    /// What a fake guest's end reads as its cgroup's `oom_kill`: None, not read.
    pub oom_kills: Option<u64>,
    /// The fake launcher cannot boot from a shared image (a Mac's helper).
    pub no_shared_root: bool,
    /// The fake launcher cannot boot with `guest_cache_keep_mib` (a Mac's helper).
    pub no_cache_keep: bool,
    /// The fake launcher cannot boot a guest with `killed_first` (a Mac's helper).
    pub no_killed_first: bool,
}

/// A boot recorded by [`FakeLauncher`], for tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedBoot {
    pub id: String,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<PathBuf>,
    pub cap_enabled: bool,
    pub fresh_console: bool,
    pub new_workspace: bool,
    /// The file the jail would link as the root, and whether it is a shared pmem root.
    pub image: PathBuf,
    pub shared_root: bool,
    /// The limits the boot was given.
    pub limits: crate::config::Limits,
    /// The boot's `guest_cache_keep_mib`.
    pub cache_keep_mib: Option<u32>,
    /// The boot's `killed_first`.
    pub killed_first: bool,
}

/// What the fake launcher and its guests share.
pub struct FakeState {
    pub behaviours: Mutex<FakeBehaviours>,
    /// The CPU time every fake guest reports.
    pub cpu: AtomicU64,
    /// The guests' cgroups cannot be read.
    pub cpu_unread: std::sync::atomic::AtomicBool,
    pub egress: AtomicU64,
    pub ingress: AtomicU64,
    /// The names every fake guest's proxy reports.
    pub names: Mutex<std::collections::BTreeMap<String, crate::meta::NameCounts>>,
    /// Guests alive now.
    pub alive: AtomicU64,
    /// The sockets the fake guests answer `open` on, by id.
    pub socks: Mutex<std::collections::HashMap<String, PathBuf>>,
    /// Halts the guests were asked for.
    pub halts: AtomicU64,
    /// Finishes the guests went through.
    pub finishes: AtomicU64,
    /// `clear` calls, by the id each named: what a guest left, asked to go.
    pub cleared: Mutex<Vec<String>>,
    /// `revoke_cap_front` calls received.
    pub cap_revokes: AtomicU64,
    /// How many of them had come when each halt was asked for.
    pub revokes_at_halt: Mutex<Vec<u64>>,
    /// Connections the fake vsocks took, and the `CONNECT` lines that came on them.
    pub vsock_connections: AtomicU64,
    pub vsock_connect_lines: AtomicU64,
    /// Syncs of a disk that have begun, each with its behaviours read.
    pub syncs: AtomicU64,
    /// Every boot request seen.
    pub boots: Mutex<Vec<RecordedBoot>>,
}

/// A launcher for tests: no jailer, no Firecracker. It can fail a boot, end a guest on its
/// own, ignore a halt, and it keeps counters a test may move.
#[derive(Clone)]
pub struct FakeLauncher {
    pub state: Arc<FakeState>,
}

impl Default for FakeLauncher {
    fn default() -> Self {
        FakeLauncher::new()
    }
}

impl FakeLauncher {
    pub fn new() -> FakeLauncher {
        FakeLauncher {
            state: Arc::new(FakeState {
                behaviours: Mutex::new(FakeBehaviours { halt_takes: Duration::from_millis(50), ..Default::default() }),
                cpu: AtomicU64::new(0),
                cpu_unread: std::sync::atomic::AtomicBool::new(false),
                egress: AtomicU64::new(0),
                ingress: AtomicU64::new(0),
                names: Mutex::new(Default::default()),
                alive: AtomicU64::new(0),
                socks: Mutex::new(Default::default()),
                halts: AtomicU64::new(0),
                finishes: AtomicU64::new(0),
                cleared: Mutex::new(Vec::new()),
                cap_revokes: AtomicU64::new(0),
                revokes_at_halt: Mutex::new(Vec::new()),
                vsock_connections: AtomicU64::new(0),
                vsock_connect_lines: AtomicU64::new(0),
                syncs: AtomicU64::new(0),
                boots: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn set(&self, f: impl FnOnce(&mut FakeBehaviours)) {
        f(&mut self.state.behaviours.lock().unwrap());
    }

    /// Adds to the CPU counter the guests report.
    pub fn burn(&self, usec: u64) {
        self.state.cpu.fetch_add(usec, Ordering::SeqCst);
    }

    pub fn alive(&self) -> u64 {
        self.state.alive.load(Ordering::SeqCst)
    }
}

impl Launcher for FakeLauncher {
    fn shares_base_image(&self) -> bool {
        !self.state.behaviours.lock().unwrap().no_shared_root
    }

    fn keeps_guest_cache(&self) -> bool {
        !self.state.behaviours.lock().unwrap().no_cache_keep
    }

    fn kills_first(&self) -> bool {
        !self.state.behaviours.lock().unwrap().no_killed_first
    }

    fn boot<'a>(&'a self, req: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>> {
        Box::pin(async move {
            let call_start = Instant::now();
            self.state.boots.lock().unwrap().push(RecordedBoot {
                id: req.id.to_string(),
                daemon_entrypoint: req.daemon_entrypoint.clone(),
                bundle: req.bundle.map(Path::to_path_buf),
                cap_enabled: req.cap_enabled,
                fresh_console: req.fresh_console,
                new_workspace: req.new_workspace,
                image: req.image.to_path_buf(),
                shared_root: req.shared_root,
                limits: req.limits,
                cache_keep_mib: req.cache_keep_mib,
                killed_first: req.killed_first,
            });
            let b = self.state.behaviours.lock().unwrap().clone();
            tokio::time::sleep(b.boot_delay).await;
            if let Some(text) = &b.boot_console {
                std::fs::write(req.disk.with_file_name(crate::console::LOG), text).expect("the fake's console");
            }
            if b.fail_boot {
                return Err(BootError::after_abort(BootKind::Ready, "no ready frame within 30 s (fake)", !b.fail_boot_survives));
            }
            let (exit_tx, exit_rx) = watch::channel(None);
            let exit_tx = Arc::new(exit_tx);
            self.state.alive.fetch_add(1, Ordering::SeqCst);
            if let Some(d) = b.exit_after {
                let tx = exit_tx.clone();
                let raw = b.exit_status.map(|c| c << 8).unwrap_or(0x7f00);
                let status = (!b.exit_without_status).then(|| ExitStatus::from_raw(raw));
                tokio::spawn(async move {
                    tokio::time::sleep(d).await;
                    let _ = tx.send(Some(status));
                });
            }
            Ok(Booted {
                handle: Box::new(FakeGuest { id: req.id.to_string(), state: self.state.clone(), exit_tx, exit: exit_rx }),
                started: call_start,
                boot_ms: call_start.elapsed().as_millis() as u64,
                work: Some("rw"),
                image: {
                    let path = b.linked_path.clone().unwrap_or_else(|| req.image.to_path_buf());
                    Ident::of(&path).ok().map(|i| Linked { ident: b.linked_ident.unwrap_or(i), path })
                },
                audit_connections: req.audit_connections && !b.proxy_lacks_records,
            })
        })
    }

    /// As the real one: true, unless what was left will not die (`ignore_kill`, or one of the
    /// cgroups that will not empty).
    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool> {
        Box::pin(async move {
            self.state.cleared.lock().unwrap().push(id.to_string());
            let b = self.state.behaviours.lock().unwrap();
            !(b.ignore_kill || b.guest_cgroup_survives || b.proxy_survives || b.cap_front_survives)
        })
    }

    fn sync_disk(&self, disk: &Path) -> io::Result<()> {
        let b = self.state.behaviours.lock().unwrap().clone();
        self.state.syncs.fetch_add(1, Ordering::SeqCst);
        while b.sync_waits.as_ref().is_some_and(|w| w.load(Ordering::SeqCst)) {
            std::thread::sleep(Duration::from_millis(5));
        }
        match b.sync_fails {
            true => Err(io::Error::from_raw_os_error(libc::EIO)),
            false => crate::os::sync_disk(disk),
        }
    }
}

pub struct FakeGuest {
    id: String,
    state: Arc<FakeState>,
    /// As a real guest's waiter has it: `Some(status)` once ended, `None` inside for no status.
    exit_tx: Arc<watch::Sender<Option<Option<ExitStatus>>>>,
    exit: watch::Receiver<Option<Option<ExitStatus>>>,
}

impl GuestHandle for FakeGuest {
    fn halt(&self, _ack: Duration) -> BoxFut<'_, Result<Option<u64>, String>> {
        Box::pin(async move {
            self.state.revokes_at_halt.lock().unwrap().push(self.state.cap_revokes.load(Ordering::SeqCst));
            self.state.halts.fetch_add(1, Ordering::SeqCst);
            let b = self.state.behaviours.lock().unwrap().clone();
            if b.ignore_halt || b.ignore_halt_of.as_deref() == Some(self.id.as_str()) {
                return Ok(b.mem_peak_bytes);
            }
            let tx = self.exit_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(b.halt_takes).await;
                let _ = tx.send(Some(Some(ExitStatus::from_raw(0))));
            });
            Ok(b.mem_peak_bytes)
        })
    }

    fn wait_exit(&self, limit: Duration) -> BoxFut<'_, Waited> {
        Box::pin(wait_on(&self.exit, limit))
    }

    fn kill(&self) -> io::Result<()> {
        if self.state.behaviours.lock().unwrap().ignore_kill {
            return Ok(());
        }
        let _ = self.exit_tx.send(Some(Some(ExitStatus::from_raw(libc::SIGKILL))));
        Ok(())
    }

    fn exit_now(&self) -> Waited {
        waited_now(&self.exit)
    }

    fn set_policy(&self, _policy: &Policy) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let takes = self.state.behaviours.lock().unwrap().policy_takes;
            tokio::time::sleep(takes).await;
            Ok(())
        })
    }

    fn revoke_cap_front(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.state.cap_revokes.fetch_add(1, Ordering::SeqCst);
            if self.state.behaviours.lock().unwrap().revoke_fails {
                return Err("the front does not revoke (fake)".into());
            }
            Ok(())
        })
    }

    fn counters(&self) -> BoxFut<'_, Result<Counters, String>> {
        Box::pin(async move { Ok(self.counters_now()) })
    }

    fn cpu_usec(&self) -> Option<u64> {
        (!self.state.cpu_unread.load(Ordering::SeqCst)).then(|| self.state.cpu.load(Ordering::SeqCst))
    }

    fn cpu_wait_usec(&self) -> Option<u64> {
        self.state.behaviours.lock().unwrap().cpu_wait_usec
    }

    fn agent_endpoint(&self) -> Option<agent::Endpoint> {
        let path = self.state.socks.lock().unwrap().get(&self.id).cloned()?;
        let mut ep = agent::Endpoint::own(path);
        if let Some(pid) = self.state.behaviours.lock().unwrap().agent_peer_pid {
            ep.pid = pid;
        }
        Some(ep)
    }

    fn shutdown_sides(&self) -> BoxFut<'_, (Option<Counters>, Collected)> {
        Box::pin(async move { (self.last_counters(), self.state.behaviours.lock().unwrap().connections.clone()) })
    }

    fn finish(&self) -> BoxFut<'_, Final> {
        Box::pin(async move {
            self.state.finishes.fetch_add(1, Ordering::SeqCst);
            self.state.alive.fetch_sub(1, Ordering::SeqCst);
            let b = self.state.behaviours.lock().unwrap();
            let cap_front_survived = b.cap_front_survives;
            let proxy_survived = b.proxy_survives;
            let guest_survived = b.guest_cgroup_survives;
            let connections = b.connections.clone();
            let oom_kills = b.oom_kills;
            drop(b);
            Final { cpu_usec: self.cpu_usec(), cpu_wait_usec: self.cpu_wait_usec(), counters: self.last_counters(), connections, cap_front_survived, proxy_survived, guest_survived, oom_kills }
        })
    }
}

impl FakeGuest {
    /// What the end has of the proxy's counters.
    fn last_counters(&self) -> Option<Counters> {
        (!self.state.behaviours.lock().unwrap().no_counters).then(|| self.counters_now())
    }

    fn counters_now(&self) -> Counters {
        Counters {
            granted: 0,
            tunnels_open: 0,
            refused: Default::default(),
            warned: Default::default(),
            egress_bytes: self.state.egress.load(Ordering::SeqCst),
            ingress_bytes: self.state.ingress.load(Ordering::SeqCst),
            names: self.state.names.lock().unwrap().clone(),
        }
    }
}

/// A fake Firecracker on a Unix socket: every connection gets the `OK` of the `CONNECT`
/// handshake, then `on_stream`. The connections and the `CONNECT` lines are counted in `state`.
pub fn fake_vsock(path: &Path, on_stream: Arc<dyn Fn(tokio::net::UnixStream) + Send + Sync>, state: Arc<FakeState>) -> io::Result<tokio::task::JoinHandle<()>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    Ok(tokio::spawn(async move {
        loop {
            let (mut s, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => break,
            };
            let f = on_stream.clone();
            let state = state.clone();
            state.vsock_connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                let mut line = Vec::new();
                loop {
                    match s.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            line.push(byte[0]);
                            if byte[0] == b'\n' {
                                break;
                            }
                        }
                    }
                }
                if !line.starts_with(b"CONNECT ") {
                    return;
                }
                state.vsock_connect_lines.fetch_add(1, Ordering::SeqCst);
                if s.write_all(b"OK 2500\n").await.is_err() {
                    return;
                }
                f(s);
            });
        }
    }))
}

/// Binds a fake vsock for a guest and remembers it: a test calls this before `open`.
pub fn fake_agent_socket(l: &FakeLauncher, id: &str, dir: &Path, on_stream: impl Fn(tokio::net::UnixStream) + Send + Sync + 'static) -> PathBuf {
    let path = dir.join(format!("fake-{id}.sock"));
    let on: Arc<dyn Fn(tokio::net::UnixStream) + Send + Sync> = Arc::new(on_stream);
    fake_vsock(&path, on, l.state.clone()).expect("the fake vsock binds");
    l.state.socks.lock().unwrap().insert(id.to_string(), path.clone());
    path
}

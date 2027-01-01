//! The runtime: every guest the runner knows, their slots, their turns,
//! their deadlines, and the end of each (docs/runner.md, *The runner*: state,
//! starting, ending, deadlines, turns, the reconciliation at a start). The
//! API (api.rs) calls this; the launcher does what needs a jailer.

use std::os::unix::fs::DirBuilderExt;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::cap::{CapRegistry, OwnArg, OwnPart, Principal, SetError};
use crate::config::{Config, Slot};
use crate::error::{ApiError, Conflict, Limit};
use crate::id::{name_fault, valid_id};
use crate::jail::Jail;
use crate::launcher::{BootError, BootRequest, Final, Launcher};
use crate::meta::{now_ms, Deadline, GuestView, LastEnd, Meta, State, Usage, REASON_CRASH, REASON_DEADLINE, REASON_HALT, REASON_KILLED, REASON_OUT_OF_MEMORY, REASON_RESTART};
use crate::proxy::Policy;
use crate::records;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// How often a running guest's `cpu.stat` is read.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(5);
/// How long a SIGKILL is given to end a process.
const KILL_WAIT: Duration = Duration::from_secs(5);
/// The longest the runner's own stop waits for its guests' ends (`stop_all`), all of them
/// together: they run in parallel. It is under the unit's `TimeoutStopSec`
/// (deploy/hostside-runner.service), and far over an end whose guest ignores its halt at the
/// default `halt_grace_secs`. A guest not ended by then ends with the runner, as at a kill.
pub const STOP_BOUND: Duration = Duration::from_secs(30);
/// What a create or a start is told while the runner stops.
/// The least `guest_cache_keep_mib` a create or start may ask, as the broker's config and the
/// guest agent read it.
pub const CACHE_KEEP_MIN_MIB: u32 = 64;
const STOPPING: &str = "the runner is stopping";
/// The log's word for a stopped guest's disk that could not be put on the drive.
const NOT_SYNCED: &str = "the disk could not be written to the drive: a power cut, or the drive's fault, may have cost what the last session wrote";

/// The longest an end takes, past its halt's ack and grace: what a network read that finds a
/// session ending waits for before it gives up (HS-59). Each part is a step's own limit, in
/// the end's order. Before the halt: the slot's `clear` (a reconnect and the clear, counted as
/// three registry replies, the connection, the claim and the clear: a reconnect is in truth
/// `1 + slots` round trips, a `set` a slot still running and a `clear` more a set the gateway
/// refuses, each under the reply timeout, with no bound of its own, so an end that reconnects
/// with other slots running to a slow gateway can outlast this count, and the read answers
/// `internal` while the end goes on) and the front's `revoke` (a line written, its answer).
/// The halt's connection, and a SIGKILL's wait once the grace is out. `finish`: the proxy's
/// and the front's shutdowns (each a line written, its last counters, its exit, its exit after
/// SIGKILL), their cgroups' kills, the console's task, the guest's cgroup's kill. A `clear`
/// again when the first was not acked. And 10 s for the rest (the record, and the disk's sync: a
/// drive that takes longer over it than that is not waited for, and the read is `internal`).
fn end_beyond_the_halt() -> Duration {
    use crate::proxy::{EXIT_TIMEOUT, REPLY_TIMEOUT};
    let clear = 3 * crate::cap::REG_REPLY_TIMEOUT;
    let revoke = 2 * REPLY_TIMEOUT;
    let side = 2 * REPLY_TIMEOUT + 2 * EXIT_TIMEOUT + crate::spawner::CGROUP_KILL_WAIT;
    let finish = 2 * side + crate::launcher::CONSOLE_DRAIN_WAIT + crate::spawner::GUEST_KILL_WAIT;
    clear + revoke + crate::launcher::HALT_CONNECT + KILL_WAIT + finish + clear + Duration::from_secs(10)
}

/// Runs `f`, which waits for the drive, without holding up the runtime's other tasks: its worker
/// hands them over first. For the record's short writes, whose callers are not all async; a
/// disk's sync, which can take seconds, is a blocking task of its own (`Runtime::sync_disk`).
/// A runtime of one thread (a test's) has no other worker, and `f` just runs.
fn off_the_workers<T>(f: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// What disk a create makes.
#[derive(Clone, Debug)]
pub enum DiskSpec {
    /// A new, blank, sparse disk of so many MiB (the agent formats it at the first boot).
    New(u32),
    /// A copy of a stopped guest's.
    CopyOf(String),
    /// A copy of a stopped guest's, grown to so many MiB before the boot (HS-88): the disk is
    /// admitted at that size, and a source larger than it is `bad_request`.
    GrownCopyOf(String, u32),
}

#[derive(Clone, Debug)]
pub struct CreateReq {
    pub id: String,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk: DiskSpec,
    pub policy: Policy,
    pub deadline_ms: Deadline,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<String>,
    pub cap_enabled: bool,
    pub principal: Option<Principal>,
    pub grants: serde_json::Value,
    pub own_grants: Vec<String>,
    /// The session's setting (HS-111): the proxy's recording of connection attempts is
    /// turned on when its `ready` says it keeps records.
    pub audit_connections: bool,
    /// A trusted client's own capabilities (proposal 0013): carried to the gateway with the
    /// slot's registration and kept in the registry's memory alone. Its `Debug` is a fixed word.
    pub own: Option<OwnPart>,
    /// `share_base_image`: the broker's key for the client whose guests share one read-only
    /// copy of the image, as a pmem root (`shared_image.rs`). None boots as ever.
    pub share_base_image: Option<String>,
    /// `guest_cache_keep_mib`: the balloon's free page reporting, and the agent told to keep
    /// the guest's file cache near this many MiB. None boots as ever.
    pub guest_cache_keep_mib: Option<u32>,
    /// `killed_first`: the guest's Firecracker at `oom_score_adj` 1000, the first its host's
    /// OOM killer takes. False boots as ever.
    pub killed_first: bool,
}

impl CreateReq {
    /// The id, the disk, the deadline, and the rest: what a start of the guest would ask.
    fn into_start(self) -> (String, DiskSpec, Deadline, StartReq) {
        let start = StartReq {
            vcpus: self.vcpus,
            mem_mib: self.mem_mib,
            policy: self.policy,
            deadline_ms: self.deadline_ms,
            daemon_entrypoint: self.daemon_entrypoint,
            bundle: self.bundle,
            cap_enabled: self.cap_enabled,
            principal: self.principal,
            grants: self.grants,
            own_grants: self.own_grants,
            audit_connections: self.audit_connections,
            own: self.own,
            share_base_image: self.share_base_image,
            guest_cache_keep_mib: self.guest_cache_keep_mib,
            killed_first: self.killed_first,
        };
        (self.id, self.disk, self.deadline_ms, start)
    }
}

#[derive(Clone, Debug)]
pub struct StartReq {
    pub vcpus: u32,
    pub mem_mib: u32,
    pub policy: Policy,
    pub deadline_ms: Deadline,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<String>,
    pub cap_enabled: bool,
    pub principal: Option<Principal>,
    pub grants: serde_json::Value,
    pub own_grants: Vec<String>,
    /// As `CreateReq::audit_connections`.
    pub audit_connections: bool,
    /// As `CreateReq::own`: what the start sends is what the session holds (nothing is
    /// restored from the session before).
    pub own: Option<OwnPart>,
    /// As `CreateReq::share_base_image`.
    pub share_base_image: Option<String>,
    /// As `CreateReq::guest_cache_keep_mib`.
    pub guest_cache_keep_mib: Option<u32>,
    /// As `CreateReq::killed_first`.
    pub killed_first: bool,
}

/// What one boot runs with, checked, from a create's request or a start's
/// ([`Runtime::boot_spec`]). What a call works out under its own turn (the slot, the session's
/// start) is not in it.
struct BootSpec {
    vcpus: u32,
    mem_mib: u32,
    policy: Policy,
    /// The request's deadline on the monotonic clock; None for a session with no end.
    deadline: Option<Instant>,
    daemon_entrypoint: Option<String>,
    /// The file of the bundle the request names.
    bundle: Option<PathBuf>,
    cap_enabled: bool,
    /// Some with `cap_enabled` alone.
    principal: Option<Principal>,
    grants: serde_json::Value,
    own_grants: Vec<String>,
    own: Option<OwnPart>,
    audit_connections: bool,
    /// A create's boot: the console starts empty. A start's goes on after the earlier boots'.
    fresh_console: bool,
    /// The disk is a new, blank one.
    new_workspace: bool,
    /// The key of the client whose own copy of the image is the root (`share_base_image`).
    share_base_image: Option<String>,
    /// `guest_cache_keep_mib`, checked: at least [`CACHE_KEEP_MIN_MIB`].
    cache_keep_mib: Option<u32>,
    /// `killed_first`, checked: asked only of a launcher that can.
    killed_first: bool,
}

/// Why [`Runtime::register_and_boot`] left no running guest. Its caller holds the slot still.
enum NotBooted {
    /// The gateway did not take the registration: the cause, for the log alone, and the answer.
    Unregistered { cause: String, answer: Box<ApiError> },
    /// The runner began to stop; the launcher was not asked.
    Stopping,
    /// The launcher failed: the disk went into a jail, and a process may have survived.
    Failed(BootError),
    /// No client's copy of the image for a shared root (`share_base_image`): no room, the
    /// deadline, or the copy failed. The launcher was not asked; the answer says why.
    NoSharedImage(Box<ApiError>),
}

impl NotBooted {
    /// A process of the boot is still there: its slot, its jail and its disk are its own yet.
    fn survives(&self) -> bool {
        matches!(self, NotBooted::Failed(e) if e.survives)
    }

    fn answer(self) -> ApiError {
        match self {
            NotBooted::Unregistered { answer, .. } => *answer,
            NotBooted::Stopping => ApiError::internal(STOPPING),
            NotBooted::Failed(e) => ApiError::boot_failed(e.to_string()),
            NotBooted::NoSharedImage(answer) => *answer,
        }
    }
}

/// What an end came to.
#[derive(Debug)]
pub struct Ended {
    pub last_end: LastEnd,
    /// False: the disk's sync failed, so what the session wrote may not be on the drive.
    pub synced: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Stop,
    Delete,
    Deadline,
    /// The process ended on its own.
    Crash,
    /// The runner itself is stopping (`stop_all`).
    Shutdown,
}

/// The end's reason once the guest's cgroup was read: `crash` is `out_of_memory` when an OOM
/// killer of the host killed a process of the guest's cgroup. Only Firecracker runs there.
/// Every other reason stays: a halt, a deadline, a kill or a restart is what ended the
/// session, whatever the count says. A count not read (None) or zero leaves `crash`.
pub fn reason_with_oom(reason: &'static str, oom_kills: Option<u64>) -> &'static str {
    match oom_kills {
        Some(n) if n > 0 && reason == REASON_CRASH => REASON_OUT_OF_MEMORY,
        _ => reason,
    }
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct Health {
    /// This runner's own architecture, its guests' too (HS-257): `x86_64` or `aarch64`.
    pub arch: &'static str,
    pub version: &'static str,
    pub running: usize,
    pub slots_free: usize,
    /// `limits.mem_budget_mib`, and what of it no guest holding a slot has taken.
    pub mem_budget_mib: u64,
    pub mem_budget_free_mib: u64,
    pub state_free_bytes: u64,
    pub disks_bytes: u64,
    pub mem_available_bytes: u64,
    /// How much of the last minute the threads of the whole host, a guest's or not, waited for a
    /// core, in percent (`some avg60` of `/proc/pressure/cpu`); null on a kernel without PSI and
    /// on a Mac.
    pub host_cpu_wait_percent: Option<f64>,
    /// Whether `/dev/kvm` is a character device: no sandbox starts without it.
    pub kvm: bool,
    /// The hash of the image file now (docs/runner.md, *The image*), null when it cannot be hashed.
    pub image: Option<String>,
    /// What that file was built without, `["rust"]` or `[]`; null when it cannot be told.
    pub image_without: Option<Vec<&'static str>>,
    /// The runner keeps connection records (HS-111): a create or start may ask for
    /// `audit_connections`, and `GET /v1/vms/{id}/connections` answers them. Whether a boot's
    /// proxy keeps them is the guest object's `audit_connections` alone.
    pub connection_audit: bool,
    /// This runner can boot a guest from a client's own copy of the image as a shared
    /// read-only pmem root: a create or start may ask `share_base_image`. False on a Mac.
    pub share_base_image: bool,
    /// This runner can boot a guest with the balloon's free page reporting and the agent's
    /// cache word: a create or start may ask `guest_cache_keep_mib`. False on a Mac.
    pub guest_cache_keep: bool,
    /// This runner can boot a guest its host's OOM killer takes first: a create or start may
    /// ask `killed_first`. False on a Mac.
    pub killed_first: bool,
}

pub struct Runtime {
    /// The configuration in force. A reload swaps it whole (`apply_live`): every call reads one
    /// snapshot of it (`cfg()`), never the lock across a wait.
    cfg: RwLock<Arc<Config>>,
    pub launcher: Arc<dyn Launcher>,
    cap_registry: Option<Arc<CapRegistry>>,
    guests: RwLock<HashMap<String, Arc<Guest>>>,
    slots: Mutex<Slots>,
    /// Bytes of the disks being made by creates in flight: counted by `check_space` before the
    /// guests are in the map, so that two creates at once cannot both pass `disks_max_bytes`.
    reserved: std::sync::Mutex<u64>,
    /// The pool of deleted guests' consoles (`kept.rs`): held by every keep, trim and read of
    /// it, so none of them crosses another.
    kept: Mutex<()>,
    /// The image's hash and the identity it was made at (`image.rs`).
    pub image: crate::image::ImageHash,
    /// Each client's own copy of the image, for `share_base_image` (`shared_image.rs`).
    pub shared: crate::shared_image::SharedImages,
    /// True once the runner's own stop has begun (`stop_all`): nothing boots after it.
    stopping: watch::Sender<bool>,
}

/// The slots (uids and CIDs) and the memory budget their holders have taken: one lock, so a
/// guest is admitted against both at once and a slot never lacks the cost it was admitted at.
struct Slots {
    holder: Vec<Option<String>>,
    /// MiB taken by the holder of each slot (`mem_mib + vmm_overhead_mib + proxy_mem_mib`); 0 when free.
    cost: Vec<u64>,
    /// The slots that may be handed out: `0..open`, the `slots` in force. The table can be
    /// longer: a reload that lowered `slots` closes the slots past it, and a restart keeps a
    /// stale process's slot past it. A closed slot is never handed out, held or not; its holder
    /// keeps it, and its cost, until its end frees it.
    open: usize,
}

/// A guest the runner knows: its record, its turn, and while it runs its live part.
pub struct Guest {
    pub id: String,
    /// `vms/<id>`
    pub dir: PathBuf,
    /// `vms/<id>/work.ext4`
    pub disk: PathBuf,
    meta: Mutex<Meta>,
    /// Every call that changes the guest takes it, and the deadline's own end.
    pub turn: tokio::sync::Mutex<()>,
    live: Mutex<Option<Arc<Live>>>,
    /// The session an end has taken out of `live` and not yet finished. An end clears it as its
    /// last step, so one found here by whoever holds the turn is an end that stopped half-way
    /// (its task gone without an answer): that session is still to be ended, and its slot,
    /// its jail and its cgroups are still its own. With it, the reason that end had come to
    /// when it stopped (None before it had one): the end that takes it up keeps it.
    ending: Mutex<Option<(Arc<Live>, Option<&'static str>)>>,
    /// Held by `persist` from the record's snapshot to its rename: the 5 s CPU reading writes
    /// without the turn, so two writes at once must not interleave, and the last rename is
    /// always of the latest record.
    persisting: Mutex<()>,
    /// Its console's lock (`console.rs`): the console's writer, a read, and a delete's keep.
    pub console_lock: crate::console::Lock,
}

/// The temporary records' names: one per write, never two writes on one file.
static PERSIST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A guest's network counts, as `GET /v1/vms/{id}/network` answers them (HS-59).
#[derive(serde::Serialize, Debug, Default)]
pub struct Network {
    /// Whether they are a running session's, read now.
    pub live: bool,
    pub names: BTreeMap<String, crate::meta::NameCounts>,
    pub caps: BTreeMap<String, crate::meta::CapCounts>,
    /// The last session's counts were lost (`Usage::counts_lost`): what is empty is so for
    /// want of a reading, not a count of nothing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub counts_lost: bool,
}

pub struct Live {
    pub handle: Arc<dyn crate::launcher::GuestHandle>,
    pub slot: Slot,
    /// The run's start on the monotonic clock.
    pub started: Instant,
    /// The deadline on the monotonic clock; moved by `POST …/deadline`. None for a session
    /// with no end: no timer is armed, and it never moves.
    pub deadline: watch::Sender<Option<Instant>>,
    /// Set once the guest has ended, so its task stops.
    pub done: watch::Sender<bool>,
    pub cap_enabled: bool,
    pub principal: Option<Principal>,
    pub grants: Mutex<serde_json::Value>,
    pub own_grants: Mutex<Vec<String>>,
    /// The session's number (`Meta::session`), which its end's record carries.
    pub session: u64,
    /// The setting the session runs with (HS-111), as the boot came out: the proxy keeps
    /// its records when true, and the end writes them.
    pub audit_connections: bool,
}

impl Guest {
    /// A guest of `vms/<id>`, its record as given; nothing is written.
    fn new(id: &str, dir: PathBuf, meta: Meta) -> Guest {
        Guest {
            id: id.to_string(),
            disk: dir.join("work.ext4"),
            dir,
            meta: Mutex::new(meta),
            turn: tokio::sync::Mutex::new(()),
            live: Mutex::new(None),
            ending: Mutex::new(None),
            persisting: Mutex::new(()),
            console_lock: crate::console::new_lock(),
        }
    }

    pub fn state(&self) -> State {
        self.meta.lock().unwrap().state
    }

    pub fn meta(&self) -> Meta {
        self.meta.lock().unwrap().clone()
    }

    pub fn update(&self, f: impl FnOnce(&mut Meta)) {
        f(&mut self.meta.lock().unwrap());
    }

    /// Keeps a reading of `session`'s CPU, and of its wait for a core, in the record, for an end that has none of its own. Only
    /// while the record is that session's and not ended: the 5 s sampler does not hold the turn,
    /// and its reading may come when the next session has booted, which would then be charged for
    /// it. Never a lower one over a higher: both only grow in a session. Each is kept on its own:
    /// a wait that cannot be read (`None`) takes nothing from the CPU.
    fn read_cpu(&self, session: u64, cpu: Option<u64>, wait: Option<u64>) {
        let mut kept = false;
        self.update(|m| {
            if m.session != Some(session) || m.state == State::Stopped {
                return;
            }
            for (last, read) in [(&mut m.last_cpu_usec, cpu), (&mut m.last_cpu_wait_usec, wait)] {
                if read > *last {
                    *last = read;
                    kept = true;
                }
            }
        });
        if kept {
            self.persist();
        }
    }

    pub fn live(&self) -> Option<Arc<Live>> {
        self.live.lock().unwrap().clone()
    }

    /// The live session, or the `conflict` that says why there is none. `open` asks without the
    /// guest's turn, so it can look in the middle of a boot or an end. A boot writes `running` a
    /// moment before it sets `live`: that guest is `starting`. An end moves the session from `live`
    /// to `ending` in one step, a moment before it writes `stopping`: that one is `stopping`. A
    /// session that a boot has set since the first look is the answer.
    fn session(&self) -> Result<Arc<Live>, ApiError> {
        if let Some(live) = self.live() {
            return Ok(live);
        }
        self.session_on_second_look(self.state())
    }

    /// The rest of [`Guest::session`], once the first look has found no live session and then
    /// read `state`: a function of its own so that a test can put a step between the two.
    fn session_on_second_look(&self, mut state: State) -> Result<Arc<Live>, ApiError> {
        if state == State::Running {
            // `ending` held, as an end holds it: the session is in one of the two or in neither.
            let ending = self.ending.lock().unwrap();
            if ending.is_some() {
                return Err(ApiError::no_session(Conflict::Stopping));
            }
            if let Some(live) = self.live() {
                return Ok(live);
            }
            drop(ending);
            // In neither: a boot's moment, or an end that was whole since the state was read.
            state = match self.state() {
                State::Running => State::Starting,
                state => state,
            };
        }
        Err(ApiError::no_session(state.into()))
    }

    /// The session an end took and did not finish, if there is one (see `ending`).
    fn ending(&self) -> Option<Arc<Live>> {
        self.ending.lock().unwrap().as_ref().map(|(live, _)| live.clone())
    }

    /// The reason the end under way has come to, kept for an end that takes it up.
    fn ending_for(&self, reason: &'static str) {
        if let Some((_, r)) = self.ending.lock().unwrap().as_mut() {
            *r = Some(reason);
        }
    }

    pub fn disk_used_bytes(&self) -> u64 {
        crate::os::stat(&self.disk).map(|s| s.blocks * 512).unwrap_or(0)
    }

    /// Refresh the accounting while the guest's turn is held.
    fn refresh_disk_size(&self) -> std::io::Result<u64> {
        let size = std::fs::metadata(&self.disk)?.len();
        self.update(|m| {
            if size > m.disk_size_bytes {
                tracing::warn!(id = %self.id, recorded = m.disk_size_bytes, file = size, "the disk is longer than its record says: the record takes the file's length");
            }
            m.disk_size_bytes = size;
        });
        Ok(size)
    }

    pub fn view(&self) -> GuestView {
        let mut meta = self.meta();
        // The record's, not the API's.
        meta.slot = None;
        meta.session = None;
        // The running session's CPU so far, and never the session before's: a start keeps that
        // until its guest runs, and an end leaves its own figure, which `last_end` has.
        if !matches!(meta.state, State::Running | State::Stopping) {
            meta.last_cpu_usec = None;
        }
        if let Some(e) = meta.last_end.as_mut() {
            e.session = None;
        }
        GuestView { meta, disk_used_bytes: self.disk_used_bytes() }
    }

    /// Writes `record` as `meta.json`, whole, by a rename of a temporary file of this write's
    /// own (0600 from its first instant, whatever the umask: the record holds a session's
    /// names). The caller holds `persisting`. A failed write removes its temporary file.
    ///
    /// The bytes are on the drive before the rename, always: a power cut leaves the old record or
    /// the new one, never an empty file (which XFS can leave of a rename that went before its
    /// data), whose guest would not be loaded.
    fn write_record(&self, record: &Meta) -> std::io::Result<()> {
        let n = PERSIST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self.dir.join(format!(".meta.{}.{n}.json", std::process::id()));
        let text = serde_json::to_vec_pretty(record).expect("meta.json serializes");
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(&text)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, self.dir.join("meta.json"))
        };
        let result = write();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Writes `meta.json` whole, by a rename. One write at a time per guest, the record read
    /// under the same lock: whoever renames last renames the latest record. Each write has a
    /// temporary file of its own. A failure is logged, and the caller goes on.
    pub fn persist(&self) {
        let written = off_the_workers(|| {
            let _one = self.persisting.lock().unwrap();
            self.write_record(&self.meta())
        });
        if let Err(e) = written {
            tracing::error!(id = %self.id, error = %e, "meta.json not written");
        }
    }

    /// The change that makes a guest `stopped`: its record is on the drive with it first, and
    /// only then does the guest show it, so that whoever reads `stopped` (no read takes the turn)
    /// reads what a power cut leaves. A failure is logged and the guest shows it all the same.
    fn settle(&self, change: impl Fn(&mut Meta)) {
        off_the_workers(|| {
            let _one = self.persisting.lock().unwrap();
            let mut record = self.meta();
            change(&mut record);
            if let Err(e) = self.write_record(&record).and_then(|()| crate::os::sync_path(&self.dir)) {
                tracing::error!(id = %self.id, error = %e, "meta.json not written, or not on the drive");
            }
            // Before the next writer has its turn, which writes the record as the guest shows it.
            self.update(&change);
        });
    }

    /// The seal's write (docs/runner.md, *Sealed guests*): the record with `sealed` written
    /// first, and only once that write has succeeded is the guest sealed in memory. Under the
    /// same lock as `persist`, held to the end: a record written after this one is read from a
    /// guest that is sealed, and one written before it was renamed before. A failure marks
    /// nothing. A guest already sealed writes nothing.
    pub fn seal_durably(&self, disk_size_bytes: u64) -> std::io::Result<()> {
        off_the_workers(|| self.write_seal(disk_size_bytes))
    }

    fn write_seal(&self, disk_size_bytes: u64) -> std::io::Result<()> {
        let _one = self.persisting.lock().unwrap();
        let mut record = self.meta();
        if record.sealed {
            return Ok(());
        }
        record.sealed = true;
        record.disk_size_bytes = disk_size_bytes;
        self.write_record(&record)?;
        let mut m = self.meta.lock().unwrap();
        m.sealed = true;
        m.disk_size_bytes = disk_size_bytes;
        Ok(())
    }
}

impl Runtime {
    /// The runtime over an empty state directory; `reconcile` finds what the last runner left.
    pub fn new(cfg: Arc<Config>, launcher: Arc<dyn Launcher>) -> Arc<Runtime> {
        let image_path = cfg.image.clone();
        let shared = crate::shared_image::SharedImages::new(&cfg.state_dir, image_path.clone());
        let slots = Slots { holder: vec![None; cfg.slots as usize], cost: vec![0; cfg.slots as usize], open: cfg.slots as usize };
        let cap_registry = cfg
            .cap_register_sock
            .clone()
            .map(|sock| CapRegistry::new(sock, cfg.gateway_uid()));
        Arc::new(Runtime {
            cfg: RwLock::new(cfg),
            launcher,
            cap_registry,
            guests: RwLock::new(HashMap::new()),
            slots: Mutex::new(slots),
            reserved: std::sync::Mutex::new(0),
            kept: Mutex::new(()),
            shared,
            image: crate::image::ImageHash::new(image_path),
            stopping: watch::Sender::new(false),
        })
    }

    pub fn state_dir(&self) -> PathBuf {
        self.cfg().state_dir.clone()
    }

    /// The configuration in force now: one snapshot, for one call. Its paths and uids are the
    /// start's always; its limits and `slots` are the last reload's.
    pub fn cfg(&self) -> Arc<Config> {
        self.cfg.read().unwrap().clone()
    }

    // ---------------------------------------------------------------- the runner's own stop

    pub fn is_stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    /// The runner's stop (docs/runner.md, *A runner that stops*): from here no create or start
    /// boots anything, and every running guest is ended through `end`, each under its turn, all
    /// at once, so that a guest that hangs delays no other's halt. A call that holds a guest's
    /// turn (a boot, a stop, a delete) is let finish first. Waits `bound` at most, and answers
    /// the ids of the guests not ended by then.
    pub async fn stop_all(self: &Arc<Self>, bound: Duration) -> Vec<String> {
        self.stopping.send_replace(true);
        // Read after the mark: a create claims its id under the map's lock and judges the mark
        // there, so it is either in this list or refused.
        let mut ends = tokio::task::JoinSet::new();
        for guest in self.guests() {
            let rt = self.clone();
            ends.spawn(async move {
                let _turn = guest.turn.lock().await;
                if guest.live().is_some() || guest.ending().is_some() {
                    rt.end(&guest, Trigger::Shutdown).await;
                }
            });
        }
        let _ = tokio::time::timeout(bound, async { while ends.join_next().await.is_some() {} }).await;
        ends.detach_all();
        let mut left: Vec<String> = self.guests().iter().filter(|g| g.live().is_some() || g.ending().is_some()).map(|g| g.id.clone()).collect();
        left.sort();
        left
    }

    /// `call` to the gateway, as an end waits for it: to its answer, or, once the runner is
    /// stopping (before the call or while it waits), 5 s more. `None` is no answer in that
    /// time. So a gateway that hangs does not hold a guest's halt past the stop's bound.
    async fn while_not_stopping_for_long<T>(&self, call: impl std::future::Future<Output = T>) -> Option<T> {
        let mut stopping = self.stopping.subscribe();
        tokio::select! {
            answer = call => Some(answer),
            _ = async {
                let _ = stopping.wait_for(|s| *s).await;
                tokio::time::sleep(crate::cap::REG_REPLY_TIMEOUT).await;
            } => None,
        }
    }

    // ---------------------------------------------------------------- the map and the slots

    pub fn get(&self, id: &str) -> Result<Arc<Guest>, ApiError> {
        if !valid_id(id) {
            return Err(ApiError::bad_request("an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
        }
        self.guests.read().unwrap().get(id).cloned().ok_or_else(|| ApiError::not_found("no such guest"))
    }

    /// Takes `guest`'s turn, then checks that the map still holds this guest for its id: a call
    /// that waited for the turn while the guest was deleted (and its id perhaps made again)
    /// must not act on what is now another guest's directory, so it is `not_found`. Every call
    /// that resolves a guest and then waits for its turn takes the turn here.
    async fn turn_of<'g>(&self, guest: &'g Arc<Guest>) -> Result<tokio::sync::MutexGuard<'g, ()>, ApiError> {
        let turn = guest.turn.lock().await;
        let current = self.guests.read().unwrap().get(&guest.id).is_some_and(|g| Arc::ptr_eq(g, guest));
        if !current {
            return Err(ApiError::not_found("no such guest"));
        }
        Ok(turn)
    }

    /// What a guest of `mem_mib` takes of the budget under `cfg`: its memory, its VMM's
    /// headroom, its proxy's ceiling, and (when `cap_enabled`) its `hostside-gateway-front` ceiling.
    fn cost_mib(cfg: &Config, mem_mib: u32, cap_enabled: bool) -> u64 {
        let l = &cfg.limits;
        let cap = if cap_enabled && cfg.cap_front.is_some() { l.cap_front_mem_mib as u64 } else { 0 };
        mem_mib as u64 + l.vmm_overhead_mib as u64 + l.proxy_mem_mib as u64 + cap
    }

    /// Admits a guest of `mem_mib` if the budget has room for it and an open slot is free:
    /// takes both. The numbers are one snapshot of the config, read under the slots' lock, which
    /// a reload holds while it swaps them: the budget, the cost and the open slots are of one
    /// moment. The snapshot's limits come back with the slot: the boot caps the guest with
    /// them, so its memory limits follow from the cost it was admitted at.
    ///
    /// `judge` is the call's own checks of a live limit (its disk, its lifetime), made against
    /// the same snapshot before anything is taken: pure, no disk I/O, under the slots' lock.
    fn take_slot(&self, id: &str, vcpus: u32, mem_mib: u32, cap_enabled: bool, judge: &dyn Fn(&crate::config::Limits) -> Result<(), ApiError>) -> Result<(Slot, crate::config::Limits), ApiError> {
        let mut slots = self.slots.lock().unwrap();
        let cfg = self.cfg();
        judge(&cfg.limits)?;
        // Again in this snapshot: the call's first check may be of an older one (a start checks
        // before it waits for the guest's turn), and a reload may have lowered them since.
        if vcpus > cfg.limits.vcpus_max {
            return Err(ApiError::too_big(Limit::VcpusMax, cfg.limits.vcpus_max, format!("vcpus over vcpus_max ({})", cfg.limits.vcpus_max)));
        }
        if mem_mib > cfg.limits.mem_mib_max {
            return Err(ApiError::too_big(Limit::MemMibMax, cfg.limits.mem_mib_max, format!("mem_mib over mem_mib_max ({})", cfg.limits.mem_mib_max)));
        }
        let cost = Self::cost_mib(&cfg, mem_mib, cap_enabled);
        let budget = cfg.limits.mem_budget_mib as u64;
        let used: u64 = slots.cost.iter().sum();
        if cost > budget {
            return Err(ApiError::too_big(Limit::MemBudgetMib, budget, format!("a guest of {mem_mib} MiB takes {cost} MiB with its overheads, over mem_budget_mib ({budget})")));
        }
        if used + cost > budget {
            return Err(ApiError::limit(format!(
                "no memory budget: a guest of {mem_mib} MiB takes {cost} MiB with its overheads, {} of {budget} MiB are free",
                budget.saturating_sub(used)
            )));
        }
        let open = slots.open;
        let n = slots.holder[..open].iter().position(|s| s.is_none()).ok_or_else(|| ApiError::limit("no slot free"))?;
        slots.holder[n] = Some(id.to_string());
        slots.cost[n] = cost;
        Ok((cfg.slot(n as u16), cfg.limits))
    }

    /// Puts `new` in force: its limits and `slots`, every other key the start's. Under the
    /// slots' lock, taken before the config's, as `take_slot` takes them: no admission sees
    /// the new budget with the old slots, or the reverse. Nothing held is touched. A lower
    /// `slots` closes the slots past it; a higher one opens them, the table grown where it is
    /// shorter. The uids of slots it opens must be locked before (`uids_lock::take_added`).
    pub fn apply_live(&self, new: &Config) {
        let mut slots = self.slots.lock().unwrap();
        let mut cfg = self.cfg.write().unwrap();
        let next = Arc::new(cfg.with_live_of(new));
        let open = next.slots as usize;
        if slots.holder.len() < open {
            slots.holder.resize(open, None);
            slots.cost.resize(open, 0);
        }
        slots.open = open;
        *cfg = next;
    }

    /// Frees the one slot a session held, by its index, and only if it is still that guest's:
    /// never another slot of the same id (one kept for a process that survived SIGKILL). Its
    /// budget goes with it.
    fn free_slot(&self, n: u16, id: &str) {
        let mut slots = self.slots.lock().unwrap();
        if slots.holder.get(n as usize).is_some_and(|s| s.as_deref() == Some(id)) {
            slots.holder[n as usize] = None;
            slots.cost[n as usize] = 0;
        }
    }

    /// Whether a slot is kept for this id: a process of one of its sessions survived SIGKILL (or
    /// a restart found one still in its cgroup). Its uid, CID and jail are still that process's,
    /// so the id neither starts nor goes until a `delete` or a restart finds the process gone.
    fn slot_kept_by(&self, id: &str) -> bool {
        self.slots.lock().unwrap().holder.iter().any(|s| s.as_deref() == Some(id))
    }

    /// Frees what is held under this id, once nothing of the guest is left (`Launcher::clear`
    /// said so): one slot, or every slot a restart kept for a stale process it could not place.
    fn free_slots_of(&self, id: &str) {
        let mut slots = self.slots.lock().unwrap();
        for n in 0..slots.holder.len() {
            if slots.holder[n].as_deref() == Some(id) {
                slots.holder[n] = None;
                slots.cost[n] = 0;
            }
        }
    }

    /// Whether slot `n` is held under this id.
    fn holds_slot(&self, n: u16, id: &str) -> bool {
        self.slots.lock().unwrap().holder.get(n as usize).is_some_and(|s| s.as_deref() == Some(id))
    }

    /// The open slots no guest holds: what a create could have now. A closed slot is never
    /// counted, held or not.
    pub fn slots_free(&self) -> usize {
        let slots = self.slots.lock().unwrap();
        slots.holder[..slots.open].iter().filter(|s| s.is_none()).count()
    }

    /// The slots of `from..to` that nobody holds: past the table, or in it and free.
    pub fn slots_unheld(&self, from: u16, to: u16) -> Vec<u16> {
        let slots = self.slots.lock().unwrap();
        (from..to).filter(|n| slots.holder.get(*n as usize).is_none_or(|h| h.is_none())).collect()
    }

    /// Distinct slots: who holds each, for the tests and the log.
    pub fn slots_held(&self) -> Vec<Option<String>> {
        self.slots.lock().unwrap().holder.clone()
    }

    /// The budget's MiB no holder of a slot has taken.
    pub fn mem_budget_free_mib(&self) -> u64 {
        let slots = self.slots.lock().unwrap();
        let used: u64 = slots.cost.iter().sum();
        (self.cfg().limits.mem_budget_mib as u64).saturating_sub(used)
    }

    pub fn disks_bytes(&self) -> u64 {
        self.guests.read().unwrap().values().map(|g| g.meta().disk_size_bytes).sum()
    }

    pub fn guests(&self) -> Vec<Arc<Guest>> {
        let mut v: Vec<_> = self.guests.read().unwrap().values().cloned().collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    // ---------------------------------------------------------------- health, list

    pub async fn health(&self) -> Health {
        let cfg = self.cfg();
        let image = self.image.current().await;
        let guests = self.guests();
        let running = guests.iter().filter(|g| g.state() != State::Stopped).count();
        let state_free = crate::os::statfs_available(&cfg.state_dir).unwrap_or(0);
        let host_mem = crate::os::mem_available().unwrap_or(0);
        let mem = match self.launcher.memory_available() {
            Some(m) => m.min(host_mem),
            None => host_mem,
        };
        Health {
            arch: std::env::consts::ARCH,
            version: VERSION,
            running,
            slots_free: self.slots_free(),
            mem_budget_mib: cfg.limits.mem_budget_mib as u64,
            mem_budget_free_mib: self.mem_budget_free_mib(),
            state_free_bytes: state_free,
            disks_bytes: guests.iter().map(|g| g.meta().disk_size_bytes).sum(),
            mem_available_bytes: mem,
            host_cpu_wait_percent: crate::os::cpu_wait_percent(),
            kvm: crate::os::hypervisor_present(),
            image,
            image_without: self.image.without(),
            connection_audit: true,
            share_base_image: self.launcher.shares_base_image(),
            guest_cache_keep: self.launcher.keeps_guest_cache(),
            killed_first: self.launcher.kills_first(),
        }
    }

    pub fn list(&self) -> Vec<GuestView> {
        self.guests().iter().map(|g| g.view()).collect()
    }

    // ---------------------------------------------------------------- create, start

    /// A deadline on the wire becomes a time on the monotonic clock; one in the past is refused.
    /// No end is none. One further than the monotonic clock can count (only where there is no
    /// `max_lifetime_secs`, and only on a clock that ends: a Mac's is some 584 years from its
    /// boot) is refused, never wrapped or taken as no end.
    fn deadline_at(deadline: Deadline) -> Result<Option<Instant>, ApiError> {
        let Deadline::At(deadline_ms) = deadline else { return Ok(None) };
        let now = now_ms();
        if deadline_ms <= now {
            return Err(ApiError::deadline_in_the_past());
        }
        match Instant::now().checked_add(Duration::from_millis(deadline_ms.abs_diff(now))) {
            Some(at) => Ok(Some(at)),
            None => Err(ApiError::bad_request("the deadline is further than this host's clock can count: ask a nearer one, or none")),
        }
    }

    /// `max_lifetime_secs` is a backstop on one session: from its start to its deadline, every
    /// extend included, a session runs at most that long. The start is the create's or the last
    /// one's (`session_start_ms`), and every start that succeeds sets it anew, so a kept guest
    /// is resumed however old its create is. Past it is `too_long`, a refusal of its own, which
    /// the broker answers as the client's to fix, with the limit.
    fn check_lifetime(&self, deadline_ms: Deadline, session_start_ms: i64) -> Result<(), ApiError> {
        lifetime_within(&self.cfg().limits, deadline_ms, session_start_ms)
    }

    fn check_sizes(&self, vcpus: u32, mem_mib: u32) -> Result<(), ApiError> {
        let cfg = self.cfg();
        if vcpus == 0 || mem_mib == 0 {
            return Err(ApiError::bad_request("vcpus and mem_mib are at least 1"));
        }
        if vcpus > cfg.limits.vcpus_max {
            return Err(ApiError::too_big(Limit::VcpusMax, cfg.limits.vcpus_max, format!("vcpus over vcpus_max ({})", cfg.limits.vcpus_max)));
        }
        if mem_mib > cfg.limits.mem_mib_max {
            return Err(ApiError::too_big(Limit::MemMibMax, cfg.limits.mem_mib_max, format!("mem_mib over mem_mib_max ({})", cfg.limits.mem_mib_max)));
        }
        Ok(())
    }

    fn check_names(policy: &Policy) -> Result<(), ApiError> {
        for n in &policy.names {
            if let Some(fault) = name_fault(n) {
                return Err(ApiError::bad_request(format!("an entry of the policy is not a hostname or a `*.` entry as the proxy takes one ({fault})")));
            }
        }
        Ok(())
    }

    /// `state_reserve_bytes` and `disks_max_bytes`; `delta` is reserved until the guest is in the
    /// map (`unreserve`) or the create is undone, and `disk_size` is the whole disk being judged. Answers the bytes the
    /// state's filesystem had free, for the admission to judge again.
    fn check_space(&self, limits: &crate::config::Limits, delta: u64, disk_size: u64) -> Result<u64, ApiError> {
        if disk_size > limits.disks_max_bytes {
            return Err(ApiError::too_big(Limit::DisksMaxBytes, limits.disks_max_bytes, format!("a disk of {disk_size} bytes is over disks_max_bytes ({})", limits.disks_max_bytes)));
        }
        let free = crate::os::statfs_available(&self.cfg().state_dir).map_err(|e| ApiError::internal(format!("the state filesystem: {e}")))?;
        reserve_left(limits, free)?;
        let mut reserved = self.reserved.lock().unwrap();
        let sum = self.disks_bytes() + *reserved + delta;
        if sum > limits.disks_max_bytes {
            // The broker reads the `reason` word (`disks_full`) to tell this case from its other
            // `limit`s: waiting for a sandbox to end frees no disk (crates/broker/src/runner.rs).
            return Err(ApiError::limit_disks_full(format!("the disks would hold {sum} bytes, over disks_max_bytes")));
        }
        *reserved += delta;
        Ok(free)
    }

    fn unreserve(&self, size: u64) {
        let mut reserved = self.reserved.lock().unwrap();
        *reserved = reserved.saturating_sub(size);
    }

    fn insert(&self, guest: Arc<Guest>) {
        self.guests.write().unwrap().insert(guest.id.clone(), guest);
    }

    /// Removes this guest from the map, and only it: a guest of the same id made since stays.
    fn remove_exact(&self, guest: &Arc<Guest>) {
        let mut map = self.guests.write().unwrap();
        if map.get(&guest.id).map(|g| Arc::ptr_eq(g, guest)).unwrap_or(false) {
            map.remove(&guest.id);
        }
    }

    /// A new, blank, sparse disk; root's 0600.
    fn make_blank_disk(disk: &Path, size: u64) -> Result<(), ApiError> {
        let f = std::fs::File::create(disk).map_err(|e| ApiError::internal(format!("the disk: {e}")))?;
        f.set_len(size).map_err(|e| ApiError::internal(format!("the disk's size: {e}")))?;
        Jail::park_disk(disk).map_err(|e| ApiError::internal(format!("the disk's mode: {e}")))?;
        Ok(())
    }

    /// `cp --reflink=auto --sparse=always` (on a Mac `cp -c`) of a stopped guest's disk, holding its turn for the copy.
    async fn copy_disk(&self, source_id: &str, to: &Path, grow_to: Option<u64>) -> Result<u64, ApiError> {
        let src = self.get(source_id)?;
        let _turn = self.turn_of(&src).await?;
        if src.state() != State::Stopped {
            return Err(ApiError::conflict(Conflict::SourceNotStopped, "copy_of needs a stopped guest"));
        }
        if self.slot_kept_by(source_id) {
            // Stopped in the record, but a process of its last session lives and may still write the disk.
            return Err(ApiError::slot_kept("a process of the source's last session survived SIGKILL: its disk is not copied until the runner restarts"));
        }
        let from = src.disk.clone();
        // The file is the truth: a record can say less than it holds (a growth whose record
        // write failed). Read under the source's turn, nothing else changes the file.
        let mut size = std::fs::metadata(&from).map_err(|e| ApiError::internal(format!("the source's disk: {e}")))?.len();
        if let Some(new_size) = grow_to {
            // Judged before a byte is copied; a copy is never cut below the bytes it holds.
            if size > new_size {
                return Err(ApiError::bad_request(format!("the copy is smaller than its source: the source is {} MiB", size.div_ceil(1 << 20))));
            }
        }
        #[cfg(target_os = "linux")]
        let (cp, how): (_, &[&str]) = ("cp", &["--reflink=auto", "--sparse=always"]);
        #[cfg(target_os = "macos")]
        let (cp, how): (_, &[&str]) = ("/bin/cp", &["-c"]); // a clone, on APFS: at once, and no space until one of the two is written; elsewhere cp copies
        let mut cmd = tokio::process::Command::new(cp);
        cmd.args(how).arg(&from).arg(to);
        cmd.kill_on_drop(true); // a copy that outlives its limit is killed, not left to fill the disk
        // At 0, not the runner's own OOMScoreAdjust: an OOM killer takes the copy first.
        // SAFETY: the closure makes open, write and close alone (`write_oom_score_adj`): it
        // runs in the forked child before its exec, where nothing may allocate or lock.
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(|| crate::linux::write_oom_score_adj(crate::linux::OOM_SCORE_ADJ, crate::linux::CHILD_OOM_SCORE_ADJ));
        }
        let copy = tokio::time::timeout(Duration::from_secs(600), cmd.output());
        match copy.await {
            Ok(Ok(out)) if out.status.success() => {}
            Ok(Ok(out)) => return Err(ApiError::internal(format!("cp ended {}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))),
            Ok(Err(e)) => return Err(ApiError::internal(format!("cp: {e}"))),
            Err(_) => return Err(ApiError::internal("cp did not end within 600 s: killed")),
        }
        if let Some(new_size) = grow_to {
            // Sparse truncate, before the boot: the record's size is the final one.
            if new_size > size {
                let f = std::fs::OpenOptions::new().write(true).open(to).map_err(|e| ApiError::internal(format!("the disk: {e}")))?;
                f.set_len(new_size).map_err(|e| ApiError::internal(format!("the disk's size: {e}")))?;
            }
            size = new_size;
        }
        Jail::park_disk(to).map_err(|e| ApiError::internal(format!("the disk's mode: {e}")))?;
        Ok(size)
    }

    async fn make_disk(&self, spec: &DiskSpec, to: &Path) -> Result<u64, ApiError> {
        match spec {
            DiskSpec::New(mib) => {
                let size = *mib as u64 * 1024 * 1024;
                Self::make_blank_disk(to, size)?;
                Ok(size)
            }
            DiskSpec::CopyOf(src) => self.copy_disk(src, to, None).await,
            DiskSpec::GrownCopyOf(src, mib) => self.copy_disk(src, to, Some(*mib as u64 * 1024 * 1024)).await,
        }
    }

    fn resolve_boot_opts(&self, daemon_entrypoint: Option<&str>, bundle: Option<&str>) -> Result<Option<PathBuf>, ApiError> {
        let cfg = self.cfg();
        if let Some(path) = daemon_entrypoint {
            if !crate::vmconfig::valid_daemon_entrypoint(path) {
                return Err(ApiError::bad_request(
                    "daemon_entrypoint must be an absolute path of at most 256 printable non-whitespace ASCII bytes without '..' or '\"'",
                ));
            }
        }
        match bundle {
            Some(name) => cfg
                .bundles
                .get(name)
                .cloned()
                .map(Some)
                .ok_or_else(|| ApiError::bad_request(format!("unknown bundle {name:?}"))),
            None => Ok(None),
        }
    }

    fn resolve_cap_opts(
        &self,
        cap_enabled: bool,
        principal: Option<Principal>,
        grants: serde_json::Value,
        own: bool,
    ) -> Result<(Option<Principal>, serde_json::Value), ApiError> {
        if !cap_enabled {
            let has_grants = !grants.is_null() && grants != serde_json::json!({});
            if principal.is_some() || has_grants {
                return Err(ApiError::bad_request("principal and grants require cap_enabled"));
            }
            if own {
                // The front and the registration are made for `cap_enabled` alone (the broker's
                // field): a part has no way to the gateway without them.
                return Err(ApiError::bad_request("own requires cap_enabled"));
            }
            return Ok((None, serde_json::Value::Null));
        }
        if self.cfg().cap_front.is_none() || self.cap_registry.is_none() {
            return Err(ApiError::no_capabilities());
        }
        let Some(p) = principal else {
            return Err(ApiError::bad_request("cap_enabled requires principal"));
        };
        if !p.is_valid() {
            return Err(ApiError::bad_request(
                "principal fields must be non-empty printable non-whitespace ASCII of at most 128 bytes",
            ));
        }
        let grants = match grants {
            serde_json::Value::Null => serde_json::json!({}),
            serde_json::Value::Object(_) => grants,
            _ => return Err(ApiError::bad_request("grants must be a JSON object")),
        };
        Ok((Some(p), grants))
    }

    /// A request's checks that need no guest, a create's and a start's alike, in their order;
    /// the deadline is taken on the monotonic clock here. A create's request is given as the
    /// start it is once it has its disk.
    fn boot_spec(&self, mut req: StartReq, fresh_console: bool, new_workspace: bool) -> Result<BootSpec, ApiError> {
        Self::check_names(&req.policy)?;
        self.check_sizes(req.vcpus, req.mem_mib)?;
        let bundle = self.resolve_boot_opts(req.daemon_entrypoint.as_deref(), req.bundle.as_deref())?;
        Self::check_own_grants(&mut req.own_grants, &req.grants, req.cap_enabled, req.own.is_some())?;
        let (principal, grants) = self.resolve_cap_opts(req.cap_enabled, req.principal, req.grants, req.own.is_some())?;
        if let Some(key) = &req.share_base_image {
            // The key names the copy's directory: nothing but hex is ever one.
            if !crate::shared_image::valid_key(key) {
                return Err(ApiError::bad_request("share_base_image is a client's key: 64 lower-case hex digits"));
            }
            if !self.launcher.shares_base_image() {
                return Err(ApiError::bad_request("share_base_image: this runner cannot boot a guest from a shared image"));
            }
        }
        if let Some(mib) = req.guest_cache_keep_mib {
            // The agent refuses a smaller word and the guest would not boot: refused here first.
            if mib < CACHE_KEEP_MIN_MIB {
                return Err(ApiError::bad_request(format!("guest_cache_keep_mib is at least {CACHE_KEEP_MIN_MIB}")));
            }
            if !self.launcher.keeps_guest_cache() {
                return Err(ApiError::bad_request("guest_cache_keep_mib: this runner cannot boot a guest with it"));
            }
        }
        if req.killed_first && !self.launcher.kills_first() {
            return Err(ApiError::bad_request("killed_first: this runner cannot boot a guest with it"));
        }
        let deadline = Self::deadline_at(req.deadline_ms)?;
        Ok(BootSpec {
            vcpus: req.vcpus,
            mem_mib: req.mem_mib,
            policy: req.policy,
            deadline,
            daemon_entrypoint: req.daemon_entrypoint,
            bundle,
            cap_enabled: req.cap_enabled,
            principal,
            grants,
            own_grants: req.own_grants,
            own: req.own,
            audit_connections: req.audit_connections,
            fresh_console,
            new_workspace,
            share_base_image: req.share_base_image,
            cache_keep_mib: req.guest_cache_keep_mib,
            killed_first: req.killed_first,
        })
    }

    /// Boots a guest on its disk with its slot: the record's `starting` is the caller's, and
    /// the `running` one is written here, with `session_start_ms`, the start the caller checked
    /// the deadline against. On a failure the launcher has removed what it made; the caller
    /// decides what else goes.
    async fn boot(self: &Arc<Self>, guest: &Arc<Guest>, slot: Slot, limits: crate::config::Limits, spec: BootSpec, session_start_ms: i64, shared: Option<crate::shared_image::Copy>) -> Result<(), BootError> {
        let deadline = spec.deadline;
        let cfg = self.cfg();
        let req = BootRequest {
            id: &guest.id,
            slot,
            vcpus: spec.vcpus,
            mem_mib: spec.mem_mib,
            policy: &spec.policy,
            limits,
            disk: &guest.disk,
            disk_size_bytes: guest.meta().disk_size_bytes,
            daemon_entrypoint: spec.daemon_entrypoint,
            bundle: spec.bundle.as_deref(),
            cap_enabled: spec.cap_enabled,
            audit_connections: spec.audit_connections,
            console_lock: guest.console_lock.clone(),
            image: shared.as_ref().map_or(&cfg.image, |c| &c.path),
            shared_root: shared.is_some(),
            cache_keep_mib: spec.cache_keep_mib,
            killed_first: spec.killed_first,
            fresh_console: spec.fresh_console,
            new_workspace: spec.new_workspace,
        };
        let booted = self.launcher.boot(req).await?;
        let booted_image = booted.image.clone();
        // HS-111: the last session's records go before this one's can be written.
        records::remove(&guest.dir);
        let session = guest.meta().session.unwrap_or(0) + 1;
        let (deadline_tx, deadline_rx) = watch::channel(deadline);
        let (done_tx, done_rx) = watch::channel(false);
        let live = Arc::new(Live {
            handle: Arc::from(booted.handle),
            slot,
            started: booted.started,
            deadline: deadline_tx,
            done: done_tx,
            cap_enabled: spec.cap_enabled,
            principal: spec.principal,
            grants: Mutex::new(spec.grants),
            own_grants: Mutex::new(spec.own_grants),
            session,
            audit_connections: booted.audit_connections,
        });
        guest.update(|m| {
            m.state = State::Running;
            m.session = Some(session);
            m.audit_connections = booted.audit_connections;
            m.vcpus = spec.vcpus;
            m.mem_mib = spec.mem_mib;
            m.session_start_ms = session_start_ms;
            m.started_ms = Some(now_ms());
            m.boot_ms = Some(booted.boot_ms);
            m.work = booted.work.map(str::to_string);
            m.deadline_ms = Some(deadline.map_or(Deadline::NoEnd, |at| Deadline::At(deadline_ms_of(at))));
            m.last_cpu_usec = None; // the session before's goes; none read yet of this one
            m.last_cpu_wait_usec = None;
            // The previous boot's image goes now: it is not this guest's, and the new one is
            // set below, once its hash is known.
            m.image = None;
        });
        *guest.live.lock().unwrap() = Some(live.clone());
        guest.persist();
        tokio::spawn(guest_task(self.clone(), guest.clone(), live, deadline_rx, done_rx));
        // The guest's `image` is the hash of the file its jail linked: the kept hash when the
        // link's identity is the one hashed, else the link hashed (`image.rs`). It is found
        // after the deadline is armed and the record says `running`, so the wait for a hash
        // delays nothing of the guest's enforcement; and it is waited for no longer than the
        // deadline, nor than `IMAGE_WAIT` (a hash that is not done by then leaves `image` null, and
        // goes on for the next boot). A launcher that could not say what it
        // linked, or a file that cannot be hashed, leaves it null: never a guess from the
        // configured path.
        let image = match (&booted_image, &shared) {
            // The client's copy: its bytes were hashed as it was made, and found to be the
            // image's. The jail's link is that file when its identity is the copy's.
            (Some(linked), Some(copy)) if linked.ident == copy.ident => Some(copy.hash.clone()),
            (Some(_), Some(_)) => {
                tracing::warn!(id = %guest.id, "the file the jail linked is not the copy that was checked: the guest's image is null");
                None
            }
            (Some(linked), None) => {
                // Not waited for once the runner is stopping: this call holds the guest's turn,
                // which the stop needs to halt it.
                let mut stopping = self.stopping.subscribe();
                tokio::select! {
                    hash = by(deadline, self.image.of_linked(linked)) => match hash {
                        Some(hash) => hash,
                        None => {
                            tracing::warn!(id = %guest.id, "the image's hash was not done in time: its image is null");
                            None
                        }
                    },
                    _ = stopping.wait_for(|s| *s) => None,
                }
            }
            (None, _) => {
                tracing::warn!(id = %guest.id, "the launcher could not read the image its jail linked: the guest's image is null");
                None
            }
        };
        if image.is_some() {
            guest.update(|m| m.image = image);
            guest.persist();
        }
        Ok(())
    }

    /// The one way to a running guest, for a create and a start whose guest has its turn held,
    /// its slot and its `starting` record: the slot registered at the gateway (with
    /// capabilities), a last look at the runner's stop, the boot. A boot that fails has its
    /// registration cleared here, survivor or not; everything else is the caller's to undo.
    async fn register_and_boot(self: &Arc<Self>, guest: &Arc<Guest>, slot: Slot, limits: crate::config::Limits, mut spec: BootSpec, session_start_ms: i64) -> Result<(), NotBooted> {
        // The client's own copy of the image first, before anything is registered: a boot
        // that cannot have it is refused, never booted from the ordinary drive instead.
        // Not waited for once the runner is stopping: this call holds the guest's turn, which
        // the stop needs. A copy under way goes on in its thread; the next start removes it.
        let shared = match spec.share_base_image.as_deref() {
            Some(key) => {
                let mut stopping = self.stopping.subscribe();
                tokio::select! {
                    copy = self.shared_copy(key, spec.deadline, limits.state_reserve_bytes) => Some(copy.map_err(|e| NotBooted::NoSharedImage(Box::new(e)))?),
                    _ = stopping.wait_for(|s| *s) => return Err(NotBooted::Stopping),
                }
            }
            None => None,
        };
        let cap_enabled = spec.cap_enabled;
        if cap_enabled {
            let reg = self.cap_registry.as_ref().expect("checked in resolve_cap_opts");
            let cap_uid = slot.cap_uid.expect("checked in Config::check");
            let sent_own = spec.own.is_some();
            let own = OwnArg::Replace(spec.own.take(), spec.own_grants.clone());
            if let Err(e) = reg.set(slot.n, cap_uid, spec.principal.clone().unwrap(), spec.grants.clone(), own).await {
                // The cause stays in the log. The client's answer is the same,
                // but for a grant of this call's own `grants` that the gateway
                // refused: that grant and the gateway's word are the answer.
                return Err(NotBooted::Unregistered { cause: e.to_string(), answer: Box::new(Self::registration_failed(e, &spec.grants, sent_own)) });
            }
        }
        // The last look before the boot, after the waits for a create's disk and the gateway. A
        // slot registered is not cleared here: the runner's exit ends the connection that holds it.
        if self.is_stopping() {
            return Err(NotBooted::Stopping);
        }
        let booted = self.boot(guest, slot, limits, spec, session_start_ms, shared).await;
        if booted.is_err() && cap_enabled {
            if let Some(reg) = &self.cap_registry {
                let _ = reg.clear(slot.n).await;
            }
        }
        booted.map_err(NotBooted::Failed)
    }

    /// The client's own copy of the image (`shared_image.rs`), checked against the image's hash
    /// now; waited for until `deadline`, and `IMAGE_WAIT` a step at most. No room is `limit`, as
    /// for a disk.
    async fn shared_copy(&self, key: &str, deadline: Option<Instant>, reserve: u64) -> Result<crate::shared_image::Copy, ApiError> {
        use crate::shared_image::CopyError;
        let want = match by(deadline, self.image.current()).await {
            Some(Some(hash)) => hash,
            Some(None) => return Err(ApiError::internal("the image cannot be hashed: no copy of it can be checked")),
            None => return Err(ApiError::deadline_passed("the image was not hashed for its copy in time")),
        };
        match self.shared.ensure(key, &want, reserve, deadline).await {
            Ok(copy) => Ok(copy),
            Err(CopyError::NoRoom(why)) => {
                tracing::warn!(key, "{why}");
                Err(ApiError::limit(why))
            }
            Err(CopyError::Deadline) => Err(ApiError::deadline_passed("the client's copy of the image was not made in time")),
            Err(CopyError::Failed(why)) => {
                tracing::error!(key, error = %why, "the client's copy of the image was not made");
                Err(ApiError::internal(format!("the client's copy of the image: {why}")))
            }
        }
    }

    /// A start that did not come to a running guest, undone, whatever it failed at: the guest is
    /// `stopped`, and its slot is free last, once the disk is taken back and on the drive and the
    /// record says so. Where the boot's process survived SIGKILL the slot stays taken, the record
    /// says which (a restart keeps it), and the disk is left as it is, but for its sync.
    async fn undo_start(&self, guest: &Arc<Guest>, slot: Slot, why: &NotBooted) {
        let survives = why.survives();
        // Only a disk the launcher was given can be in a jail, or have been written to.
        if matches!(why, NotBooted::Failed(_)) {
            if !survives {
                if let Err(error) = Jail::park_disk(&guest.disk) {
                    tracing::warn!(id = guest.id.as_str(), %error, "the disk was not taken back after the failed start");
                }
            }
            self.sync_disk(guest).await;
        }
        guest.settle(|m| {
            m.state = State::Stopped;
            if !survives {
                m.slot = None;
            }
        });
        if !survives {
            self.free_slot(slot.n, &guest.id);
        }
    }

    /// A guest's disk put on the drive once its session has ended, before its record says
    /// `stopped` (docs/runner.md, *What a power cut leaves*): what the guest wrote is only in
    /// the host's memory until then, whatever its programs synced. In a blocking task, for as
    /// long as the drive takes. False when it failed: logged, and the end goes on, for the guest
    /// is gone; only a `stop` answers it.
    async fn sync_disk(&self, guest: &Arc<Guest>) -> bool {
        let (launcher, disk) = (self.launcher.clone(), guest.disk.clone());
        let began = Instant::now();
        let synced = tokio::task::spawn_blocking(move || launcher.sync_disk(&disk))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        let took_ms = began.elapsed().as_millis() as u64;
        match &synced {
            Ok(()) => tracing::debug!(id = %guest.id, took_ms, "the disk is on the drive"),
            Err(e) => tracing::error!(id = %guest.id, took_ms, error = %e, "{NOT_SYNCED}"),
        }
        synced.is_ok()
    }

    /// A registration's failure as the call's answer. A grant the gateway
    /// refused is `grant_refused` with the grant and the word, only when the
    /// grant is one of the `grants` this call sent (a name the gateway gives
    /// that is not among them is not the caller's to be told of); a part it
    /// refused is `own_refused` with where and the word, only when this call
    /// sent a part. Everything else is `boot_failed`, its cause in the log.
    fn registration_failed(e: SetError, grants: &serde_json::Value, sent_own: bool) -> ApiError {
        match e {
            SetError::Grant { grant, word } if grants.get(&grant).is_some() => ApiError::grant_refused(grant, word),
            SetError::Own { place, word } if sent_own => ApiError::own_refused(place, word),
            _ => ApiError::boot_failed("capability registration failed"),
        }
    }

    /// A grants change's registration failure as the call's answer. The gateway judges every grant
    /// before it changes anything, so a refusal of a grant this call sent (`grant_refused`, with
    /// the grant and the word) means nothing changed: the broker keeps the guest running. Any
    /// other failure may have been applied in part, and stays `internal` (the broker fails closed;
    /// a revoke that meets one is the same path, its part already gone from the registry).
    fn grant_change_failed(e: SetError, grants: &serde_json::Value) -> ApiError {
        match e {
            SetError::Grant { grant, word } if grants.get(&grant).is_some() => ApiError::grant_refused(grant, word),
            _ => ApiError::internal("capability registration failed"),
        }
    }

    /// The names of the client's part a create or a start grants (HS-206), sorted, without
    /// duplicates: never a key of `grants` too (those are the menu's), and none without the part
    /// they name or without capabilities.
    fn check_own_grants(own_grants: &mut Vec<String>, grants: &serde_json::Value, cap_enabled: bool, sends_part: bool) -> Result<(), ApiError> {
        own_grants.sort();
        own_grants.dedup();
        if own_grants.is_empty() {
            return Ok(());
        }
        if !cap_enabled {
            return Err(ApiError::bad_request("own_grants needs cap_enabled"));
        }
        if !sends_part {
            return Err(ApiError::bad_request("own_grants name capabilities of the own part, and the body has none"));
        }
        if own_grants.iter().any(|n| grants.get(n).is_some()) {
            return Err(ApiError::bad_request("a name cannot be in both grants and own_grants"));
        }
        Ok(())
    }

    pub async fn create(self: &Arc<Self>, req: CreateReq) -> Result<GuestView, ApiError> {
        let cfg = self.cfg();
        let (id, disk, deadline_ms, req) = req.into_start();
        if !valid_id(&id) {
            return Err(ApiError::bad_request("an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
        }
        // The deadline is taken now, on the monotonic clock, before anything is made.
        let spec = self.boot_spec(req, true, matches!(disk, DiskSpec::New(_)))?;
        let now = now_ms();
        self.check_lifetime(deadline_ms, now)?;
        if self.guests.read().unwrap().contains_key(&id) {
            return Err(ApiError::exists("a guest of this id is already there"));
        }
        let size = match &disk {
            DiskSpec::New(mib) => {
                if *mib == 0 {
                    return Err(ApiError::bad_request("disk.new_mib is at least 1"));
                }
                if *mib > cfg.limits.disk_mib_max {
                    return Err(ApiError::too_big(Limit::DiskMibMax, cfg.limits.disk_mib_max, format!("disk.new_mib over disk_mib_max ({})", cfg.limits.disk_mib_max)));
                }
                *mib as u64 * 1024 * 1024
            }
            DiskSpec::CopyOf(src) => {
                if !valid_id(src) {
                    return Err(ApiError::bad_request("an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
                }
                self.get(src)?.meta().disk_size_bytes
            }
            DiskSpec::GrownCopyOf(src, mib) => {
                if *mib == 0 {
                    return Err(ApiError::bad_request("disk.new_mib is at least 1"));
                }
                if *mib > cfg.limits.disk_mib_max {
                    return Err(ApiError::too_big(Limit::DiskMibMax, cfg.limits.disk_mib_max, format!("disk.new_mib over disk_mib_max ({})", cfg.limits.disk_mib_max)));
                }
                if !valid_id(src) {
                    return Err(ApiError::bad_request("an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
                }
                // A source that is not there is `not_found`, with nothing made; its size is
                // judged under its turn, at the copy.
                self.get(src)?;
                *mib as u64 * 1024 * 1024
            }
        };
        let dir = cfg.state_dir.join("vms").join(&id);
        let mut meta = Meta::new(&id, spec.vcpus, spec.mem_mib, size);
        meta.state = State::Starting;
        meta.session_start_ms = now;
        let guest = Arc::new(Guest::new(&id, dir.clone(), meta));
        // Its turn, taken before anyone else can see it: the create's whole way is under it, the
        // undo of a failure too, so whoever takes the turn of a guest that is `starting` and has
        // no session knows that the call which set it is gone (`clear_unfinished_start`).
        let _turn = guest.turn.try_lock().expect("a new guest's turn is free");
        // The disk's bytes, reserved until the guest is in the map, where they are counted.
        let free = self.check_space(&self.cfg().limits, size, size)?;
        // The id is claimed under the pool's lock, taken first and held to the claim (its order
        // everywhere: pool, then map). Every create takes it, so creates are one at a time from
        // the checks to the claim: of two creates of one id, one is `exists` and takes nothing,
        // and what the map says at the checks still holds at the claim (only a create and the
        // start's reconcile put a guest in the map). A console kept of an earlier guest of this
        // id goes between the two, under the pool's lock but with no lock on the map held across
        // its filesystem work: a read of the id never finds that console as this guest's
        // (`console` falls to the pool while the guest has none of its own), and a keep, which
        // takes the pool's lock too, never runs beside it. A delete keeps its guest's console
        // before it takes the guest out of the map, so once the checks find no guest of the id,
        // the keep of any earlier one is done and its entry is the one that goes here. If it
        // will not go, the create fails, having taken nothing.
        {
            let _pool = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            let refused = {
                let map = self.guests.read().unwrap();
                if self.is_stopping() {
                    Some(ApiError::internal(STOPPING))
                } else if map.contains_key(&id) {
                    Some(ApiError::exists("a guest of this id is already there"))
                } else if self.slot_kept_by(&id) {
                    // A slot kept under this id, with no guest of it in the map, is an earlier
                    // guest's whose process survived SIGKILL. Judged under the map's lock and
                    // the pool's: a create of the same id that is under way has its claim in
                    // the map before it takes a slot, so its slot is never mistaken for a
                    // survivor's (it is `exists`).
                    Some(ApiError::slot_kept("a process of an earlier guest of this id survived SIGKILL: its slot and jail stay until the runner restarts"))
                } else {
                    None
                }
            };
            if let Some(e) = refused {
                self.unreserve(size);
                return Err(e);
            }
            if let Err(e) = crate::kept::remove(&cfg.state_dir, &id) {
                self.unreserve(size);
                tracing::error!(id = %id, error = %e, "an earlier guest's kept console would not go: the create is refused");
                return Err(ApiError::internal("a console kept of an earlier guest of this id could not be removed"));
            }
            let mut map = self.guests.write().unwrap();
            if self.is_stopping() {
                drop(map);
                self.unreserve(size);
                return Err(ApiError::internal(STOPPING));
            }
            if map.contains_key(&id) {
                drop(map);
                self.unreserve(size);
                return Err(ApiError::exists("a guest of this id is already there"));
            }
            map.insert(id.clone(), guest.clone());
        }
        self.unreserve(size);
        // From here every failure undoes the claim, the slot, and what was made of the directory
        // (the launcher removes what it made of the jail and the cgroups itself, and leaves
        // alone those of a process that still runs).
        let undo = |rt: &Runtime, slot: Option<Slot>, made_dir: bool| {
            if made_dir {
                let _ = std::fs::remove_dir_all(&dir);
            }
            rt.remove_exact(&guest);
            if let Some(slot) = slot {
                rt.free_slot(slot.n, &id);
            }
        };
        // The disk asked for, the reserve and the lifetime, again against the admission's own snapshot.
        let new_mib = match &disk {
            DiskSpec::New(mib) | DiskSpec::GrownCopyOf(_, mib) => Some(*mib),
            DiskSpec::CopyOf(_) => None,
        };
        let judge = |l: &crate::config::Limits| -> Result<(), ApiError> {
            if new_mib.is_some_and(|m| m > l.disk_mib_max) {
                return Err(ApiError::too_big(Limit::DiskMibMax, l.disk_mib_max, format!("disk.new_mib over disk_mib_max ({})", l.disk_mib_max)));
            }
            if size > l.disks_max_bytes {
                return Err(ApiError::too_big(Limit::DisksMaxBytes, l.disks_max_bytes, format!("a disk of {size} bytes is over disks_max_bytes ({})", l.disks_max_bytes)));
            }
            reserve_left(l, free)?;
            lifetime_within(l, deadline_ms, now)
        };
        let (slot, limits) = match self.take_slot(&id, spec.vcpus, spec.mem_mib, spec.cap_enabled, &judge) {
            Ok(taken) => taken,
            Err(e) => {
                undo(self, None, false);
                return Err(e);
            }
        };
        if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            // Not made here (it was there already): left as it is.
            undo(self, Some(slot), false);
            return Err(ApiError::internal(format!("the guest's directory: {e}")));
        }
        // A runner that dies from here finds a `starting` record and its slot.
        guest.update(|m| m.slot = Some(slot.n));
        guest.persist();
        let made = match self.make_disk(&disk, &guest.disk).await {
            Ok(n) => n,
            Err(e) => {
                undo(self, Some(slot), true);
                return Err(e);
            }
        };
        if made != size {
            // A copy's source grew between the size read above and the copy, which reads it
            // again under the source's turn: the record and the disks' sum take the size copied,
            // and the growth is checked against `disks_max_bytes` as a reservation of its own.
            if made > size {
                if let Err(e) = self.check_space(&limits, made - size, made) {
                    undo(self, Some(slot), true);
                    return Err(e);
                }
            }
            guest.update(|m| m.disk_size_bytes = made);
            if made > size {
                self.unreserve(made - size);
            }
            guest.persist();
        }
        if spec.deadline.is_some_and(|d| Instant::now() >= d) {
            undo(self, Some(slot), true);
            return Err(ApiError::deadline_passed("the deadline passed while the disk was made"));
        }
        match self.register_and_boot(&guest, slot, limits, spec, now).await {
            Ok(()) => {
                tracing::info!(id = %id, slot = slot.n, "created");
                Ok(guest.view())
            }
            Err(why) => {
                match &why {
                    NotBooted::Unregistered { cause, .. } => tracing::error!(id = %id, slot = slot.n, error = %cause, "capability registration failed"),
                    NotBooted::Stopping => {}
                    NotBooted::NoSharedImage(e) => tracing::warn!(id = %id, code = e.code, "no copy of the image for a shared root: the create is refused"),
                    // Its process survived SIGKILL: the slot stays taken (a create of this id is
                    // `conflict` until a restart), and its directory stays as it is: the record
                    // (`starting`, its slot) is what tells a restart which slot that process holds,
                    // where `/proc` does not, and the disk is still linked into the live jail.
                    NotBooted::Failed(e) if e.survives => {
                        tracing::error!(id = %id, slot = slot.n, error = %e, "the boot failed and its process lives: the slot stays taken, the record kept");
                    }
                    // Its console before its directory goes, and while the guest is still in the map
                    // (as a delete does): why a boot failed is often said there alone. The text stays
                    // in that file: a guest may have written it (G-9).
                    NotBooted::Failed(e) => match self.keep_console(&id, &dir, &guest.console_lock, None) {
                        Some(kept) => tracing::warn!(id = %id, error = %e, console = %kept.display(), "the boot failed: the disk and the record are removed, the console is kept"),
                        None => tracing::warn!(id = %id, error = %e, "the boot failed: the disk and the record are removed, no console is kept"),
                    },
                }
                if why.survives() {
                    undo(self, None, false);
                } else {
                    undo(self, Some(slot), true);
                }
                Err(why.answer())
            }
        }
    }

    pub async fn start(self: &Arc<Self>, id: &str, req: StartReq) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        let deadline_ms = req.deadline_ms;
        let spec = self.boot_spec(req, false, false)?;
        let _turn = self.turn_of(&guest).await?;
        // Under the turn: the stop takes this turn after marking, so a start that reads no mark
        // here has booted before the stop looks at the guest.
        if self.is_stopping() {
            return Err(ApiError::internal(STOPPING));
        }
        match guest.state() {
            State::Stopped => {}
            State::Starting | State::Running | State::Stopping => return Err(ApiError::conflict(guest.state(), format!("the guest is {}", state_word(guest.state())))),
        }
        // Before anything judged against the guest (a deadline that passed in the wait, the
        // lifetime, the slots): a sealed guest never starts again.
        if guest.meta().sealed {
            return Err(ApiError::conflict(Conflict::Sealed, "the guest is sealed: it never starts again"));
        }
        if spec.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(ApiError::deadline_in_the_past());
        }
        // A session starts here, as at a create: its deadline is bounded from now, and the
        // record's `session_start_ms` will say so for the extends that follow, whatever it said
        // of the session before (a kept guest's create may be days old). The boot writes it,
        // with the `running` record: a start that fails, at whatever step, leaves the record of
        // the session before, as a start that never finished does.
        let now = now_ms();
        self.check_lifetime(deadline_ms, now)?;
        if self.slot_kept_by(id) {
            return Err(ApiError::slot_kept("a process of this guest's last session survived SIGKILL: its slot and jail stay until the runner restarts"));
        }
        let disk_size = guest.refresh_disk_size().map_err(|e| ApiError::internal(format!("the disk: {e}")))?;
        guest.persist();
        // The disk and the lifetime judged against the admission's snapshot, not one read before
        // the wait for the turn: a reload in the wait is met here. The disk was read above.
        let judge = |l: &crate::config::Limits| -> Result<(), ApiError> {
            if disk_size > u64::from(l.disk_mib_max) * 1024 * 1024 {
                return Err(ApiError::disk_too_big(disk_size.div_ceil(1 << 20), l.disk_mib_max));
            }
            lifetime_within(l, deadline_ms, now)
        };
        let (slot, limits) = self.take_slot(id, spec.vcpus, spec.mem_mib, spec.cap_enabled, &judge)?;
        // The record says `starting` and which slot before the first wait: a start that ends
        // half-way leaves a slot that its record accounts for (`clear_unfinished_start`).
        guest.update(|m| {
            m.state = State::Starting;
            m.slot = Some(slot.n);
        });
        guest.persist();
        match self.register_and_boot(&guest, slot, limits, spec, now).await {
            Ok(()) => {
                tracing::info!(id, slot = slot.n, "started");
                Ok(guest.view())
            }
            Err(why) => {
                match &why {
                    NotBooted::Unregistered { cause, .. } => tracing::error!(id, slot = slot.n, error = %cause, "capability registration failed"),
                    NotBooted::Stopping => {}
                    NotBooted::NoSharedImage(e) => tracing::warn!(id, code = e.code, "no copy of the image for a shared root: the start is refused"),
                    NotBooted::Failed(e) => tracing::warn!(id, error = %e, survives = e.survives, "the boot failed: the guest stays stopped"),
                }
                self.undo_start(&guest, slot, &why).await;
                Err(why.answer())
            }
        }
    }

    // ---------------------------------------------------------------- the end

    /// Ends a running guest (docs/runner.md, *Ending a guest*), with its turn held. None when
    /// it has ended already.
    ///
    /// The session is the guest's, or the one an earlier end took and did not finish: an end
    /// whose task stopped half-way left the record `stopping`, and this one goes through every
    /// step again (each is safe to repeat) and frees the slot. What the first one had already
    /// collected of the proxy's counters is lost with it (`counts_lost`), unless it had written
    /// the session's end into the record: that end stands.
    pub async fn end(&self, guest: &Arc<Guest>, trigger: Trigger) -> Option<Ended> {
        let (live, begun, taken_up) = {
            let mut ending = guest.ending.lock().unwrap();
            let fresh = guest.live.lock().unwrap().take();
            let taken_up = fresh.is_none();
            if let Some(live) = fresh {
                *ending = Some((live, None));
            }
            let (live, begun) = ending.clone()?;
            (live, begun, taken_up)
        };
        let id = guest.id.clone();
        // The halt's timings as they are now: a reload during the end does not move them.
        let lim = self.cfg().limits;
        guest.update(|m| m.state = State::Stopping);
        guest.persist();
        // F-5(b): clear capability slot registration and revoke `hostside-gateway-front` BEFORE halt/grace
        // so a stopping or revoked guest cannot spend grants during the shutdown window.
        let (caps, clear_acked) = if live.cap_enabled {
            match &self.cap_registry {
                Some(reg) => self.while_not_stopping_for_long(reg.clear_status(live.slot.n)).await.unwrap_or_else(|| (BTreeMap::new(), false)),
                None => (BTreeMap::new(), true),
            }
        } else {
            (BTreeMap::new(), true)
        };
        // Set where the guest's capabilities could not be cut: it is killed with no halt.
        let mut no_halt = false;
        if live.cap_enabled {
            let revoked = live.handle.revoke_cap_front().await;
            // A clear given up on in the runner's stop leaves the gateway maybe still honouring
            // the slot: then the front is the one cut, and one that will not revoke is killed.
            // Where the front will not go either, the guest is killed: it is not given a halt's
            // grace with capabilities it may still spend.
            if let (Err(e), false, true) = (&revoked, clear_acked, self.is_stopping()) {
                tracing::error!(id = %id, error = %e, "hostside-gateway-front did not revoke and the slot is not cleared: killed");
                no_halt = !live.handle.kill_cap_front().await;
            }
        }
        let already_exited = live.handle.exit_now().exited();
        // An end that takes up one that stopped half-way keeps that one's reason: the process
        // it finds ended (by the first one's halt, say) did not end on its own, and what asks
        // now (a delete, the deadline) is not what ended the session.
        let mut reason = match (begun, trigger) {
            (Some(reason), _) => reason,
            // A process gone while the runner stops went with the stop: under a unit that
            // signals the whole control group, it has the signal when the runner does.
            (None, _) if already_exited && self.is_stopping() => REASON_RESTART,
            (None, _) if already_exited => REASON_CRASH,
            (None, Trigger::Shutdown) => REASON_RESTART,
            (None, Trigger::Stop | Trigger::Delete) => REASON_HALT,
            (None, Trigger::Deadline) => REASON_DEADLINE,
            (None, Trigger::Crash) => REASON_CRASH,
        };
        guest.ending_for(reason);
        let mut slot_stays = false;
        let mut mem_peak_bytes = None;
        if !already_exited {
            if !no_halt {
                match live.handle.halt(lim.halt_ack()).await {
                    // More than the guest has is no reading of it.
                    Ok(peak) => mem_peak_bytes = peak.filter(|b| *b <= u64::from(guest.meta().mem_mib) << 20),
                    Err(e) => tracing::warn!(id = %id, error = %e, "halt was not acked"),
                }
            }
            if no_halt || !live.handle.wait_exit(lim.halt_grace()).await.exited() {
                if no_halt {
                    tracing::warn!(id = %id, "hostside-gateway-front is not gone: SIGKILL with no halt");
                } else {
                    tracing::warn!(id = %id, "the grace ran out: SIGKILL");
                }
                let _ = live.handle.kill();
                reason = REASON_KILLED;
                guest.ending_for(reason);
                if !live.handle.wait_exit(KILL_WAIT).await.exited() {
                    // A process that survives SIGKILL (uninterruptible, in the kernel) still holds
                    // the slot's uid and CID: the slot is not given to another guest, and the
                    // disk and the jail stay as they are until a restart finds them.
                    tracing::error!(id = %id, slot = live.slot.n, "the process survived SIGKILL for 5 s: the slot stays taken, the jail stays");
                    slot_stays = true;
                }
            }
        }
        let mut fin = if slot_stays {
            // Nothing is removed under a live guest process: still shut down side processes
            // (`hostside-proxy` / `hostside-gateway-front`) and `cgroup.kill` their cgroups, take the cgroup's
            // reading, and leave the disk, jail, and guest cgroup as they are.
            let (counters, connections) = live.handle.shutdown_sides().await;
            live.handle.kill_sides().await;
            Final { cpu_usec: live.handle.cpu_usec(), cpu_wait_usec: live.handle.cpu_wait_usec(), counters, connections, cap_front_survived: false, proxy_survived: false, guest_survived: false, oom_kills: None }
        } else {
            live.handle.finish().await
        };
        // Kept at once: the cgroup may be gone now, and an end that takes this one up, should it
        // stop half-way, could not read it again.
        guest.read_cpu(live.session, fin.cpu_usec, fin.cpu_wait_usec);
        // A crash the host's OOM killer made says so. Read by `finish`, before the cgroup went.
        let told = reason_with_oom(reason, fin.oom_kills);
        if told != reason {
            reason = told;
            guest.ending_for(reason);
        }
        // HS-111: the session's connection records, from the proxy's pages at its shutdown,
        // into their private file for the broker's route alone: whole, or saying they are lost.
        // A file of this session already there (an end taken up) is kept as it is. A session
        // that ran off writes none: the route answers it from the guest's own setting, and
        // whatever its sides handed back is dropped, unallocated and unwritten.
        if live.audit_connections {
            let connections = std::mem::take(&mut fin.connections);
            if let Err(e) = records::write(&guest.dir, live.session, &connections) {
                tracing::warn!(id = %id, error = %e, "the session's connection records were not written");
            }
        }
        if fin.cap_front_survived || fin.proxy_survived || fin.guest_survived {
            slot_stays = true;
        }
        // Idempotently finalize clear before `free_slot` if the pre-halt clear was not acked (`F-5(b)` / `H-11`).
        // Its answer is no count of the session: a clear that was not acked ended the registration
        // connection, or found it ended, and the gateway drops a connection's slots, counters and all.
        if live.cap_enabled && !clear_acked {
            if let Some(reg) = &self.cap_registry {
                // In a task of its own, so that it is sent however long the wait here is. In
                // the runner's stop there is none: nothing boots into this slot again, and
                // the connection's end, at the runner's exit, drops it in any case.
                let (reg, n) = (reg.clone(), live.slot.n);
                let sent = tokio::spawn(async move { reg.clear(n).await });
                if !self.is_stopping() {
                    let _ = self.while_not_stopping_for_long(sent).await;
                }
            }
        }
        // An end taken up from one that had written this session's end into the record and
        // stopped after it (a panic before `ending` was cleared): that one read the counts, from
        // a proxy that is gone now, so its end stands rather than one that says they were lost.
        // The record's end is this session's by its number alone, never by the clock.
        let written = taken_up.then(|| guest.meta().last_end.filter(|e| e.session == Some(live.session))).flatten();
        let last_end = match written {
            Some(e) => e,
            None => {
                let mut end = self.last_end_of(&live, guest, fin, reason, caps, clear_acked);
                end.usage.mem_peak_bytes = mem_peak_bytes;
                end
            }
        };
        let (usage, cpu_usec, cpu_wait_usec) = (&last_end.usage, last_end.usage.cpu_usec, last_end.usage.cpu_wait_usec);
        if let Err(e) = guest.refresh_disk_size() {
            tracing::error!(id = %id, error = %e, "the disk's length could not be read at the end");
        }
        // Before anything says `stopped`. The slot is held until then, so that the record, which
        // still says `stopping`, accounts for it. A delete's disk is about to go: not synced.
        let synced = trigger == Trigger::Delete || self.sync_disk(guest).await;
        guest.settle(|m| {
            m.state = State::Stopped;
            if m.deadline_ms == Some(Deadline::NoEnd) {
                // As null: a runner from before can read a stopped guest's record.
                m.deadline_ms = None;
            }
            m.last_end = Some(last_end.clone());
            m.last_cpu_usec = cpu_usec;
            m.last_cpu_wait_usec = cpu_wait_usec;
            if !slot_stays {
                m.slot = None; // kept otherwise: a restart keeps it taken if the process is still there
            }
        });
        if !slot_stays {
            self.free_slot(live.slot.n, &id);
        }
        // The end is whole: nothing of this session is left for another end to take up.
        *guest.ending.lock().unwrap() = None;
        let _ = live.done.send(true);
        tracing::info!(id = %id, reason = last_end.reason.as_str(), cpu_usec = usage.cpu_usec, cpu_wait_usec = usage.cpu_wait_usec, duration_ms = usage.duration_ms, egress = usage.egress_bytes, ingress = usage.ingress_bytes, "ended");
        Some(Ended { last_end, synced })
    }

    /// A session's end as `end` read it: its usage from the end's reading of the guest.
    fn last_end_of(
        &self,
        live: &Live,
        guest: &Guest,
        fin: Final,
        reason: &str,
        caps: BTreeMap<String, crate::meta::CapCounts>,
        clear_acked: bool,
    ) -> LastEnd {
        let cpu_usec = fin.cpu_usec.or_else(|| guest.meta().last_cpu_usec);
        let cpu_wait_usec = fin.cpu_wait_usec.or_else(|| guest.meta().last_cpu_wait_usec);
        // A proxy that never gave its counters (killed, ended or deaf before its first counters
        // answer, a read's or the shutdown's): its names were never read (HS-59), and its bytes
        // are none.
        let counters_read = fin.counters.is_some();
        let counters = fin.counters.unwrap_or_default();
        let usage = Usage {
            cpu_usec,
            cpu_wait_usec,
            mem_peak_bytes: None, // the agent's word at the halt: `end` has it
            duration_ms: live.started.elapsed().as_millis() as u64,
            egress_bytes: counters.egress_bytes,
            ingress_bytes: counters.ingress_bytes,
            // For the broker's audit (ADR-0009), in the record and the answer alone: the line
            // below logs the counts, never a name.
            names: counters.names,
            caps,
            // Names never read, or a capability-enabled session's caps, whose clear was never
            // acked: an empty map would say it asked for nothing (HS-59). With capabilities and
            // no grants it can still have made calls: the gateway counts its refusals.
            counts_lost: !counters_read || (live.cap_enabled && !clear_acked),
        };
        LastEnd { reason: reason.to_string(), at_ms: now_ms(), usage, session: Some(live.session) }
    }

    /// The task's and the deadline's way in: takes the turn, ends the guest if it runs. Says
    /// so when it did (the log's word for what happened) and stays silent when another call
    /// had ended the guest already.
    ///
    /// False only when the trigger is the deadline and, with the turn in hand, the session is
    /// still the guest's live one and its deadline no longer past: a `set_deadline` that held
    /// the turn when the old one came moved it, and its answer holds. The task waits on for the
    /// new one. An end that stopped half-way (the session in `ending`) is finished regardless.
    async fn end_if_running(&self, guest: &Arc<Guest>, live: &Arc<Live>, trigger: Trigger) -> bool {
        // The turn alone, not `turn_of`: the session is the check here, and a live session is
        // ended (H-7) whatever the map holds.
        let _turn = guest.turn.lock().await;
        // Only the session this task watches: a stop and a start may have put a new one in its
        // place while the turn was held. A session an end took and did not finish is this
        // task's still: with the turn in hand no end is under way, so that end's task is gone,
        // and the deadline (H-7) and the process's own end finish what it began.
        let current = guest.live().or_else(|| guest.ending());
        if !current.as_ref().map(|l| Arc::ptr_eq(l, live)).unwrap_or(false) {
            return true;
        }
        let still_live = guest.live().is_some_and(|l| Arc::ptr_eq(&l, live));
        if trigger == Trigger::Deadline && still_live && !matches!(*live.deadline.borrow(), Some(d) if d <= Instant::now()) {
            return false;
        }
        {
            if trigger == Trigger::Crash {
                tracing::warn!(id = %guest.id, "the guest ended on its own");
            }
            self.end(guest, trigger).await;
        }
        true
    }

    pub async fn stop(&self, id: &str) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        let _turn = self.turn_of(&guest).await?;
        match guest.state() {
            State::Running => {}
            // With the turn in hand no end is under way: this is one that stopped half-way, and
            // the stop takes it up.
            State::Stopping if guest.ending().is_some() => {}
            State::Starting | State::Stopping => return Err(ApiError::conflict(guest.state(), format!("the guest is {}", state_word(guest.state())))),
            State::Stopped => return Err(ApiError::conflict(Conflict::Stopped, "the guest is stopped")),
        }
        match self.end(&guest, Trigger::Stop).await {
            // The end is whole all the same: a stop asked again is `conflict`, as of any stopped
            // guest, and does not say this a second time.
            Some(Ended { synced: false, .. }) => Err(ApiError::internal("the guest is stopped, but its disk could not be written to the drive")),
            _ => Ok(guest.view()),
        }
    }

    pub async fn delete(&self, id: &str) -> Result<(), ApiError> {
        self.delete_keeping(id, None).await
    }

    /// `delete`, and with `keep_until_ms` (a time to come) its console is kept until then
    /// (`kept.rs`): moved into the pool before the directory goes. A console that is not kept
    /// (a pool that will not take it) is said in the log, and the delete goes on.
    pub async fn delete_keeping(&self, id: &str, keep_until_ms: Option<i64>) -> Result<(), ApiError> {
        let guest = self.get(id)?;
        let _turn = self.turn_of(&guest).await?;
        let mut tried = false;
        if guest.live().is_some() || guest.ending().is_some() {
            // A running session, or one whose end stopped half-way (the record `stopping`).
            self.end(&guest, Trigger::Delete).await;
            tried = true;
        } else if guest.state() == State::Starting {
            self.clear_unfinished_start(&guest).await?;
        }
        if self.slot_kept_by(id) {
            // A slot kept from before this call (a process that was still there after its
            // SIGKILL, a cgroup that would not empty): asked once more, as a restart would
            // ask. Gone by now, what it left goes and the slot is free; still there, the
            // record stays, which says which slot a restart must keep taken.
            if tried || !self.launcher.clear(id).await {
                return Err(ApiError::slot_kept("a process of this guest survived SIGKILL: the guest stays until it is gone (a later delete, or a restart of the runner, finds that)"));
            }
            tracing::warn!(id, "the process a slot was kept for is gone: what it left is cleared, the slot freed");
            self.free_slots_of(id);
            guest.update(|m| m.slot = None);
            guest.persist();
        }
        if let Some(until) = keep_until_ms.filter(|&u| u > now_ms()) {
            self.keep_console(id, &guest.dir, &guest.console_lock, Some(until));
        }
        if let Err(e) = std::fs::remove_dir_all(&guest.dir) {
            if guest.dir.exists() {
                tracing::error!(id, error = %e, "the guest's directory was not removed: the record stays");
                return Err(ApiError::internal(format!("the guest's directory: {e}")));
            }
        }
        self.remove_exact(&guest);
        tracing::info!(id, "deleted");
        Ok(())
    }

    /// What a create or a start that stopped half-way left (its task gone without an answer,
    /// so nothing undid it): the record `starting`, the slot and its budget, and perhaps a
    /// registration, a jail, cgroups and processes in them. Called with the turn held on a
    /// guest that is `starting` and has no session: a create and a start hold the turn for
    /// their whole way, the undo of a failure too, so no call is working on it. Whatever still
    /// runs in the guest's cgroups is killed through them and the jail and the cgroups go; then
    /// the slot is free. A process that will not die keeps everything, as at an end: `conflict`.
    async fn clear_unfinished_start(&self, guest: &Arc<Guest>) -> Result<(), ApiError> {
        let id = guest.id.as_str();
        tracing::warn!(id, "a start that never finished and that nothing undid: what it left is cleared");
        if !self.launcher.clear(id).await {
            tracing::error!(id, "what an unfinished start left could not be cleared: the slot stays taken, the jail stays");
            return Err(ApiError::conflict(Conflict::UnfinishedStart, "a process of this guest's unfinished start is still there: the guest stays until the runner restarts"));
        }
        if let Err(error) = Jail::park_disk(&guest.disk) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(id, %error, "the disk was not taken back after the unfinished start");
            }
        }
        if let Some(n) = guest.meta().slot.filter(|n| self.holds_slot(*n, id)) {
            if let Some(reg) = &self.cap_registry {
                let _ = reg.clear(n).await;
            }
            self.free_slot(n, id);
        }
        if let Err(e) = guest.refresh_disk_size() {
            tracing::error!(id, error = %e, "the disk's length could not be read after an unfinished start");
        }
        guest.update(|m| {
            m.state = State::Stopped;
            m.slot = None;
        });
        guest.persist();
        Ok(())
    }

    /// A guest's network counts (`GET /v1/vms/{id}/network`, HS-59): a running session's,
    /// live (`live: true`), from its proxy's counters and, with capabilities, the gateway's
    /// counts of its slot; else the last session's, as its `last_end.usage` has them (none
    /// before the first end). A read in an end's window waits for the end (as long as an end
    /// may take) and answers the session it ended. Never the guest's turn: a read waits on no
    /// call. Guest-chosen names, as the proxy and the gateway keep them: never logged here.
    pub async fn network(&self, id: &str) -> Result<Network, ApiError> {
        let guest = self.get(id)?;
        if let Some(live) = guest.live() {
            match self.live_network(&live).await {
                // Still this session's once both were read: a session that ended under the
                // read (its slot cleared first) is answered by its end, below.
                Ok(n) if guest.live().is_some_and(|l| Arc::ptr_eq(&l, &live)) => return Ok(n),
                Ok(_) => {}
                Err(e) if guest.live().is_some_and(|l| Arc::ptr_eq(&l, &live)) => return Err(e),
                Err(_) => {}
            }
        }
        if let Some(ending) = guest.ending() {
            let lim = self.cfg().limits;
            let wait = lim.halt_ack() + lim.halt_grace() + end_beyond_the_halt();
            let mut done = ending.done.subscribe();
            let _ = tokio::time::timeout(wait, done.wait_for(|d| *d)).await;
            if guest.ending().is_some_and(|l| Arc::ptr_eq(&l, &ending)) {
                return Err(ApiError::internal("the guest's session is still ending: its counts come with its end"));
            }
        }
        let usage = guest.meta().last_end.map(|e| e.usage).unwrap_or_default();
        Ok(Network { live: false, names: usage.names, caps: usage.caps, counts_lost: usage.counts_lost })
    }

    async fn live_network(&self, live: &Live) -> Result<Network, ApiError> {
        let counters = live.handle.counters().await.map_err(|e| ApiError::internal(format!("the proxy's counters: {e}")))?;
        let caps = match (&self.cap_registry, live.cap_enabled) {
            (Some(reg), true) => reg
                .counts(live.slot.n)
                .await
                .ok_or_else(|| ApiError::internal("the capability gateway gave no counts of the session"))?,
            _ => BTreeMap::new(),
        };
        Ok(Network { live: true, names: counters.names, caps, counts_lost: false })
    }

    /// A stopped guest's connection records (`GET /v1/vms/{id}/connections`, HS-111): those
    /// of its last session, as its end wrote them (`records::answer`): the records, the total,
    /// and whether they are lost. One answer, under the broker's bound (4096 records at most,
    /// each a line's worth). A running guest's are not read while it runs, as no other
    /// stopped-guest-only call is: the turn is taken, and the state judged under it.
    pub async fn connections(&self, id: &str) -> Result<serde_json::Value, ApiError> {
        let guest = self.get(id)?;
        let _turn = self.turn_of(&guest).await?;
        match guest.state() {
            State::Stopped => {}
            State::Starting | State::Running | State::Stopping => return Err(ApiError::conflict(guest.state(), format!("the guest is {}", state_word(guest.state())))),
        }
        let m = guest.meta();
        Ok(records::answer(&guest.dir, m.session.unwrap_or(0), m.audit_connections))
    }

    /// A guest's console (`GET /v1/vms/{id}/console`): its last `console_keep_bytes` at most,
    /// and at most `tail` when one is asked, and whether its start was dropped. A guest the
    /// runner has is read from its directory (nothing yet, before its first boot's console
    /// opens: empty); a deleted one from the pool, until its time. `not_found` when neither
    /// has it. Taken under the console's lock, never the guest's turn: a read waits on no call.
    pub fn console(&self, id: &str, tail: Option<u64>) -> Result<crate::console::Snapshot, ApiError> {
        if !valid_id(id) {
            return Err(ApiError::bad_request("an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
        }
        let keep = self.cfg().limits.console_keep_bytes as u64;
        let io = |e: std::io::Error| {
            tracing::error!(id, error = %e, "a console was not read");
            ApiError::internal("the console could not be read")
        };
        let guest = self.guests.read().unwrap().get(id).cloned();
        if let Some(guest) = &guest {
            let _l = guest.console_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(read) = crate::console::read(&guest.dir, keep, tail).map_err(io)? {
                return Ok(read);
            }
        }
        // Not in its directory: kept by a delete (one whose directory would not go leaves the
        // guest in the map, its console in the pool), or never made.
        let kept = {
            let _pool = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            crate::kept::read(&self.cfg().state_dir, id, now_ms(), keep, tail).map_err(io)?
        };
        match (kept, guest) {
            (Some(read), _) => Ok(read),
            (None, Some(_)) => Ok(crate::console::Snapshot { bytes: Vec::new(), cut: false }),
            (None, None) => Err(ApiError::not_found("no such guest, and no console kept of one")),
        }
    }

    /// Moves the console in `from`, the directory of the guest `id`, into the pool until
    /// `until_ms` (None: as a failed boot's, `kept::keep_failed_boot`), then trims the pool. Where it is kept: None when there was none, it could not
    /// be moved, or the pool has no room for it.
    fn keep_console(&self, id: &str, from: &Path, lock: &crate::console::Lock, until_ms: Option<i64>) -> Option<PathBuf> {
        let _pool = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        let kept = {
            let _l = lock.lock().unwrap_or_else(|e| e.into_inner());
            match until_ms {
                Some(until_ms) => crate::kept::keep(&self.cfg().state_dir, id, from, now_ms(), until_ms),
                None => crate::kept::keep_failed_boot(&self.cfg().state_dir, id, from, now_ms()),
            }
        };
        match &kept {
            Ok(Some(bytes)) => tracing::info!(id, bytes, until_ms, "its console is kept"),
            Ok(None) => {}
            Err(e) => tracing::warn!(id, error = %e, "its console was not kept"),
        }
        self.trim_kept_locked();
        let at = crate::kept::dir(&self.cfg().state_dir, id).join(crate::console::LOG);
        (matches!(kept, Ok(Some(_))) && at.is_file()).then_some(at)
    }

    /// The pool of kept consoles, trimmed: what is past its time goes, then, while it holds
    /// more than `consoles_kept_max_bytes`, failed boots' and then the oldest. At every keep, at the start, and once a minute.
    pub fn trim_kept(&self) {
        let _pool = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        self.trim_kept_locked();
    }

    fn trim_kept_locked(&self) {
        let cfg = self.cfg();
        match crate::kept::trim(&cfg.state_dir, now_ms(), cfg.limits.consoles_kept_max_bytes) {
            Ok(t) => {
                if t.finished + t.expired + t.over_cap + t.broken + t.failed > 0 {
                    tracing::info!(finished = t.finished, expired = t.expired, over_cap = t.over_cap, broken = t.broken, failed = t.failed, bytes = t.bytes, "kept consoles trimmed");
                }
            }
            Err(e) => tracing::warn!(error = %e, "the kept consoles were not trimmed"),
        }
    }

    pub async fn set_deadline(&self, id: &str, deadline_ms: i64) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        let at = Self::deadline_at(Deadline::At(deadline_ms))?;
        let _turn = self.turn_of(&guest).await?;
        // Only a running guest's deadline moves. Every end (a stop, a delete, the deadline, a
        // crash) holds the turn, so the state cannot change under this call; any other state is
        // refused and nothing is kept: a start sends its own deadline.
        if guest.state() != State::Running {
            return Err(ApiError::conflict(guest.state(), format!("the guest is {}", state_word(guest.state()))));
        }
        // A session with no end has no deadline to move, and is not given one.
        if guest.meta().deadline_ms == Some(Deadline::NoEnd) {
            return Err(ApiError::bad_request("the session has no deadline: there is none to move"));
        }
        self.check_lifetime(Deadline::At(deadline_ms), guest.meta().session_start_ms)?;
        guest.update(|m| m.deadline_ms = Some(Deadline::At(deadline_ms)));
        guest.persist();
        if let Some(live) = guest.live() {
            let _ = live.deadline.send(at);
        }
        tracing::info!(id, deadline_ms, "the deadline moved");
        Ok(guest.view())
    }

    /// Step 3: grows a stopped guest's disk (a sparse truncate); never shrinks it. Within
    /// `disk_mib_max`, and the growth within `disks_max_bytes`. The guest's filesystem is
    /// grown by the agent at its next boot (engine.md: `resize2fs` when the device is larger).
    /// `POST /v1/vms/{id}/seal` (HS-88, docs/runner.md *Sealed guests*): a stopped guest's
    /// disk becomes a starting point that never boots again. Under the guest's turn; durable
    /// or not done: the record is written with the mark first, and only a write that succeeded
    /// marks the guest in memory and answers.
    pub async fn seal(&self, id: &str) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        let _turn = self.turn_of(&guest).await?;
        match guest.state() {
            State::Stopped => {}
            State::Starting | State::Running | State::Stopping => return Err(ApiError::conflict(guest.state(), format!("the guest is {}", state_word(guest.state())))),
        }
        if self.slot_kept_by(id) {
            return Err(ApiError::slot_kept("a process of this guest's last session survived SIGKILL: it is not sealed until the runner restarts"));
        }
        if guest.meta().sealed {
            return Ok(guest.view());
        }
        // The record is made to say what the file holds, in the same write: the broker takes an
        // environment's size from this answer.
        let real = match std::fs::metadata(&guest.disk) {
            Ok(m) => m.len(),
            Err(e) => {
                tracing::error!(id, error = %e, "the disk's length could not be read: nothing is sealed");
                return Err(ApiError::internal(format!("the disk: {e}")));
            }
        };
        if let Err(e) = guest.seal_durably(real) {
            tracing::error!(id, error = %e, "the seal's record was not written: nothing is sealed");
            return Err(ApiError::internal(format!("the record: {e}")));
        }
        tracing::info!(id, "sealed");
        Ok(guest.view())
    }

    pub async fn grow_disk(&self, id: &str, new_mib: u32) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        if new_mib == 0 {
            return Err(ApiError::bad_request("new_mib is at least 1"));
        }
        let within = |max: u32| match new_mib > max {
            true => Err(ApiError::too_big(Limit::DiskMibMax, max, format!("new_mib over disk_mib_max ({max})"))),
            false => Ok(()),
        };
        within(self.cfg().limits.disk_mib_max)?;
        let _turn = self.turn_of(&guest).await?;
        // One snapshot from here: a reload may have changed the limits during the wait.
        let limits = self.cfg().limits;
        within(limits.disk_mib_max)?;
        match guest.state() {
            State::Stopped => {}
            State::Starting | State::Running | State::Stopping => return Err(ApiError::conflict(guest.state(), format!("the guest is {}", state_word(guest.state())))),
        }
        if guest.meta().sealed {
            return Err(ApiError::conflict(Conflict::Sealed, "the guest is sealed: its disk is not grown"));
        }
        if self.slot_kept_by(id) {
            // Stopped in the record, but a process of its last session lives and has the disk open.
            return Err(ApiError::slot_kept("a process of this guest's last session survived SIGKILL: its disk is not grown until the runner restarts"));
        }
        let new_size = new_mib as u64 * 1024 * 1024;
        let old_size = guest.meta().disk_size_bytes;
        if new_size < old_size {
            return Err(ApiError::bad_request(format!("a disk only grows: it is {} MiB", old_size >> 20)));
        }
        if new_size == old_size {
            return Ok(guest.view());
        }
        self.check_space(&limits, new_size - old_size, new_size)?;
        let grow = (|| -> std::io::Result<()> {
            let f = std::fs::OpenOptions::new().write(true).open(&guest.disk)?;
            f.set_len(new_size)?;
            Jail::park_disk(&guest.disk)
        })();
        if let Err(e) = grow {
            self.unreserve(new_size - old_size);
            return Err(ApiError::internal(format!("the disk: {e}")));
        }
        // The record first, then the reservation back, as a create does: between the two the
        // growth is counted twice, never not at all (another call's `check_space` would
        // otherwise see neither and pass `disks_max_bytes` by this growth).
        guest.update(|m| m.disk_size_bytes = new_size);
        self.unreserve(new_size - old_size);
        guest.persist();
        tracing::info!(id, from_mib = old_size >> 20, to_mib = new_mib, "the disk grew");
        Ok(guest.view())
    }

    /// The proxy's policy swapped; `ok` awaited. A running guest only.
    pub async fn set_names(&self, id: &str, policy: Policy) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        Self::check_names(&policy)?;
        let _turn = self.turn_of(&guest).await?;
        if self.is_stopping() {
            return Err(ApiError::internal(STOPPING));
        }
        let live = guest.session()?;
        // As a grants change: not waited for past the runner's stop, whose halt ends every
        // process of the guest whatever policy the proxy holds by then.
        self.while_not_stopping_for_long(live.handle.set_policy(&policy))
            .await
            .ok_or_else(|| ApiError::internal(STOPPING))?
            .map_err(|e| ApiError::internal(format!("the proxy: {e}")))?;
        tracing::info!(id, names = policy.names.len(), any_name = policy.any_name, "the policy swapped");
        Ok(guest.view())
    }

    /// Updates capability grants live (`PUT /v1/vms/{id}/grants`), bumping generation on
    /// `register.sock`. The gateway ends the calls of a grant removed or changed and no other's
    /// (proposal 0016 stage 4): the front is left alone, so a tunnel carrying another
    /// capability's call goes on. The sandbox's own capabilities
    /// (proposal 0013) are not the call's: the line carries the part retained by the registry.
    /// `grants` are the menu's alone, and `own_grants` the names of the part granted (HS-206): a
    /// name in both is refused, and so is one when the slot holds no part. A revoke (`revoke:
    /// true`, with empty grants and `own_grants`) is: the registry drops the part and its names
    /// from its memory first, then sends `"own": null` and `"own_grants": []` with the grants,
    /// and the front is revoked: every tunnel ends, whatever it carried.
    pub async fn set_grants(&self, id: &str, grants: serde_json::Value, mut own_grants: Vec<String>, revoke: bool) -> Result<GuestView, ApiError> {
        own_grants.sort();
        own_grants.dedup();
        if !grants.is_object() {
            return Err(ApiError::bad_request("grants must be a JSON object"));
        }
        if own_grants.iter().any(|name| grants.get(name).is_some()) {
            return Err(ApiError::bad_request("a name cannot be in both grants and own_grants"));
        }
        if revoke && (!own_grants.is_empty() || !grants.as_object().is_some_and(|o| o.is_empty())) {
            return Err(ApiError::bad_request("a revoke takes empty grants"));
        }
        let guest = self.get(id)?;
        let _turn = self.turn_of(&guest).await?;
        // A change queued for the turn does not go ahead of the stop's halt.
        if self.is_stopping() {
            return Err(ApiError::internal(STOPPING));
        }
        let live = guest.session()?;
        if !live.cap_enabled {
            return Err(ApiError::conflict(Conflict::NoCapabilities, "capabilities are not enabled on this guest"));
        }
        let reg = self
            .cap_registry
            .as_ref()
            .ok_or_else(|| ApiError::internal("capability registry is not configured"))?;
        let principal = live
            .principal
            .clone()
            .ok_or_else(|| ApiError::internal("guest principal missing"))?;
        let cap_uid = live
            .slot
            .cap_uid
            .ok_or_else(|| ApiError::internal("cap_uid missing"))?;
        // This call holds the guest's turn, which the stop's halt waits for. Given up on, the
        // change may still reach the gateway, before the end's `clear`: they go in order.
        let change = reg.set(live.slot.n, cap_uid, principal, grants.clone(), if revoke { OwnArg::Revoke } else { OwnArg::Change(own_grants.clone()) });
        let generation = self
            .while_not_stopping_for_long(change)
            .await
            .ok_or_else(|| ApiError::internal(STOPPING))?
            .map_err(|e| {
                tracing::error!(id, slot = live.slot.n, error = %e, "capability registration failed");
                Self::grant_change_failed(e, &grants)
            })?;
        *live.grants.lock().unwrap() = grants.clone();
        *live.own_grants.lock().unwrap() = own_grants.clone();
        if revoke {
            live.handle
                .revoke_cap_front()
                .await
                .map_err(|e| ApiError::internal(format!("hostside-gateway-front: {e}")))?;
        }
        if revoke {
            tracing::info!(id, generation, "the capability grants were revoked");
        } else {
            tracing::info!(id, generation, "the capability grants swapped");
        }
        Ok(guest.view())
    }

    /// Replace the keys of a running guest's own part.
    pub async fn set_own_keys(&self, id: &str, part: OwnPart) -> Result<GuestView, ApiError> {
        let guest = self.get(id)?;
        let _turn = self.turn_of(&guest).await?;
        // A change queued for the turn does not go ahead of the stop's halt.
        if self.is_stopping() {
            return Err(ApiError::internal(STOPPING));
        }
        let live = guest.session()?;
        if !live.cap_enabled {
            return Err(ApiError::no_own());
        }
        let reg = self.cap_registry.as_ref().ok_or_else(|| ApiError::internal("capability registry is not configured"))?;
        let principal = live.principal.clone().ok_or_else(|| ApiError::internal("guest principal missing"))?;
        let uid = live.slot.cap_uid.ok_or_else(|| ApiError::internal("cap_uid missing"))?;
        let grants = live.grants.lock().unwrap().clone();
        // As a grants change: not waited for past the runner's stop.
        let change = reg.set(live.slot.n, uid, principal, grants.clone(), OwnArg::Keys(part));
        self.while_not_stopping_for_long(change).await.ok_or_else(|| ApiError::internal(STOPPING))?.map_err(|e| {
            if matches!(&e, SetError::Other(s) if s == "the guest has no own capabilities") {
                ApiError::no_own()
            } else {
                Self::registration_failed(e, &grants, true)
            }
        })?;
        Ok(guest.view())
    }

    /// The agent's connection `open` relays: the CONNECT handshake done, the `ready` frame left
    /// for the broker. A running guest only.
    ///
    /// A socket there that is not the guest's Firecracker's (a guest that left its VMM and
    /// planted one) is closed unwritten, and the guest is ended: it is not trusted again.
    pub async fn open(self: &Arc<Self>, id: &str) -> Result<tokio::net::UnixStream, ApiError> {
        let guest = self.get(id)?;
        let live = guest.session()?;
        let ep = live.handle.agent_endpoint().ok_or_else(|| ApiError::internal("the guest has no agent socket"))?;
        match crate::agent::connect(&ep, Duration::from_secs(5)).await {
            Ok(conn) => Ok(conn.stream),
            Err(crate::agent::AgentError::NotTheGuest) => {
                tracing::error!(id, "the guest's vsock is not its Firecracker's: the guest is ended");
                let (rt, guest, live) = (self.clone(), guest.clone(), live.clone());
                tokio::spawn(async move { rt.end_if_running(&guest, &live, Trigger::Crash).await });
                Err(ApiError::internal("the guest's agent socket is not its own: the guest is ended"))
            }
            Err(e) => Err(ApiError::internal(format!("the agent did not answer: {e}"))),
        }
    }

    // ---------------------------------------------------------------- a start

    /// What the last runner left: every guest that was running is stopped (`runner_restart`),
    /// its disk taken back, and stale jails, sockets and cgroups removed. A guest that was
    /// still `starting` never answered its create: it goes, disk and all (a `start` that never
    /// finished leaves its guest stopped, its disk kept).
    ///
    /// The stale cgroups go first (whatever still runs in them killed through `cgroup.kill`):
    /// one that will not empty holds a process that survived SIGKILL, which holds its slot's
    /// uid and CID, so that slot stays taken (labelled with the guest's id), the guest's jail
    /// stays, and so does its record. The slot is read from the process's uid where `/proc`
    /// shows it, and from the guest's record where it does not (the unit's `ProtectProc=
    /// invisible` hides other uids' processes from a root without `CAP_SYS_PTRACE`); where
    /// neither says, every slot is kept taken: fail closed.
    pub fn reconcile(&self) {
        self.reconcile_with(|| self.launcher.reconcile())
    }

    /// For the tests: the reconcile, with the stale cgroups (by id, their pids) a test says
    /// would not empty, where no cgroup can be made.
    pub fn reconcile_with_stale_for_test(&self, left: Vec<(String, Vec<u32>)>) {
        self.reconcile_with(|| Some((0, left)))
    }

    /// The reconcile, with `stale` the cgroups' part: what was killed and removed, and the
    /// cgroups (by id, their pids) that would not empty.
    fn reconcile_with(&self, stale: impl FnOnce() -> Option<(usize, Vec<(String, Vec<u32>)>)>) {
        let vms = self.cfg().state_dir.join("vms");
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&vms);
        // `vms` itself is what every guest is found by, and may be new: once is enough.
        if let Err(e) = crate::os::sync_path(&self.cfg().state_dir) {
            tracing::warn!(error = %e, "the state directory could not be synced to the drive");
        }
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.cfg().state_dir.join("jail").join("firecracker"));
        // Before any directory goes: a keep the last runner died in is finished, or what it had
        // moved is put back beside the console it was for.
        self.trim_kept();
        // The records first, read and left as they are, for the slot each one says it held.
        let mut records: Vec<(String, PathBuf, Option<Meta>)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&vms) {
            for entry in entries.flatten() {
                let dir = entry.path();
                let Some(id) = dir.file_name().and_then(|n| n.to_str()) else { continue };
                if !valid_id(id) {
                    tracing::warn!(dir = %dir.display(), "a directory that is not a guest's: left alone");
                    continue;
                }
                let meta: Option<Meta> = std::fs::read(dir.join("meta.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
                // A write the last runner did not finish: its temporary file (root's directory).
                if let Ok(files) = std::fs::read_dir(&dir) {
                    for f in files.flatten() {
                        if f.file_name().to_str().is_some_and(|n| n.starts_with(".meta.") && n.ends_with(".json")) {
                            let _ = std::fs::remove_file(f.path());
                        }
                    }
                }
                records.push((id.to_string(), dir.clone(), meta));
            }
        }
        // The stale cgroups: killed, removed; those that will not empty keep their slots.
        let mut stuck: std::collections::HashSet<String> = Default::default();
        let mut gone = 0;
        if let Some((n, left)) = stale() {
            gone = n;
            for (id, pids) in left {
                let meta = records.iter().find(|(r, _, _)| *r == id).and_then(|(_, _, m)| m.as_ref());
                self.keep_slots_of_stale(&id, &pids, meta.and_then(|m| m.slot), meta.map(|m| m.mem_mib));
                stuck.insert(id);
            }
        }
        let mut found = 0;
        for (id, dir, meta) in records {
            let id = id.as_str();
            let Some(mut meta) = meta else {
                tracing::error!(id, "meta.json unreadable: the guest is not loaded");
                continue;
            };
            let disk = dir.join("work.ext4");
            if stuck.contains(id) {
                // Its process still runs: its record keeps the slot, its jail stays, for the next restart.
                tracing::error!(id, "a process of this guest survived the stale cgroup's kill: its record, disk and jail are kept, its slot taken");
            }
            if meta.state == State::Starting && meta.started_ms.is_none() {
                if stuck.contains(id) {
                    // A create whose boot failed and whose process lives on: no guest (it never
                    // answered its create), but its record stays for the next restart, its slot
                    // kept, as the runner that failed it kept them.
                    tracing::error!(id, "a create that never finished, its process still there: its record and slot are kept, the guest not loaded");
                } else {
                    // Its console as a failed boot's: the last runner died in the boot, or before it
                    // had kept what a failed one left, or the process that survived it is gone.
                    let kept = self.keep_console(id, &dir, &crate::console::new_lock(), None);
                    let console = kept.map(|p| p.display().to_string());
                    tracing::warn!(id, console, "a create that never finished: the disk and the record are removed");
                    let _ = std::fs::remove_dir_all(&dir);
                }
                continue;
            }
            // What its last session wrote may be in memory only: that runner did not come to the
            // end's sync (killed, or out of time in its stop), or a process that survived its
            // kill, which the slot in a stopped record tells of, wrote after it.
            let unsynced = meta.state != State::Stopped || meta.slot.is_some();
            if meta.state == State::Starting && meta.started_ms.is_some() {
                // A start that never finished: the guest stays stopped, its last end the one before.
                tracing::warn!(id, "a start that never finished: the guest stays stopped");
                meta.state = State::Stopped;
            }
            if meta.state != State::Stopped {
                let was = state_word(meta.state);
                let now = now_ms();
                let cpu = meta.last_cpu_usec;
                let duration_ms = now.saturating_sub(meta.started_ms.unwrap_or(now)).max(0) as u64;
                meta.last_end = Some(LastEnd {
                    reason: REASON_RESTART.to_string(),
                    at_ms: now,
                    // Its names and caps went with the runner: lost, not none (HS-59).
                    usage: Usage { cpu_usec: cpu, cpu_wait_usec: meta.last_cpu_wait_usec, mem_peak_bytes: None, duration_ms, egress_bytes: 0, ingress_bytes: 0, names: Default::default(), caps: Default::default(), counts_lost: true },
                    session: meta.session,
                });
                meta.state = State::Stopped;
                tracing::warn!(id, cpu_usec = cpu, was, "stopped: runner_restart");
            }
            // A session with no end that the last runner did not end: null, as at an end.
            if meta.deadline_ms == Some(Deadline::NoEnd) {
                meta.deadline_ms = None;
            }
            if !stuck.contains(id) {
                meta.slot = None;
            }
            if let Err(e) = Jail::park_disk(&disk) {
                tracing::warn!(id, error = %e, "the disk was not taken back");
            }
            if unsynced {
                if let Err(e) = self.launcher.sync_disk(&disk) {
                    tracing::error!(id, error = %e, "{NOT_SYNCED}");
                }
            }
            // A growth whose record could not be written leaves the file longer than the record:
            // the file is the truth.
            if let Ok(m) = std::fs::metadata(&disk) {
                if m.len() > meta.disk_size_bytes {
                    tracing::warn!(id, recorded = meta.disk_size_bytes, file = m.len(), "the disk is longer than its record says: the record takes the file's length");
                    meta.disk_size_bytes = m.len();
                }
            }
            let g = Guest::new(id, dir.clone(), meta);
            g.settle(|_| ());
            self.insert(Arc::new(g));
            found += 1;
        }
        // The stale jails, but those of a process that still runs.
        let jails = self.cfg().state_dir.join("jail").join("firecracker");
        let mut removed = 0;
        if let Ok(entries) = std::fs::read_dir(&jails) {
            for entry in entries.flatten() {
                if entry.file_name().to_str().map(|n| stuck.contains(n)).unwrap_or(false) {
                    tracing::warn!(dir = %entry.path().display(), "the jail of a process that still runs: left");
                    continue;
                }
                let path = entry.path();
                let r = match std::fs::symlink_metadata(&path) {
                    Ok(m) if m.is_dir() => std::fs::remove_dir_all(&path),
                    Ok(_) => std::fs::remove_file(&path),
                    Err(e) => Err(e),
                };
                if r.is_ok() {
                    removed += 1;
                } else {
                    tracing::warn!(dir = %path.display(), "a stale jail was not removed");
                }
            }
        }
        // Every client's copy of the image goes: the guests that booted from them are gone (or
        // quarantined with their jail's link), and no copy outlives the runner that checked it.
        if let Err(e) = self.shared.clear_all() {
            tracing::error!(error = %e, "the clients' copies of the image were not removed: every boot from a shared image is refused (internal) until they are, and each such boot tries again");
        }
        tracing::info!(guests = found, jails = removed, cgroups = gone, still_running = stuck.len(), "reconciled the state the last runner left");
    }

    /// The slot of a guest's uid, of its proxy's, or of its `hostside-gateway-front`'s.
    fn slot_of_uid(&self, uid: u32) -> Option<u16> {
        let cfg = self.cfg();
        let slots = cfg.slots as u32;
        for base in [Some(cfg.vm_uid_base), Some(cfg.proxy_uid_base), cfg.cap_uid_base].into_iter().flatten() {
            if uid >= base && uid - base < slots {
                return Some((uid - base) as u16);
            }
        }
        None
    }

    /// Keeps taken the slots a stale process of guest `id` holds: from each pid's uid where
    /// `/proc` shows it, else the record's slot; where neither says, every slot (fail closed).
    fn keep_slots_of_stale(&self, id: &str, pids: &[u32], recorded: Option<u16>, mem_mib: Option<u32>) {
        let mut keep: Vec<u16> = Vec::new();
        let mut unknown = pids.is_empty();
        for &pid in pids {
            match crate::os::proc_uid(pid).ok().and_then(|uid| self.slot_of_uid(uid)) {
                Some(n) => keep.push(n),
                None => unknown = true, // hidden by ProtectProc, gone, or a uid of no slot's (the jailer, still root)
            }
        }
        if unknown {
            match recorded {
                Some(n) => keep.push(n),
                None => {
                    tracing::error!(id, processes = pids.len(), "a stale process whose slot neither /proc nor the record says: every slot is kept taken");
                    let len = self.slots.lock().unwrap().holder.len() as u16;
                    keep.extend(0..len);
                }
            }
        }
        // Its budget stays taken with it: at the size its record says, else at the most a guest may be.
        let cfg = self.cfg();
        let cost = Self::cost_mib(&cfg, mem_mib.unwrap_or(cfg.limits.mem_mib_max), cfg.cap_front.is_some());
        let mut slots = self.slots.lock().unwrap();
        for n in keep {
            // A record's slot past the table (the last runner had more slots) grows the table
            // to hold it, closed: never dropped, so a later reload that opens it does not hand
            // out a uid the stale process still runs as.
            if slots.holder.len() <= n as usize {
                slots.holder.resize(n as usize + 1, None);
                slots.cost.resize(n as usize + 1, 0);
            }
            if slots.holder[n as usize].is_none() {
                tracing::error!(id, slot = n, cost_mib = cost, "a process of the last runner's guest still runs: the slot and its budget stay taken");
                slots.holder[n as usize] = Some(id.to_string());
                slots.cost[n as usize] = cost;
            }
        }
    }

    /// For the tests: the reconcile's fail-closed way with a stale process, without a cgroup.
    pub fn keep_slots_of_stale_for_test(&self, id: &str, pids: &[u32], recorded: Option<u16>, mem_mib: Option<u32>) {
        self.keep_slots_of_stale(id, pids, recorded, mem_mib)
    }
}

/// One past the highest slot a guest's record (`vms/<id>/meta.json`) names, 0 when none does.
pub fn slots_named_by_records(state_dir: &Path) -> u16 {
    let mut end = 0u16;
    for entry in std::fs::read_dir(state_dir.join("vms")).into_iter().flatten().flatten() {
        let slot = std::fs::read(entry.path().join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.get("slot")?.as_u64())
            .and_then(|n| u16::try_from(n).ok());
        if let Some(n) = slot {
            end = end.max(n.saturating_add(1));
        }
    }
    end
}

/// The state's filesystem, with `free` bytes free, has its reserve.
fn reserve_left(limits: &crate::config::Limits, free: u64) -> Result<(), ApiError> {
    if free < limits.state_reserve_bytes {
        return Err(ApiError::limit(format!("the state filesystem has {free} bytes free, under its reserve")));
    }
    Ok(())
}

/// `max_lifetime_secs` of `l`: a deadline at most that long after the session's start, and one
/// at all. With `"none"`, any deadline, and none.
fn lifetime_within(l: &crate::config::Limits, deadline: Deadline, session_start_ms: i64) -> Result<(), ApiError> {
    let Some(max_secs) = l.max_lifetime_secs else { return Ok(()) };
    let Deadline::At(deadline_ms) = deadline else { return Err(ApiError::no_deadline_too_long(max_secs)) };
    // At most i64::MAX / 1000 seconds (the config's check), so the milliseconds fit.
    let max = max_secs.saturating_mul(1000);
    if deadline_ms > session_start_ms.saturating_add(max as i64) {
        return Err(ApiError::too_long(max_secs));
    }
    Ok(())
}

/// The longest a boot waits for a step over the image (its hash, a client's copy of it, another
/// boot's copy), whatever its deadline: the boot holds the guest's turn, which a stop needs, and a
/// slot. Reading a whole image from a busy disk takes a few minutes at most.
const IMAGE_WAIT: Duration = Duration::from_secs(600);

/// `work` over the image, given until `deadline` and [`IMAGE_WAIT`] at most: None if either came first.
pub(crate) async fn by<F: std::future::Future>(deadline: Option<Instant>, work: F) -> Option<F::Output> {
    let most = Instant::now() + IMAGE_WAIT;
    tokio::time::timeout_at(deadline.map_or(most, |at| at.min(most)), work).await.ok()
}

fn state_word(s: State) -> &'static str {
    match s {
        State::Starting => "starting",
        State::Running => "running",
        State::Stopping => "stopping",
        State::Stopped => "stopped",
    }
}

/// The wall-clock reading of a monotonic deadline, for the record.
fn deadline_ms_of(at: Instant) -> i64 {
    let now = Instant::now();
    if at > now {
        now_ms().saturating_add(i64::try_from((at - now).as_millis()).unwrap_or(i64::MAX))
    } else {
        now_ms()
    }
}

/// One task per running guest: reads `cpu.stat` and `cpu.pressure` every 5 s, ends the guest at its deadline
/// whatever the broker does (H-7), and ends it as a crash when the process goes on its own.
async fn guest_task(rt: Arc<Runtime>, guest: Arc<Guest>, live: Arc<Live>, mut deadline_rx: watch::Receiver<Option<Instant>>, mut done_rx: watch::Receiver<bool>) {
    let mut next_sample = Instant::now() + SAMPLE_EVERY;
    let hour = Duration::from_secs(3600);
    let mut exit_wait = Box::pin(live.handle.wait_exit(hour));
    loop {
        let deadline = *deadline_rx.borrow_and_update();
        let now = Instant::now();
        // No deadline arms no timer: the task wakes for its samples and the process alone.
        let wake = deadline.map_or(next_sample, |d| d.min(next_sample)).min(now + hour);
        tokio::select! {
            _ = done_rx.changed() => {
                if *done_rx.borrow() {
                    return;
                }
            }
            _ = deadline_rx.changed() => {}
            _ = tokio::time::sleep_until(wake) => {
                let now = Instant::now();
                if deadline.is_some_and(|d| now >= d) {
                    tracing::info!(id = %guest.id, "the deadline came");
                    if rt.end_if_running(&guest, &live, Trigger::Deadline).await {
                        return;
                    }
                    tracing::info!(id = %guest.id, "the deadline had moved while it waited for the turn");
                    continue;
                }
                if now >= next_sample {
                    guest.read_cpu(live.session, live.handle.cpu_usec(), live.handle.cpu_wait_usec());
                    next_sample = now + SAMPLE_EVERY;
                }
            }
            waited = &mut exit_wait => {
                // An end without a status is an end too: only a wait that ran to its hour is
                // asked again.
                if waited.exited() {
                    rt.end_if_running(&guest, &live, Trigger::Crash).await;
                    return;
                }
                exit_wait = Box::pin(live.handle.wait_exit(hour));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Refused, RefusedGrant, RefusedOwn};

    #[test]
    fn only_a_crash_with_a_kill_counted_is_out_of_memory() {
        // Each reason an end can have before the cgroup is read, with no count, zero, one, many.
        for reason in [REASON_CRASH, REASON_HALT, REASON_DEADLINE, REASON_KILLED, REASON_RESTART] {
            for kills in [None, Some(0), Some(1), Some(7)] {
                let want = if reason == REASON_CRASH && kills.is_some_and(|n| n > 0) { REASON_OUT_OF_MEMORY } else { reason };
                assert_eq!(reason_with_oom(reason, kills), want, "{reason} {kills:?}");
            }
        }
        assert_eq!(REASON_OUT_OF_MEMORY, "out_of_memory");
    }

    #[tokio::test]
    async fn failed_start_parks_disk_before_releasing_slot() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let fake = Arc::new(crate::launcher::FakeLauncher::new());
        let rt = Runtime::new(cfg, fake.clone());
        rt.reconcile();
        let deadline_ms = Deadline::At(now_ms() + 600_000);
        rt.create(CreateReq {
            id: "disk".into(), vcpus: 1, mem_mib: 512, disk: DiskSpec::New(64),
            policy: Policy::default(), deadline_ms, daemon_entrypoint: None, bundle: None,
            cap_enabled: false, principal: None, grants: serde_json::Value::Null,
            own_grants: vec![], audit_connections: false, own: None,
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        }).await.unwrap();
        rt.stop("disk").await.unwrap();
        let guest = rt.get("disk").unwrap();
        crate::os::chmod(&guest.disk, 0o666).unwrap();
        if crate::os::is_root() { crate::os::chown(&guest.disk, 12345, 12345).unwrap(); }
        fake.set(|b| b.fail_boot = true);
        assert!(rt.start("disk", StartReq {
            vcpus: 1, mem_mib: 512, policy: Policy::default(), deadline_ms,
            daemon_entrypoint: None, bundle: None, cap_enabled: false, principal: None,
            grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: None,
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        }).await.is_err());
        let disk = crate::os::stat(&guest.disk).unwrap();
        assert_eq!(disk.mode, 0o600);
        if crate::os::is_root() { assert_eq!(disk.uid, 0); }
        assert_eq!(guest.state(), State::Stopped);
        assert_eq!(rt.slots_free(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unfinished_start_records_the_disks_actual_length() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let fake = Arc::new(crate::launcher::FakeLauncher::new());
        let rt = Runtime::new(cfg, fake.clone());
        rt.reconcile();
        let deadline_ms = Deadline::At(now_ms() + 600_000);
        rt.create(CreateReq {
            id: "src".into(), vcpus: 1, mem_mib: 512, disk: DiskSpec::New(64),
            policy: Policy::default(), deadline_ms, daemon_entrypoint: None, bundle: None,
            cap_enabled: false, principal: None, grants: serde_json::Value::Null,
            own_grants: vec![], audit_connections: false, own: None,
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        }).await.unwrap();
        rt.stop("src").await.unwrap();
        let guest = rt.get("src").unwrap();
        for path in [dir.path().join("vms"), guest.dir.clone(), dir.path().join("jail"), dir.path().join("jail/firecracker")] {
            assert_eq!(crate::os::stat(&path).unwrap().mode & 0o077, 0, "{}", path.display());
        }
        fake.set(|b| b.boot_delay = Duration::from_secs(30));
        let call = tokio::spawn({
            let rt = rt.clone();
            async move {
                rt.start("src", StartReq {
                    vcpus: 1, mem_mib: 512, policy: Policy::default(), deadline_ms,
                    daemon_entrypoint: None, bundle: None, cap_enabled: false, principal: None,
                    grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: None,
                    share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
                }).await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while fake.state.boots.lock().unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("the start reached the launcher");
        assert_eq!(guest.state(), State::Starting);
        std::fs::OpenOptions::new().write(true).open(&guest.disk).unwrap().set_len(160 << 20).unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        crate::os::chmod(&guest.disk, 0o666).unwrap();
        if crate::os::is_root() { crate::os::chown(&guest.disk, 12345, 12345).unwrap(); }
        let _turn = guest.turn.lock().await;
        rt.clear_unfinished_start(&guest).await.unwrap();
        assert_eq!(guest.state(), State::Stopped);
        let disk = crate::os::stat(&guest.disk).unwrap();
        assert_eq!(disk.mode, 0o600);
        if crate::os::is_root() { assert_eq!(disk.uid, 0); }
        assert_eq!(guest.meta().disk_size_bytes, 160 << 20, "cleanup records the real length");
        let saved: Meta = serde_json::from_slice(&std::fs::read(guest.dir.join("meta.json")).unwrap()).unwrap();
        assert_eq!(saved.disk_size_bytes, 160 << 20);
        assert_eq!(rt.disks_bytes(), 160 << 20);
        assert_eq!(rt.slots_free(), 2);

        // An unreadable disk does not stop cleanup or discard the last known size.
        std::fs::remove_file(&guest.disk).unwrap();
        guest.update(|m| m.state = State::Starting);
        rt.clear_unfinished_start(&guest).await.unwrap();
        assert_eq!(guest.state(), State::Stopped);
        assert_eq!(guest.meta().disk_size_bytes, 160 << 20);
        let saved: Meta = serde_json::from_slice(&std::fs::read(guest.dir.join("meta.json")).unwrap()).unwrap();
        assert_eq!(saved.disk_size_bytes, 160 << 20);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disk_growth_is_accounted_at_end_and_start() {
        let dir = tempfile::tempdir().unwrap();
        let limits = crate::config::Limits { disk_mib_max: 128, disks_max_bytes: 192 << 20, ..Default::default() };
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), limits));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        let deadline_ms = Deadline::At(now_ms() + 600_000);
        let create = |id: &str| CreateReq {
            id: id.into(), vcpus: 1, mem_mib: 512, disk: DiskSpec::New(64),
            policy: Policy::default(), deadline_ms, daemon_entrypoint: None, bundle: None,
            cap_enabled: false, principal: None, grants: serde_json::Value::Null,
            own_grants: vec![], audit_connections: false, own: None,
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        let start = || StartReq {
            vcpus: 1, mem_mib: 512, policy: Policy::default(), deadline_ms,
            daemon_entrypoint: None, bundle: None, cap_enabled: false, principal: None,
            grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: None,
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        rt.create(create("src")).await.unwrap();
        let guest = rt.get("src").unwrap();
        let grow = |mib: u64| std::fs::OpenOptions::new().write(true).open(&guest.disk).unwrap().set_len(mib << 20).unwrap();
        grow(160);
        rt.stop("src").await.unwrap();
        assert_eq!(guest.meta().disk_size_bytes, 160 << 20, "end records the real length");
        let saved: Meta = serde_json::from_slice(&std::fs::read(guest.dir.join("meta.json")).unwrap()).unwrap();
        assert_eq!(saved.disk_size_bytes, 160 << 20);
        assert_eq!(rt.disks_bytes(), 160 << 20);
        assert_eq!(rt.create(create("other")).await.err().map(|e| e.code), Some("limit"));
        assert_eq!(rt.start("src", start()).await.err().map(|e| e.code), Some("disk_too_big"));

        // A stopped file may also have changed since the end; start must refresh it even
        // when it refuses the boot, so subsequent admission sees the new length.
        grow(180);
        assert_eq!(rt.start("src", start()).await.err().map(|e| e.code), Some("disk_too_big"));
        assert_eq!(guest.meta().disk_size_bytes, 180 << 20);
        let saved: Meta = serde_json::from_slice(&std::fs::read(guest.dir.join("meta.json")).unwrap()).unwrap();
        assert_eq!(saved.disk_size_bytes, 180 << 20);
        assert_eq!(rt.disks_bytes(), 180 << 20);

        // A later start also records a smaller real file and can boot it again.
        grow(64);
        rt.start("src", start()).await.unwrap();
        assert_eq!(guest.meta().disk_size_bytes, 64 << 20);
        rt.stop("src").await.unwrap();
        std::fs::remove_file(&guest.disk).unwrap();
        assert_eq!(rt.start("src", start()).await.err().map(|e| e.code), Some("internal"));
        assert_eq!(guest.state(), State::Stopped);
    }

    #[test]
    fn a_session_frees_its_own_slot_alone() {
        // Two slots of one id: one kept for a process that survived SIGKILL, one a later
        // session's. The later session's end frees its slot by index, never the kept one.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        let kept = rt.take_slot("g", 1, 512, false, &|_| Ok(())).unwrap().0;
        let later = rt.take_slot("g", 1, 512, false, &|_| Ok(())).unwrap().0;
        assert!(rt.slot_kept_by("g"));
        rt.free_slot(later.n, "g");
        assert_eq!(rt.slots_held(), vec![Some("g".to_string()), None]);
        rt.free_slot(kept.n, "h");
        assert_eq!(rt.slots_held(), vec![Some("g".to_string()), None], "a slot is freed only for the guest that holds it");
    }

    /// An end that wrote this session's end into the record and stopped before `ending` was
    /// cleared (a panic there) is taken up by an end that finds the proxy gone: the written end
    /// stands, its counts read, and is never written over by one that says they were lost
    /// (HS-59). An end of an earlier session in the record is not this one's: that is made anew.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_end_taken_up_after_it_wrote_the_record_keeps_what_it_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let fake = Arc::new(crate::launcher::FakeLauncher::new());
        let rt = Runtime::new(cfg, fake.clone());
        rt.reconcile();
        let req = |id: &str| CreateReq {
            id: id.into(),
            vcpus: 1,
            mem_mib: 512,
            disk: DiskSpec::New(1),
            policy: Policy { names: vec![], any_name: false },
            deadline_ms: Deadline::At(now_ms() + 600_000),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        fake.set(|b| b.no_counters = true); // the proxy is gone by the time the end is taken up
        // Which session the record's end is (this one's, the one before, one from a record that
        // has no number), and its time against this session's boot: the number alone decides,
        // so neither a clock stepped back during the session ("j") nor one stepped back before
        // it ("i": the earlier end's time is later than this boot) is taken for the other.
        enum Of {
            This,
            Before,
            Unnumbered,
        }
        for (id, of, at_offset_ms) in [("g", Of::This, 0), ("h", Of::Before, -1), ("i", Of::Before, 60_000), ("j", Of::This, -60_000), ("k", Of::Unnumbered, 60_000)] {
            rt.create(req(id)).await.unwrap();
            let guest = rt.get(id).unwrap();
            let started = guest.meta().started_ms.expect("booted");
            let session = guest.meta().session.expect("numbered at its boot");
            assert!(guest.view().meta.session.is_none(), "the record's alone");
            // The first end's half: its session taken out, its end written (or, but for "g"
            // and "j", the record's end an earlier session's), and `ending` never cleared.
            let live = guest.live.lock().unwrap().take().unwrap();
            assert_eq!(live.session, session);
            *guest.ending.lock().unwrap() = Some((live, Some(REASON_HALT)));
            let names = [("example.com".to_string(), crate::meta::NameCounts { granted: 1, refused: Default::default(), warned: Default::default() })].into_iter().collect();
            let this_session = matches!(of, Of::This);
            let marker = match of {
                Of::This => Some(session),
                Of::Before => Some(session - 1),
                Of::Unnumbered => None,
            };
            let at_ms = started + at_offset_ms;
            let written = LastEnd { reason: REASON_HALT.into(), at_ms, usage: Usage { cpu_usec: Some(7), names, ..Default::default() }, session: marker };
            guest.update(|m| {
                m.state = State::Stopped;
                m.last_end = Some(written.clone());
            });
            // As a delete takes it up: with the guest's turn held.
            let end = {
                let _turn = guest.turn.lock().await;
                rt.end(&guest, Trigger::Delete).await.expect("taken up").last_end
            };
            assert!(guest.ending().is_none(), "{id}");
            assert_eq!(guest.meta().state, State::Stopped, "{id}");
            assert_eq!(guest.meta().last_end.as_ref(), Some(&end), "{id}");
            if this_session {
                assert_eq!(end, written, "{id}: the end it wrote stands");
            } else {
                assert!(end.usage.counts_lost && end.session == Some(session), "{id}: made anew, its counts lost with the proxy: {end:?}");
            }
            assert!(guest.view().meta.last_end.is_some_and(|e| e.session.is_none()), "{id}: the record's alone");
        }
        assert_eq!(rt.slots_held().iter().flatten().count(), 0, "every slot freed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_growth_is_counted_from_its_reservation_on_without_a_gap() {
        // What `check_space` sums (the records' sizes and the reservations, read under the
        // reservations' lock) must never fall back under a growth's new size once it has
        // reached it: a gap between the reservation's return and the record's new size is
        // where another call's growth or create would pass `disks_max_bytes`.
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        let req = CreateReq {
            id: "g".into(),
            vcpus: 1,
            mem_mib: 512,
            disk: DiskSpec::New(1),
            policy: Policy { names: vec![], any_name: false },
            deadline_ms: Deadline::At(now_ms() + 600_000),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        rt.create(req).await.unwrap();
        rt.stop("g").await.unwrap();
        let target = Arc::new(AtomicU64::new(1 << 20));
        let done = Arc::new(AtomicBool::new(false));
        let watcher = std::thread::spawn({
            let (rt, target, done) = (rt.clone(), target.clone(), done.clone());
            move || {
                let (mut watched, mut reached, mut gaps) = (0u64, false, 0u64);
                while !done.load(Ordering::SeqCst) {
                    let t = target.load(Ordering::SeqCst);
                    let sum = {
                        let reserved = rt.reserved.lock().unwrap();
                        rt.disks_bytes() + *reserved
                    };
                    if target.load(Ordering::SeqCst) != t {
                        continue; // the next growth began meanwhile: this sum is of neither
                    }
                    if t != watched {
                        (watched, reached) = (t, false);
                    }
                    if sum >= t {
                        reached = true;
                    } else if reached {
                        gaps += 1;
                    }
                }
                gaps
            }
        });
        for mib in 2..=2000u32 {
            target.store(mib as u64 * 1024 * 1024, Ordering::SeqCst);
            rt.grow_disk("g", mib).await.unwrap();
        }
        done.store(true, Ordering::SeqCst);
        assert_eq!(watcher.join().unwrap(), 0, "a growth was counted, then not, then counted again");
        assert_eq!(*rt.reserved.lock().unwrap(), 0);
        assert_eq!(rt.disks_bytes(), 2000 << 20);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_deadline_moved_while_the_old_one_waited_for_the_turn_holds() {
        // The old deadline comes while a `set_deadline` holds the guest's turn. That call is
        // answered with the new deadline, so the task, once the turn is its own, must not end
        // the guest; the new deadline still does.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        let req = CreateReq {
            id: "g".into(),
            vcpus: 1,
            mem_mib: 512,
            disk: DiskSpec::New(64),
            policy: Policy::default(),
            deadline_ms: Deadline::At(now_ms() + 3_000),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        rt.create(req).await.unwrap();
        let guest = rt.get("g").unwrap();
        let held = guest.turn.lock().await;
        // The old deadline passes; the task waits for the turn.
        tokio::time::sleep(Duration::from_millis(3_600)).await;
        assert_eq!(guest.state(), State::Running);
        // What `set_deadline` does with the turn in hand.
        let later = now_ms() + 60_000;
        guest.update(|m| m.deadline_ms = Some(Deadline::At(later)));
        let _ = guest.live().unwrap().deadline.send(Runtime::deadline_at(Deadline::At(later)).unwrap());
        drop(held);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(guest.state(), State::Running, "ended on a deadline that had moved");
        // The task waits on: the new deadline, moved near, ends it.
        rt.set_deadline("g", now_ms() + 300).await.unwrap();
        let t0 = Instant::now();
        while guest.state() != State::Stopped {
            assert!(t0.elapsed() < Duration::from_secs(15), "the new deadline did not end it");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(serde_json::to_value(guest.view()).unwrap()["last_end"]["reason"], "deadline");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_moved_deadline_does_not_leave_an_end_that_stopped_half_way_waiting() {
        // As above, but before the task has the turn a stop begins and stops half-way: the
        // session is in `ending`, the record `stopping`. The task finishes that end at once
        // (H-7), however far the deadline moved.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        let req = CreateReq {
            id: "g".into(),
            vcpus: 1,
            mem_mib: 512,
            disk: DiskSpec::New(64),
            policy: Policy::default(),
            deadline_ms: Deadline::At(now_ms() + 3_000),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        rt.create(req).await.unwrap();
        let guest = rt.get("g").unwrap();
        let held = guest.turn.lock().await;
        tokio::time::sleep(Duration::from_millis(3_600)).await;
        let later = now_ms() + 60_000;
        guest.update(|m| m.deadline_ms = Some(Deadline::At(later)));
        let live = guest.live().unwrap();
        let _ = live.deadline.send(Runtime::deadline_at(Deadline::At(later)).unwrap());
        // What `end` does first, and a stop cut off there leaves.
        *guest.ending.lock().unwrap() = Some((guest.live.lock().unwrap().take().unwrap(), None));
        guest.update(|m| m.state = State::Stopping);
        drop(held);
        let t0 = Instant::now();
        while guest.state() != State::Stopped {
            assert!(t0.elapsed() < Duration::from_secs(15), "the end that stopped half-way was left until the moved deadline");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A boot holds the guest's turn over its waits for the image: with no deadline, or one weeks
    /// away, a hash that hangs is given up on, and a near deadline still comes first.
    #[tokio::test(start_paused = true)]
    async fn a_wait_for_the_image_ends_whatever_the_deadline() {
        let hangs = std::future::pending::<()>;
        for (deadline, waited) in [
            (None, IMAGE_WAIT),
            (Some(Duration::from_secs(30 * 86_400)), IMAGE_WAIT),
            (Some(Duration::from_secs(5)), Duration::from_secs(5)),
        ] {
            let t0 = Instant::now();
            assert!(by(deadline.map(|d| t0 + d), hangs()).await.is_none());
            assert!((waited..waited + Duration::from_secs(1)).contains(&t0.elapsed()), "{deadline:?}: {:?}", t0.elapsed());
        }
        assert_eq!(by(None, async { 7 }).await, Some(7));
    }

    /// HS-272: `open` asks for the session without the guest's turn, so it can look between two
    /// steps of a boot or of an end. Each moment is held here: the word is the true one, and a
    /// session that is there by the second look is used.
    #[tokio::test]
    async fn a_look_in_the_middle_of_a_boot_or_an_end_says_which() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        rt.create(CreateReq { id: "g".into(), vcpus: 1, mem_mib: 512, disk: DiskSpec::New(64), policy: Policy::default(), deadline_ms: Deadline::At(now_ms() + 60_000), daemon_entrypoint: None, bundle: None, cap_enabled: false, principal: None, grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: None, share_base_image: None, guest_cache_keep_mib: None, killed_first: false }).await.unwrap();
        let guest = rt.get("g").unwrap();
        let _held = guest.turn.lock().await;
        let said = |r: Result<Arc<Live>, ApiError>| r.err().map(|e| (e.reason.unwrap(), e.message));
        let is = |word: &'static str| Some((word, format!("the guest is {word}")));
        assert_eq!(said(guest.session()), None);
        // An end has the session and has not written `stopping`.
        let live = guest.live.lock().unwrap().take().unwrap();
        *guest.ending.lock().unwrap() = Some((live.clone(), None));
        assert_eq!((guest.state(), said(guest.session())), (State::Running, is("stopping")));
        // A boot has written `running` and has not set the session.
        *guest.ending.lock().unwrap() = None;
        assert_eq!((guest.state(), said(guest.session())), (State::Running, is("starting")));
        // The first look found no session and read `running`; then the boot set the session.
        *guest.live.lock().unwrap() = Some(live.clone());
        assert!(guest.session_on_second_look(State::Running).is_ok_and(|l| Arc::ptr_eq(&l, &live)));
        // The same first look; then an end was whole.
        guest.live.lock().unwrap().take();
        guest.update(|m| m.state = State::Stopped);
        assert_eq!(said(guest.session_on_second_look(State::Running)), is("stopped"));
    }

    #[tokio::test]
    async fn only_new_disk_create_marks_the_boot() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let launcher = Arc::new(crate::launcher::FakeLauncher::new());
        let rt = Runtime::new(cfg, launcher.clone());
        rt.reconcile();
        let deadline_ms = Deadline::At(now_ms() + 60_000);
        let create = |id: &str, disk| CreateReq { id: id.into(), vcpus: 1, mem_mib: 512, disk, policy: Policy::default(), deadline_ms, daemon_entrypoint: None, bundle: None, cap_enabled: false, principal: None, grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: None, share_base_image: None, guest_cache_keep_mib: None, killed_first: false };
        rt.create(create("src", DiskSpec::New(64))).await.unwrap();
        rt.stop("src").await.unwrap();
        rt.create(create("copy", DiskSpec::CopyOf("src".into()))).await.unwrap();
        rt.stop("copy").await.unwrap();
        rt.create(create("grown", DiskSpec::GrownCopyOf("src".into(), 128))).await.unwrap();
        rt.stop("grown").await.unwrap();
        rt.start("src", StartReq { vcpus: 1, mem_mib: 512, policy: Policy::default(), deadline_ms, daemon_entrypoint: None, bundle: None, cap_enabled: false, principal: None, grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: None, share_base_image: None, guest_cache_keep_mib: None, killed_first: false }).await.unwrap();
        let boots = launcher.state.boots.lock().unwrap();
        assert_eq!(boots.iter().map(|b| b.new_workspace).collect::<Vec<_>>(), [true, false, false, false]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_call_that_waited_for_a_deleted_guest_s_turn_touches_nothing_of_the_next_one() {
        // Every call that changes one guest resolves it, then waits for its turn. Here they all
        // wait on a guest that is deleted and made again meanwhile: each must be `not_found`,
        // and the new guest's directory, record and disk must be as they were.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        let deadline_ms = Deadline::At(now_ms() + 60_000);
        let create = |id: &str, disk: DiskSpec| CreateReq {
            id: id.into(),
            vcpus: 1,
            mem_mib: 512,
            disk,
            policy: Policy::default(),
            deadline_ms,
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        rt.create(create("g", DiskSpec::New(64))).await.unwrap();
        rt.stop("g").await.unwrap();
        let old = rt.get("g").unwrap();
        let held = old.turn.lock().await;
        let start = StartReq {
            vcpus: 1,
            mem_mib: 512,
            policy: Policy::default(),
            deadline_ms,
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        type Call = tokio::task::JoinHandle<Result<(), ApiError>>;
        let spawn = |f: std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ApiError>> + Send>>| -> Call { tokio::spawn(f) };
        let calls: Vec<(&str, Call)> = vec![
            ("start", { let rt = rt.clone(); let s = start.clone(); spawn(Box::pin(async move { rt.start("g", s).await.map(|_| ()) })) }),
            ("stop", { let rt = rt.clone(); spawn(Box::pin(async move { rt.stop("g").await.map(|_| ()) })) }),
            ("delete", { let rt = rt.clone(); spawn(Box::pin(async move { rt.delete("g").await })) }),
            ("deadline", { let rt = rt.clone(); spawn(Box::pin(async move { rt.set_deadline("g", now_ms() + 60_000).await.map(|_| ()) })) }),
            ("disk", { let rt = rt.clone(); spawn(Box::pin(async move { rt.grow_disk("g", 128).await.map(|_| ()) })) }),
            ("names", { let rt = rt.clone(); spawn(Box::pin(async move { rt.set_names("g", Policy::default()).await.map(|_| ()) })) }),
            ("copy_of", { let rt = rt.clone(); let c = create("copy", DiskSpec::CopyOf("g".into())); spawn(Box::pin(async move { rt.create(c).await.map(|_| ()) })) }),
        ];
        // All seven hold the old guest (with the map and `old`): they wait for its turn.
        let t0 = Instant::now();
        while Arc::strong_count(&old) < 2 + calls.len() {
            assert!(t0.elapsed() < Duration::from_secs(10), "the calls did not all resolve the guest");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Deleted, and made again, while they wait.
        rt.remove_exact(&old);
        std::fs::remove_dir_all(&old.dir).unwrap();
        rt.create(create("g", DiskSpec::New(64))).await.unwrap();
        rt.stop("g").await.unwrap();
        let new = rt.get("g").unwrap();
        let record = std::fs::read(new.dir.join("meta.json")).unwrap();
        drop(held);
        for (what, call) in calls {
            let r = call.await.unwrap();
            assert_eq!(r.as_ref().err().map(|e| e.code), Some("not_found"), "{what}: {:?}", r.as_ref().err().map(|e| &e.message));
        }
        assert!(Arc::ptr_eq(&rt.get("g").unwrap(), &new), "the new guest is the map's");
        assert_eq!(new.state(), State::Stopped);
        assert_eq!(std::fs::read(new.dir.join("meta.json")).unwrap(), record, "its record is untouched");
        assert_eq!(std::fs::metadata(&new.disk).unwrap().len(), 64 << 20, "its disk is untouched");
        assert!(rt.get("copy").is_err() && !dir.path().join("vms/copy").exists(), "the copy is undone");
        assert_eq!(rt.slots_free(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn linked_identity_differs_hash_again() {
        // The jail links a file that is not the configured one (the configured image was replaced
        // between its hash and its link): the guest's `image` is the hash of the linked file,
        // and health's is the configured file's. A link whose identity is the one hashed takes
        // the hash kept, with no hash made.
        use sha2::{Digest, Sha256};
        let hex = |b: &[u8]| -> String { Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect() };
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.ext4");
        let linked = dir.path().join("linked.ext4");
        std::fs::write(&image, b"image A").unwrap();
        std::fs::write(&linked, b"the file the jail linked, which is another").unwrap();
        let mut cfg = Config::for_tests(dir.path().join("state"), dir.path().join("api.sock"), Default::default());
        cfg.image = image.clone();
        cfg.slots = 4;
        cfg.limits.mem_budget_mib = 1 << 20;
        std::fs::create_dir_all(&cfg.state_dir).unwrap();
        let fake = Arc::new(crate::launcher::FakeLauncher::new());
        let rt = Runtime::new(Arc::new(cfg), fake.clone());
        rt.reconcile();
        let req = |id: &str| CreateReq {
            id: id.into(),
            vcpus: 1,
            mem_mib: 512,
            disk: DiskSpec::New(8),
            policy: Policy::default(),
            deadline_ms: Deadline::At(now_ms() + 60_000),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        let made = rt.image.made();
        assert_eq!(rt.create(req("a")).await.unwrap().meta.image, Some(hex(b"image A")));
        assert_eq!(rt.image.made(), made, "the identity held: the hash kept, none made");
        fake.set(|b| b.linked_path = Some(linked.clone()));
        assert_eq!(rt.create(req("b")).await.unwrap().meta.image, Some(hex(b"the file the jail linked, which is another")));
        assert_eq!(rt.image.made(), made + 1, "hashed again at the boot, once");
        // The configured file is replaced after that boot's image was chosen.
        let other = dir.path().join("image.new");
        std::fs::write(&other, b"image C, replaced afterwards").unwrap();
        std::fs::rename(&other, &image).unwrap();
        assert_eq!(rt.health().await.image, Some(hex(b"image C, replaced afterwards")), "health: the configured file's");
        assert_eq!(rt.get("b").unwrap().meta().image, Some(hex(b"the file the jail linked, which is another")), "the guest: the linked file's");
        // A launcher that cannot say what it linked: the guest's image is null, never a guess.
        fake.set(|b| {
            b.linked_path = Some(dir.path().join("not-there"));
        });
        assert_eq!(rt.create(req("c")).await.unwrap().meta.image, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_copy_takes_the_size_its_source_has_when_it_is_copied() {
        // The source grows (under its turn, as grow_disk does) after the create read its size
        // and before the copy took that turn: the copy's record and the disks' sum are the size
        // copied, and a growth that would pass disks_max_bytes refuses the copy, undone.
        let dir = tempfile::tempdir().unwrap();
        let limits = crate::config::Limits { disks_max_bytes: 320 << 20, ..Default::default() };
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), limits));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        rt.reconcile();
        let deadline_ms = Deadline::At(now_ms() + 60_000);
        let create = |id: &str, disk: DiskSpec| CreateReq {
            id: id.into(),
            vcpus: 1,
            mem_mib: 512,
            disk,
            policy: Policy::default(),
            deadline_ms,
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            audit_connections: false,
            own: None,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        };
        rt.create(create("src", DiskSpec::New(64))).await.unwrap();
        rt.stop("src").await.unwrap();
        let src = rt.get("src").unwrap();
        // The copy waits for the source's turn once its record is written (after the size read).
        let copy_while_it_grows = |id: &'static str, to_mib: u64| {
            let (rt, src, dir) = (rt.clone(), src.clone(), dir.path().to_path_buf());
            async move {
                let held = src.turn.lock().await;
                let copy = {
                    let rt = rt.clone();
                    let c = create(id, DiskSpec::CopyOf("src".into()));
                    tokio::spawn(async move { rt.create(c).await })
                };
                let t0 = Instant::now();
                while !dir.join("vms").join(id).join("meta.json").exists() {
                    assert!(t0.elapsed() < Duration::from_secs(10), "the copy did not reach the source's turn");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                std::fs::OpenOptions::new().write(true).open(&src.disk).unwrap().set_len(to_mib << 20).unwrap();
                src.update(|m| m.disk_size_bytes = to_mib << 20);
                drop(held);
                copy.await.unwrap()
            }
        };
        copy_while_it_grows("dst", 128).await.expect("the copy is made");
        let dst = rt.get("dst").unwrap();
        assert_eq!(dst.meta().disk_size_bytes, 128 << 20, "the size copied, not the size read before");
        assert_eq!(std::fs::metadata(&dst.disk).unwrap().len(), 128 << 20);
        let on_disk: Meta = serde_json::from_slice(&std::fs::read(dst.dir.join("meta.json")).unwrap()).unwrap();
        assert_eq!(on_disk.disk_size_bytes, 128 << 20, "and the record says so");
        assert_eq!(rt.disks_bytes(), 256 << 20);
        rt.delete("dst").await.unwrap();
        // 128 MiB read and reserved (256 of 320); grown to 176 while the copy waits: 176 + 176
        // would pass 320 MiB.
        let refused = copy_while_it_grows("dst2", 176).await.err().map(|e| e.code);
        assert_eq!(refused, Some("limit"));
        assert!(rt.get("dst2").is_err() && !dir.path().join("vms/dst2").exists(), "the copy is undone");
        assert_eq!(rt.disks_bytes(), 176 << 20);
        assert_eq!(*rt.reserved.lock().unwrap(), 0, "nothing stays reserved");
        assert_eq!(rt.slots_free(), 2);
    }

    #[test]
    fn a_cpu_reading_is_kept_for_its_own_session_alone() {
        // HS-253: a sample taken of session 1 may come once session 2 has booted.
        let dir = tempfile::tempdir().unwrap();
        let mut meta = Meta::new("g", 1, 512, 1 << 20);
        (meta.state, meta.session) = (State::Running, Some(1));
        let g = Guest::new("g", dir.path().to_path_buf(), meta);
        g.read_cpu(1, None, None);
        assert_eq!(g.meta().last_cpu_usec, None, "no reading is not a 0");
        g.read_cpu(1, Some(0), None);
        assert_eq!(g.meta().last_cpu_usec, Some(0), "a 0 that was read is one");
        g.read_cpu(1, Some(700_000), None);
        g.read_cpu(1, Some(500_000), None);
        g.read_cpu(1, None, None);
        assert_eq!(g.meta().last_cpu_usec, Some(700_000), "the highest stands");
        let on_disk: Meta = serde_json::from_slice(&std::fs::read(dir.path().join("meta.json")).unwrap()).unwrap();
        assert_eq!(on_disk.last_cpu_usec, Some(700_000), "written");
        g.update(|m| (m.session, m.last_cpu_usec) = (Some(2), None));
        g.read_cpu(1, Some(800_000), None);
        assert_eq!(g.meta().last_cpu_usec, None, "the session before's late sample");
        g.update(|m| m.state = State::Stopped);
        g.read_cpu(2, Some(1), None);
        assert_eq!(g.meta().last_cpu_usec, None, "ended: its end is written");
    }

    #[test]
    fn the_guest_object_has_the_running_sessions_cpu_alone() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = Meta::new("g", 1, 512, 1 << 20);
        (meta.state, meta.session) = (State::Running, Some(1));
        let g = Guest::new("g", dir.path().to_path_buf(), meta);
        let cpu = |g: &Guest| serde_json::to_value(g.view()).unwrap().get("last_cpu_usec").cloned();
        assert_eq!(cpu(&g), None, "none read yet: left out, never a 0 or a null");
        g.read_cpu(1, Some(700_000), None);
        assert_eq!(cpu(&g), Some(serde_json::json!(700_000)), "running");
        g.update(|m| m.state = State::Stopping);
        assert_eq!(cpu(&g), Some(serde_json::json!(700_000)), "stopping: still its session's");
        g.update(|m| m.state = State::Stopped);
        assert_eq!(cpu(&g), None, "stopped: its end has it");
        g.update(|m| (m.state, m.session) = (State::Starting, Some(2)));
        assert_eq!(cpu(&g), None, "starting: the record still has the session before's");
    }

    #[test]
    fn a_wait_reading_is_kept_as_the_cpus_is_and_apart_from_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = Meta::new("g", 1, 512, 1 << 20);
        (meta.state, meta.session) = (State::Running, Some(1));
        let g = Guest::new("g", dir.path().to_path_buf(), meta);
        let kept = |g: &Guest| (g.meta().last_cpu_usec, g.meta().last_cpu_wait_usec);
        g.read_cpu(1, Some(700_000), None);
        assert_eq!(kept(&g), (Some(700_000), None), "no wait to read: the CPU is kept as ever");
        g.read_cpu(1, Some(700_000), Some(0));
        assert_eq!(kept(&g), (Some(700_000), Some(0)), "a 0 that was read is one");
        g.read_cpu(1, None, Some(90_000));
        g.read_cpu(1, Some(800_000), Some(40_000));
        assert_eq!(kept(&g), (Some(800_000), Some(90_000)), "the highest of each stands");
        let on_disk: Meta = serde_json::from_slice(&std::fs::read(dir.path().join("meta.json")).unwrap()).unwrap();
        assert_eq!(on_disk.last_cpu_wait_usec, Some(90_000), "written");
        g.read_cpu(2, None, Some(100_000));
        assert_eq!(kept(&g).1, Some(90_000), "another session's");
    }

    #[test]
    fn writes_of_the_record_at_once_never_tear_it_and_the_last_is_the_latest() {
        // The 5 s CPU reading writes the record without the guest's turn, while a call that
        // holds the turn writes it too: they must not share a temporary file, nor rename an
        // older record over a newer one.
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let g = Arc::new(Guest::new("g", dir.path().to_path_buf(), Meta::new("g", 1, 512, 1 << 20)));
        g.persist();
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let (path, stop) = (dir.path().join("meta.json"), stop.clone());
            std::thread::spawn(move || {
                let mut torn = 0;
                while !stop.load(Ordering::SeqCst) {
                    let bytes = std::fs::read(&path).expect("meta.json is always there");
                    if serde_json::from_slice::<Meta>(&bytes).is_err() {
                        torn += 1;
                    }
                }
                torn
            })
        };
        let writers: Vec<_> = (0..8)
            .map(|_| {
                let g = g.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        g.update(|m| m.last_cpu_usec = Some(m.last_cpu_usec.unwrap_or(0) + 1));
                        g.persist();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        assert_eq!(reader.join().unwrap(), 0, "a reader saw a record half written");
        let on_disk: Meta = serde_json::from_slice(&std::fs::read(dir.path().join("meta.json")).unwrap()).unwrap();
        assert_eq!(on_disk.last_cpu_usec, Some(1600), "the last rename is of the latest record");
        let names: Vec<String> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["meta.json".to_string()], "no temporary file is left");
    }

    /// The grant and the word a refused grant travels as, where the error carries them.
    fn refused_grant(e: &ApiError) -> Option<(&str, &str)> {
        match &e.refused {
            Some(Refused::Grant(RefusedGrant { grant, word })) => Some((grant.as_str(), word)),
            _ => None,
        }
    }

    /// The grant and the word a refused own part travels as, where the error carries them.
    fn refused_own(e: &ApiError) -> Option<(&str, &str)> {
        match &e.refused {
            Some(Refused::Own(RefusedOwn { r#where, word })) => Some((r#where.as_str(), word)),
            _ => None,
        }
    }

    /// A registration the gateway refused for one grant is `grant_refused` with
    /// the grant and the word only when the grant is one the call sent; one it
    /// refused for the own part is `own_refused` with where and the word only
    /// when the call sent a part; any other failure is `boot_failed`, with
    /// nothing of the gateway's in it.
    #[test]
    fn a_refused_grant_is_answered_with_its_name_only_when_the_call_sent_it() {
        let sent = serde_json::json!({"git.push": {}, "web.fetch": {}});
        let e = Runtime::registration_failed(SetError::Grant { grant: "git.push".into(), word: "unknown_capability" }, &sent, false);
        assert_eq!((e.status, e.code), (axum::http::StatusCode::BAD_REQUEST, "grant_refused"));
        assert_eq!(refused_grant(&e), Some(("git.push", "unknown_capability")));
        assert!(refused_own(&e).is_none());
        for other in [
            SetError::Grant { grant: "not.sent".into(), word: "unknown_capability" },
            SetError::Other("register.sock connect /run/x: no such file".into()),
            SetError::Other("the gateway refused the registration: principal".into()),
            SetError::Other("the gateway refused the registration: refused".into()),
        ] {
            let e = Runtime::registration_failed(other.clone(), &sent, false);
            assert_eq!((e.status, e.code, e.refused.is_none()), (axum::http::StatusCode::BAD_GATEWAY, "boot_failed", true), "{other:?}");
            assert_eq!(e.message, "capability registration failed", "{other:?}");
        }
        // An empty `grants` names nothing: the gateway's name is never the caller's.
        let e = Runtime::registration_failed(SetError::Grant { grant: "git.push".into(), word: "bad_scope" }, &serde_json::json!({}), false);
        assert_eq!((e.code, e.refused.is_none()), ("boot_failed", true));
        // The own part: where and the word only when this call sent a part; a grant of the
        // call's own is answered as before, whatever the other field of the call.
        let e = Runtime::registration_failed(SetError::Own { place: "capability own.x".into(), word: "per_day" }, &sent, true);
        assert_eq!((e.status, e.code, e.refused.is_none()), (axum::http::StatusCode::BAD_REQUEST, "own_refused", false));
        assert_eq!(refused_own(&e), Some(("capability own.x", "per_day")));
        assert!(refused_grant(&e).is_none());
        assert_eq!(e.message, "capability registration failed: the gateway refused the sandbox's own capabilities");
        for own in [false, true] {
            let e = Runtime::registration_failed(SetError::Grant { grant: "git.push".into(), word: "unknown_capability" }, &sent, own);
            assert_eq!((e.code, refused_own(&e).is_none()), ("grant_refused", true));
        }
        let e = Runtime::registration_failed(SetError::Own { place: "part".into(), word: "untrusted" }, &sent, false);
        assert_eq!((e.status, e.code, e.refused.is_none()), (axum::http::StatusCode::BAD_GATEWAY, "boot_failed", true), "a part the call did not send is not the caller's to be told of");
        assert_eq!(e.message, "capability registration failed");
    }

    /// A grants change the gateway refused for a grant the call sent is `grant_refused`; any
    /// other failure stays `internal`, which the broker answers by failing closed (a refusal of
    /// the part or of a name of it too: the broker sends a change only names the session's part
    /// has, so such a refusal says the two disagree, and is not a change's clean refusal).
    #[test]
    fn a_refused_grants_change_is_grant_refused_only_for_a_grant_the_call_sent() {
        let sent = serde_json::json!({"git.push": {}});
        let e = Runtime::grant_change_failed(SetError::Grant { grant: "git.push".into(), word: "bad_scope" }, &sent);
        assert_eq!((e.status, e.code), (axum::http::StatusCode::BAD_REQUEST, "grant_refused"));
        assert_eq!(refused_grant(&e), Some(("git.push", "bad_scope")));
        for other in [
            SetError::Grant { grant: "not.sent".into(), word: "bad_scope" },
            SetError::Other("register.sock connect /run/x: no such file".into()),
            SetError::Other("the gateway refused the registration: stale connection".into()),
            SetError::Own { place: "part".into(), word: "untrusted" },
            SetError::Own { place: "capability git.push".into(), word: "not_allowed" },
        ] {
            let e = Runtime::grant_change_failed(other.clone(), &sent);
            assert_eq!((e.status, e.code, e.refused.is_none()), (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal", true), "{other:?}");
        }
    }

    /// `cap_enabled` on a runner with no capability setup is `no_capabilities`
    /// (400), not `bad_request`: the broker does not take it for its own fault.
    #[test]
    fn cap_enabled_without_a_capability_setup_is_no_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default()));
        let rt = Runtime::new(cfg, Arc::new(crate::launcher::FakeLauncher::new()));
        let principal = Principal { client: "a".into(), sandbox: "s".into(), session: "1".into(), trusted: false };
        let e = rt.resolve_cap_opts(true, Some(principal), serde_json::json!({}), false).unwrap_err();
        assert_eq!((e.status, e.code, e.refused.is_none()), (axum::http::StatusCode::BAD_REQUEST, "no_capabilities", true));
        assert_eq!(e.message, "capabilities are not configured on this runner");
        // The checks before it are as before.
        let e = rt.resolve_cap_opts(false, None, serde_json::json!({"git.push": {}}), false).unwrap_err();
        assert_eq!((e.status, e.code), (axum::http::StatusCode::BAD_REQUEST, "bad_request"));
        // A part without `cap_enabled` has no way to the gateway: `bad_request`, after the
        // grants' own check, in a sentence of its own.
        let e = rt.resolve_cap_opts(false, None, serde_json::Value::Null, true).unwrap_err();
        assert_eq!((e.status, e.code), (axum::http::StatusCode::BAD_REQUEST, "bad_request"));
        assert_eq!(e.message, "own requires cap_enabled");
        // Without `cap_enabled` there is nothing to configure.
        assert_eq!(rt.resolve_cap_opts(false, None, serde_json::Value::Null, false).unwrap(), (None, serde_json::Value::Null));
    }

    /// `H-56` at the request: nothing of a part is in the `{:?}` of a type that holds one. The
    /// part's own `Debug` is a fixed word, so the derived ones of `CreateReq` and `StartReq`
    /// (which a panic message or a test may print) say no more than that it is there.
    #[test]
    fn the_debug_of_a_request_holds_nothing_of_its_own_part() {
        let part = OwnPart::of_body(Some(serde_json::json!({"upstreams": {"search": {"kind": "http", "base": "https://own-debug.example", "auth": {"kind": "bearer"}}}, "capabilities": {}, "keys": {"search": "OWN-DEBUG-KEY-7b1e"}}))).unwrap();
        let req = create_req_for_test("v-1", part.clone());
        let text = format!("{req:?}");
        assert!(text.contains("OwnPart(..)"), "it says a part is there, and no more: {text}");
        assert!(!text.contains("OWN-DEBUG-KEY-7b1e") && !text.contains("own-debug.example") && !text.contains("search"), "{text}");
        let text = format!("{:?}", StartReq { vcpus: 1, mem_mib: 512, policy: Policy::default(), deadline_ms: Deadline::At(0), daemon_entrypoint: None, bundle: None, cap_enabled: true, principal: None, grants: serde_json::Value::Null, own_grants: vec![], audit_connections: false, own: part, share_base_image: None, guest_cache_keep_mib: None, killed_first: false });
        assert!(text.contains("OwnPart(..)") && !text.contains("OWN-DEBUG-KEY-7b1e") && !text.contains("own-debug.example"), "{text}");
        assert_eq!(format!("{:?}", OwnPart::of_body(Some(serde_json::json!({"keys": {"k": "OWN-DEBUG-KEY-7b1e"}}))).unwrap()), "Some(OwnPart(..))");
    }

    fn create_req_for_test(id: &str, own: Option<OwnPart>) -> CreateReq {
        CreateReq {
            id: id.into(),
            vcpus: 1,
            mem_mib: 512,
            disk: DiskSpec::New(64),
            policy: Policy::default(),
            deadline_ms: Deadline::At(0),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: true,
            principal: None,
            grants: serde_json::Value::Null, own_grants: vec![],
            audit_connections: false,
            own,
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        }
    }
}

/// The limits and `slots` changed while guests run (`apply_live`, docs/runner.md, *Changing the
/// limits without a restart*).
#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::config::Limits;
    use crate::launcher::FakeLauncher;

    fn req(id: &str, mem_mib: u32) -> CreateReq {
        CreateReq {
            id: id.into(),
            vcpus: 1,
            mem_mib,
            disk: DiskSpec::New(1),
            policy: Policy::default(),
            guest_cache_keep_mib: None, killed_first: false,
            deadline_ms: Deadline::At(now_ms() + 60_000),
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            principal: None,
            grants: serde_json::Value::Null,
            own_grants: vec![],
            audit_connections: false,
            own: None,
            share_base_image: None,
        }
    }

    /// A runtime of `slots` slots and a budget of `budget` MiB over a fake launcher.
    fn runtime(dir: &Path, slots: u16, budget: u32) -> (Arc<Runtime>, FakeLauncher) {
        let mut cfg = Config::for_tests(dir.to_path_buf(), dir.join("api.sock"), Limits { mem_budget_mib: budget, ..Default::default() });
        cfg.slots = slots;
        std::fs::create_dir_all(dir.join("vms")).unwrap();
        let fake = FakeLauncher::new();
        (Runtime::new(Arc::new(cfg), Arc::new(fake.clone())), fake)
    }

    /// The config in force with `f` done to it, as a reload would bring it.
    fn changed(rt: &Runtime, f: impl FnOnce(&mut Config)) -> Config {
        let mut c = (*rt.cfg()).clone();
        f(&mut c);
        c
    }

    fn costs(rt: &Runtime) -> Vec<u64> {
        rt.slots.lock().unwrap().cost.clone()
    }

    // 512 MiB guests cost 512 + 128 + 64 = 704 MiB with the default overheads.

    #[tokio::test]
    async fn a_raised_budget_admits_what_the_old_one_refused_and_touches_no_running_guest() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, fake) = runtime(dir.path(), 4, 1408);
        rt.create(req("a", 512)).await.unwrap();
        rt.create(req("b", 512)).await.unwrap();
        let refused = rt.create(req("c", 512)).await.unwrap_err();
        assert_eq!(refused.code, "limit", "{refused:?}");
        let live = rt.get("a").unwrap().live().unwrap();
        rt.apply_live(&changed(&rt, |c| c.limits.mem_budget_mib = 2112));
        rt.create(req("c", 512)).await.unwrap();
        assert_eq!(fake.alive(), 3);
        assert_eq!(fake.state.halts.load(std::sync::atomic::Ordering::SeqCst), 0, "no guest was halted");
        assert!(Arc::ptr_eq(&rt.get("a").unwrap().live().unwrap(), &live), "the running guest's session is the same");
        assert_eq!(rt.health().await.mem_budget_mib, 2112);
    }

    #[tokio::test]
    async fn a_budget_lowered_below_use_ends_nothing_and_refuses_until_there_is_room() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, fake) = runtime(dir.path(), 4, 2816);
        for id in ["a", "b", "c"] {
            rt.create(req(id, 512)).await.unwrap();
        }
        // 2112 MiB used; the budget goes to 1408, which two guests fill.
        rt.apply_live(&changed(&rt, |c| c.limits.mem_budget_mib = 1408));
        assert_eq!(fake.alive(), 3, "nothing ended");
        assert_eq!(rt.mem_budget_free_mib(), 0);
        assert_eq!(rt.health().await.mem_budget_free_mib, 0);
        assert_eq!(rt.create(req("d", 512)).await.unwrap_err().code, "limit");
        // One end: 1408 used, still no room for a fourth.
        rt.stop("a").await.unwrap();
        assert_eq!(rt.create(req("d", 512)).await.unwrap_err().code, "limit");
        // Two ends: 704 used, room for one.
        rt.stop("b").await.unwrap();
        rt.create(req("d", 512)).await.unwrap();
    }

    #[tokio::test]
    async fn a_boot_is_capped_with_the_limits_it_was_admitted_with_whatever_a_reload_does_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, fake) = runtime(dir.path(), 2, 4096);
        fake.set(|b| b.boot_delay = Duration::from_millis(300));
        let boot = {
            let rt = rt.clone();
            tokio::spawn(async move { rt.create(req("a", 512)).await })
        };
        // The boot is under way once its record names its slot: admitted, not yet booted.
        let t0 = std::time::Instant::now();
        while fake.state.boots.lock().unwrap().is_empty() {
            assert!(t0.elapsed() < Duration::from_secs(10), "the boot never began");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        rt.apply_live(&changed(&rt, |c| {
            c.limits.vmm_overhead_mib = 1000;
            c.limits.console_keep_bytes = 8192;
        }));
        boot.await.unwrap().unwrap();
        let booted = fake.state.boots.lock().unwrap()[0].limits;
        assert_eq!(booted.vmm_overhead_mib, 128, "the boot's limits are the admission's");
        assert_eq!(booted.console_keep_bytes, Limits::default().console_keep_bytes);
        assert_eq!(costs(&rt)[0], 512 + 128 + 64, "the slot's cost is the admission's, and matches the cap");
        // The next boot has the new numbers, in its cap and in its cost alike.
        fake.set(|b| b.boot_delay = Duration::ZERO);
        rt.create(req("b", 512)).await.unwrap();
        assert_eq!(fake.state.boots.lock().unwrap()[1].limits.vmm_overhead_mib, 1000);
        assert_eq!(costs(&rt)[1], 512 + 1000 + 64);
    }

    #[tokio::test]
    async fn the_boot_takes_the_admission_limits_not_those_in_force_at_its_call() {
        // The admission, then a reload, then the boot: the order a slow create can come to.
        let dir = tempfile::tempdir().unwrap();
        let (rt, fake) = runtime(dir.path(), 2, 4096);
        let (slot, limits) = rt.take_slot("a", 1, 512, false, &|_| Ok(())).unwrap();
        rt.apply_live(&changed(&rt, |c| c.limits.vmm_overhead_mib = 1000));
        let (_, _, _, start) = req("a", 512).into_start();
        let spec = rt.boot_spec(start, true, true).unwrap();
        let dir_a = dir.path().join("vms").join("a");
        std::fs::create_dir(&dir_a).unwrap();
        let guest = Arc::new(Guest::new("a", dir_a, Meta::new("a", 1, 512, 1 << 20)));
        rt.boot(&guest, slot, limits, spec, now_ms(), None).await.unwrap();
        assert_eq!(fake.state.boots.lock().unwrap()[0].limits.vmm_overhead_mib, 128);
        assert_eq!(costs(&rt)[0], 704);
    }

    #[tokio::test]
    async fn a_start_judges_its_disk_by_the_limits_of_its_admission_not_those_before_its_wait() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 2, 1 << 20);
        let mut r = req("a", 512);
        r.disk = DiskSpec::New(64);
        rt.create(r).await.unwrap();
        rt.stop("a").await.unwrap();
        rt.apply_live(&changed(&rt, |c| c.limits.disk_mib_max = 32));
        // The start comes to the wait for the turn under the lower limit; a reload in the wait
        // raises it again.
        let guest = rt.get("a").unwrap();
        let turn = guest.turn.lock().await;
        let start = {
            let rt = rt.clone();
            let (_, _, _, s) = req("a", 512).into_start();
            tokio::spawn(async move { rt.start("a", s).await })
        };
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        rt.apply_live(&changed(&rt, |c| c.limits.disk_mib_max = 128));
        drop(turn);
        start.await.unwrap().unwrap();
        // Lowered again: refused, and no slot is kept for it.
        rt.stop("a").await.unwrap();
        rt.apply_live(&changed(&rt, |c| c.limits.disk_mib_max = 32));
        let (_, _, _, s) = req("a", 512).into_start();
        assert_eq!(rt.start("a", s).await.unwrap_err().code, "disk_too_big");
        assert_eq!(rt.slots_held(), vec![None, None]);
    }

    #[test]
    fn the_admission_checks_the_sizes_again_in_its_own_snapshot() {
        // A start checks the sizes before it waits for the guest's turn: a reload in that wait
        // that lowers them is met at the admission.
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 2, 1 << 20);
        rt.apply_live(&changed(&rt, |c| {
            c.limits.mem_mib_max = 1024;
            c.limits.vcpus_max = 1;
        }));
        let e = rt.take_slot("a", 1, 2048, false, &|_| Ok(())).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("too_big", "mem_mib over mem_mib_max (1024)"));
        let e = rt.take_slot("a", 2, 512, false, &|_| Ok(())).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("too_big", "vcpus over vcpus_max (1)"));
        assert_eq!(rt.slots_held(), vec![None, None], "nothing taken");
        rt.take_slot("a", 1, 1024, false, &|_| Ok(())).unwrap();
    }

    #[tokio::test]
    async fn a_growth_that_waited_is_judged_by_the_limits_after_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 2, 1 << 20);
        rt.create(req("a", 512)).await.unwrap();
        rt.stop("a").await.unwrap();
        let guest = rt.get("a").unwrap();
        let turn = guest.turn.lock().await;
        let growing = tokio::spawn({
            let rt = rt.clone();
            async move { rt.grow_disk("a", 8).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!growing.is_finished(), "it waits for the turn");
        rt.apply_live(&changed(&rt, |c| c.limits.disk_mib_max = 4));
        drop(turn);
        let e = growing.await.unwrap().unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("too_big", "new_mib over disk_mib_max (4)"));
        assert_eq!(rt.get("a").unwrap().meta().disk_size_bytes, 1 << 20, "not grown");
    }

    #[test]
    fn the_records_say_the_highest_slot_they_name() {
        let dir = tempfile::tempdir().unwrap();
        let (_rt, fake) = runtime(dir.path(), 2, 1 << 20);
        assert_eq!(slots_named_by_records(dir.path()), 0);
        for (id, slot) in [("a", Some(1)), ("b", Some(6)), ("c", None)] {
            std::fs::create_dir_all(dir.path().join("vms").join(id)).unwrap();
            let mut m = Meta::new(id, 1, 512, 1 << 20);
            m.slot = slot;
            std::fs::write(dir.path().join("vms").join(id).join("meta.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        }
        assert_eq!(slots_named_by_records(dir.path()), 7);
        assert_eq!(crate::launcher::Launcher::slots_named(&fake, dir.path()), 7);
    }

    #[tokio::test]
    async fn a_shrink_ends_nothing_counts_open_slots_alone_and_never_hands_out_a_closed_slot() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, fake) = runtime(dir.path(), 4, 1 << 20);
        for id in ["a", "b", "c", "d"] {
            rt.create(req(id, 512)).await.unwrap();
        }
        let slot_of = |id: &str| rt.get(id).unwrap().live().unwrap().slot.n;
        assert_eq!(slot_of("d"), 3);
        rt.apply_live(&changed(&rt, |c| c.slots = 2));
        assert_eq!(fake.alive(), 4, "nothing ended");
        assert_eq!(rt.slots_free(), 0);
        assert_eq!(rt.health().await.slots_free, 0);
        // Slot 3 frees: closed, so not free, and not handed out.
        rt.stop("d").await.unwrap();
        assert_eq!(rt.slots_held()[3], None);
        assert_eq!(rt.slots_free(), 0, "a closed slot is not counted free");
        let e = rt.create(req("e", 512)).await.unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("limit", "no slot free"));
        // Slot 0 frees: open, handed out.
        rt.stop("a").await.unwrap();
        assert_eq!(rt.slots_free(), 1);
        rt.create(req("e", 512)).await.unwrap();
        assert_eq!(slot_of("e"), 0);
        // Grown again: slot 3 is open once more, slot 2 still c's.
        rt.apply_live(&changed(&rt, |c| c.slots = 4));
        assert_eq!(rt.slots_free(), 1);
        rt.create(req("f", 512)).await.unwrap();
        assert_eq!(slot_of("f"), 3);
        assert_eq!(slot_of("c"), 2);
    }

    #[tokio::test]
    async fn a_grow_opens_slots_past_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 1, 1 << 20);
        rt.create(req("a", 512)).await.unwrap();
        assert_eq!(rt.create(req("b", 512)).await.unwrap_err().message, "no slot free");
        rt.apply_live(&changed(&rt, |c| c.slots = 3));
        rt.create(req("b", 512)).await.unwrap();
        rt.create(req("c", 512)).await.unwrap();
        assert_eq!(rt.get("c").unwrap().live().unwrap().slot, rt.cfg().slot(2));
        assert_eq!(rt.slots_held().len(), 3);
    }

    #[test]
    fn a_quarantined_slot_past_a_shrink_keeps_its_cost() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 4, 1 << 20);
        rt.keep_slots_of_stale_for_test("gone", &[], Some(3), Some(512));
        rt.apply_live(&changed(&rt, |c| c.slots = 2));
        assert_eq!(rt.slots_held()[3].as_deref(), Some("gone"));
        assert_eq!(costs(&rt)[3], 704);
        assert_eq!(rt.mem_budget_free_mib(), (1 << 20) - 704, "its cost still counts");
        assert_eq!(rt.slots_free(), 2);
    }

    #[test]
    fn a_stale_slot_past_the_table_at_the_reconcile_is_kept_and_never_handed_out_after_a_grow() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 2, 1 << 20);
        // The last runner had more slots: its record says slot 5.
        rt.keep_slots_of_stale_for_test("old", &[], Some(5), Some(512));
        assert_eq!(rt.slots_held().len(), 6, "the table holds it");
        assert_eq!(rt.slots_held()[5].as_deref(), Some("old"));
        assert_eq!(costs(&rt)[5], 704);
        assert_eq!(rt.slots_free(), 2, "a slot past `slots` is closed");
        rt.apply_live(&changed(&rt, |c| c.slots = 6));
        let mut given = Vec::new();
        for i in 0..5 {
            given.push(rt.take_slot(&format!("g{i}"), 1, 512, false, &|_| Ok(())).unwrap().0.n);
        }
        assert_eq!(given, vec![0, 1, 2, 3, 4]);
        assert_eq!(rt.take_slot("g5", 1, 512, false, &|_| Ok(())).unwrap_err().message, "no slot free", "slot 5 is the stale process's");
    }

    #[test]
    fn the_unheld_added_slots_are_those_nobody_holds() {
        let dir = tempfile::tempdir().unwrap();
        let (rt, _fake) = runtime(dir.path(), 2, 1 << 20);
        rt.keep_slots_of_stale_for_test("old", &[], Some(3), Some(512));
        assert_eq!(rt.slots_unheld(2, 6), vec![2, 4, 5]);
    }
}

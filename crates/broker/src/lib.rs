//! hostsided: lets the assistant and the chat bot use sandbox guests (Firecracker
//! microVMs, started by a runner) through narrow, logged operations. See
//! SPEC.md. The broker speaks to the runner (docs/runner.md) and, through its
//! `open`, to the guest agent (docs/engine.md); `/v1` keeps its paths. What
//! the clients ask of it is kept in its private audit (ADR-0009, `audit`),
//! read on the host by `hostsided audit` and `ps` (`admin`).

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;
pub mod admin;
pub mod agent;
pub(crate) mod api;
pub mod audit;
pub mod config;
pub mod config_diff;
pub mod control;
mod db;
pub mod drain;
mod grant_time;
pub mod error;
pub mod narrow;
pub mod net_grants;
pub mod sandbox_limits;
mod metrics;
pub mod profiles;
pub mod reload;
pub mod rules;
pub mod runner;
pub mod sweep;
mod places;
mod tar_entries;
mod waiting;

use crate::config::{ClientCfg, Config};
use crate::db::{CmdRow, CommandEnd, Db, Row, VISIBLE};
use crate::audit::outcome;
use crate::error::BrokerError;
use crate::places::Places;
use axum::routing::get;
use axum::Router;
use rusqlite::params;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::Notify;
use tracing::{error, info, warn};

#[cfg_attr(feature = "test-hooks", allow(dead_code))]
const WAIT_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Why a session ended, as `hostside_guest_ends_total{reason}` counts
/// it: closed words, nothing of a sandbox's own. The runner's own word for an
/// end wins where it says more than the broker's cause (a stop that finds
/// the guest ended by its deadline is a `timeout`); see `App::end_reason`.
pub mod end {
    /// The client's own stop.
    pub const STOP: &str = "stop";
    /// A delete of a running sandbox: the client's, or the sweep's of an
    /// unused persistent one.
    pub const DELETE: &str = "delete";
    /// The sweep's idle stop.
    pub const IDLE: &str = "idle";
    /// The sweep stopped it because the runner would not cut its network.
    pub const CUT_NETWORK: &str = "cut_network";
    /// A create that failed once its guest ran (the clone, the workspace),
    /// stopped and deleted again.
    pub const CREATE_FAILED: &str = "create_failed";
    /// A create whose client hung up before the answer, deleted again.
    pub const CREATE_UNDONE: &str = "create_undone";
    /// The runner's deadline.
    pub const TIMEOUT: &str = "timeout";
    /// The guest crashed, or was killed when its halt ran out of grace.
    pub const CRASH: &str = "crash";
    /// The host's OOM killer killed the guest's Firecracker: the runner's `out_of_memory`.
    /// A runner from before it says `crash` for the same end.
    pub const OUT_OF_MEMORY: &str = "out_of_memory";
    /// The runner restarted under it.
    pub const HOST_RESTART: &str = "host_restart";
    /// The guest halted on its own (its notice says `sweep`).
    pub const HALT: &str = "halt";
    /// A guest the runner ran that the table did not count as running,
    /// stopped by the sweep.
    pub const STRAY: &str = "stray";
    /// The runner no longer had a running sandbox's guest.
    pub const GONE: &str = "gone";
    /// An end the runner gave a word the broker does not know.
    pub const OTHER: &str = "other";
    /// The control socket's stop (`POST /control/v1/sandboxes/{name}/stop`).
    /// Counted only with `[control]` configured: its series joins the ends
    /// when the control listener binds, so a broker without the socket
    /// exports exactly the words below.
    pub const CONTROL: &str = "control";

    pub const ALL: &[&str] = &[
        STOP, DELETE, IDLE, CUT_NETWORK, CREATE_FAILED, CREATE_UNDONE, TIMEOUT, CRASH, OUT_OF_MEMORY, HOST_RESTART, HALT, STRAY,
        GONE, OTHER,
    ];
}

/// Why a sandbox is `stopped`, as its object's `stopped_reason` and its `stopped` notice's
/// `reason` say it: the notice's words, and `stop`, the client's own stop's alone (it sends no
/// notice). Closed words; [`App::stopped_word`] is the one that decides both, so they never
/// disagree. An end the broker has no word for has `null`.
pub mod stopped {
    /// The runner's deadline ran out (`end::TIMEOUT`).
    pub const TIMEOUT: &str = crate::end::TIMEOUT;
    /// The sweep's idle stop (`end::IDLE`).
    pub const IDLE: &str = crate::end::IDLE;
    /// The sweep's: a network it would not cut, a write the broker did not take, a halt the
    /// broker did not make (`end::HALT`, `end::CUT_NETWORK`).
    pub const SWEEP: &str = "sweep";
    /// The guest ended on its own (`end::CRASH`).
    pub const CRASH: &str = crate::end::CRASH;
    /// The host's OOM killer (`end::OUT_OF_MEMORY`).
    pub const OUT_OF_MEMORY: &str = crate::end::OUT_OF_MEMORY;
    /// The runner restarted (`end::HOST_RESTART`).
    pub const HOST_RESTART: &str = crate::end::HOST_RESTART;
    /// An operator's stop, or a revoke's fallback stop (`end::CONTROL`).
    pub const CONTROL: &str = crate::end::CONTROL;
    /// The client's own `POST …/stop` (`end::STOP`), which sends no notice.
    pub const STOP: &str = crate::end::STOP;

    pub const ALL: &[&str] = &[TIMEOUT, IDLE, SWEEP, CRASH, OUT_OF_MEMORY, HOST_RESTART, CONTROL, STOP];
}

pub struct App {
    /// The configuration in force, swapped whole by `put_in_force`; read through `cfg()` alone.
    in_force: in_force::InForce,
    /// Held by a swap from its write of `cfg` to the end of its resizing, so two swaps never
    /// leave the places sized by the one not in force. Taken before `cfg`'s lock.
    swapping: Mutex<()>,
    db: Mutex<Db>,
    runners: BTreeMap<String, runner::Runner>,
    secrets: rules::Secrets,
    metrics: metrics::Metrics,
    notify: HashMap<String, Notify>,
    /// Guests on a runner that aren't the broker's, logged once each.
    foreign_seen: Mutex<HashSet<String>>,
    /// Guests of this broker's that nobody decided to end and the sweep leaves on their runner:
    /// whether each has been logged, and whether its end is dealt with (`sweep::leave`).
    left_seen: Mutex<HashMap<String, LeftSeen>>,
    /// One lock per sandbox row in use (see `lock`).
    locks: Turns,
    /// One more per sandbox with an upload under way or waiting (see `upload_turn`).
    uploads: Turns,
    /// Each client's slots for long calls (`long_call`), `long_calls_max` each, resized by
    /// `put_in_force`.
    long: HashMap<String, Arc<Places>>,
    /// Each client's places for an upload's body (`api::Ctx::uploads`), `upload_places` of its
    /// `workspaces_max` each, resized by `put_in_force`.
    upload_places: HashMap<String, Arc<Places>>,
    /// The watchers alive, per sandbox (`watch_slot`).
    watchers: Mutex<HashMap<i64, usize>>,
    /// Woken when a command's start is settled, and when its row leaves `running` (`end_command`, a stop): its watcher looks
    /// again and goes.
    cmd_ended: Notify,
    grant_due: Notify,
    /// The rows the grant timer is still to send the network the config in force gives them
    /// (`grant_time`): at the start, every row that ran with named network grants, and after a
    /// swap the rows it may have reached on the old version (`put_in_force`). `None` before the
    /// timer's first pass.
    net_unsent: Mutex<Option<HashSet<i64>>>,
    /// How many of those rows the timer has sent their network to, since the start.
    net_sent: std::sync::atomic::AtomicU64,
    /// The commands whose end is being asked for after a SIGKILL (`kill_sent`), by sandbox
    /// and id: one asking each.
    ends_due: Mutex<HashSet<(i64, String)>>,
    /// Where a running plain exec takes a signal: its own connection, held by its stream
    /// ([`PlainExec`]), by sandbox and command id.
    plain_kills: Mutex<HashMap<(i64, String), agent::WeakPlainKill>>,
    /// The commands whose start is under way, by sandbox and id ([`StartUnderWay`]).
    starting: Mutex<HashSet<(i64, String)>>,
    /// Rows whose revoke is still owed, by sandbox and session, each until it is applied, the sweep
    /// retrying what is left. A session that ends owes nothing more.
    revoke_owed: Mutex<HashMap<(i64, String), control::Owed>>,
    /// The creates in flight (a `starting` row whose guest the runner is being asked for), by
    /// row: [`Creating`] holds a place from `insert_starting` until the row is promoted or
    /// failed, and the sweep never fails such a row as stale or deletes its guest (HS-224).
    creating: Mutex<HashSet<i64>>,
    /// The uploads under way per sandbox row (`PUT /files`): a profile switch to `allow-all`
    /// is refused while one is in flight (SEC-NET-07).
    uploads_active: Mutex<HashMap<i64, u32>>,
    /// Half-close linger timeout (ms) for `/stream` once the client closes (`F-8`).
    stream_linger_ms: std::sync::atomic::AtomicU64,
    /// Live create/resume room queues. This mutex is never held across an await.
    pub(crate) waiting: waiting::Queues,
    /// For the tests: a pause (ms) between a resume's check of the running cap and its claim.
    #[cfg(feature = "test-hooks")]
    resume_pause_ms: std::sync::atomic::AtomicU64,
    /// For the tests: the next admission (a create's row, a resume's claim) tells the first end it
    /// has been judged, and waits, under the database guard, for the second.
    #[cfg(feature = "test-hooks")]
    admission_gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    /// Wait queue re-check interval (30 s unless a test sets it).
    #[cfg(feature = "test-hooks")]
    wait_recheck_ms: std::sync::atomic::AtomicU64,
    /// The sweep's wait for its network reads before an idle stop
    /// (`sweep::NETWORK_READ_WAIT` unless a test sets it).
    #[cfg(feature = "test-hooks")]
    network_read_ms: std::sync::atomic::AtomicU64,
    /// Pause one first queue admission for the lost-wake integration test.
    #[cfg(feature = "test-hooks")]
    wait_join_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// Each client's environments lock (`env_lock`).
    env_locks: Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>,
    /// Each runner's health at the sweep's last read of it that answered (`note_health`):
    /// absent until the first. Read through `runner_image`, `runner_arch`, `runner_without`
    /// and `runner_audit`.
    healths: Mutex<HashMap<String, runner::Health>>,
    /// The sweep's memory of each running session's network counts, by session id: the total
    /// it saw at its last look before an idle stop (`sweep::looks`, HS-140). In memory alone,
    /// pruned to the sessions the table has running.
    counts_seen: Mutex<HashMap<String, u64>>,
    /// For the tests: the sweep's disk-pressure pass, having chosen an environment, says so on
    /// the first and waits for the second before it takes the lock.
    #[cfg(feature = "test-hooks")]
    env_reclaim_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// For the tests: the next create or resume attempt, its config read, says so on the first
    /// and waits for the second before it takes the database guard of its admission.
    #[cfg(feature = "test-hooks")]
    before_admission_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// For the tests: the next sweep pass to take a running sandbox's lock says so on the first
    /// and waits for the second before it does.
    #[cfg(feature = "test-hooks")]
    sweep_hold_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

/// The cell of `App::cfg`, in a module of its own so that nothing else reads it.
mod in_force {
    use crate::config::Config;
    use std::sync::{Arc, RwLock};

    pub(crate) struct InForce {
        cell: RwLock<Arc<Config>>,
    }

    impl InForce {
        pub(crate) fn new(cfg: Config) -> InForce {
            InForce { cell: RwLock::new(Arc::new(cfg)) }
        }

        pub(crate) fn get(&self) -> Arc<Config> {
            self.cell.read().unwrap_or_else(|e| e.into_inner()).clone()
        }

        pub(crate) fn set(&self, cfg: Arc<Config>) {
            *self.cell.write().unwrap_or_else(|e| e.into_inner()) = cfg;
        }
    }
}

/// Per-sandbox locks by row id, each kept only while somebody holds or waits for it.
type Turns = Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>;

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `n` hex digits of the system's randomness: a request id (16), a database's
/// tag (6).
pub fn random_hex(n: usize) -> String {
    use std::io::Read;
    let mut raw = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .is_ok();
    if !filled {
        raw = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos().to_le_bytes())
            .unwrap_or([0u8; 16]);
    }
    hex(&sha256(&raw))[..n].to_string()
}

/// A command's start, from its row until how it runs is settled (`App::start_settled`).
pub(crate) struct StartUnderWay {
    app: Arc<App>,
    key: (i64, String),
}

impl Drop for StartUnderWay {
    fn drop(&mut self) {
        self.app.starting.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
        self.app.cmd_ended.notify_waiters();
    }
}

/// A plain exec while its stream lives: its place in `App::plain_kills`, and its end if the
/// stream goes first (the connection was its life, so it is `lost`). It holds the writing
/// half open for the kills.
pub(crate) struct PlainExec {
    app: Arc<App>,
    sandbox: i64,
    cid: String,
    _kill: agent::PlainKill,
}

impl PlainExec {
    pub(crate) fn new(app: &Arc<App>, sandbox: i64, cid: &str, kill: agent::PlainKill) -> PlainExec {
        let weak = kill.downgrade();
        app.plain_kills.lock().unwrap_or_else(|e| e.into_inner()).insert((sandbox, cid.to_string()), weak);
        PlainExec { app: Arc::clone(app), sandbox, cid: cid.to_string(), _kill: kill }
    }
}

impl Drop for PlainExec {
    fn drop(&mut self) {
        let key = (self.sandbox, self.cid.clone());
        self.app.plain_kills.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        self.app.end_command(&self.cid, &CommandEnd::Lost);
    }
}

/// What a broker knows of a guest the sweep left on its runner (`sweep::leave`): whether the log
/// has said so, and whether its end is dealt with.
#[derive(Clone, Copy, Default)]
pub(crate) struct LeftSeen {
    told: bool,
    settled: bool,
}

/// What a session's end counts once its rows are committed: the metrics are not rolled
/// back with a failed transaction, so they wait for its commit (`Ended::count`).
#[derive(Default)]
pub(crate) struct Ended {
    client: String,
    refused: Vec<(&'static str, i64)>,
    cap_refused: Vec<(&'static str, i64)>,
    /// The session's CPU was not charged past the sweep's last charge, its end's figure not known (HS-230): counted in
    /// `hostside_usage_lost_total` here, so only once the transaction committed.
    usage_lost: bool,
}

impl Ended {
    fn count(&self, metrics: &crate::metrics::Metrics) {
        for (word, n) in &self.refused {
            metrics.add("hostside_proxy_refusals_total", &[("client", self.client.as_str()), ("word", word)], *n);
        }
        for (word, n) in &self.cap_refused {
            metrics.add("hostside_cap_refusals_total", &[("client", self.client.as_str()), ("word", word)], *n);
        }
        if self.usage_lost {
            metrics.add("hostside_usage_lost_total", &[], 1);
        }
    }
}

impl App {
    /// The one place an `App` is built, by [`start`] and by the unit tests: from the config and
    /// its opened database, with nothing in flight. It opens, binds and asks nothing; `start`
    /// does that with it.
    fn new(cfg: Config, db: Db) -> Result<App, String> {
        let secrets = rules::Secrets::new(&cfg.secret_patterns_extra)?;
        let runners: BTreeMap<String, runner::Runner> = cfg
            .runners
            .iter()
            .map(|(n, r)| (n.clone(), runner::Runner::new(n, &r.socket)))
            .collect();
        let notify = cfg
            .clients
            .keys()
            .map(|a| (a.clone(), Notify::new()))
            .collect();
        let long = cfg.clients.iter().map(|(n, a)| (n.clone(), Places::new(a.long_calls_max))).collect();
        let upload_places = cfg.clients.keys().map(|n| (n.clone(), Places::new(upload_places(cfg.upload_places_basis(n))))).collect();
        Ok(App {
            in_force: in_force::InForce::new(cfg),
            swapping: Mutex::new(()),
            db: Mutex::new(db),
            runners,
            secrets,
            metrics: Default::default(),
            notify,
            foreign_seen: Default::default(),
            left_seen: Default::default(),
            locks: Default::default(),
            uploads: Default::default(),
            watchers: Default::default(),
            cmd_ended: Notify::new(),
            grant_due: Notify::new(),
            net_unsent: Mutex::new(None),
            net_sent: std::sync::atomic::AtomicU64::new(0),
            ends_due: Mutex::new(HashSet::new()),
            plain_kills: Default::default(),
            starting: Default::default(),
            revoke_owed: Mutex::new(HashMap::new()),
            creating: Mutex::new(HashSet::new()),
            uploads_active: Mutex::new(HashMap::new()),
            long,
            upload_places,
            stream_linger_ms: std::sync::atomic::AtomicU64::new(api::STREAM_LINGER_MS),
            waiting: Default::default(),
            #[cfg(feature = "test-hooks")]
            resume_pause_ms: std::sync::atomic::AtomicU64::new(0),
            #[cfg(feature = "test-hooks")]
            wait_recheck_ms: std::sync::atomic::AtomicU64::new(30_000),
            #[cfg(feature = "test-hooks")]
            network_read_ms: std::sync::atomic::AtomicU64::new(sweep::NETWORK_READ_WAIT.as_millis() as u64),
            #[cfg(feature = "test-hooks")]
            wait_join_gate: Default::default(),
            #[cfg(feature = "test-hooks")]
            admission_gate: Default::default(),
            env_locks: Default::default(),
            healths: Default::default(),
            counts_seen: Default::default(),
            #[cfg(feature = "test-hooks")]
            env_reclaim_gate: Default::default(),
            #[cfg(feature = "test-hooks")]
            before_admission_gate: Default::default(),
            #[cfg(feature = "test-hooks")]
            sweep_hold_gate: Default::default(),
        })
    }

    /// The configuration in force now: one whole version, for one decision. A decision reads it
    /// once and passes it (`&Config`) to whatever takes part in it, never this again, so it
    /// never takes some numbers from one version and some from the next. A long-lived thing (a
    /// queued call, a stream, a watcher, a timer, the sweep) reads it again for each new
    /// decision; a request that waits (a queue, a sandbox's lock) reads it again after the wait.
    ///
    /// The order against a swap: a decision that writes a sandbox's network rules or grants
    /// reads it under that sandbox's lock (`lock`), and an admission under the database guard,
    /// where its write is ordered. So whatever a swap is followed by under the same lock (new
    /// hosts pushed to running sandboxes) comes after every write of the old version, or before
    /// a write that reads the new one.
    ///
    /// The lock here is held for the clone alone: never across an await, and no other lock is
    /// taken under it, so it may be read with any other lock held.
    pub fn cfg(&self) -> Arc<Config> {
        self.in_force.get()
    }

    /// Puts a checked config in force: the swap, then what is sized from it, resized: each
    /// client's long calls and upload places, which reach a smaller size as the calls holding
    /// places end, and the refusal series of a client that has grants now. The grant timer and
    /// each queue's head are woken; the sweep's next pass and every call after this read the new
    /// version. Whether the change is
    /// one a running broker may take (a restart-only key) is the caller's to judge: the runners,
    /// the listeners, `secret_patterns_extra` and the sweep's interval stay as `start` made them
    /// whatever `new` says. `new` must have every client the broker started with, and no other:
    /// a listener's calls look their client up in the config in force.
    ///
    /// What a start does with named network grants, done again (`grant_time`): the grant timer
    /// sends each running sandbox that has them its network by the new version, under its lock,
    /// at once. The rows it is given, returned: every row running or starting after the swap (a
    /// create admitted on the old version boots on its hosts while it holds its row's lock), and
    /// every row whose lock is held or waited for then (a call that read the old version under
    /// the lock, a profile change or a resume, writes after the swap). Under its lock the timer
    /// sends only to a row running with named grants, and forgets the rest.
    pub(crate) fn put_in_force(&self, new: Config) -> HashSet<i64> {
        let new = Arc::new(new);
        let _turn = self.swapping.lock().unwrap_or_else(|e| e.into_inner());
        self.in_force.set(Arc::clone(&new));
        // After the swap: whoever holds a lock now may have read the old version; whoever takes
        // one later reads the new.
        let mut resend: HashSet<i64> = self.locks.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(_, m)| Arc::strong_count(m) > 1).map(|(id, _)| *id).collect();
        match self.db().rows("status IN ('running', 'starting')", rusqlite::params![]) {
            Ok(rows) => resend.extend(rows.iter().map(|r| r.id)),
            Err(e) => error!(error = %e, "the rows to send the new hosts to were not read; those with named network grants keep theirs until their next change"),
        }
        self.net_unsent.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashSet::new).extend(resend.iter().copied());
        for (name, a) in &new.clients {
            if let Some(p) = self.long.get(name) {
                p.resize(a.long_calls_max);
            }
            if let Some(p) = self.upload_places.get(name) {
                p.resize(upload_places(new.upload_places_basis(name)));
            }
            if a.has_caps() {
                for word in audit::CAP_WORDS {
                    self.metrics.add("hostside_cap_refusals_total", &[("client", name.as_str()), ("word", word)], 0);
                }
            }
        }
        // The grant timer looks again now, by the new version: a named grant's end can follow
        // from the config, and its next pass could be a minute away. Each queue's head tries
        // again by it: a higher limit may have made room.
        self.grant_due.notify_one();
        self.waiting.wake_heads();
        resend
    }

    /// Row `id` was sent its network by `cfg`: it is no longer to be sent, if `cfg` is still the
    /// version in force. A swap that came during the send gave the row to the timer again, for its
    /// own hosts, and that stays. Judged under the swap's turn, so a swap is either seen here or
    /// adds the row after this.
    pub(crate) fn net_sent_by(&self, cfg: &Arc<Config>, id: i64) -> bool {
        let _turn = self.swapping.lock().unwrap_or_else(|e| e.into_inner());
        if !Arc::ptr_eq(cfg, &self.cfg()) {
            return false;
        }
        if let Some(u) = self.net_unsent.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            u.remove(&id);
        }
        true
    }

    /// For the tests: `put_in_force`.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn put_in_force_for_tests(&self, new: Config) {
        self.put_in_force(new);
    }

    /// Of `rows`, those the grant timer is still to send their network to.
    pub(crate) fn net_unsent_of(&self, rows: &HashSet<i64>) -> Vec<i64> {
        self.net_unsent.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or_else(Vec::new, |u| rows.intersection(u).copied().collect())
    }

    /// Whether somebody holds or waits for row `id`'s lock now.
    pub(crate) fn is_locked(&self, id: i64) -> bool {
        self.locks.lock().unwrap_or_else(|e| e.into_inner()).get(&id).is_some_and(|m| Arc::strong_count(m) > 1)
    }

    /// How many sandboxes the grant timer has sent their network to since the start.
    pub(crate) fn net_sent(&self) -> u64 {
        self.net_sent.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A client's places for an upload's body.
    pub(crate) fn upload_places_of(&self, client: &str) -> Arc<Places> {
        Arc::clone(&self.upload_places[client])
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every runner, by name.
    pub(crate) fn runners_map(&self) -> &BTreeMap<String, runner::Runner> {
        &self.runners
    }

    /// The runner this client's sandboxes run on (the client's setting, which needs a restart
    /// to change: any version of the config gives the same).
    pub(crate) fn runner(&self, client: &str) -> &runner::Runner {
        &self.runners[self.cfg().runner(client)]
    }

    /// Wake the queues whose room a stopped/gone/failed sandbox might free.
    pub(crate) fn room_freed(&self, client: &str) {
        self.room_freed_by(client, None, None);
    }

    /// As `room_freed`, for an event that a waiting call's own attempt caused: that call
    /// (`by`, its arrival number) is not woken by it.
    pub(crate) fn room_freed_by(&self, client: &str, runner: Option<&str>, by: Option<u64>) {
        // A row of a client the config no longer has frees room nobody can queue on by name;
        // the heads' slow re-check finds what it freed on a runner.
        let cfg = self.cfg();
        if cfg.clients.contains_key(client) {
            let budget = cfg.budget_name(client);
            self.waiting.wake_head(&waiting::WaitFor::Running(budget.to_string()), by);
        }
        if let Some(runner) = runner.or_else(|| cfg.clients.contains_key(client).then(|| cfg.runner(client))) {
            self.waiting.wake_head(&waiting::WaitFor::Capacity(runner.to_string()), by);
        }
    }

    pub(crate) fn capacity_freed(&self, runner: &str) {
        self.waiting.wake_head(&waiting::WaitFor::Capacity(runner.to_string()), None);
    }

    /// Number of live room waiters, exposed for deterministic broker tests.
    #[doc(hidden)]
    pub fn waiting_calls(&self) -> usize {
        self.waiting.len()
    }

    fn queue_blocks(&self, key: waiting::WaitFor, arrival: u64) -> bool {
        self.waiting.has_older(&key, arrival)
    }

    fn waiting_room_error(&self, cap: &'static str) -> BrokerError {
        if cap == error::cap::RUNNING {
            BrokerError::quota_cap(
                "other calls are waiting for one of this budget's running places; send wait_ms to wait with them",
                cap,
                Some(error::scope::GROUP),
            )
        } else {
            BrokerError::quota_cap(
                "other calls are waiting for room on this host; send wait_ms to wait with them",
                cap,
                None,
            )
        }
    }

    /// The runner a row's guest is on (a row from before the broker moved onto the runner has none).
    /// A row may name a runner the config no longer has (an operator's edit): its guest cannot be
    /// reached from here, which is an error of that row's call and never a panic, the sweep's
    /// calls included.
    pub(crate) fn runner_of(&self, row: &Row) -> Result<&runner::Runner, BrokerError> {
        let name = row.runner.as_deref().ok_or_else(|| {
            BrokerError::no_guest(row)
        })?;
        self.runners.get(name).ok_or_else(|| {
            error!(client = %row.client, sandbox = %row.name, runner = %name, "a sandbox's runner is not in the config; its guest cannot be reached");
            BrokerError::upstream("the sandbox's runner is not one the broker is configured with")
        })
    }

    pub(crate) fn stream_linger(&self) -> Duration {
        Duration::from_millis(self.stream_linger_ms.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// For the tests: override the `/stream` half-close linger timeout.
    #[doc(hidden)]
    pub fn set_stream_linger(&self, d: Duration) {
        self.stream_linger_ms.store(
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// For the tests: a resume stops for this long between its check of the running cap and
    /// its claim of a place, on its thread and with whatever it holds there. Checked and
    /// claimed in one step, nothing else can check in that time; in two, another resume would.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn pause_resumes_before_their_claim(&self, d: Duration) {
        self.resume_pause_ms.store(d.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn set_wait_recheck_interval(&self, d: Duration) {
        self.wait_recheck_ms.store(d.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }

    /// For the tests: how many timer wakes have left a waiting call not first, and waiting again.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn not_first_timer_wakes(&self) -> u64 {
        self.waiting.not_first_timer_wakes()
    }

    /// For the tests: the wake a call's admission sends the next queued call is dropped.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn lose_admit_wakes(&self) {
        self.waiting.lose_admit_wakes();
    }

    /// For the tests: how long the sweep waits for its network reads before an idle
    /// stop (`sweep::NETWORK_READ_WAIT`, 10 s, otherwise: a constant, no config key).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn set_network_read_wait(&self, d: Duration) {
        self.network_read_ms.store(d.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn gate_wait_join(&self, reached: Arc<Notify>, release: Arc<Notify>) {
        *self.wait_join_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((reached, release));
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn wait_join_gate(&self) {
        let gate = self.wait_join_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((reached, release)) = gate {
            reached.notify_one();
            release.notified().await;
        }
    }

    pub(crate) fn wait_recheck_interval(&self) -> Duration {
        #[cfg(feature = "test-hooks")]
        {
            Duration::from_millis(self.wait_recheck_ms.load(std::sync::atomic::Ordering::SeqCst))
        }
        #[cfg(not(feature = "test-hooks"))]
        WAIT_RECHECK_INTERVAL
    }

    pub(crate) fn network_read_wait(&self) -> Duration {
        #[cfg(feature = "test-hooks")]
        {
            Duration::from_millis(self.network_read_ms.load(std::sync::atomic::Ordering::SeqCst))
        }
        #[cfg(not(feature = "test-hooks"))]
        sweep::NETWORK_READ_WAIT
    }

    /// For the tests: the next create's or resume's admission, once it has passed the caps and
    /// before it writes its place, sends on `reached` and waits on `release`, holding the database
    /// guard (so that nothing else is judged or written meanwhile).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn gate_next_admission(&self, reached: std::sync::mpsc::Sender<()>, release: std::sync::mpsc::Receiver<()>) {
        *self.admission_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((reached, release));
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn admission_gate(&self) {
        let gate = self.admission_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((reached, release)) = gate {
            let _ = reached.send(());
            let _ = release.recv();
        }
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn resume_pause(&self) {
        match self.resume_pause_ms.load(std::sync::atomic::Ordering::SeqCst) {
            0 => {}
            ms => std::thread::sleep(Duration::from_millis(ms)),
        }
    }

    /// For the tests: the next disk-pressure pass that chooses an environment notifies
    /// `chosen` and waits for `go` before it takes the client's environments lock.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn gate_env_reclaim(&self, chosen: Arc<Notify>, go: Arc<Notify>) {
        *self.env_reclaim_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((chosen, go));
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn env_reclaim_gate(&self) {
        let gate = self.env_reclaim_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((chosen, go)) = gate {
            chosen.notify_one();
            go.notified().await;
        }
    }

    /// For the tests: see `before_admission_gate`.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn gate_before_admission(&self, reached: Arc<Notify>, release: Arc<Notify>) {
        *self.before_admission_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((reached, release));
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn before_admission(&self) {
        let gate = self.before_admission_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((reached, release)) = gate {
            reached.notify_one();
            release.notified().await;
        }
    }

    /// For the tests: see `sweep_hold_gate`.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn gate_sweep_hold(&self, reached: Arc<Notify>, release: Arc<Notify>) {
        *self.sweep_hold_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((reached, release));
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn sweep_hold(&self) {
        let gate = self.sweep_hold_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((reached, release)) = gate {
            reached.notify_one();
            release.notified().await;
        }
    }

    /// For the tests: a sandbox's turn (`lock`), held by the test until it drops it.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub async fn turn_for_tests(&self, id: i64) -> tokio::sync::OwnedMutexGuard<()> {
        self.lock(id).await
    }

    /// For the tests: the next environment `PUT`'s commit fails, and rolls back whole.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn fail_next_environment_commit(&self) {
        self.db().fail_env_commit = true;
    }

    /// For the tests: the next environment `PUT`'s read of the environment it wrote fails.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn fail_next_environment_readback(&self) {
        self.db().fail_env_readback = true;
    }

    /// A client's environments lock (SPEC.md, *The environments lock*): a `PUT`, a `DELETE`,
    /// the operator's delete and the sweep's removals take it whole; a create from one of the
    /// client's environments takes it shared, from before it reads the environment until the
    /// runner answers its create. tokio's `RwLock` is fair: a writer waiting holds back the
    /// readers that come after it. Always taken before any sandbox's turn (`lock`).
    pub(crate) fn env_lock(&self, client: &str) -> Arc<tokio::sync::RwLock<()>> {
        let mut locks = self.env_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, l| Arc::strong_count(l) > 1);
        locks.entry(client.to_string()).or_default().clone()
    }

    /// The sweep's reading of a runner's health: the whole of it replaces the last, so a field
    /// this one leaves out has no reading. A health that does not answer is not noted, and the
    /// last one stays.
    pub(crate) fn note_health(&self, runner: &str, health: &runner::Health) {
        self.healths.lock().unwrap_or_else(|e| e.into_inner()).insert(runner.to_string(), health.clone());
    }

    /// What `read` finds in the runner's last health: None before the first.
    fn last_health<T>(&self, runner: &str, read: impl FnOnce(&runner::Health) -> Option<T>) -> Option<T> {
        self.healths.lock().unwrap_or_else(|e| e.into_inner()).get(runner).and_then(read)
    }

    /// The broker's reading of a runner's image: `None` when it has none (the sweep has not
    /// read the runner's health since the broker started, or the runner reports none).
    pub(crate) fn runner_image(&self, runner: &str) -> Option<String> {
        self.last_health(runner, |h| h.image.clone())
    }

    /// The runner's architecture at the sweep's last read of it: `x86_64`, `aarch64`, or None
    /// for no reading, a runner that sends none, and any other word.
    pub(crate) fn runner_arch(&self, runner: &str) -> Option<String> {
        self.last_health(runner, |h| h.arch.clone()).filter(|a| matches!(a.as_str(), "x86_64" | "aarch64"))
    }

    /// What the runner's image was built without at the sweep's last read of its health: None
    /// for no reading, and for a runner that does not say.
    pub(crate) fn runner_without(&self, runner: &str) -> Option<Vec<String>> {
        self.last_health(runner, |h| h.image_without.clone())
    }

    /// How busy the runner's host was at the sweep's last pass (`host_cpu_wait_percent`): None
    /// for no reading, a runner that sends none, and a figure that is no percentage.
    pub(crate) fn host_cpu_wait(&self, runner: &str) -> Option<f64> {
        self.last_health(runner, |h| h.host_cpu_wait_percent).filter(|p| (0.0..=100.0).contains(p))
    }

    /// A pass that read no health of the runner: how busy its host was is not known any more.
    /// The rest of the last health stands, as it does not change by the minute.
    pub(crate) fn forget_host_cpu_wait(&self, runner: &str) {
        if let Some(h) = self.healths.lock().unwrap_or_else(|e| e.into_inner()).get_mut(runner) {
            h.host_cpu_wait_percent = None;
        }
    }

    /// Whether the runner's health said it keeps connection records (HS-111), at the sweep's
    /// last read of it: false before the first read, and for a runner from before the field.
    /// A create or a start sends `audit_connections` only to one that said so.
    pub(crate) fn runner_audit(&self, runner: &str) -> bool {
        self.last_health(runner, |h| h.connection_audit).unwrap_or(false)
    }

    /// Whether the runner's health said it can boot a guest from a client's own copy of the
    /// image (`share_base_image`), at the sweep's last read of it: false before the first read,
    /// and for a runner from before the field or a Mac's.
    pub(crate) fn runner_shares(&self, runner: &str) -> bool {
        self.last_health(runner, |h| h.share_base_image).unwrap_or(false)
    }

    /// Whether the runner's health said it can boot a guest with `guest_cache_keep_mib`, at the
    /// sweep's last read of it: false before the first read, and for a runner from before the
    /// field or a Mac's.
    pub(crate) fn runner_keeps_cache(&self, runner: &str) -> bool {
        self.last_health(runner, |h| h.guest_cache_keep).unwrap_or(false)
    }

    /// Whether the runner's health said it can boot a guest with `killed_first`, at the sweep's
    /// last read of it: false before the first read, and for a runner from before the field or
    /// a Mac's.
    pub(crate) fn runner_kills_first(&self, runner: &str) -> bool {
        self.last_health(runner, |h| h.killed_first).unwrap_or(false)
    }

    /// Whether the operator set `killed_first` for this client, in this config.
    pub(crate) fn kills_first_of(cfg: &Config, client: &str) -> bool {
        cfg.clients.get(client).is_some_and(|c| c.killed_first)
    }

    /// The operator's `guest_cache_keep_mib` for this client; None when it is not set.
    pub(crate) fn cache_keep_of(cfg: &Config, client: &str) -> Option<u32> {
        cfg.clients.get(client).and_then(|c| c.guest_cache_keep_mib)
    }

    /// Whether the operator set `share_base_image` for this client.
    pub(crate) fn asks_shared_image(cfg: &Config, client: &str) -> bool {
        cfg.clients.get(client).is_some_and(|c| c.share_base_image)
    }

    /// Whether the operator asked that a client's sessions keep their connection records
    /// (HS-111): the client's setting alone, whatever runner they land on. The row remembers
    /// it (`audit_asked`), and a session asked the setting that ran without it (a runner from
    /// before, which is never sent the field) is recorded off and lost, never a complete
    /// empty record.
    pub(crate) fn asks_connections(cfg: &Config, client: &str) -> bool {
        cfg.clients.get(client).is_some_and(|c| c.audit_connections)
    }

    /// Whether a boot of this client's, on this runner, is *sent* the setting (HS-111): asked
    /// ([`asks_connections`]), and the runner's health having said it keeps records (a runner
    /// from before is never sent a field it would refuse).
    pub(crate) fn audits_connections(&self, cfg: &Config, client: &str, runner: &str) -> bool {
        Self::asks_connections(cfg, client) && self.runner_audit(runner)
    }

    /// The sweep's last look at a session's network counts (HS-140): `total` is kept as the
    /// one seen now for session `sid`, and whether it rose since the last look. A first look
    /// (the broker's start was since) has none to compare with, and a total above zero is a
    /// rise then: an agent that used the network across the broker's restart is never stopped
    /// by it, and one whose session used none is stopped as before.
    pub(crate) fn note_counts_seen(&self, sid: &str, total: u64) -> bool {
        let mut seen = self.counts_seen.lock().unwrap_or_else(|e| e.into_inner());
        let last = seen.insert(sid.to_string(), total);
        total > last.unwrap_or(0)
    }

    /// The sweep forgets the sessions it looked at that the table no longer has running.
    pub(crate) fn forget_counts_seen_but(&self, running: &HashSet<String>) {
        self.counts_seen.lock().unwrap_or_else(|e| e.into_inner()).retain(|sid, _| running.contains(sid));
    }

    /// `DELETE /v1/vms/{vm_id}` of an environment's disk (or one awaiting deletion) on its
    /// runner, the build sandbox's console kept while its `logs_until` is to come (F1). `Ok`
    /// for a 204 or a `not_found` alone (`Runner::delete_disk`). A runner the config no longer
    /// has is an `Err` (logged).
    pub(crate) async fn delete_env_disk(&self, runner: &str, vm_id: &str, logs_until: Option<i64>) -> Result<(), runner::RunnerError> {
        let Some(r) = self.runners.get(runner) else {
            error!(runner = %runner, disk = %vm_id, "an environment's disk is on a runner the config no longer has; it cannot be deleted from here");
            return Err(runner::RunnerError::Unreachable("its runner is not in the config".into()));
        };
        let keep = logs_until.filter(|s| *s > now()).map(|s| s.saturating_mul(1000));
        r.delete_disk(vm_id, keep).await
    }

    /// The disk of an environment just deleted from the table (`Db::delete_env`), now owed:
    /// its runner's delete, and the owed row gone on a 204 or `not_found`; left owed on
    /// anything else, for the sweep or the client's next `PUT`.
    pub(crate) async fn settle_owed(&self, runner: &str, vm_id: &str, logs_until: Option<i64>) -> bool {
        match self.delete_env_disk(runner, vm_id, logs_until).await {
            Ok(()) => {
                if let Err(e) = self.db().drop_owed(vm_id) {
                    error!(error = %e, disk = %vm_id, "a deleted disk is still owed in the table");
                }
                self.capacity_freed(runner);
                true
            }
            Err(e) => {
                let (category, status) = e.shape();
                warn!(runner = %runner, disk = %vm_id, category, status = status.unwrap_or(0), "an environment's disk was not deleted; it stays owed");
                false
            }
        }
    }

    /// A delete of the client's environment, as its `DELETE` and the operator's make it: under
    /// the client's environments lock whole (waiting for creates in flight from its
    /// environments, and for a `PUT` or `DELETE` before it), the row read; none, or a client
    /// the config does not have (the operator's: SPEC.md, *Control socket*), is
    /// `broker_not_found`; one whose runner the config no longer has is `broker_upstream`, with
    /// nothing changed. Then one transaction (the row gone, its disk owed), and its runner's
    /// delete, the lock held until that is answered or given up on and the owed row settled.
    /// With the deleted row, the time its runner's delete took (the caller's `runner` step).
    pub(crate) async fn delete_environment(&self, client: &str, name: &str) -> Result<(db::Env, std::time::Duration), BrokerError> {
        let lock = self.env_lock(client);
        let _whole = lock.write_owned().await;
        if !self.cfg().clients.contains_key(client) {
            return Err(BrokerError::not_found("environment"));
        }
        let env = self.db().env(client, name)?.ok_or_else(|| BrokerError::not_found("environment"))?;
        if !self.runners.contains_key(&env.runner) {
            error!(client, environment = %name, runner = %env.runner, "an environment's runner is not in the config; its disk cannot be reached");
            return Err(BrokerError::upstream("the environment's runner is not one the broker is configured with"));
        }
        let gone = self
            .db()
            .delete_env(client, name, now_ms())?
            .ok_or_else(|| BrokerError::not_found("environment"))?;
        let t = std::time::Instant::now();
        self.settle_owed(&gone.runner, &gone.vm_id, gone.logs_until).await;
        Ok((gone, t.elapsed()))
    }

    /// A slot for one long call of `client`'s: a call a client holds open as
    /// long as a command runs, its reader reads, or an inbound `/stream` stays
    /// open. Held until the call ends however it ends (the permit rides in the
    /// stream's `Finish` / `StreamFinish`), and refused at once when the client
    /// has `long_calls_max` open: never queued. The broker's own calls
    /// (watchers, timeouts, the sweep) take none, so nothing a client holds
    /// can make its network cut or an idle stop wait.
    pub(crate) fn long_call(
        &self,
        client: &str,
    ) -> Result<places::Place, BrokerError> {
        // The size the places were full at, not the config's: the two are of one version but
        // for the moment of a swap, and the refusal says the number it was judged by.
        self.long[client].try_take().map_err(|max| {
            BrokerError::quota_cap(
                format!(
                    "{client} is at its long_calls_max ({max}): that many calls are already held \
                     open (an attached command's stream, a status being waited on, a logs stream, \
                     a file read). Wait for one to end."
                ),
                error::cap::LONG_CALLS,
                None,
            )
        })
    }

    /// The open long calls, per client, as a gauge; set when /metrics is read.
    fn note_long_calls(&self) {
        for (client, places) in &self.long {
            let open = places.held();
            self.metrics.set(
                "hostside_long_calls",
                &[("client", client.as_str())],
                open as i64,
            );
        }
    }

    /// The creates and resumes waiting for room, per client and per `cap`, as a gauge (every
    /// client and both caps always present, 0 when none); set when /metrics is read.
    fn note_waiting_calls(&self) {
        let counts = self.waiting.counts();
        for client in self.long.keys() {
            for cap in [error::cap::RUNNING, error::cap::CAPACITY] {
                self.metrics.set(
                    "hostside_waiting_calls",
                    &[("client", client.as_str()), ("cap", cap)],
                    counts.get(&(client.clone(), cap)).copied().unwrap_or(0),
                );
            }
        }
    }

    /// A sandbox's lock. A change to a sandbox (its runner calls and the
    /// table write that records them) is made while holding it, so two
    /// changes to one sandbox take turns; the sweep takes it before acting on
    /// a row too. Waiters are served in order. Never held across a stream, a
    /// request body's read, or an upload's exchange with the guest's agent
    /// (`upload_turn`): what takes something away from a guest (a stop, a
    /// delete, a revoke, the sweep's cut) waits here only for calls whose
    /// every wait has the broker's or the runner's own limit.
    pub(crate) async fn lock(&self, id: i64) -> tokio::sync::OwnedMutexGuard<()> {
        Self::turn(&self.locks, id).await
    }

    /// The turn of an upload to a sandbox: uploads to one sandbox are sent to
    /// its agent one at a time, in order, as they were when they held the
    /// sandbox's lock, and only the one whose turn it is has its body read.
    /// This one is held across the body's arrival (the client's pace, up to
    /// `BODY_TIMEOUT`) and the exchange with the agent, whose pace the guest
    /// sets (up to `agent::UPLOAD_TIMEOUT`), and nothing but another upload to
    /// the same sandbox ever waits for it. Taken before the sandbox's lock,
    /// never while holding it.
    pub(crate) async fn upload_turn(&self, id: i64) -> tokio::sync::OwnedMutexGuard<()> {
        Self::turn(&self.uploads, id).await
    }

    async fn turn(turns: &Turns, id: i64) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut locks = turns.lock().unwrap_or_else(|e| e.into_inner());
            // Forget the locks nobody holds or waits for.
            locks.retain(|_, m| Arc::strong_count(m) > 1);
            locks.entry(id).or_default().clone()
        };
        m.lock_owned().await
    }

    /// The caller's sandbox by name: one it can see (`gone` included).
    pub(crate) fn own(&self, client: &str, name: &str) -> Result<Row, BrokerError> {
        if !rules::valid_id(name) {
            return Err(BrokerError::bad("names must match ^[A-Za-z0-9_-]+$"));
        }
        self.db()
            .one(
                &format!("agent = ?1 AND name = ?2 AND {VISIBLE}"),
                params![client, name],
            )?
            .ok_or_else(|| BrokerError::not_found("sandbox"))
    }

    pub(crate) fn row(&self, id: i64) -> Result<Row, BrokerError> {
        self.db()
            .one("id = ?1", params![id])?
            .ok_or_else(BrokerError::internal)
    }

    pub(crate) fn touch(&self, id: i64) {
        if let Err(e) = self.db().touch(id, now()) {
            error!(error = %e, "touch");
        }
    }

    /// The sweep's touch from a network read (`sweep::look`), for the session it read: nothing
    /// once the row has stopped or taken another session meanwhile (`Db::touch_session`).
    /// Whether the row was touched.
    pub(crate) fn touch_session(&self, id: i64, sid: &str) -> bool {
        match self.db().touch_session(id, sid, now()) {
            Ok(done) => done,
            Err(e) => {
                error!(error = %e, "touch");
                false
            }
        }
    }

    /// A create in flight on this row (HS-224): its `starting` row is never failed as stale by
    /// the sweep, and its guest is never taken for an orphan, for as long as the guard lives.
    #[doc(hidden)]
    pub fn creating(self: &Arc<Self>, id: i64) -> Creating {
        self.creating.lock().unwrap_or_else(|e| e.into_inner()).insert(id);
        Creating(Arc::clone(self), id)
    }

    /// Whether a create is in flight on the row.
    #[doc(hidden)]
    pub fn is_creating(&self, id: i64) -> bool {
        self.creating.lock().unwrap_or_else(|e| e.into_inner()).contains(&id)
    }

    /// An upload under way on this row: its place is kept until the guard is dropped.
    pub(crate) fn upload_active(self: &Arc<Self>, id: i64) -> UploadActive {
        *self.uploads_active.lock().unwrap_or_else(|e| e.into_inner()).entry(id).or_default() += 1;
        UploadActive(Arc::clone(self), id)
    }

    /// Whether an upload is in flight on the row.
    pub(crate) fn upload_in_flight(&self, id: i64) -> bool {
        self.uploads_active.lock().unwrap_or_else(|e| e.into_inner()).get(&id).is_some_and(|n| *n > 0)
    }

    pub(crate) fn begin_use(&self, id: i64) {
        *self.db().inflight.entry(id).or_default() += 1;
    }

    /// Ending a stream counts as use (a command's end does too: the watcher
    /// touches the row).
    pub(crate) fn end_use(&self, id: i64) {
        let mut db = self.db();
        if let Some(n) = db.inflight.get_mut(&id) {
            *n -= 1;
            if *n == 0 {
                db.inflight.remove(&id);
            }
        }
        drop(db);
        self.touch(id);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn event(
        &self,
        client: &str,
        op: &str,
        sandbox: Option<&str>,
        status: u16,
        exit: Option<i64>,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        if let Err(e) =
            self.db()
                .event(now(), client, op, sandbox, status, exit, bytes_in, bytes_out)
        {
            error!(error = %e, "event log");
        }
    }

    /// An audit row (ADR-0009): what a client asked of the broker, in the
    /// table alone. Never logged: a row that could not be stored says so by
    /// its kind.
    pub(crate) fn audit(&self, client: &str, sandbox: Option<&str>, kind: &'static str, cmd: Option<&str>, details: Value) {
        Self::audit_in(&self.db(), client, sandbox, kind, cmd, details);
    }

    /// `audit`, with the table's lock already held.
    pub(crate) fn audit_in(db: &Db, client: &str, sandbox: Option<&str>, kind: &'static str, cmd: Option<&str>, details: Value) {
        Self::audit_in_at(db, now_ms(), client, sandbox, kind, cmd, details);
    }

    /// `audit_in`, with the row's time given: a connection record's is its attempt's (HS-111).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audit_in_at(db: &Db, at_ms: i64, client: &str, sandbox: Option<&str>, kind: &'static str, cmd: Option<&str>, details: Value) {
        if let Err(e) = Self::audit_row(db, at_ms, client, sandbox, kind, cmd, details) {
            error!(kind, error = %e, "an audit row was not stored");
        }
    }

    /// `audit_in_at` with its failure given back, for the rows a session's end writes with
    /// its transition (HS-111): one transaction, so a row not stored leaves the end to retry.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audit_row(db: &Db, at_ms: i64, client: &str, sandbox: Option<&str>, kind: &'static str, cmd: Option<&str>, mut details: Value) -> rusqlite::Result<()> {
        // Trim bulky optional fields before cutting environment names for the reserved end.
        audit::fit_details(&mut details, audit::DETAILS_MAX);
        if matches!(kind, audit::kind::COMMAND | audit::kind::CREATE) {
            audit::fit_env_names(&mut details, audit::DETAILS_MAX - 1024);
        }
        // The last bound: whatever a handler put in, a row is not larger than
        // `audit::DETAILS_MAX`. Unreached once every field left is bounded on its own (the
        // strings cut, `argv` and the lists of names under their own caps): it stays as the
        // guarantee.
        let details = match details.to_string().len() {
            n if n > audit::DETAILS_MAX => json!({"details_truncated": true, "details_bytes": n}),
            _ => details,
        };
        db.audit(at_ms, client, sandbox, kind, cmd, &details)
    }

    /// A command's end, once: its audit row's outcome filled in, and
    /// `hostside_commands_total` counted. The lock is held.
    fn command_ended(&self, db: &Db, id: &str) {
        match db.command_and_client(id) {
            Ok(Some((c, client))) => {
                if let Err(e) = db.audit_end(id, &audit::command_end(&c)) {
                    error!(kind = audit::kind::COMMAND, error = %e, "an audit row's end was not stored");
                }
                let o = audit::outcome_of(&c);
                self.metrics.inc("hostside_commands_total", &[("client", client.as_str()), ("outcome", o)]);
                if c.capped { self.metrics.inc("hostside_commands_capped_total", &[("client", client.as_str())]); }
            }
            Ok(None) => {}
            Err(e) => error!(error = %e, cmd = %id, "a command's end was not read back"),
        }
    }

    /// Rows of the audit past `audit.retention_days` from `now` (unix s), gone.
    pub(crate) fn prune_audit(&self, cfg: &Config, now: i64) {
        let days = i64::from(cfg.audit.retention_days);
        let before = now.saturating_mul(1000).saturating_sub(days.saturating_mul(86_400_000));
        match self.db().audit_prune(before) {
            Ok(0) => {}
            Ok(n) => info!(rows = n, days, "audit: rows past their retention pruned"),
            Err(e) => error!(error = %e, "audit: the prune failed"),
        }
    }

    /// Queue a notice. Bodies are built from broker-made values only.
    pub(crate) fn notice(&self, client: &str, mut body: Value) {
        let t = now();
        body["at"] = rfc3339(t).into();
        // A sandbox that has ended for good is told until when its console is served: a
        // non-persistent one's `stopped` (it is deleted next), and any `done` of a delete.
        // A persistent one's `stopped` says nothing: its console lives as long as it does.
        let ends = matches!(
            (body["type"].as_str(), body["action"].as_str()),
            (Some("stopped"), _) | (Some("done"), Some("delete"))
        );
        if ends {
            let row = body["sandbox"]
                .as_str()
                .and_then(|name| self.db().one("agent = ?1 AND name = ?2", params![client, name]).ok().flatten());
            if let Some(row) = row.filter(|r| body["type"] == "done" || !r.persistent) {
                if let Some(until) = self.logs_until(row.id) {
                    body["logs_until"] = rfc3339(until).into();
                }
            }
        }
        match self.db().insert_notice(client, t, &body) {
            Ok(id) => info!(client, id, kind = %body["type"], sandbox = %body["sandbox"], "notice"),
            Err(e) => error!(error = %e, client, "notice not stored"),
        }
        if let Some(n) = self.notify.get(client) {
            n.notify_waiters();
        }
    }

    /// Caps for a new workspace (a create): the budget's running count, the
    /// client's persistent and workspace allowances, and the CPU budgets. An
    /// client with no budget has none of the budget's, and counts alone.
    /// The host's room is the runner's to refuse (`limit`, `cap: capacity`).
    pub(crate) fn check_caps(
        &self,
        cfg: &Config,
        db: &Db,
        client: &str,
        new_persistent: bool,
        arrival: u64,
    ) -> Result<(), BrokerError> {
        use error::{cap, scope};
        self.check_drain(db)?;
        let running_waiting = self.check_running(cfg, db, client, arrival)?;
        // `None`: a trusted client with no count (SPEC.md, *Trusted clients*).
        if let Some(max) = cfg.client(client).max_persistent().filter(|_| new_persistent) {
            if db.persistent_count(client)? >= max {
                return Err(BrokerError::quota_cap(
                    format!("{client} has reached its {max} persistent sandboxes"),
                    cap::PERSISTENT,
                    Some(scope::CLIENT),
                ));
            }
        }
        if let Some(max) = cfg.workspaces_cap(client) {
            let kept = db.workspaces(client)?;
            if kept >= max {
                return Err(BrokerError::quota_cap(
                    format!("{client} has {kept} sandboxes holding a disk; the cap is {max} (workspaces_max)"),
                    cap::WORKSPACES,
                    Some(scope::CLIENT),
                ));
            }
        }
        self.check_queues(running_waiting, cfg.runner(client), arrival)
    }

    /// Whether `client` may protect one more sandbox: its `protected_max`.
    pub(crate) fn check_protect_cap(cfg: &Config, db: &Db, client: &str) -> Result<(), BrokerError> {
        use error::{cap, scope};
        // A client that may not keep sandboxes has none to protect: its limit is 0, as
        // `/v1/status` says (null), so a sandbox cannot be protected that it could not unprotect.
        let a = cfg.client(client);
        // `None`: a trusted client that may keep sandboxes, with no count.
        let max = if a.persistent_allowed { a.protected_max() } else { Some(0) };
        let n = db.protected_count(client)?;
        if let Some(max) = max.filter(|&max| n >= max) {
            let msg = if max == 0 {
                format!("{client} may protect none: its protected_max is 0, or it may not keep sandboxes")
            } else {
                format!("{client} has reached its {max} protected sandboxes")
            };
            return Err(BrokerError::quota_cap(
                msg,
                cap::PROTECTED,
                Some(scope::CLIENT),
            ));
        }
        Ok(())
    }

    /// Whether an unprotected sandbox of `client` fits among its kept ones: a protected one is
    /// not counted against `max_persistent`, so unprotecting is a keep and is held to it.
    pub(crate) fn check_unprotect_cap(cfg: &Config, db: &Db, client: &str) -> Result<(), BrokerError> {
        use error::{cap, scope};
        // `None`: no count (a trusted client that may keep sandboxes).
        let Some(max) = cfg.client(client).max_persistent() else { return Ok(()) };
        if db.persistent_count(client)? >= max {
            let msg = if max == 0 {
                format!("{client} may keep no sandboxes (max_persistent is 0); only the operator's `hostsided control unprotect` lifts this protection")
            } else {
                format!("{client} has reached its {max} persistent sandboxes; delete one before unprotecting this (or ask the operator, whose `hostsided control unprotect` is not held to the limit)")
            };
            return Err(BrokerError::quota_cap(
                msg,
                cap::PERSISTENT,
                Some(scope::CLIENT),
            ));
        }
        Ok(())
    }

    /// Whether a `gone` sandbox whose guest is there again fits among its client's (HS-320): the
    /// kept ones, or the protected ones for one that is, and those holding a disk.
    pub(crate) fn check_return_caps(cfg: &Config, db: &Db, row: &Row) -> Result<(), BrokerError> {
        if row.protected {
            Self::check_protect_cap(cfg, db, &row.client)?;
        } else {
            Self::check_unprotect_cap(cfg, db, &row.client)?;
        }
        match cfg.workspaces_cap(&row.client) {
            Some(max) if db.workspaces(&row.client)? >= max => {
                Err(BrokerError::quota_cap(format!("{} is at its workspaces_max ({max})", row.client), error::cap::WORKSPACES, Some(error::scope::CLIENT)))
            }
            _ => Ok(()),
        }
    }

    /// Caps for a resume: the running count and the CPU budgets (a resume
    /// adds no workspace).
    pub(crate) fn check_resume_caps(&self, cfg: &Config, db: &Db, client: &str, runner: &str, arrival: u64) -> Result<(), BrokerError> {
        self.check_drain(db)?;
        let running_waiting = self.check_running(cfg, db, client, arrival)?;
        self.check_queues(running_waiting, runner, arrival)
    }

    /// The part of a create's and a resume's caps judged first: the budget's running count and
    /// its CPU. The answer is whether a call that came before this one waits for a running place,
    /// for [`check_queues`](Self::check_queues): a cap the call is over is told before that.
    fn check_running(&self, cfg: &Config, db: &Db, client: &str, arrival: u64) -> Result<bool, BrokerError> {
        use error::{cap, scope};
        let (b, name) = (cfg.budget(client), cfg.budget_name(client));
        let running_waiting = b.max_running.is_some()
            && self.queue_blocks(waiting::WaitFor::Running(name.to_string()), arrival);
        let (running, _) = db.active(Some(&cfg.budget_clients(client)))?;
        if let Some(max) = b.max_running.filter(|m| running >= *m) {
            if running_waiting {
                return Err(self.waiting_room_error(cap::RUNNING));
            }
            return Err(BrokerError::quota_cap(
                format!("cap group {name} has {running} running sandboxes; the cap is {max}"),
                cap::RUNNING,
                Some(scope::GROUP),
            ));
        }
        Self::check_cpu(cfg, db, client)?;
        Ok(running_waiting)
    }

    /// The part judged last: no call goes ahead of one that already waits for the same room.
    fn check_queues(&self, running_waiting: bool, runner: &str, arrival: u64) -> Result<(), BrokerError> {
        use error::cap;
        if running_waiting {
            return Err(self.waiting_room_error(cap::RUNNING));
        }
        if self.queue_blocks(waiting::WaitFor::Capacity(runner.to_string()), arrival) {
            return Err(self.waiting_room_error(cap::CAPACITY));
        }
        Ok(())
    }

    /// The cap group's active-CPU caps, against the ledger: ended sessions, and running ones up to
    /// the sweep's last charge.
    pub(crate) fn check_cpu(cfg: &Config, db: &Db, client: &str) -> Result<(), BrokerError> {
        use error::{cap, scope};
        let (b, name) = (cfg.budget(client), cfg.budget_name(client));
        let members = cfg.budget_clients(client);
        let t = now();
        for (c, period, key, word) in [
            (b.cpu_ms_month, "month", month(t), cap::CPU_MONTH),
            (b.cpu_ms_day, "day", day(t), cap::CPU_DAY),
        ] {
            let Some(c) = c else { continue };
            let used = db.usage(&members, &key)?;
            if used >= c {
                return Err(BrokerError::quota_cap(
                    format!("cap group {name} has used {used} ms of active CPU this {period}; the cap is {c}"),
                    word,
                    Some(scope::GROUP),
                ));
            }
        }
        Ok(())
    }

    /// Does a sandbox's stored list let the network out? Anything but deny-all
    /// does; so does a list that now counts as deny-all (a profile since removed
    /// from config, one that now stands alone): its running proxy keeps the
    /// names it was given until a call hands it others.
    pub(crate) fn off_deny_all(cfg: &Config, row: &Row) -> bool {
        crate::net_grants::now(cfg, row).off_deny_all()
    }

    pub(crate) fn client_has_caps(cfg: &Config, client: &str) -> bool {
        cfg.clients.get(client).is_some_and(ClientCfg::has_caps)
    }

    pub(crate) fn has_egress_grant(cfg: &Config, client: &str, active: &[String]) -> bool {
        cfg
            .clients
            .get(client)
            .is_some_and(|a| a.has_egress_grant(active))
    }

    /// A tainted sandbox (one holding an upload from its client) has started
    /// running off deny-all: the state `hostside_tainted_open` counts.
    /// One line as it enters that state, with names and profiles only (a list
    /// joined by `+`).
    pub(crate) fn tainted_open(&self, client: &str, sandbox: &str, list: &[String], names: &[String], how: &str) {
        // The profiles, then the sandbox's own names (host names, not secrets).
        let profile = profiles::network_text(list, names);
        warn!(client = %client, sandbox = %sandbox, profile = %profile, how, "a tainted sandbox is running off deny-all");
    }

    /// A session's end, ledgered once (the lock is held): its CPU into the
    /// ledger, less what the sweep charged while it ran; its audit row, with its usage and the names its proxy granted
    /// and refused (ADR-0009); those refusals counted by word in
    /// `hostside_proxy_refusals_total`; and the same names and caps, as the
    /// row's `network`, for its own client to read once the sandbox is gone
    /// or deleted (HS-59, ADR-0010). `cause` is the broker's word for the
    /// end (`end_reason`).
    /// A session's end as the audit keeps it (HS-59, HS-111): the usage ledgered, the
    /// network counts kept on the row, the `session` row, and, for a session that kept its
    /// connection records, one `connection` row per record at the attempt's time and a
    /// `connection_total` row when attempts were left without one. The session's row says
    /// `connections: "on"` or `"off"` (the setting the session ran with, as its guest object
    /// reports it), `connections_lost: true` when the records are not whole (the runner's
    /// answer said so, a record was not the proxy's, the answer never came, or the counts
    /// themselves were lost) and `connections_capped: true` when attempts were omitted; each
    /// left out when false. It says `usage_lost: true` when its end came with no CPU figure
    /// (no usage at all, or a CPU the runner never read), so its CPU is not known and nothing
    /// was charged for it past what the sweep charged while it ran, never an estimate (HS-230);
    /// left out when false. A failure is given back, so the caller's transaction is not
    /// committed: the end is retried, never recorded half. The metrics to count are given
    /// back to be counted once it is (`hostside_usage_lost_total` with the refusals,
    /// `Ended::count`).
    pub(crate) fn session_ended(
        &self,
        db: &Db,
        row: &Row,
        sid: &str,
        cause: &'static str,
        guest: Option<&runner::Guest>,
        connections: Option<&runner::Connections>,
    ) -> rusqlite::Result<Ended> {
        let end = guest.and_then(|g| g.last_end.as_ref());
        let usage = end.and_then(|e| e.usage.as_ref());
        // HS-230: a CPU the end does not name is not known, so it is not charged, and no
        // estimate stands in for it: what the sweep had not charged of the session while it
        // ran (all of it, when nothing was) is free against `cpu_day` and `cpu_month`, and
        // said so — the row's `usage_lost` below, and `hostside_usage_lost_total` once
        // this transaction has committed. An end whose usage exists is charged up to what
        // it reads, whatever else went with it: the runner reads the guest's cgroup at the end
        // and samples it every few seconds while it runs, so a figure that arrives is a
        // reading even where the network counts were lost (a `runner_restart` end's is the
        // last one sampled, partial at worst). A session it never read has none (HS-253).
        // The sweep may have charged the session part of it while it ran: the end charges the
        // rest, today, by the same rule (`Db::charge_cpu`), in this transaction, so a retried or
        // repeated end, or a sweep beside it, never charges a millisecond twice. An end with no
        // figure charges nothing more, and what was charged stays.
        let cpu_ms = usage.and_then(|u| u.cpu_usec).map(|c| c / 1000);
        match cpu_ms {
            Some(ms) => {
                db.charge_cpu(row.id, sid, &row.client, &day(now()), ms)?;
            }
            None => warn!(client = %row.client, sandbox = %row.name, "an ended session whose CPU is not known; not charged past the sweep's last charge"),
        }
        let (names, refused) = audit::names(usage.map_or(&Value::Null, |u| &u.names));
        let (caps, cap_refused) = audit::caps(usage.map_or(&Value::Null, |u| &u.caps));
        // Each list within its own bound, so the row's last bound (`audit_in`) never has to
        // replace the session, its end and its usage because a guest asked for long names.
        let names = audit::fit(names, audit::NAMES_BYTES_MAX);
        let caps = audit::fit(caps, audit::CAPS_BYTES_MAX);
        // An end without usage (a guest the runner lost), or whose counts were lost (its
        // runner's restart under it, a proxy that never gave them, a clear the gateway never
        // acked), keeps none: the earlier session's goes, so a read never takes it for this
        // one's, and lost counts are never served as none.
        let network = usage.filter(|u| !u.counts_lost).map(|_| json!({"names": names, "caps": caps}).to_string());
        if let Err(e) = db.set_network(row.id, network.as_deref()) {
            error!(error = %e, "a session's network counts not kept");
        }
        let mut details = json!({
            "session": sid,
            "end": Self::end_reason(cause, guest),
            "runner_reason": end.map(|e| e.reason.as_str()),
            "usage": Self::usage_json(&usage.cloned()),
        });
        let counts_lost = usage.is_none_or(|u| u.counts_lost);
        if counts_lost {
            // Counts that were not all read, or none at all (an end without usage): none of
            // them, so the record never says the session asked for nothing (HS-59).
            details["counts_lost"] = json!(true);
        } else {
            details["names"] = names;
            if !caps.as_object().is_none_or(|m| m.is_empty()) {
                details["caps"] = caps;
            }
        }
        if cpu_ms.is_none() {
            // HS-230: no CPU, no charge: the row says so, a null in its usage would not.
            details["usage_lost"] = json!(true);
        }
        // HS-111: the setting the session ran with, as the runner's guest object reports it
        // (never the config as it stands now). A boot that was asked the setting and ran
        // without it (a proxy from before, under a runner that then starts the session off)
        // is off and lost: asked for, not honored, never read as a complete empty record.
        let on = guest.is_some_and(|g| g.audit_connections);
        details["connections"] = json!(if on { "on" } else { "off" });
        let mut records = None;
        if on {
            let r = match connections {
                Some(c) => audit::connections(c, sid),
                None => {
                    warn!(client = %row.client, sandbox = %row.name, "a session's connection records could not be read: its session row says lost");
                    audit::Records { rows: Vec::new(), total: None, lost: true, capped: false }
                }
            };
            // Lost with the counts, too: the same runner restart under the guest loses both.
            if r.lost || counts_lost {
                details["connections_lost"] = json!(true);
            }
            if r.capped {
                details["connections_capped"] = json!(true);
            }
            records = Some(r);
        } else if row.audit_asked {
            warn!(client = %row.client, sandbox = %row.name, "a session asked the connection setting ran without it: its session row says off and lost");
            details["connections_lost"] = json!(true);
        }
        Self::audit_row(db, now_ms(), &row.client, Some(&row.name), audit::kind::SESSION, None, details)?;
        if let Some(r) = records {
            for (at, m) in r.rows {
                Self::audit_row(db, at, &row.client, Some(&row.name), audit::kind::CONNECTION, None, Value::Object(m))?;
            }
            // The total's row only when attempts were omitted: at the earliest start among them.
            if let Some((at, m)) = r.total.filter(|(_, m)| m["count"].as_i64() > Some(0)) {
                Self::audit_row(db, at, &row.client, Some(&row.name), audit::kind::CONNECTION_TOTAL, None, Value::Object(m))?;
            }
        }
        let refused = refused.into_iter().map(|(w, n)| (w, i64::try_from(n).unwrap_or(i64::MAX))).collect();
        let cap_refused = cap_refused.into_iter().map(|(w, n)| (w, i64::try_from(n).unwrap_or(i64::MAX))).collect();
        Ok(Ended { client: row.client.clone(), refused, cap_refused, usage_lost: cpu_ms.is_none() })
    }

    /// A session's usage as `/v1`'s stop answer has it.
    pub(crate) fn usage_json(u: &Option<runner::Usage>) -> Value {
        json!({
            "active_cpu_ms": u.as_ref().and_then(|u| u.cpu_usec).map(|c| c / 1000),
            "cpu_wait_ms": u.as_ref().and_then(|u| u.cpu_wait_usec).map(|c| c / 1000),
            "mem_peak_bytes": u.as_ref().and_then(|u| u.mem_peak_bytes),
            "duration_ms": u.as_ref().map(|u| u.duration_ms),
            "ingress_bytes": u.as_ref().map(|u| u.ingress_bytes),
            "egress_bytes": u.as_ref().map(|u| u.egress_bytes),
        })
    }

    /// The word a session's end is counted under: the runner's, where its
    /// `last_end` says the guest ended on its own or under it (a deadline, a
    /// crash, the host's OOM killer, a kill at the grace's end, a restart), else `cause`, the
    /// broker's reason for the stop it made or saw (a clean `halt`).
    pub(crate) fn end_reason(cause: &'static str, guest: Option<&runner::Guest>) -> &'static str {
        match guest.and_then(|g| g.last_end.as_ref()).map(|e| e.reason.as_str()) {
            Some("deadline") => end::TIMEOUT,
            Some("crash" | "killed") => end::CRASH,
            Some("out_of_memory") => end::OUT_OF_MEMORY,
            Some("runner_restart") => end::HOST_RESTART,
            Some("halt") | None => cause,
            Some(_) => end::OTHER,
        }
    }

    /// The `reason` of the `stopped` notice for an end the runner reports as `reason`, and so
    /// the word of [`stopped`](crate::stopped) it is told by: a deadline is `timeout`, a crash or
    /// a kill at the grace's end is `crash`, the host's OOM killer is `out_of_memory`, a runner's
    /// restart is `host_restart`, and a halt the broker did not make is `sweep`. `None` for a word
    /// the broker does not know (a runner from after it), and for none: no notice is sent.
    pub(crate) fn runner_word(reason: &str) -> Option<&'static str> {
        match reason {
            "deadline" => Some(stopped::TIMEOUT),
            "crash" | "killed" => Some(stopped::CRASH),
            "out_of_memory" => Some(stopped::OUT_OF_MEMORY),
            "runner_restart" => Some(stopped::HOST_RESTART),
            "halt" => Some(stopped::SWEEP),
            _ => None,
        }
    }

    /// Why a row this stop leaves `stopped` is stopped: its `stopped_reason`, and the `reason`
    /// of the notice the stop sends, which the caller sends with this word and no other, so the
    /// two cannot disagree. `told` is the caller's own word for a guest it stopped (`idle`,
    /// `sweep`, `control`; `stop` for the client's own stop, which sends none; none for a delete).
    /// `own_end` says no stop was asked: the sweep found the guest stopped, and the end is the
    /// guest's to name. So:
    /// - the runner's `last_end` names an end of the guest's own or under it (a deadline, a crash,
    ///   the OOM killer, a restart): that word ([`App::runner_word`]), whichever call sees it, a
    ///   client's stop included, so a crash is never shown as `stop`;
    /// - a `halt`, the broker's own stop: `told`; and so is a `killed` after a stop that was
    ///   asked here, whose grace ran out: it was meant, and is not a crash to start again after;
    /// - a word the broker does not know (a runner from after it): `None`, whoever asked, for the
    ///   broker cannot say it was its own stop (the metric says `other`);
    /// - no `last_end` at all: `told` for a stop the broker made and the runner answered, `None`
    ///   for an end nobody named.
    pub(crate) fn stopped_word(told: Option<&'static str>, own_end: bool, guest: Option<&runner::Guest>) -> Option<&'static str> {
        match guest.and_then(|g| g.last_end.as_ref()).map(|e| e.reason.as_str()) {
            Some("halt") => told,
            Some("killed") if !own_end => told,
            Some(r) => Self::runner_word(r),
            None if own_end => None,
            None => told,
        }
    }

    /// The structured line paired with every counted session end. `reason` keeps the runner's
    /// word only when recognized; `cause` is the closed end vocabulary used by the metric.
    fn log_stopped(sandbox: Option<(&str, &str)>, guest_id: Option<&str>, cause: &'static str, guest: Option<&runner::Guest>) {
        let reason = guest
            .and_then(|g| g.last_end.as_ref())
            .map(|e| match e.reason.as_str() {
                "deadline" | "crash" | "out_of_memory" | "killed" | "runner_restart" | "halt" => e.reason.as_str(),
                _ => "other",
            })
            .unwrap_or("halt");
        let cause = Self::end_reason(cause, guest);
        if let Some((client, sandbox)) = sandbox {
            info!(client, sandbox, reason, cause, "stopped");
        } else if let Some(guest_id) = guest_id {
            info!(guest = guest_id, reason, cause, "stopped");
        } else if let Some(guest) = guest {
            info!(guest = %guest.id, reason, cause, "stopped");
        } else {
            info!(reason, cause, "stopped");
        }
    }

    /// A session's end, counted and logged once: `hostside_guest_ends_total`.
    pub(crate) fn count_end(&self, cause: &'static str, guest: Option<&runner::Guest>, sandbox: Option<(&str, &str)>, guest_id: Option<&str>) {
        let reason = Self::end_reason(cause, guest);
        self.metrics.inc("hostside_guest_ends_total", &[("reason", reason)]);
        Self::log_stopped(sandbox, guest_id, cause, guest);
    }

    /// A guest the runner says ended (a stop, a deadline, a crash): the row
    /// to stopped exactly once per session, with why ([`App::stopped_word`]), its usage ledgered, its kept
    /// workspace's size and expiry recorded, its running commands lost, and
    /// the end counted under `cause` (`end_reason`). Returns whether this
    /// call made the transition.
    pub(crate) fn stopped(&self, row: &Row, sid: &str, guest: Option<&runner::Guest>, cause: &'static str, told: Option<&'static str>, connections: Option<&runner::Connections>) -> rusqlite::Result<bool> {
        self.stopped_held(row, sid, guest, cause, Self::stopped_word(told, true, guest), false, connections)
    }

    /// `stopped`, the row's hold set in the write that records the stop when `hold`.
    /// `connections` is what `connections_of` read of the guest's records (HS-111): `None`
    /// for a session that kept none, and for one whose records could not be read, which
    /// `session_ended` then records as lost. `why` is the row's `stopped_reason`, as
    /// [`App::stopped_word`] gives it; a caller that sends a notice sends that word.
    ///
    /// `Ok(true)`: this call made the transition, end and rows together. `Ok(false)`: the row
    /// no longer ran the session (another path recorded its end, or it changed meanwhile);
    /// nothing was written. `Err`: the transaction failed and is rolled back whole (HS-111:
    /// never half an end), so the row runs on and the end is retried; a caller that would
    /// let the guest or its records go after a stop (a delete, a start) must not take the
    /// `Err` for a stop that succeeded.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stopped_held(&self, row: &Row, sid: &str, guest: Option<&runner::Guest>, cause: &'static str, why: Option<&'static str>, hold: bool, connections: Option<&runner::Connections>) -> rusqlite::Result<bool> {
        let db = self.db();
        let t = now_ms();
        let end = guest.and_then(|g| g.last_end.as_ref());
        // The commands the stop ends: `lost`, each counted once below.
        let lost = db.running_of_session(row.id, sid).unwrap_or_default();
        // One transaction (HS-111): the transition, the session's rows and the ledger
        // together, so a row not stored leaves the row running, and the end is retried (the
        // transaction is rolled back as it is dropped).
        let done: rusqlite::Result<Option<Ended>> = (move || {
            let tx = db.conn.unchecked_transaction()?;
            match db.mark_stopped(row.id, sid, t, hold, why)? {
                true => {
                    for id in &lost {
                        self.command_ended(&db, id);
                    }
                    let ended = self.session_ended(&db, row, sid, cause, guest, connections)?;
                    let (size, expires) = match (row.persistent, end) {
                        (true, Some(e)) => (
                            guest.map(|g| g.disk_used_bytes),
                            // `snapshot_expiry_ms` 0 (the default since time
                            // expiry became opt-in; a config's max could make
                            // one under the clamp too) means no expiry: clear
                            // whatever stands, stale from an older binary
                            // included.
                            match row.snapshot_expiry_ms {
                                Some(ms) if ms > 0 => Some(e.at_ms.saturating_add(ms)),
                                _ => None,
                            },
                        ),
                        // Not a persistent stop we can recompute: leave what
                        // stands.
                        _ => (None, row.snapshot_expires),
                    };
                    db.workspace_left(row.id, size, expires)?;
                    tx.commit()?;
                    Ok(Some(ended))
                }
                false => Ok(None),
            }
        })();
        match done {
            Ok(Some(ended)) => {
                ended.count(&self.metrics);
                self.cmd_ended.notify_waiters();
                self.count_end(cause, guest, Some((&row.client, &row.name)), None);
                self.room_freed_by(&row.client, row.runner.as_deref(), None);
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => {
                error!(error = %e, "a session's end was not recorded: the row runs on, and the end is retried");
                Err(e)
            }
        }
    }

    /// A stray guest's end (HS-111; SPEC.md, *Sweep*): a guest the runner ran that the table
    /// did not count as running, so there is no transition to make and no row state changes
    /// (the row is `stopped`, `failed` or `gone` as it was, as ever for a stray). The session's
    /// row, its connection rows and the ledger are one transaction, as any end's are, and
    /// inside it nothing is written when the audit already holds this session's end
    /// (`Db::session_end_recorded`): a retry after a failure, or a delete that did not go
    /// through, never writes or ledgers twice. HS-251: the boot mark on the row
    /// (`boot_asked_ms`) is cleared in that same transaction, also when the end is already in
    /// the audit (its earlier writer may have died before its clear), so a mark never outlives
    /// the end it was waiting for: a clear that fails commits nothing, and the end does not
    /// count as written — a session can never be in the audit with a mark left to charge it a
    /// second time after the audit's rows are pruned. `Ok(true)`: written now, and counted
    /// with it. `Ok(false)`: already there; nothing written, nothing counted, the mark
    /// settled. `Err`: nothing written (rolled back whole); the guest and the row are left as
    /// they are for the next pass.
    pub(crate) fn stray_ended(&self, row: &Row, sid: &str, guest: &runner::Guest, cause: &'static str, connections: Option<&runner::Connections>) -> rusqlite::Result<bool> {
        let db = self.db();
        let done: rusqlite::Result<Option<Ended>> = (move || {
            let tx = db.conn.unchecked_transaction()?;
            let recorded = db.session_end_recorded(&row.client, &row.name, sid)?;
            // HS-251: the mark goes with the end, in this one transaction, whichever arm runs.
            // A boot whose answer was lost ran on the image the guest now names (HS-257). The row keeps
            // why that end stopped it, as any end's stop does: the stray's is its last session, and a
            // `gone` row's word shows once it comes back `stopped`.
            let why = Self::stopped_word(Some(stopped::SWEEP), true, Some(guest));
            db.stray_boot_settled(row.id, guest.image.as_deref(), why)?;
            let ended = match recorded {
                true => None,
                false => Some(self.session_ended(&db, row, sid, cause, Some(guest), connections)?),
            };
            tx.commit()?;
            Ok(ended)
        })();
        match done {
            Ok(Some(ended)) => {
                ended.count(&self.metrics);
                self.count_end(cause, Some(guest), Some((&row.client, &row.name)), None);
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => {
                error!(client = %row.client, sandbox = %row.name, error = %e, "a stray guest's end was not recorded; the row is left as it is (an abandoned guest is tried again)");
                Err(e)
            }
        }
    }

    /// Stop a row's guest for the client's stop and for every delete: the
    /// runner ends it and answers its `last_end`; the row is stopped, with why
    /// ([`App::stopped_word`]`: `told` for a halt), and the
    /// usage ledgered once, the end counted under `cause`. The answer's
    /// `usage` and the end's reason come back.
    ///
    /// The stop may find the guest already ended on its own (its deadline, a
    /// crash, the runner's restart) before a sweep recorded it. The runner
    /// refuses that stop (`conflict`, docs/runner.md), so the guest is read,
    /// and its `last_end` is the end recorded, as the sweep would record it
    /// (HS-96). The reason that comes back is then that end's: the guest's own,
    /// or `halt` when an earlier stop that got no answer was what ended it. With it comes the
    /// word the row keeps ([`App::stopped_word`]).
    pub(crate) async fn stop_session(
        &self,
        row: &Row,
        cause: &'static str,
        told: Option<&'static str>,
    ) -> Result<(Value, Option<&'static str>, runner::Guest), BrokerError> {
        self.stop_session_held(row, cause, told, false, true).await
    }

    /// `stop_session`, with the hold recorded by the stop's own write when
    /// `hold`. `take_ended` says what a stop the runner refuses for a stopped
    /// guest is: with it, the end that guest had (`stop_session`); without it,
    /// a stop that failed (`stop_row_held`), as `broker_not_running`: no fault
    /// of the broker's, and logged as none (HS-97).
    pub(crate) async fn stop_session_held(
        &self,
        row: &Row,
        cause: &'static str,
        told: Option<&'static str>,
        hold: bool,
        take_ended: bool,
    ) -> Result<(Value, Option<&'static str>, runner::Guest), BrokerError> {
        let runner = self.runner_of(row)?;
        let id = row.vm_id.clone().ok_or_else(BrokerError::internal)?;
        // A stop the runner refused because the guest had ended is read back: its `last_end`
        // names the end, as a stop's answer does.
        let (guest, already_ended) = match runner.stop(&id).await {
            Ok(g) => (g, false),
            Err(e) => {
                // `conflict` is the runner's word for a guest it will not stop because it
                // is not running. Only one that reads back `stopped` is an end to record;
                // any other state, and every other refusal, is answered as before.
                let conflict = matches!(&e, runner::RunnerError::Refused { code, .. } if code == "conflict");
                let seen = match take_ended && conflict {
                    true => Some(runner.get(&id).await.map_err(|e| self.runner_err(row, e, "a stop"))?),
                    false => None,
                };
                if !take_ended && conflict && self.guest_ended(row, &e).await {
                    return Err(BrokerError::not_running(row));
                }
                match seen {
                    Some(g) if g.state == "stopped" => (g, true),
                    _ => return Err(self.runner_err(row, e, "a stop")),
                }
            }
        };
        let sid = row.session_id.clone().unwrap_or_default();
        // HS-111: the records of a session that kept them, read while the guest is stopped
        // and before the row is stopped, which writes their rows exactly once with the end.
        let connections = self.connections_of(row, runner, &guest).await;
        // The end's transaction failed: the row runs on and the end is retried (the sweep's,
        // or a stop asked again), so this is not answered as a stop that succeeded, which a
        // delete or a start would follow by letting the guest and its records go (HS-111).
        // `Ok(false)`: the row no longer ran the session, its end recorded by another path.
        // A stop the runner refused did not end it: the word is the one the sweep would have
        // written had it come first, `sweep` for a halt (a stop that got no answer).
        let why = match already_ended {
            true => Self::stopped_word(told.map(|_| stopped::SWEEP), true, Some(&guest)),
            false => Self::stopped_word(told, false, Some(&guest)),
        };
        self.stopped_held(row, &sid, Some(&guest), cause, why, hold, connections.as_ref()).map_err(|_| BrokerError::internal())?;
        let usage = Self::usage_json(&guest.last_end.as_ref().and_then(|e| e.usage.clone()));
        Ok((usage, why, guest))
    }

    /// Whether the row's guest is `stopped`, after the runner refused a call with the `conflict`
    /// `e`: by its reason, or as the guest reads from its runner after any other (it may have ended
    /// since, HS-272). `false` when the runner cannot say.
    pub(crate) async fn guest_ended(&self, row: &Row, e: &runner::RunnerError) -> bool {
        if e.conflict_reason() == Some(runner::RefusalReason::Stopped) {
            return true;
        }
        let Ok(runner) = self.runner_of(row) else { return false };
        matches!(runner.get(row.vm_id.as_deref().unwrap_or("")).await, Ok(g) if g.state == "stopped")
    }

    /// A stopped guest's connection records (HS-111), when its session kept them: read from
    /// the runner through `runner` (the one that has the guest, which a row seen by the sweep
    /// may name otherwise than its own). `None` for a session that kept none, and when the
    /// runner did not answer: the end goes on, and the session's total row says `lost`. The
    /// guest is read stopped, so the runner's route answers; an answer that does not read is
    /// the same as none.
    pub(crate) async fn connections_of(&self, row: &Row, runner: &runner::Runner, guest: &runner::Guest) -> Option<runner::Connections> {
        if !guest.audit_connections {
            return None;
        }
        let id = &guest.id;
        match runner.connections(id).await {
            Ok(c) => Some(c),
            Err(e) => {
                // The runner's code and message are its own strings (a taken runner could write
                // anything, a hostname included), so the log has the shape of the failure alone:
                // the HTTP status, and a category that is the broker's own word (SPEC.md,
                // *Connection audit*: no arbitrary runner-provided string is logged).
                let (category, status) = e.shape();
                warn!(client = %row.client, sandbox = %row.name, category, status = status.unwrap_or(0), "a stopped guest's connection records were not read; the session's row says lost");
                None
            }
        }
    }

    /// A runner call on a row's guest that failed, by the table in
    /// SPEC.md, *Refusals*: a guest the runner does not have makes
    /// the row `gone` (as the sweep would, with its notice) and the call
    /// `broker_not_found`; the rest is `runner::map_err`.
    pub(crate) fn runner_err(&self, row: &Row, e: runner::RunnerError, what: &str) -> BrokerError {
        match e {
            runner::RunnerError::Refused { code, .. } if code == "not_found" => self.guest_missing(row),
            e => runner::map_err(e, what),
        }
    }

    /// For the tests: `guest_missing` for the named sandbox as a caller that
    /// read the row when it had `seen_status` would call it.
    #[doc(hidden)]
    pub fn guest_missing_as_seen(&self, client: &str, name: &str, seen_status: &str) {
        let mut row = self.db().one("agent = ?1 AND name = ?2", params![client, name]).unwrap().expect("a row");
        row.status = seen_status.to_string();
        let _ = self.guest_missing(&row);
    }

    /// The runner does not have the row's guest: the row is `gone`, and the call
    /// `broker_not_found`, whichever call made the move.
    pub(crate) fn guest_missing(&self, row: &Row) -> BrokerError {
        self.mark_gone(row);
        BrokerError::not_found("sandbox")
    }

    /// The row to `gone`, for a call's runner that did not have the guest and for the sweep's
    /// reconcile: counted, logged and told to the client once, by the call that moves it.
    /// Returns whether this one did; a write the database does not take moves nothing, and the
    /// next pass finds the row again.
    ///
    /// No end is recorded for such a session (HS-230): no `session` audit row and no ledger
    /// entry — the audit shows only what it held before, and the metric
    /// `hostside_usage_lost_total` (counted here, once, at the transition) with
    /// `hostside_guest_ends_total{reason="gone"}` is what says its CPU went uncharged.
    pub(crate) fn mark_gone(&self, row: &Row) -> bool {
        // The end is counted by the transition that makes it, never by the
        // caller's copy of the row, which a watcher or the sweep may have
        // moved on (a `stopped` row's end is already counted): only the
        // UPDATE that finds the row `running` counts, once. That session
        // ended without counts: an earlier one's are not kept for it
        // (SPEC.md, *The network counts*).
        let marked = self.db().mark_gone(row.id, row.session_id.as_deref());
        let (ran, other) = match marked {
            Ok(m) => m,
            Err(e) => {
                error!(client = %row.client, sandbox = %row.name, error = %e, "the runner no longer has this sandbox's guest, and its row was not marked gone");
                return false;
            }
        };
        if ran + other == 0 {
            return false;
        }
        if ran == 1 {
            self.count_end(end::GONE, None, Some((&row.client, &row.name)), None);
            self.metrics.inc("hostside_usage_lost_total", &[]);
        }
        self.room_freed_by(&row.client, row.runner.as_deref(), None);
        warn!(client = %row.client, sandbox = %row.name, "the runner no longer has this sandbox's guest; it is gone");
        let body = json!({"type": "stopped", "reason": "sweep", "sandbox": row.name, "persistent": row.persistent});
        self.notice(&row.client, body);
        true
    }

    /// Fail closed: the guest may hold a network or grants its row does not say, so it is
    /// stopped, the client told (`reason`: `sweep`, or `control` for an operator's revoke), and
    /// a sandbox that is not persistent deleted. `false`: this call did not stop it (`stop_row`),
    /// and nothing was said; what that means is the caller's to log and answer. The notice says
    /// the row's word, which is `reason` unless the runner's answer names an end of the guest's own.
    pub(crate) async fn stop_fail_closed(&self, row: &Row, reason: &'static str) -> bool {
        let Some(word) = self.stop_row(row, end::CUT_NETWORK, Some(reason)).await else {
            return false;
        };
        let body = json!({"type": "stopped", "reason": word, "sandbox": row.name, "persistent": row.persistent});
        self.notice(&row.client, body);
        self.after_stop(row).await;
        true
    }

    /// The broker's own stops (the sweep's, a fail-closed stop, the control
    /// socket's), which only need to know whether this call stopped the guest.
    /// Each caller then tells the client that the broker stopped it (`told`: `idle`,
    /// `sweep`, `control`), which would be false of a guest that had ended on
    /// its own. So a stop the runner refuses for a stopped guest is a stop
    /// that failed here: that end comes to the row by the sweep, with its own
    /// reason and notice, as the callers are written to expect. `Some(word)`:
    /// stopped, and the word the row keeps ([`App::stopped_word`]), which the caller's notice says.
    pub(crate) async fn stop_row(&self, row: &Row, cause: &'static str, told: Option<&'static str>) -> Option<&'static str> {
        self.stop_row_held(row, cause, told, false).await
    }

    pub(crate) async fn stop_row_held(&self, row: &Row, cause: &'static str, told: Option<&'static str>, hold: bool) -> Option<&'static str> {
        match self.stop_session_held(row, cause, told, hold, false).await {
            Ok((_, why, _)) => why,
            Err(e) if e.code == "broker_not_running" => {
                info!(client = %row.client, sandbox = %row.name, "not stopped: the guest had ended on its own; the sweep records its end");
                None
            }
            Err(e) => {
                warn!(client = %row.client, sandbox = %row.name, code = e.code, "stop failed");
                None
            }
        }
    }

    /// The `stopped` notice for a guest that ended on its own, by the
    /// runner's reason: [`App::runner_word`], which is also the word the row keeps
    /// ([`App::stopped_word`]), so notice and row agree. Nothing for a reason the broker does not
    /// know.
    pub(crate) fn notice_ended(&self, row: &Row, reason: &str) {
        let Some(word) = Self::runner_word(reason) else { return };
        self.notice_stopped(row, word);
    }

    /// The `stopped` notice with the row's own word.
    pub(crate) fn notice_stopped(&self, row: &Row, reason: &'static str) {
        let body = json!({"type": "stopped", "reason": reason, "sandbox": row.name, "persistent": row.persistent});
        self.notice(&row.client, body);
    }

    /// The row's `logs_until` (unix s): the one it has, else now plus `[logs] retention_secs`,
    /// written once. `None` only when the table cannot be read or written (logged).
    pub(crate) fn logs_until(&self, id: i64) -> Option<i64> {
        let at = now().saturating_add(i64::try_from(self.cfg().logs.retention_secs).unwrap_or(i64::MAX));
        match self.db().logs_until(id, at) {
            Ok(until) => until,
            Err(e) => {
                error!(error = %e, "logs_until not written");
                None
            }
        }
    }

    /// What a delete of the row asks the runner to keep its console until (unix ms): the
    /// row's `logs_until`. A create the client never heard the name of keeps nothing.
    fn keep_until_ms(&self, row: &Row, cause: &'static str) -> Option<i64> {
        if matches!(cause, end::CREATE_FAILED | end::CREATE_UNDONE) {
            return None;
        }
        self.logs_until(row.id).map(|s| s.saturating_mul(1000))
    }

    /// What follows any stop: a non-persistent sandbox has nothing to resume,
    /// so its guest and row are deleted; a persistent one keeps its workspace.
    /// Its console is kept for `[logs] retention_secs` (its `logs_until`).
    pub(crate) async fn after_stop(&self, row: &Row) {
        if row.persistent {
            return;
        }
        if self.delete_guest(row, self.keep_until_ms(row, end::STOP)).await {
            let _ = self.db().set_status(row.id, "deleted");
            if let Some(runner) = row.runner.as_deref() {
                self.capacity_freed(runner);
            }
            info!(client = %row.client, sandbox = %row.name, "deleted after its stop (not persistent)");
        }
    }

    /// `after_stop` in the background, after the configured settle delay.
    pub(crate) fn spawn_after_stop(self: &Arc<Self>, row: Row) {
        let app = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(app.cfg().sweep.delete_delay_ms)).await;
            app.after_stop(&row).await;
        });
    }

    /// `DELETE /v1/vms/{id}` on the row's guest, its console kept until `keep_until_ms`; a
    /// guest already gone counts.
    async fn delete_guest(&self, row: &Row, keep_until_ms: Option<i64>) -> bool {
        let Some(runner) = self.runner_of(row).ok() else { return false };
        let Some(id) = row.vm_id.as_deref() else { return false };
        match runner.delete(id, keep_until_ms).await {
            Ok(()) => true,
            Err(e) => {
                warn!(client = %row.client, sandbox = %row.name, code = "delete", "the runner could not delete the guest");
                let _ = e;
                false
            }
        }
    }

    /// Delete a sandbox: if it runs, its guest is stopped and the usage
    /// ledgered first (SPEC's sweep requires it), the end counted under
    /// `cause`, then the guest and the row. Its console is kept for
    /// `[logs] retention_secs` (its `logs_until`), but a failed or undone
    /// create's, whose name its client never had.
    pub(crate) async fn delete_row(&self, row: &Row, cause: &'static str) -> Result<(), BrokerError> {
        // HS-251: a boot the broker asked for and never heard back about is settled before the
        // guest's delete takes the session's records with it. A guest stopping or starting has
        // its end waited for and recorded (the settle's stop takes the guest's turn on the
        // runner); the delete itself never blocks on the settle: whatever it settled, and
        // whatever it could not, the delete goes on.
        let _ = crate::sweep::settle_boot_asked(self, row).await;
        if row.status == "running" {
            let _ = self.stop_session(row, cause, None).await?;
        }
        let runner = self.runner_of(row)?;
        let id = row.vm_id.clone().ok_or_else(BrokerError::internal)?;
        runner
            .delete(&id, self.keep_until_ms(row, cause))
            .await
            .map_err(|e| match e {
                // A slot kept for a process that survived its kill holds the guest on the
                // host: only the operator's restart lifts it, and the delete can be asked
                // again after. Any other refusal is as ever.
                runner::RunnerError::Refused { ref code, .. } if code == "slot_kept" => {
                    warn!(client = %row.client, sandbox = %row.name, what = "a delete", "the runner refused the delete: a process of a last session survived its kill and holds the slot");
                    runner::slot_kept_delete(&row.name)
                }
                e => self.runner_err(row, e, "a delete"),
            })?;
        self.db().set_status(row.id, "deleted")?;
        self.room_freed_by(&row.client, row.runner.as_deref(), None);
        Ok(())
    }

    /// A broker that starts finds what the last one left: every command the
    /// table has as running gets its timeout armed again and a watcher; one
    /// whose guest is gone, or that the agent no longer has, is `lost` (its
    /// watcher says so). Called once at start, before the first sweep.
    pub async fn rearm(self: &Arc<Self>) {
        let running: Vec<(CmdRow, Row)> = {
            let db = self.db();
            db.running_commands()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|c| db.one("id = ?1", params![c.sandbox]).ok().flatten().map(|r| (c, r)))
                .collect()
        };
        for (cmd, row) in running {
            if let Some(at) = cmd.timeout_at.filter(|_| row.status == "running") {
                // A deadline that passed while no broker ran: the table still has the command
                // running, so it is marked here, before its watcher is started and can write
                // an end (the timer's own mark is its task's, and would race the watcher's).
                if at <= now_ms() {
                    self.mark_timed_out(&cmd.id, row.id);
                }
                self.arm_timeout(&cmd.id, row.id, at, false);
            }
            // What the last broker watched is watched again, whatever their number.
            let slot = self.watch_slot(row.id, true).expect("a forced slot");
            self.spawn_watcher(row.client.clone(), row, cmd.id, cmd.kind == "detached", slot);
        }
    }

    /// Record a running command's end (a watcher, a stream or a stop): once.
    /// `code` is the exit code (128 + n for a signal), `lost` the end of a
    /// command the guest died under.
    pub(crate) fn end_command(&self, id: &str, end: &CommandEnd) -> bool {
        let db = self.db();
        match db.finish_command(id, now_ms(), end) {
            Ok(done) => {
                if done {
                    self.command_ended(&db, id);
                    drop(db);
                    self.cmd_ended.notify_waiters();
                }
                done
            }
            Err(e) => {
                error!(error = %e, cmd = %id, "command end not recorded");
                false
            }
        }
    }

    /// This command still runs, as far as the table knows, and its `timeout_ms` has passed:
    /// its row says so (`timed_out`), before the kill goes, so that no end the kill brings is
    /// written without the mark, and a broker that starts between the kill and the end finds
    /// it. The mark says the timeout was reached, not what wrote the end, and is never taken
    /// back: a kill that does not reach the guest leaves a command that reached its timeout
    /// all the same. A command whose end the table has already is not marked.
    pub(crate) fn mark_timed_out(&self, id: &str, sandbox: i64) {
        if let Err(e) = self.db().mark_timed_out(id, sandbox) {
            error!(error = %e, cmd = %id, "a command's timed_out mark was not written");
        }
    }

    /// Kill a command at its `timeout_at` (by `cmd_kill`, or a plain exec on its own
    /// connection), if it still runs then. The row is marked `timed_out` before the kill goes.
    pub(crate) fn arm_timeout(self: &Arc<Self>, id: &str, sandbox: i64, at: i64, plain: bool) {
        let id = id.to_string();
        let app = Arc::clone(self);
        tokio::spawn(async move {
            let now = now_ms();
            // Asleep only for as long as the row says `running` (`while_running`, woken by the
            // command's end and looking every `WATCH_CHECK`): the task leaves at once when the
            // command ends or the sandbox stops, not at `at` (SEC-QUOTA-02: a timer per
            // command that outlived it no longer piles up).
            let wait = async {
                if at > now {
                    tokio::time::sleep(Duration::from_millis((at - now) as u64)).await;
                }
            };
            if app.while_running(&id, sandbox, wait).await.is_none() {
                return;
            }
            let Ok(row) = app.row(sandbox) else { return };
            if row.status != "running" {
                return;
            }
            // It still runs, as far as the table knows, and its timeout has passed: marked
            // before the guest is opened for the kill, whatever becomes of the kill.
            app.mark_timed_out(&id, sandbox);
            info!(client = %row.client, sandbox = %row.name, cmd = %id, "a command reached its timeout_ms; killing it");
            let r = if plain {
                app.kill_plain(&row, &id, "SIGKILL").await
            } else {
                let opened = agent::within(agent::ANSWER_TIMEOUT, "a timeout's kill", async {
                    let runner = app.runner_of(&row).map_err(|_| agent::AgentError::Gone)?;
                    let mut a = agent::Agent::open(runner, row.vm_id.as_deref().ok_or(agent::AgentError::Gone)?).await?;
                    let k = hostside_proto::proto::CmdKill { id: id.clone(), signal: "SIGKILL".into() };
                    a.send_json(hostside_proto::proto::ty::CMD_KILL, &k).await?;
                    Ok(a)
                }).await;
                // The command's end is due even if opening or sending the kill failed.
                app.kill_sent(&row, &id, false);
                match opened {
                    Ok(mut a) => a.expect_json_prompt::<hostside_proto::proto::Ok>(hostside_proto::proto::ty::OK).await.map(|_| ()),
                    Err(e) => Err(e),
                }
            };
            if let Err(e) = &r {
                let (category, code, status) = e.shape();
                warn!(client = %row.client, sandbox = %row.name, cmd = %id, category, code = code.unwrap_or("-"), status = status.unwrap_or(0),
                      "could not kill a command at its timeout");
            }
        });
    }

    /// A SIGKILL for this command has gone to the guest's agent (its timeout's, or its
    /// owner's own): a killed command ends at once, so its end is due, and the row is not
    /// left `running`, with its watcher's place taken, for as long as the agent likes to say
    /// nothing. The end is asked for here and now, on a connection of its own (the
    /// command's watcher may be between two askings, or opening a connection), and what the
    /// agent says within `KILL_END_WAIT` of being asked is recorded as it is; so is an end
    /// another hand writes in that time. An agent that was asked and did not say the end in
    /// that time, or that took the kill and would not be asked, has the row say `lost`; the
    /// watcher goes with it (`while_running`). One asking a command at a time.
    pub(crate) fn kill_sent(self: &Arc<Self>, row: &Row, cid: &str, plain: bool) {
        let key = (row.id, cid.to_string());
        if !self.ends_due.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone()) {
            return;
        }
        let (app, row, cid) = (Arc::clone(self), row.clone(), cid.to_string());
        tokio::spawn(async move {
            use hostside_proto::proto::{self, ty};
            let said = async {
                // Bound the whole operation, including opening the agent and sending WAIT:
                // a guest that accepts SIGKILL but will not answer a new connection must not
                // extend the command's life beyond the end deadline.
                let ask_and_wait = async {
                    let asked = async {
                        let runner = app.runner_of(&row).map_err(|_| agent::AgentError::Gone)?;
                        let mut a = agent::Agent::open(runner, row.vm_id.as_deref().ok_or(agent::AgentError::Gone)?).await?;
                        a.send_json(ty::WAIT, &proto::Wait { id: cid.clone() }).await?;
                        a.expect(ty::EXIT, |_, _| Err(agent::AgentError::Bad("a frame on a wait that is not its exit"))).await
                    };
                    // A plain exec's end is said on its own stream alone: nobody to ask.
                    if plain {
                        return std::future::pending().await;
                    }
                    match asked.await {
                        Ok(payload) => payload,
                        // Another watcher may still hear the exit before the deadline.
                        Err(_) => std::future::pending().await,
                    }
                };
                tokio::time::timeout(agent::waits(KILL_END_WAIT), ask_and_wait).await.ok()
            };
            let end = match app.while_running(&cid, row.id, said).await {
                // Written by another hand meanwhile.
                None => None,
                Some(Some(payload)) => Some(proto::parse::<proto::Exit>(&payload).map_or(CommandEnd::Lost, |e| command_end(&e))),
                Some(None) => {
                    warn!(client = %row.client, sandbox = %row.name, cmd = %cid, "a command's end was not said after a SIGKILL sent to its agent: it is lost");
                    Some(CommandEnd::Lost)
                }
            };
            if let Some(end) = end {
                if app.end_command(&cid, &end) {
                    app.touch(row.id);
                    info!(client = %row.client, sandbox = %row.name, cmd = %cid, ?end, "a command ended");
                }
            }
            app.ends_due.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        });
    }

    /// The command's start is under way until what is returned is dropped.
    pub(crate) fn start_begins(self: &Arc<Self>, sandbox: i64, cid: &str) -> StartUnderWay {
        let key = (sandbox, cid.to_string());
        self.starting.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone());
        StartUnderWay { app: Arc::clone(self), key }
    }

    /// Waits until the command's start is not under way: from then on the row says how it runs,
    /// and what takes its signals (the agent, or its own connection) is there, so a kill is
    /// neither sent to one that does not have it yet nor to the wrong one.
    pub(crate) async fn start_settled(&self, sandbox: i64, cid: &str) -> Result<(), agent::AgentError> {
        let key = (sandbox, cid.to_string());
        agent::within(agent::ANSWER_TIMEOUT, "a command's start", async {
            loop {
                let settled = self.cmd_ended.notified();
                tokio::pin!(settled);
                settled.as_mut().enable();
                if !self.starting.lock().unwrap_or_else(|e| e.into_inner()).contains(&key) {
                    return Ok(());
                }
                settled.await;
            }
        })
        .await
    }

    /// Signals a plain exec on its own connection; one whose connection has gone leaves
    /// nothing to kill.
    pub(crate) async fn kill_plain(self: &Arc<Self>, row: &Row, cid: &str, signal: &str) -> Result<(), agent::AgentError> {
        self.start_settled(row.id, cid).await?;
        let key = (row.id, cid.to_string());
        let kill = self.plain_kills.lock().unwrap_or_else(|e| e.into_inner()).get(&key).and_then(|k| k.upgrade());
        let Some(kill) = kill else { return Ok(()) };
        if signal == "SIGKILL" {
            self.kill_sent(row, cid, true);
        }
        // Given up with the row: a guest that does not take the frame must not have its
        // connection held open here after the command's stream has gone.
        match self.while_running(cid, row.id, async move { kill.send(signal).await }).await {
            None | Some(Err(agent::AgentError::Gone)) => Ok(()),
            Some(r) => r,
        }
    }

    /// `fut`, for as long as the command's row says `running`: `None` once it does not (its
    /// end was written by another hand: a stream, a wait, a stop, a timeout's `lost`). The row
    /// is read when a command's end is told (`cmd_ended`) and every `WATCH_CHECK` besides.
    pub(crate) async fn while_running<T>(&self, cid: &str, sandbox: i64, fut: impl std::future::Future<Output = T>) -> Option<T> {
        tokio::pin!(fut);
        loop {
            let ended = self.cmd_ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            // A table that could not be read says nothing: the wait goes on.
            let runs = match self.db().command_on(cid, sandbox) {
                Ok(c) => c.is_some_and(|c| c.status == "running"),
                Err(_) => true,
            };
            if !runs {
                return None;
            }
            tokio::select! {
                r = &mut fut => return Some(r),
                _ = &mut ended => {}
                _ = tokio::time::sleep(agent::waits(WATCH_CHECK)) => {}
            }
        }
    }

    /// A place among a sandbox's watched commands. A watcher holds a task and a connection to
    /// the guest's agent for as long as its command runs, and the guest's agent says how long
    /// that is, so their number has a bound of the broker's own: `proto::DETACHED_MAX` a
    /// sandbox, the most detached commands an agent runs at once. `None` at the bound (the
    /// caller refuses or runs the command unwatched, as it does when the agent itself says
    /// `too_many`); `force` for the commands a broker finds running when it starts.
    pub(crate) fn watch_slot(self: &Arc<Self>, sandbox: i64, force: bool) -> Option<WatchSlot> {
        let mut w = self.watchers.lock().unwrap_or_else(|e| e.into_inner());
        let n = w.entry(sandbox).or_insert(0);
        if *n >= hostside_proto::proto::DETACHED_MAX && !force {
            return None;
        }
        *n += 1;
        Some(WatchSlot { app: Arc::clone(self), sandbox })
    }

    /// For the tests: the watchers alive, over all sandboxes.
    #[doc(hidden)]
    pub fn watchers_alive(&self) -> usize {
        self.watchers.lock().unwrap_or_else(|e| e.into_inner()).values().sum()
    }

    /// The watcher: every command is a detached agent command, and the
    /// agent's `wait {id}` answers `exit` when it ends, carrying no output, so
    /// the broker never reads output it is not streaming. The watcher records
    /// the end in the table and, for a `/v1` `detach: true` command, sends the
    /// `done` notice (a `lost` command's too, with `exit_code` null). A wait
    /// that breaks while the guest still runs is asked again, each time after
    /// a longer pause (`WATCH_RETRY` doubling to `WATCH_RETRY_MAX`); one whose guest
    /// has ended (a stop, a deadline, a crash) is the command's loss, and so is
    /// one the agent cannot answer (its `ready` of another protocol version, or
    /// no knowledge of the `wait` frame: an image and a host not of one build),
    /// since every asking would have the same answer. It takes no long-call
    /// slot.
    ///
    /// The agent is the guest's own process, so the wait has ends that are the
    /// broker's: it is held only while the command's row says `running`
    /// (`while_running`: an end written by a stream, a stop or a timeout
    /// releases it at once), any frame on it but the `exit` is a fault, and
    /// the watchers of one sandbox are at most `proto::DETACHED_MAX` (`slot`).
    pub(crate) fn spawn_watcher(self: &Arc<Self>, client: String, row: Row, cid: String, notice: bool, slot: WatchSlot) {
        let app = Arc::clone(self);
        tokio::spawn(async move {
            use hostside_proto::proto::{self, code, ty};
            let mut retry = WATCH_RETRY;
            // `None`: the row left `running` by another hand, and says how.
            let end = loop {
                if row.status != "running" || row.vm_id.is_none() {
                    break Some(CommandEnd::Lost);
                }
                let wait = async {
                    let runner = app.runner_of(&row).map_err(|_| agent::AgentError::Gone)?;
                    let mut a = agent::Agent::open(runner, row.vm_id.as_deref().unwrap_or("")).await?;
                    a.send_json(ty::WAIT, &proto::Wait { id: cid.clone() }).await?;
                    // A wait carries no output: whatever comes before the exit is not the agent's.
                    a.expect(ty::EXIT, |_, _| Err(agent::AgentError::Bad("a frame on a wait that is not its exit"))).await
                };
                let Some(r) = app.while_running(&cid, row.id, wait).await else { break None };
                match r {
                    Ok(payload) => match proto::parse::<proto::Exit>(&payload) {
                        Some(e) => break Some(command_end(&e)),
                        None => break Some(CommandEnd::Lost),
                    },
                    // The agent does not have it: the guest ended under it.
                    Err(agent::AgentError::Refused { code: c, .. }) if c == code::NO_SUCH_COMMAND => break Some(CommandEnd::Lost),
                    // No wait will ever be answered by this guest: asked again, the answer
                    // would be the same every time. The command's end is not to be heard.
                    Err(agent::AgentError::Protocol { .. }) => {
                        warn!(client = %row.client, sandbox = %row.name, cmd = %cid, "the agent is of another protocol version: the command is lost");
                        break Some(CommandEnd::Lost);
                    }
                    Err(agent::AgentError::Refused { code: c, .. }) if c == code::UNKNOWN_FRAME => {
                        warn!(client = %row.client, sandbox = %row.name, cmd = %cid, "the agent does not know the wait frame: the command is lost");
                        break Some(CommandEnd::Lost);
                    }
                    Err(e) => {
                        if !app.still_runs(&row).await {
                            break Some(CommandEnd::Lost);
                        }
                        let (category, code, status) = e.shape();
                        warn!(client = %row.client, sandbox = %row.name, cmd = %cid, category, code = code.unwrap_or("-"), status = status.unwrap_or(0),
                              again_in_secs = retry.as_secs(), "the watcher's wait broke; asking again");
                        if app.while_running(&cid, row.id, tokio::time::sleep(retry)).await.is_none() {
                            break None;
                        }
                        // A guest that breaks every wait gets asked ever more rarely.
                        retry = (retry * 2).min(WATCH_RETRY_MAX);
                    }
                }
            };
            if let Some(end) = end {
                if app.end_command(&cid, &end) {
                    app.touch(row.id);
                    info!(client = %row.client, sandbox = %row.name, cmd = %cid, ?end, "a command ended");
                }
            }
            // The end is in the table: the place is free before anyone is told of it.
            drop(slot);
            if notice {
                // The end as the table has it (a stop may have recorded it first).
                let end = app.db().command_on(&cid, row.id).ok().flatten();
                let exit_code = end.as_ref().and_then(|c| c.exit_code);
                let timed_out = end.as_ref().is_some_and(api::ended_timed_out);
                let body = json!({"type": "done", "action": "cmd_finished", "sandbox": row.name, "cmd": cid, "exit_code": exit_code, "timed_out": timed_out});
                app.notice(&client, body);
            }
        });
    }

    /// Whether a row's session still runs: the table says so, and the runner
    /// does not say otherwise (a runner that does not answer may yet).
    async fn still_runs(&self, row: &Row) -> bool {
        let Ok(now) = self.row(row.id) else { return false };
        if now.status != "running" || now.session_id != row.session_id {
            return false;
        }
        let (Ok(runner), Some(vm)) = (self.runner_of(&now), now.vm_id.as_deref()) else { return false };
        match runner.get(vm).await {
            Ok(g) => g.running(),
            Err(runner::RunnerError::Refused { code, .. }) if code == "not_found" => false,
            Err(_) => true,
        }
    }
}

/// How long a watcher whose wait broke waits before it asks again, the first time; twice as
/// long each time after, up to `WATCH_RETRY_MAX`.
const WATCH_RETRY: Duration = Duration::from_secs(2);

/// The longest a watcher waits between two askings.
const WATCH_RETRY_MAX: Duration = Duration::from_secs(60);

/// A create in flight (HS-224): made by [`App::creating`] right after the `starting` row is
/// written, and dropped when the create ends (the row promoted, failed or deleted). While it
/// lives the sweep leaves the row `starting` and its guest alone.
pub struct Creating(Arc<App>, i64);

impl Drop for Creating {
    fn drop(&mut self) {
        self.0.creating.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.1);
    }
}

/// An upload under way on a sandbox row (`PUT /files`, from the moment its turn comes to the
/// moment the guest has it or the call fails): while it lives, no switch of that sandbox's
/// profile to `allow-all` goes through (SEC-NET-07).
pub(crate) struct UploadActive(Arc<App>, i64);

impl Drop for UploadActive {
    fn drop(&mut self) {
        let mut all = self.0.uploads_active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = all.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                all.remove(&self.1);
            }
        }
    }
}

/// How often a watcher reads its command's row besides when an end is told (`cmd_ended`).
const WATCH_CHECK: Duration = Duration::from_secs(5);

/// How long an agent has to say a command's end once a SIGKILL for it has gone to it and the
/// end has been asked for, before the row says `lost`: a SIGKILL takes at once.
pub(crate) const KILL_END_WAIT: Duration = Duration::from_secs(10);

/// A watcher's place among its sandbox's (`App::watch_slot`), given back when dropped.
pub(crate) struct WatchSlot {
    app: Arc<App>,
    sandbox: i64,
}

impl Drop for WatchSlot {
    fn drop(&mut self) {
        let mut w = self.app.watchers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = w.get_mut(&self.sandbox) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                w.remove(&self.sandbox);
            }
        }
    }
}

tokio::task_local! {
    /// The id of the `/v1` call this task is serving (`Broker-Request-Id`).
    /// The runner's client sends it with every call it makes for that
    /// request, so the runner's log lines can be joined to the broker's.
    /// The broker's own work (the sweep, the watchers) has none.
    pub(crate) static REQUEST_ID: String;
}

/// `hostside_request_seconds`' and `hostside_step_seconds`'
/// buckets (`+Inf` is added): from a call that only reads the table to one
/// that runs into the runner's call limit (180 s).
pub(crate) const CALL_BUCKETS: [f64; 9] = [0.01, 0.05, 0.25, 1.0, 2.5, 5.0, 15.0, 60.0, 180.0];

/// `hostside_sweep_seconds`' buckets: a pass is a few table reads and
/// two calls a runner, and may wait 30 s for one sandbox's lock.
pub(crate) const SWEEP_BUCKETS: [f64; 7] = [0.1, 0.5, 1.0, 5.0, 15.0, 30.0, 120.0];

/// `hostside_create_seconds`'s buckets: a create's request to its
/// guest running (`+Inf` is added).
pub(crate) const CREATE_BUCKETS: [f64; 7] = [1.0, 2.0, 3.0, 5.0, 10.0, 30.0, 60.0];

impl App {
    /// A create that reached running, timed from its request.
    pub(crate) fn observe_create(&self, client: &str, secs: f64) {
        self.metrics.observe("hostside_create_seconds", &[("client", client)], secs);
    }
}

/// What an `exit` frame says, as the table keeps it.
pub(crate) fn command_end(e: &hostside_proto::proto::Exit) -> CommandEnd {
    if e.lost == Some(true) {
        return CommandEnd::Lost;
    }
    let signal = e.signal.clone().filter(|s| agent_signal(s));
    let code = e.code().or_else(|| signal.as_deref().and_then(signal_num).map(|n| 128 + n));
    CommandEnd::Exited {
        code,
        signal,
        capped: e.capped == Some(true),
        log_full: e.log_full == Some(true),
        oom: e.oom == Some(true),
    }
}

/// Whether a signal an `exit` names is one the broker keeps: a name it has a number for, or the
/// agent's own `SIGUNKNOWN` (what the agent says of every signal it has no name for: `SIGBUS`,
/// `SIGUSR1`, `SIGXCPU`, ...). What a guest's root says in their place is not kept.
pub fn agent_signal(name: &str) -> bool {
    name == "SIGUNKNOWN" || signal_num(name).is_some()
}

/// A signal's number, by name (Linux's).
pub fn signal_num(name: &str) -> Option<i64> {
    Some(match name {
        "SIGHUP" => 1,
        "SIGINT" => 2,
        "SIGQUIT" => 3,
        "SIGILL" => 4,
        "SIGTRAP" => 5,
        "SIGABRT" => 6,
        "SIGBUS" => 7,
        "SIGFPE" => 8,
        "SIGKILL" => 9,
        "SIGUSR1" => 10,
        "SIGSEGV" => 11,
        "SIGUSR2" => 12,
        "SIGPIPE" => 13,
        "SIGALRM" => 14,
        "SIGTERM" => 15,
        "SIGSTKFLT" => 16,
        "SIGCHLD" => 17,
        "SIGCONT" => 18,
        "SIGSTOP" => 19,
        "SIGTSTP" => 20,
        "SIGTTIN" => 21,
        "SIGTTOU" => 22,
        "SIGURG" => 23,
        "SIGXCPU" => 24,
        "SIGXFSZ" => 25,
        "SIGVTALRM" => 26,
        "SIGPROF" => 27,
        "SIGWINCH" => 28,
        "SIGIO" => 29,
        "SIGPWR" => 30,
        "SIGSYS" => 31,
        _ => return None,
    })
}

/// A signal's name, by number.
pub fn signal_name(n: i64) -> Option<&'static str> {
    [
        "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1",
        "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD", "SIGCONT", "SIGSTOP",
        "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH",
        "SIGIO", "SIGPWR", "SIGSYS",
    ]
    .get(n.wrapping_sub(1) as usize)
    .copied()
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Unix milliseconds, the runner's and the agent's unit.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// (year, month, day, h, m, s) in UTC, from unix seconds.
fn civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
}

pub fn rfc3339(t: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(t);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// RFC 3339 to the millisecond.
pub fn rfc3339_ms(ms: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(ms.div_euclid(1000));
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:03}Z", ms.rem_euclid(1000))
}

pub fn month(t: i64) -> String {
    let (y, m, ..) = civil(t);
    format!("{y:04}-{m:02}")
}

pub fn day(t: i64) -> String {
    let (y, m, d, ..) = civil(t);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The most connections one listener (a client's socket, the control's, the metrics port) is
/// served at once. Each is a descriptor and a task, and descriptors are the whole broker's:
/// the runner client and every other client's socket need them too. At the bound a listener's
/// next connection waits in its queue, unaccepted, until one of its own ends: what a client
/// can use up is the listener it reached.
const CONNS_MAX: usize = 256;

/// How long a connection may take to send a request's head, counted from when the broker
/// starts to wait for one: a connection that says nothing, or stays idle between two requests
/// for this long, is closed (a client with a kept-alive connection opens another).
const HEAD_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a request's body may take to arrive whole, once its head has.
pub(crate) const BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// The most places a client's uploads have for a body at once, whatever its `workspaces_max`:
/// a config may write "no cap" as a number no semaphore takes.
const UPLOAD_PLACES_MAX: i64 = 4096;

/// The places a client's uploads have for a body at once: as many as it may have sandboxes
/// (`api::Ctx::uploads`), within `UPLOAD_PLACES_MAX`. The cap on sandboxes itself is as
/// configured.
fn upload_places(workspaces_max: i64) -> usize {
    workspaces_max.clamp(1, UPLOAD_PLACES_MAX) as usize
}

/// Accepts only peers whose uid is the one configured for this socket.
struct PeerChecked {
    inner: UnixListener,
    uid: u32,
    client: String,
}

/// What `serve` takes connections from: a client's or the control's socket (peers of its uid
/// alone), or the metrics port.
trait Accepts: Send + 'static {
    type Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;
    fn accept(&mut self) -> impl std::future::Future<Output = Self::Io> + Send;
}

impl Accepts for TcpListener {
    type Io = tokio::net::TcpStream;
    async fn accept(&mut self) -> Self::Io {
        loop {
            match TcpListener::accept(self).await {
                Ok((s, _)) => return s,
                Err(e) => {
                    warn!(error = %e, "metrics: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// A connection and its place among its listener's (`CONNS_MAX`), given back when the
/// connection is dropped: by the server at its end, or by whoever holds it after an upgrade.
struct Counted<T> {
    io: T,
    _place: tokio::sync::OwnedSemaphorePermit,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counted<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Serves one listener: what `axum::serve` does here (HTTP/1, upgrades), with the two bounds it
/// has no setting for. A connection is accepted only when the listener has a place for it
/// (`CONNS_MAX`), and one that does not send a request's head within `HEAD_TIMEOUT` is closed.
/// (hyper's HTTP/1 server itself, not hyper-util's `auto` one: that reads a connection's first
/// bytes, to tell the protocol's version, without any deadline.)
async fn serve(mut listener: impl Accepts, router: Router) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    let places = Arc::new(tokio::sync::Semaphore::new(CONNS_MAX));
    loop {
        // The place first: at the bound nothing is accepted, so no descriptor is taken.
        let Ok(place) = places.clone().acquire_owned().await else { return };
        let io = Counted { io: listener.accept().await, _place: place };
        let service = hyper_util::service::TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new()).header_read_timeout(agent::waits(HEAD_TIMEOUT));
            // An error here is the client's (it went, it sent no head in time): nothing to do.
            let _ = http.serve_connection(TokioIo::new(io), service).with_upgrades().await;
        });
    }
}

impl Accepts for PeerChecked {
    type Io = UnixStream;
    async fn accept(&mut self) -> UnixStream {
        loop {
            match self.inner.accept().await {
                Ok((s, _)) => match s.peer_cred() {
                    Ok(c) if c.uid() == self.uid => return s,
                    Ok(c) => {
                        warn!(client = %self.client, uid = c.uid(), "refused a peer with the wrong uid")
                    }
                    Err(e) => {
                        warn!(client = %self.client, error = %e, "no peer credentials; refused")
                    }
                },
                Err(e) => {
                    warn!(client = %self.client, error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// A client's socket: launchd's, if this broker is a job of launchd's, or one made here. A job without one for the
/// client does not start: the one it would make is its own account's, and wider than the client.
fn client_socket(name: &str, path: &Path) -> std::io::Result<UnixListener> {
    #[cfg(target_os = "macos")]
    if let Some(l) = launchd_socket(name)? {
        info!(client = %name, "launchd listens for this client");
        return Ok(l);
    }
    let _ = name;
    bind_socket(path)
}

/// The socket `name` of the launchd job this process is. launchd, which is root, made it and listens: so a client that
/// asks who does is told root, whatever account the broker runs as; the file is the client's own, mode 0600, from its
/// first moment; and it outlives this process, so a call made while the broker restarts waits for it.
#[cfg(target_os = "macos")]
fn launchd_socket(name: &str) -> std::io::Result<Option<UnixListener>> {
    use std::os::fd::{FromRawFd, OwnedFd};
    extern "C" {
        fn launch_activate_socket(name: *const libc::c_char, fds: *mut *mut libc::c_int, cnt: *mut libc::size_t) -> libc::c_int;
    }
    let c = std::ffi::CString::new(name)?;
    let (mut fds, mut n) = (std::ptr::null_mut(), 0);
    // SAFETY: a C string and two places for the answer, all alive over the call.
    let answer = unsafe { launch_activate_socket(c.as_ptr(), &mut fds, &mut n) };
    // As log_cap.rs sees it: launchd's child, with a service's name from it (a login session's is "0").
    // Two cases it gets wrong: a job whose wrapper took the name away binds its own socket, and a process that has a
    // service's name from its parent and has outlived it is refused.
    let service = std::env::var("XPC_SERVICE_NAME").is_ok_and(|name| !name.is_empty() && name != "0");
    if !launchd_has_it(answer, std::os::unix::process::parent_id() == 1 && service, name)? {
        return Ok(None);
    }
    // None may come as a null pointer, which is no slice's, not even an empty one's.
    let n = if fds.is_null() { 0 } else { n };
    // SAFETY: on success `fds` is null or an array of `n` descriptors that are ours from here on, and ours to free.
    let all: Vec<OwnedFd> = unsafe {
        let all = (0..n).map(|i| OwnedFd::from_raw_fd(*fds.add(i))).collect();
        libc::free(fds.cast());
        all
    };
    let [fd] = <[OwnedFd; 1]>::try_from(all).map_err(|v| std::io::Error::other(format!("launchd has {} sockets for it, not one", v.len())))?;
    // A copy that is closed over an exec, for launchd's need not be.
    let l = std::os::unix::net::UnixListener::from(fd.try_clone()?);
    l.set_nonblocking(true)?;
    UnixListener::from_std(l).map(Some)
}

/// What `launch_activate_socket` answered for the client `name`: true, it gave the socket; false, this process is no
/// `job` of launchd's, and makes its own. The answer alone does not tell: launch.h has ENOENT for a job without a
/// socket of that name, and macOS 27.3 says ESRCH to it too, as to a process that launchd did not start.
#[cfg(any(target_os = "macos", test))]
fn launchd_has_it(answer: libc::c_int, job: bool, name: &str) -> std::io::Result<bool> {
    match answer {
        0 => Ok(true),
        libc::ESRCH if !job => Ok(false),
        libc::ESRCH | libc::ENOENT => Err(std::io::Error::other(format!("launchd started this broker and has no socket for client {name}: its plist needs an entry {name} under Sockets"))),
        e => Err(std::io::Error::from_raw_os_error(e)),
    }
}

fn bind_socket(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Replace a stale socket from a previous run, but never anything else.
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if !m.file_type().is_socket() {
            return Err(std::io::Error::other(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(l)
}

pub struct Running {
    pub app: Arc<App>,
    pub metrics_addr: Option<SocketAddr>,
}

/// Open the DB, open every listener, then serve them, re-arm what the last broker
/// left, start the sweep. A listener that cannot be opened is the start's error, and
/// no call has been taken by then.
pub async fn start(cfg: Config) -> Result<Running, String> {
    // Before anything is opened or bound: a control socket on a client's uid,
    // unless the config allows it (HS-38).
    if let Some(problem) = cfg.control_uid_problem() {
        return Err(problem);
    }
    let db =
        Db::open(&cfg.db_path).map_err(|e| format!("opening {}: {e}", cfg.db_path.display()))?;
    let app = Arc::new(App::new(cfg, db)?);
    // The start's own version: the listeners, the sockets, the sweep's interval and the series
    // below are made from it once, and need a restart to change (but the cap refusals' series,
    // which `put_in_force` adds for a client that has grants since).
    let cfg = app.cfg();
    app.metrics.add("hostside_orphans_total", &[], 0);
    app.metrics.add("hostside_usage_lost_total", &[], 0);
    app.metrics.set("hostside_foreign_sandboxes", &[], 0);
    app.metrics.set("hostside_left_guests", &[], 0);
    for reason in end::ALL {
        app.metrics.add("hostside_guest_ends_total", &[("reason", reason)], 0);
    }
    if cfg.sweep.interval_secs > 0 {
        // 0 until the first pass ends: a rule on its age fires for a sweep
        // that never finished one, too.
        app.metrics.set("hostside_sweep_last_end_timestamp_seconds", &[], 0);
        app.metrics.histogram("hostside_sweep_seconds", &[], &SWEEP_BUCKETS);
    }
    for (client, c) in &cfg.clients {
        let a = client.as_str();
        for code in error::CODES {
            app.metrics.add("hostside_refusals_total", &[("client", a), ("code", code)], 0);
        }
        app.metrics.add("hostside_commands_capped_total", &[("client", a)], 0);
        for o in outcome::ALL {
            app.metrics.add("hostside_commands_total", &[("client", a), ("outcome", o)], 0);
        }
        for word in audit::PROXY_WORDS {
            app.metrics.add("hostside_proxy_refusals_total", &[("client", a), ("word", word)], 0);
        }
        if c.has_caps() {
            for word in audit::CAP_WORDS {
                app.metrics.add("hostside_cap_refusals_total", &[("client", a), ("word", word)], 0);
            }
        }
        app.metrics.histogram("hostside_create_seconds", &[("client", a)], &CREATE_BUCKETS);
    }

    if cfg.control.is_none() {
        let held: i64 = app
            .db()
            .conn
            .query_row("SELECT COUNT(*) FROM sandboxes WHERE held = 1 AND status != 'deleted'", [], |r| r.get(0))
            .unwrap_or(0);
        if held > 0 {
            warn!(held, "sandboxes are held by an operator's stop, but config has no [control]: nothing can release them, so their clients can neither resume nor delete them and the sweep keeps them");
        }
    }

    // A drain a restart found on (SPEC.md, *Draining a host*): it holds until its time. Without
    // `[control]` nothing can end it sooner, which is said.
    let drain = app.db().drain_on(now()).cloned();
    if let Some(d) = drain {
        if cfg.control.is_none() {
            warn!(until = %rfc3339(d.until), reason = ?d.reason, "a drain is on and config has no [control]: nothing new boots until it ends by itself, and nothing can end it sooner");
        } else {
            info!(until = %rfc3339(d.until), reason = ?d.reason, "a drain is on: nothing new boots until it ends");
        }
    }

    // A revoke a crash cut short, before any socket can carry a call.
    control::revoke_at_start(&app).await.map_err(|e| format!("revoked sandboxes not read: {e}"))?;

    let mut grant_timer = grant_time::Timer::default();
    let grant_wait = grant_timer.pass(&app).await;
    tokio::spawn(grant_timer.run(app.clone(), grant_wait));

    // Every listener is opened before one is served. Else a broker about to exit over the
    // second client's socket has already taken calls from the first, and does so again at each
    // restart.
    let mut clients = Vec::new();
    for (name, a) in &cfg.clients {
        let path = &a.listen.path;
        let uid = a.listen.uid.resolve().map_err(|e| format!("client {name}: {e}"))?;
        let inner = client_socket(name, path).map_err(|e| format!("client {name}: {}: {e}", path.display()))?;
        clients.push((path, PeerChecked { inner, uid, client: name.clone() }));
    }
    let mut control_socket = None;
    if let Some(c) = &cfg.control {
        let path = &c.listen.path;
        let uid = c.listen.uid.resolve().map_err(|e| format!("control: {e}"))?;
        let inner = bind_socket(path).map_err(|e| format!("control: {}: {e}", path.display()))?;
        control_socket = Some((path, PeerChecked { inner, uid, client: "control".into() }));
    }
    let mut metrics = None;
    if let Some(addr) = cfg.metrics_listen {
        let l = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("metrics {addr}: {e}"))?;
        let addr = l.local_addr().map_err(|e| e.to_string())?;
        metrics = Some((addr, l));
    }

    for (path, listener) in clients {
        let name = listener.client.clone();
        let ctx = api::Ctx {
            app: app.clone(),
            client: name.as_str().into(),
            uploads: app.upload_places_of(&name),
        };
        let router = Router::new().fallback(api::handle).with_state(ctx);
        info!(client = %name, socket = %path.display(), uid = listener.uid, runner = %cfg.runner(&name), "listening (unix)");
        tokio::spawn(serve(listener, router));
    }

    // The operator's control socket, if the config has one: a listener of
    // its own, whose router is mounted on that one socket and nowhere else —
    // a client's socket keeps api::handle, and `/control/v1/*` there is a
    // 404. The wall between the two is the bind and the peer's uid, not a
    // check in a handler (H-10).
    if let Some((path, listener)) = control_socket {
        let uid = listener.uid;
        let (_, sharing) = cfg.clients_on_control_uid();
        if !sharing.is_empty() {
            // Only with `share_client_uid` (the check at the top of `start`
            // refuses it otherwise): a single-UID machine's tests and
            // desktops. Said loudly: a deploy keeps control on root or a
            // dedicated operator/warden account, never a client's uid.
            warn!(uid, clients = %sharing.join(", "), "the control socket's uid is a client's uid too (share_client_uid = true): the processes of that uid may reach the control socket");
        }
        info!(socket = %path.display(), uid, "listening (control unix)");
        for action in ["revoke", "revoke_stop", "stop", "release", "unprotect", "environment_delete", "drain", "drain_off"] {
            app.metrics.add("hostside_control_actions_total", &[("action", action)], 0);
        }
        app.metrics.add("hostside_guest_ends_total", &[("reason", end::CONTROL)], 0);
        let router = control::router(app.clone());
        tokio::spawn(serve(listener, router));
    }

    let mut metrics_addr = None;
    if let Some((addr, l)) = metrics {
        metrics_addr = Some(addr);
        info!(addr = ?metrics_addr, "metrics");
        let m = app.clone();
        let router = Router::new().route(
            "/metrics",
            get(move || async move {
                m.note_long_calls();
                m.note_waiting_calls();
                m.note_draining();
                m.metrics.render()
            }),
        );
        // Bounded as the sockets are: any local process can connect to this port.
        tokio::spawn(serve(l, router));
    }

    app.rearm().await;
    // The audit's retention holds from the start, a sweep that is off too.
    app.prune_audit(&app.cfg(), now());

    // `interval_secs` needs a restart: the loop keeps the start's. Each pass reads the config
    // in force for itself (`sweep::timed`).
    if cfg.sweep.interval_secs > 0 {
        let a = app.clone();
        let interval = Duration::from_secs(cfg.sweep.interval_secs);
        tokio::spawn(async move {
            let mut every = tokio::time::interval(interval);
            every.tick().await; // the first tick is immediate: sweep at start
            loop {
                // A pass in a task of its own: one that panics costs that pass, not the sweep.
                let b = a.clone();
                let away = tokio::spawn(async move { sweep::timed(&b, now()).await }).await.unwrap_or_else(|e| {
                    error!(error = %e, "a sweep pass failed; the next runs at its time");
                    vec![]
                });
                // Only between two passes, and in this task: the next pass's time drops the looks,
                // one in flight too, so none holds a pass up or notes what is older than a pass's.
                let looks = futures_util::future::join_all(away.iter().map(|name| sweep::look_early(&a, name)));
                tokio::select! {
                    biased;
                    _ = every.tick() => {}
                    _ = async { looks.await; std::future::pending::<()>().await } => {}
                }
            }
        });
    }
    Ok(Running { app, metrics_addr })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::App;
    use crate::db::CommandEnd;

    #[test]
    fn a_job_of_launchds_without_the_clients_socket_is_refused_and_no_job_makes_its_own() {
        use super::launchd_has_it;
        assert!(launchd_has_it(0, true, "ada").unwrap());
        assert!(!launchd_has_it(libc::ESRCH, false, "ada").unwrap());
        for answer in [libc::ESRCH, libc::ENOENT] {
            let e = launchd_has_it(answer, true, "ada").unwrap_err().to_string();
            assert!(e.contains("client ada") && e.contains("under Sockets"), "{e}");
        }
        for job in [false, true] {
            assert_eq!(launchd_has_it(libc::EALREADY, job, "ada").unwrap_err().raw_os_error(), Some(libc::EALREADY));
        }
    }

    #[test]
    fn a_signal_the_table_has_no_name_for_is_not_kept() {
        use hostside_proto::proto::Exit;
        let e = Exit { signal: Some("SIGKILL".into()), ..Default::default() };
        let end = |e: &Exit| match super::command_end(e) {
            CommandEnd::Exited { code, signal, .. } => (code, signal),
            other => panic!("{other:?}"),
        };
        assert_eq!(end(&e), (Some(137), Some("SIGKILL".to_string())));
        // What a well-behaved agent says of a signal it has no name for is kept.
        let e = Exit { signal: Some("SIGUNKNOWN".into()), ..Default::default() };
        assert_eq!(end(&e).1.as_deref(), Some("SIGUNKNOWN"));
        let e = Exit { signal: Some(format!("SIG\u{1b}[2J{}", "X".repeat(100_000))), ..Default::default() };
        assert_eq!(end(&e), (None, None));
        // A lost command's end is that alone, whatever else its exit says.
        let e = Exit { lost: Some(true), exit_code: Some(0), ..Default::default() };
        assert_eq!(super::command_end(&e), CommandEnd::Lost);
    }

    #[test]
    fn dates() {
        assert_eq!(super::rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::rfc3339(1_794_148_200), "2026-11-08T14:30:00Z");
        assert_eq!(super::rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(super::rfc3339_ms(1_794_148_200_123), "2026-11-08T14:30:00.123Z");
        assert_eq!(super::month(1_798_761_599), "2026-12");
        assert_eq!(super::day(1_798_761_599), "2026-12-31");
    }

    #[test]
    fn request_ids() {
        let id = super::random_hex(16);
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(id, super::random_hex(16));
    }

    #[test]
    fn signals() {
        assert_eq!(super::signal_name(9), Some("SIGKILL"));
        assert_eq!(super::signal_num("SIGTERM"), Some(15));
        assert_eq!(super::signal_name(32), None);
        assert_eq!(super::signal_num("SIGSYS"), Some(31));
    }

    #[test]
    fn audit_trims_large_optional_fields_before_environment_names() {
        let db = super::db::Db::open(std::path::Path::new(":memory:")).unwrap();
        let details = serde_json::json!({
            "scopes": {"git": {"repos": ["a/b"]}},
            "from": null,
            "env_names": ["ONE", "TWO"],
            "allow": ["x".repeat(35_000)],
            "profiles": ["github"]
        });
        super::App::audit_row(&db, 0, "client", None, super::audit::kind::CREATE, None, details).unwrap();
        let raw: String = db.conn.query_row("SELECT details FROM audit", [], |r| r.get(0)).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(saved["env_names"], serde_json::json!(["ONE", "TWO"]));
        assert_eq!(saved["scopes"], serde_json::json!({"git": {"repos": ["a/b"]}}));
        assert!(saved.get("from").is_some() && saved["from"].is_null());
        assert_eq!(saved["allow_truncated"], true);
    }

    /// The one function that decides the row's `stopped_reason` and the notice's `reason`: the
    /// runner's word for an end of the guest's own by whichever call sees it, the caller's for
    /// a halt, nothing for an end the guest named and the broker cannot say. Where the metric
    /// has the word (`end_reason`), it is the same.
    #[test]
    fn stopped_word_is_the_notices_word_and_the_metrics_where_it_has_one() {
        use super::stopped;
        use super::App;
        let (runner_word, stopped_word) = (App::runner_word, App::stopped_word);
        let guest = |reason: Option<&str>| super::runner::Guest {
            id: "v-1".into(), state: "stopped".into(), vcpus: 1, mem_mib: 1,
            disk_size_bytes: 1, disk_used_bytes: 1, started_ms: None, deadline_ms: None,
            boot_ms: None, work: None,
            last_end: reason.map(|r| super::runner::LastEnd { reason: r.into(), at_ms: 0, usage: None }),
            last_cpu_usec: None, image: None, sealed: false, audit_connections: false, stop_failed: false,
        };
        assert_eq!(runner_word("deadline"), Some(stopped::TIMEOUT));
        assert_eq!(runner_word("killed"), Some(stopped::CRASH));
        assert_eq!(runner_word("halt"), Some(stopped::SWEEP));
        assert_eq!(runner_word("quantum"), None, "a runner from after the broker");
        assert_eq!(runner_word(""), None);
        for (cause, told, reason, own_end, want) in [
            // The client's own stop: `stop` for a halt it made; the guest's own end when it finds one.
            (super::end::STOP, Some(stopped::STOP), Some("halt"), false, Some(stopped::STOP)),
            (super::end::STOP, Some(stopped::STOP), Some("crash"), true, Some(stopped::CRASH)),
            (super::end::STOP, Some(stopped::STOP), Some("crash"), false, Some(stopped::CRASH)),
            (super::end::STOP, Some(stopped::STOP), Some("deadline"), true, Some(stopped::TIMEOUT)),
            (super::end::STOP, Some(stopped::STOP), Some("quantum"), true, None),
            (super::end::STOP, Some(stopped::STOP), None, false, Some(stopped::STOP)),
            // The sweep finds a stopped guest the runner names no end of: the row says nothing.
            (super::end::HALT, Some(stopped::SWEEP), None, true, None),
            // A stop whose grace ran out was asked for all the same; one the sweep finds is a crash.
            (super::end::STOP, Some(stopped::STOP), Some("killed"), false, Some(stopped::STOP)),
            (super::end::CONTROL, Some(stopped::CONTROL), Some("killed"), false, Some(stopped::CONTROL)),
            (super::end::HALT, Some(stopped::SWEEP), Some("killed"), true, Some(stopped::CRASH)),
            // An operator's stop that met a crash.
            (super::end::CONTROL, Some(stopped::CONTROL), Some("crash"), false, Some(stopped::CRASH)),
            // A delete's stop: its row goes, and says nothing.
            (super::end::DELETE, None, Some("halt"), false, None),
            // The sweep's record of an end: a halt it did not make is `sweep`.
            (super::end::HALT, Some(stopped::SWEEP), Some("halt"), true, Some(stopped::SWEEP)),
            (super::end::HALT, Some(stopped::SWEEP), Some("runner_restart"), true, Some(stopped::HOST_RESTART)),
            (super::end::HALT, Some(stopped::SWEEP), Some("quantum"), true, None),
            // Idle, a cut the runner refused, an operator's: their own words for a halt.
            (super::end::IDLE, Some(stopped::IDLE), Some("halt"), false, Some(stopped::IDLE)),
            (super::end::CUT_NETWORK, Some(stopped::CONTROL), Some("halt"), false, Some(stopped::CONTROL)),
            (super::end::CONTROL, Some(stopped::CONTROL), Some("halt"), false, Some(stopped::CONTROL)),
        ] {
            let g = guest(reason);
            assert_eq!(stopped_word(told, own_end, Some(&g)), want, "{cause}, {:?}, own_end {own_end}", reason);
            // Where the metric has a word for the end, it is this one.
            let metric = App::end_reason(cause, Some(&g));
            // (the metric counts a kill at the grace's end as a crash, whoever asked for the stop).
            if want.is_some() && stopped::ALL.contains(&metric) && reason != Some("killed") {
                assert_eq!(want, Some(metric), "{cause}, {:?}: the metric says {metric}", reason);
            }
        }
        // No guest at all: the caller's word for a stop the broker made (a delete's row says nothing).
        assert_eq!(stopped_word(Some(stopped::IDLE), false, None), Some(stopped::IDLE));
        assert_eq!(stopped_word(Some(stopped::SWEEP), true, None), None);
        assert_eq!(stopped_word(None, false, None), None);
        // Every word is the notice's, or `stop`; the metric's words that are not (delete, stray,
        // gone, cut_network, halt, create_*) are not the field's.
        for w in stopped::ALL {
            assert!(w != &"halt" && w != &"stray" && w != &"delete" && w != &"gone", "{w}");
        }
    }

    #[test]
    fn stopped_log_captures_broker_and_runner_ends_once_with_closed_causes() {
        assert_eq!(super::App::end_reason(super::end::STOP, None), super::end::STOP);
        let guest = super::runner::Guest {
            id: "v-1".into(), state: "stopped".into(), vcpus: 1, mem_mib: 1,
            disk_size_bytes: 1, disk_used_bytes: 1, started_ms: None, deadline_ms: None,
            boot_ms: None, work: None,
            last_end: Some(super::runner::LastEnd { reason: "deadline".into(), at_ms: 0, usage: None }),
            last_cpu_usec: None, image: None, sealed: false, audit_connections: false, stop_failed: false,
        };
        assert_eq!(super::App::end_reason(super::end::HALT, Some(&guest)), super::end::TIMEOUT);
        let mut oom = guest.clone();
        oom.last_end = Some(super::runner::LastEnd { reason: "out_of_memory".into(), at_ms: 0, usage: None });
        assert_eq!(super::App::end_reason(super::end::HALT, Some(&oom)), super::end::OUT_OF_MEMORY);
        assert!(super::end::ALL.contains(&super::end::OUT_OF_MEMORY), "its series is there from the start");

        #[derive(Clone, Default)]
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish();
        // A broker halt has no runner end; a runner deadline carries its raw reason while the
        // logged cause is the same closed word used by the counter.
        tracing::subscriber::with_default(subscriber, || {
            super::App::log_stopped(Some(("assistant", "broker-ended")), None, super::end::STOP, None);
            super::App::log_stopped(Some(("assistant", "runner-ended")), None, super::end::HALT, Some(&guest));
            let mut untrusted = guest.clone();
            untrusted.last_end.as_mut().unwrap().reason = "private_runner_text_123".into();
            super::App::log_stopped(Some(("assistant", "other-ended")), None, super::end::HALT, Some(&untrusted));
        });
        let lines = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(lines.contains("stopped client=\"assistant\" sandbox=\"broker-ended\" reason=\"halt\" cause=\"stop\""), "{lines}");
        assert!(lines.contains("stopped client=\"assistant\" sandbox=\"runner-ended\" reason=\"deadline\" cause=\"timeout\""), "{lines}");
        assert!(lines.contains("reason=\"other\"") && !lines.contains("private_runner_text_123"), "{lines}");
        assert_eq!(lines.lines().count(), 3, "{lines}");
    }

    /// A broker like the one `start` builds, minus the listeners and the sweep: enough for
    /// `while_running` (its own db, no runner asked), with one running sandbox and one
    /// running detached command (`cmd_cs`) on it.
    fn an_app_with_a_running_command() -> (Arc<App>, i64) {
        let cfg = super::config::Config::parse(
            "db_path = \"while-running-test.db\"\n\
             metrics_listen = \"127.0.0.1:0\"\n\
             [runners.host1]\n\
             socket = \"/tmp/hostside-while-running-test.sock\"\n\
             [clients.assistant]\n\
             listen = { kind = \"unix\", path = \"/tmp/hostside-while-running-test/assistant.sock\", uid = 0 }\n\
             runner = \"host1\"\n",
        )
        .unwrap();
        let db = super::db::Db::open(std::path::Path::new(":memory:")).unwrap();
        db.conn
            .execute(
                "INSERT INTO sandboxes (agent, task, session_id, profile, persistent, vcpus, created, last_used, status, reminded)\
                 VALUES ('assistant', NULL, 'sbx_cs', 'deps-npm', 0, 1, 1, 1, 'running', 0)",
                [],
            )
            .unwrap();
        let sbx = db.conn.last_insert_rowid();
        db.insert_command("cmd_cs", sbx, "sbx_cs", 1, 1, None, "detached").unwrap();
        let app = Arc::new(App::new(cfg, db).unwrap());
        (app, sbx)
    }

    #[tokio::test]
    async fn while_running_drops_a_recv_mid_frame_and_the_next_read_of_the_agent_is_whole() {
        // A command stream's recv runs for as long as the row says running (`while_running`):
        // an end another hand writes (a watcher's `lost`, a stop) drops it, and the drain
        // after reads the same connection again. What the dropped recv had read is the next
        // one's to go on from: the KVM proof's break was a frame read half by one recv and
        // half by another ("a frame of a length the protocol does not have", the command's
        // exit wrong although its output was complete).
        #[cfg(feature = "test-hooks")]
        crate::agent::shorten_waits_for_tests(20);
        let (app, sbx) = an_app_with_a_running_command();
        let whole = {
            let mut b = Vec::new();
            hostside_proto::frame::write(&mut b, hostside_proto::proto::ty::STDOUT, b"pay").unwrap();
            b
        };
        // The frame arrives in two pieces; after the first (half a header) nothing more
        // comes, so the recv is held mid-frame, where a drop lands.
        let guest = crate::agent::Dribble::new(vec![whole[..2].to_vec(), whole[2..].to_vec()], 1);
        let mut a = crate::agent::agent_over(guest.clone());
        // The recv and the row's end, as the stream has them: the end is written by another
        // hand once the recv is seen to be holding on the frame's first bytes, and told
        // (`cmd_ended`), which wakes the wait at once.
        let (outcome, ()) = tokio::join! {
            app.while_running("cmd_cs", sbx, a.recv()),
            async {
                while guest.served() < 1 {
                    tokio::task::yield_now().await;
                }
                app.db()
                    .conn
                    .execute("UPDATE commands SET status = 'finished' WHERE id = 'cmd_cs'", [])
                    .unwrap();
                app.cmd_ended.notify_waiters();
            },
        };
        assert!(outcome.is_none(), "the row left running, and the recv with it");
        // The drain after: the frame the dropped recv had started comes out whole, and the
        // exit that follows it (here, the connection's end) is read as itself.
        guest.resume();
        assert_eq!(
            a.recv().await.unwrap(),
            Some((hostside_proto::proto::ty::STDOUT, b"pay".to_vec()))
        );
        // The buffer went out with the frame: what follows on the connection is
        // its end, read as itself.
        assert!(matches!(a.recv().await, Ok(None)));
    }
}

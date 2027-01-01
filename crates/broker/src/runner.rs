//! The runner's client (docs/runner.md, *The API*): HTTP/1.1 over the
//! runner's Unix socket, JSON bodies, one connection per call, and `open`,
//! the upgrade that carries the agent's protocol (docs/engine.md).
//!
//! The broker builds every call here from validated parts: the only strings
//! that reach a path are the guest's id (`v-<tag>-<n>`, the broker's own) and
//! the runner's name. What the runner answers is parsed, never passed on:
//! `RunnerError` is mapped to the broker's refusals by `map_err` (the table
//! in SPEC.md, *Refusals*).

use axum::http::{HeaderMap, Method, StatusCode};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{error, warn};

use crate::error::{cap, grant_word, BrokerError};

/// The most runner answer the broker buffers: a list of guests whose every
/// `last_end.usage.names` holds a proxy's 257 names (about 203 KiB each at
/// the very most) fits many times over.
const JSON_CAP: usize = 16 << 20;
/// The most the runner takes for a body (`BODY_MAX`, crates/runner/src/api.rs; a copy, pointed
/// at its source, which a test of this crate reads). A create's and a start's body is written
/// once, here, measured against it and sent as those bytes ([`Runner::boot`]): over it, the call
/// is not sent and fails [`RunnerError::TooBig`], where the runner would have refused it
/// `bad_request` unread. Every other call is under it by what it holds.
pub const BODY_MAX: usize = 64 * 1024;
/// The start of the one [`RunnerError::Unreachable`] whose reason may quote the runner's answer
/// (serde's words for a 2xx body that does not read hold a value of it): a call that carried a
/// client's own capabilities keeps the start alone ([`RunnerError::closed_for_own`]).
const UNREAD: &str = "an answer that does not read";
/// What a [`RunnerError::Refused`] keeps as its `message` for a call that carried a client's own
/// capabilities ([`RunnerError::closed_for_own`]): a sentence of the broker's own, never the
/// runner's.
const OWN_CALL_MESSAGE: &str = "the runner refused a call that carried a client's own capabilities; its own words are not kept";
/// The runner API's closed `code`s, as docs/runner.md lists them (*The API*, its *Errors* paragraph:
/// the constructors of `ApiError`, crates/runner/src/error.rs): every code the runner answers with,
/// and the ones this file matches on. A call that carried a client's own capabilities keeps a
/// `code` only when it is one of these ([`RunnerError::closed_for_own`]): a taken or a wrong
/// runner could write anything in the field, so any other value becomes [`OTHER_CODE`] before
/// the error is formatted, logged or mapped.
const CODES: &[&str] = &[
    "bad_request",
    "not_found",
    "exists",
    "conflict",
    "slot_kept",
    "disk_too_big",
    "deadline_passed",
    "too_long",
    "too_big",
    "limit",
    "boot_failed",
    "internal",
    "no_capabilities",
    "grant_refused",
    "own_refused",
    "no_own",
];
/// What a `code` off [`CODES`] becomes for a call that carried a part: one fixed word of the
/// broker's, which a client reads as `upstream_code` and the log as `code`.
const OTHER_CODE: &str = "other";

/// Runner-controlled values may only enter logs through these closed vocabularies.
pub(crate) fn closed_state(state: &str) -> &str {
    match state {
        "running" | "stopped" | "starting" | "stopping" => state,
        _ => "other",
    }
}

fn closed_code(code: &str) -> &str {
    if CODES.contains(&code) { code } else { OTHER_CODE }
}

/// The answer a broker builds for [`RunnerError::TooBig`]: the client's to act on, quoting nothing.
pub const TOO_BIG_FOR_RUNNER: &str = "this request is too big for the host's runner once its names, grants and own capabilities are written out";
/// Any one call's limit, over the whole of its exchange: the connection, the
/// answer's head and its body (a runner that sends a head and stalls in the
/// body is given up on here too, and whatever the call holds, a client's
/// environments lock or a sandbox's turn, with it). A create boots and a stop
/// halts and waits for the grace: the runner's own limits for those are each
/// under a minute. One call may take the runner longer than this: a create
/// whose disk is a copy, which has 600 s there for the copy alone. The broker
/// gives up on it here, fails the row and answers `broker_upstream`; a guest
/// the runner goes on to make has no live row and is deleted by the sweep's
/// orphan rule. A console's body is a stream: its limit is per piece
/// ([`Console::next`]), and only its head (or a refusal's body) is under this.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(180);
/// `open` connects and upgrades immediately once the guest is up; fail fast on
/// a stalled upgrade rather than holding a slot for three minutes.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(feature = "test-hooks")]
static CALL_OVERRIDE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// For tests only, and only where the `test-hooks` feature is on: shortens [`CALL_TIMEOUT`] to
/// `ms` for every runner call of this process; 0 for its own length again.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn shorten_calls_for_tests(ms: u64) {
    CALL_OVERRIDE_MS.store(ms, std::sync::atomic::Ordering::SeqCst);
}

/// [`CALL_TIMEOUT`], or a test's shorter one.
fn call_timeout() -> Duration {
    #[cfg(feature = "test-hooks")]
    if let ms @ 1.. = CALL_OVERRIDE_MS.load(std::sync::atomic::Ordering::SeqCst) {
        return Duration::from_millis(ms).min(CALL_TIMEOUT);
    }
    CALL_TIMEOUT
}

/// The header that carries the `/v1` call's id to the runner
/// (docs/runner.md, *The API*): the broker's own 16 hex, never a client's
/// word, so the runner's log lines for a call can be joined to the broker's.
pub const REQUEST_ID_HEADER: &str = "broker-request-id";

/// The id of the `/v1` call this task serves, if it serves one: a call the
/// broker makes for itself (the sweep's, a watcher's) carries none.
fn request_id() -> Option<String> {
    crate::REQUEST_ID.try_with(|id| id.clone()).ok()
}

#[derive(Debug, Clone)]
pub struct Runner {
    pub name: String,
    pub socket: PathBuf,
}

/// A guest, as the runner's answers have it.
#[derive(Deserialize, Debug, Clone)]
pub struct Guest {
    pub id: String,
    /// `starting`, `running`, `stopping` or `stopped`.
    pub state: String,
    pub vcpus: i64,
    pub mem_mib: i64,
    pub disk_size_bytes: i64,
    pub disk_used_bytes: i64,
    pub started_ms: Option<i64>,
    /// The running session's deadline: a number, or `"none"` for one with no end. Null (and
    /// anything else an older runner sends) is none known, never no end.
    pub deadline_ms: Option<Deadline>,
    pub boot_ms: Option<i64>,
    /// `rw`, `ro` or `none`.
    pub work: Option<String>,
    pub last_end: Option<LastEnd>,
    /// A running (or stopping) guest's CPU so far, as the runner last sampled it (every few
    /// seconds): the sweep charges it to the ledger while the session runs. Absent when not read
    /// yet, and from a runner from before it; read only of a guest that runs ([`Guest::cpu_so_far`]).
    #[serde(default)]
    pub last_cpu_usec: Option<i64>,
    /// The image its last boot was from, as the runner names it (HS-88); null before its first
    /// boot on a runner that reports one, and absent from an older runner.
    #[serde(default)]
    pub image: Option<String>,
    /// An environment's `PUT` sealed it (`POST /v1/vms/{id}/seal`): it is never started again,
    /// and only copied or deleted. Absent when not.
    #[serde(default)]
    pub sealed: bool,
    /// The current (or last) session keeps connection records (HS-111): true only when the
    /// create or the start asked for them and the runner's proxy keeps them. Absent from a
    /// runner from before, and from a guest whose session kept none.
    #[serde(default)]
    pub audit_connections: bool,
    /// Never the runner's word: [`Runner::stop`]'s own, for a guest whose stop failed though the
    /// guest is stopped.
    #[serde(skip)]
    pub stop_failed: bool,
}

/// A session's deadline on the runner's wire: milliseconds since the Unix epoch, or `"none"`,
/// which a runner whose `max_lifetime_secs` is a number refuses (`too_long`) and a runner from
/// before it refuses as a body it cannot read (`bad_request`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deadline {
    At(i64),
    NoEnd,
}

impl Deadline {
    /// The time, for a deadline that has one.
    pub fn at(self) -> Option<i64> {
        match self {
            Deadline::At(ms) => Some(ms),
            Deadline::NoEnd => None,
        }
    }
}

impl serde::Serialize for Deadline {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Deadline::At(ms) => s.serialize_i64(*ms),
            Deadline::NoEnd => s.serialize_str(crate::rules::NO_END),
        }
    }
}

impl<'de> Deserialize<'de> for Deadline {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            At(i64),
            Word(String),
        }
        match Wire::deserialize(d) {
            Ok(Wire::At(ms)) => Ok(Deadline::At(ms)),
            Ok(Wire::Word(w)) if w == crate::rules::NO_END => Ok(Deadline::NoEnd),
            _ => Err(serde::de::Error::custom("a deadline is milliseconds since the Unix epoch, or \"none\"")),
        }
    }
}

impl Guest {
    /// The deadline's time, when it has one.
    pub fn deadline_at(&self) -> Option<i64> {
        self.deadline_ms.and_then(Deadline::at)
    }

    /// The runner said the session has no end (`"deadline_ms": "none"`).
    pub fn no_end(&self) -> bool {
        self.deadline_ms == Some(Deadline::NoEnd)
    }

    pub fn running(&self) -> bool {
        matches!(self.state.as_str(), "running" | "stopping")
    }

    /// The running session's CPU so far, in ms: none from a guest that does not run, where a
    /// runner from before the field could show an earlier session's.
    pub fn cpu_so_far(&self) -> Option<i64> {
        self.last_cpu_usec.filter(|_| self.running()).map(|c| c / 1000)
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct LastEnd {
    /// `halt`, `deadline`, `crash`, `killed` or `runner_restart`.
    pub reason: String,
    pub at_ms: i64,
    pub usage: Option<Usage>,
}

/// A stopped guest's connection records (`GET /v1/vms/{id}/connections`, HS-111): those of its
/// last session. `connections` and `total` are guest-chosen (a guest asks for the names; a
/// proxy that was taken could write anything): read as values and kept only as
/// `audit::connections` keeps them, never logged.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct Connections {
    /// The runner's number of the session they are of.
    pub session: u64,
    #[serde(default)]
    pub connections: Vec<Value>,
    #[serde(default)]
    pub total: Option<Value>,
    #[serde(default)]
    pub lost: bool,
}

/// The runner's network counts of a guest (HS-59). `names` and `caps` are guest-chosen (a
/// guest asks for the names; a proxy or gateway that was taken could write anything): read as
/// values and kept only as `audit::names` and `audit::caps` keep them, never logged.
#[derive(Deserialize, Debug)]
pub struct Network {
    pub live: bool,
    #[serde(default)]
    pub names: Value,
    #[serde(default)]
    pub caps: Value,
    /// The last session's counts were lost (its runner restarted under it, its proxy never
    /// gave them, or the gateway never acked its slot's clear): none to serve.
    #[serde(default)]
    pub counts_lost: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Usage {
    /// `None` when the runner never read the session's CPU (HS-253): not known, so not charged
    /// and counted as lost, never a 0.
    #[serde(default)]
    pub cpu_usec: Option<i64>,
    /// How long the session's threads waited for a core of the host. `None` when the runner does
    /// not know (a kernel without PSI, a Mac, a runner from before it): told on, and unlike the
    /// CPU never charged, and never a reason to call the usage lost.
    #[serde(default)]
    pub cpu_wait_usec: Option<i64>,
    /// The guest's own word for the most memory it needed at once: told on, never judged by.
    /// `None` when it is not known, and from a runner before it.
    #[serde(default)]
    pub mem_peak_bytes: Option<i64>,
    pub duration_ms: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    /// The hostnames the guest's proxy granted and refused (ADR-0009), as
    /// the runner gives them: read as a value, never trusted for its shape
    /// (`audit::names` keeps what is name-shaped), so no answer fails to
    /// read for it. For the audit, and the sandbox's own client's network
    /// counts (HS-59, ADR-0010): never logged.
    #[serde(default)]
    pub names: Value,
    /// Per-capability `{granted, refused}` counters from the capability service (`R-11`).
    /// For the audit, the metrics and the network counts: never logged.
    #[serde(default)]
    pub caps: Value,
    /// The session's counts were not all read (a runner that restarted under the session; a
    /// proxy that never gave its counters, or an end taken up after the first had taken them;
    /// a slot's clear the gateway never acked): the end keeps no network counts, so none is
    /// served as if nothing had been asked.
    #[serde(default)]
    pub counts_lost: bool,
}

#[derive(Deserialize)]
struct Listed {
    vms: Vec<Guest>,
}

/// The runner's `GET /v1/health`, the figures the broker exports.
#[derive(Deserialize, Debug, Clone)]
pub struct Health {
    /// `x86_64` or `aarch64` (HS-257); absent from an older runner.
    #[serde(default)]
    pub arch: Option<String>,
    pub slots_free: u64,
    pub state_free_bytes: u64,
    pub disks_bytes: u64,
    pub mem_available_bytes: u64,
    /// What of its memory budget no guest has taken, in MiB; absent from a runner older than the budget.
    #[serde(default)]
    pub mem_budget_free_mib: Option<u64>,
    /// How much of the last minute the threads of the runner's whole host waited for a core, in
    /// percent; null where its kernel does not say, absent from an older runner.
    #[serde(default)]
    pub host_cpu_wait_percent: Option<f64>,
    /// Whether the runner's `/dev/kvm` is a character device; absent from a runner older than this field.
    #[serde(default)]
    pub kvm: Option<bool>,
    /// The image a boot now would use (HS-88): the broker's reading of it, for an environment's
    /// `stale`. Absent from an older runner, null when it has none to report.
    #[serde(default)]
    pub image: Option<String>,
    /// What that image was built without (`["rust"]`, or `[]`). Absent from an older runner, null
    /// when it cannot tell.
    #[serde(default)]
    pub image_without: Option<Vec<String>>,
    /// The runner keeps connection records (HS-111): a create or a start may ask
    /// `audit_connections` of it. Absent from an older runner.
    #[serde(default)]
    pub connection_audit: Option<bool>,
    /// The runner can boot a guest from a client's own copy of the image as a shared pmem
    /// root: a create or a start may carry `share_base_image`. Absent from an older runner;
    /// false on a Mac.
    #[serde(default)]
    pub share_base_image: Option<bool>,
    /// The runner can boot a guest with the balloon's free page reporting and the agent's cache
    /// word: a create or a start may carry `guest_cache_keep_mib`. Absent from an older runner;
    /// false on a Mac.
    #[serde(default)]
    pub guest_cache_keep: Option<bool>,
    /// The runner can boot a guest its host's OOM killer takes first: a create or a start may
    /// carry `killed_first`. Absent from an older runner; false on a Mac.
    #[serde(default)]
    pub killed_first: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct GuestOpts<'a> {
    pub daemon_entrypoint: Option<&'a str>,
    pub bundle: Option<&'a str>,
    pub cap_enabled: bool,
    pub principal: Option<Value>,
    pub grants: Option<Value>,
    pub own_grants: Vec<String>,
    /// The session keeps its connection records (HS-111): sent only when the client's setting
    /// says so and the runner's health said it keeps them (never to one from before, which
    /// would refuse the field).
    pub audit_connections: bool,
    /// The client's own capabilities (proposal 0013), carried as the call's `own` and kept by
    /// the broker in memory alone: read for its names, written nowhere.
    pub own: Option<OwnBody>,
    /// The client's key when its setting `share_base_image` is on: the SHA-256 of its name,
    /// 64 lower-case hex, never the name (the runner keys the client's copy of the image by
    /// it). Sent only to a runner whose health said it can.
    pub share_base_image: Option<String>,
    /// The client's `guest_cache_keep_mib`. Sent only to a runner whose health said it can.
    pub guest_cache_keep_mib: Option<u32>,
    /// The guest is the first its host's OOM killer takes (`killed_first`: the client's
    /// setting now, or the sandbox's create asked). Sent, as `true`, only to a runner whose
    /// health said it can; false sends no field.
    pub killed_first: bool,
}

/// A create's or a resume's `own`, the client's own capabilities (proposal 0013; docs/cap.md,
/// *A trusted client's own capabilities*): the part as the client sent it, carried to the
/// runner's create or start and written nowhere (H-56): not a row, not the audit (its
/// capability names alone are), not a log line, not an error. The broker reads it for its
/// shape and its names, and judges nothing of the definitions: the gateway does, and its
/// refusal comes back as `own_refused`. Its `Debug` says a fixed word.
#[derive(Clone)]
pub struct OwnBody(Value);

impl OwnBody {
    pub(crate) fn new(v: Value) -> Self {
        OwnBody(v)
    }

    /// The part, as the runner's body carries it.
    pub fn get(&self) -> &Value {
        &self.0
    }

    /// The upstreams its keys are for, by name: what an audit row may say of a renewal.
    pub fn key_names(&self) -> Vec<String> {
        self.0.get("keys").and_then(Value::as_object).map(|k| k.keys().cloned().collect()).unwrap_or_default()
    }
}

impl std::fmt::Debug for OwnBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnBody(..)")
    }
}

fn put_guest_opts(body: &mut Value, opts: GuestOpts<'_>) {
    let Some(obj) = body.as_object_mut() else { return };
    if let Some(ep) = opts.daemon_entrypoint {
        obj.insert("daemon_entrypoint".into(), json!(ep));
    }
    if let Some(bundle) = opts.bundle {
        obj.insert("bundle".into(), json!(bundle));
    }
    if opts.cap_enabled {
        obj.insert("cap_enabled".into(), json!(true));
        // The client's names granted, in their own field beside the menu's `grants` (HS-206):
        // sorted, once each, `[]` when none.
        let mut own_grants = opts.own_grants;
        own_grants.sort();
        own_grants.dedup();
        obj.insert("own_grants".into(), json!(own_grants));
        if let Some(principal) = opts.principal {
            obj.insert("principal".into(), principal);
        }
        if let Some(grants) = opts.grants {
            obj.insert("grants".into(), grants);
        }
    }
    if opts.audit_connections {
        obj.insert("audit_connections".into(), json!(true));
    }
    if let Some(own) = opts.own {
        obj.insert("own".into(), own.0);
    }
    if let Some(client) = opts.share_base_image {
        obj.insert("share_base_image".into(), json!(client));
    }
    if let Some(mib) = opts.guest_cache_keep_mib {
        obj.insert("guest_cache_keep_mib".into(), json!(mib));
    }
    if opts.killed_first {
        obj.insert("killed_first".into(), json!(true));
    }
}

/// The words of serde's refusal of the `own_grants` field by a runner from before it (HS-206).
const UNKNOWN_OWN_GRANTS: &str = "unknown field `own_grants`";

/// What a runner call came to. Its [`Debug`] (HS-227, SEC-LOG-01) prints the broker's own
/// category, the HTTP status it refused with, and the runner's `code` only when it is shaped
/// like one of the runner API's (a closed word, else `other`); never the runner's `message`,
/// `grant` or `where`, and never the text of an `Unreachable` (which may quote the answer).
pub enum RunnerError {
    /// The runner answered with its `{"error":{"code","message"}}`. A
    /// `grant_refused` answer adds `grant` and `word`, kept as `(grant, word)`
    /// when both are there as short plain words and `None` otherwise. Never
    /// passed on as they came: only `grant_refused` is looked at, and
    /// [`map_create_err`] checks the grant against the create's own grants
    /// and the word against the closed ones. An `own_refused` answer adds
    /// `where` and `word`, kept as [`RefusedOwn`] when both are there as
    /// short words, and passed on only in the gateway's closed forms
    /// ([`own_refusal`]). A call that carried a client's own capabilities
    /// keeps none of the message, and a `code` only when it is one of the runner API's
    /// ([`closed_for_own`](Self::closed_for_own)).
    Refused { status: u16, code: String, message: String, grant: Option<(String, String)>, own: Option<Box<RefusedOwn>>,
        /// A closed refusal reason ([`RefusalReason`]). Unknown words are dropped.
        /// Matched by name, never printed.
        reason: Option<RefusalReason>,
        /// The host limit the call is over ([`OverLimit`]): a `too_big`'s, a `too_long`'s or a
        /// `disk_too_big`'s.
        over: Option<Box<OverLimit>> },
    /// Not reached, or an answer that broke off or would not read.
    Unreachable(String),
    /// The body the broker built for a create or a start is over the runner's [`BODY_MAX`], by
    /// the bytes it was going to send: the call's body was not sent, so nothing was booted (a
    /// resume's disk growth, which it asks for before the start, stays made: SPEC.md, *Resume*,
    /// step 1). The runner would have refused it `bad_request` unread; the broker says so first,
    /// in its own words ([`map_err`]).
    TooBig(usize),
    /// A runner from before a client's own capabilities refused a call that carried a part at the
    /// field itself (`bad_request`, in serde's words for ``unknown field `own` ``). Made by
    /// [`closed_for_own`](Self::closed_for_own) alone: the runner's words are not kept, and
    /// [`own_refusal`] answers what the host lacks. Nothing was booted.
    BeforeOwn,
    /// The client's `share_base_image` is on and this runner cannot boot from a shared image:
    /// its health did not say it can (an older runner, a Mac's), or it refused the field.
    /// Nothing was booted, and never without the setting.
    CannotShare,
    /// The client's `guest_cache_keep_mib` is set and this runner cannot boot with it: its
    /// health did not say it can (an older runner, a Mac's), or it refused the field. Nothing
    /// was booted, and never without the setting.
    CannotKeepCache,
    /// The guest is to be killed first (`killed_first`) and this runner cannot boot it so: its
    /// health did not say it can (an older runner, a Mac's), or it refused the field. Nothing
    /// was booted, and never at the default level instead. `by_create`: the client's setting
    /// is off, and it is the sandbox's create that asked (the create's or resume's caller sets
    /// it; the runner's refusal is read as `false` and set there).
    CannotKillFirst { by_create: bool },
}

/// The `where` and `word` of an `own_refused` answer (the former may carry a capability's
/// name): never printed as they are, under `Debug` as under the log. Boxed in the error, which
/// stays under the size clippy allows an `Err` (it is every caller's error type).
#[derive(Clone, PartialEq, Eq)]
pub struct RefusedOwn(pub String, pub String);

impl std::fmt::Debug for RefusedOwn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RefusedOwn(..)")
    }
}

impl std::fmt::Debug for RunnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunnerError::Refused { status, code, .. } => write!(
                f,
                "Refused {{ status: {status}, code: {:?} }}",
                if CODES.contains(&code.as_str()) { code.as_str() } else { OTHER_CODE }
            ),
            RunnerError::Unreachable(_) => f.write_str("Unreachable(..)"),
            RunnerError::TooBig(_) => f.write_str("TooBig"),
            RunnerError::BeforeOwn => f.write_str("BeforeOwn"),
            RunnerError::CannotShare => f.write_str("CannotShare"),
            RunnerError::CannotKeepCache => f.write_str("CannotKeepCache"),
            RunnerError::CannotKillFirst { .. } => f.write_str("CannotKillFirst"),
        }
    }
}

pub type Answer = (StatusCode, HeaderMap, Bytes);

impl RunnerError {
    /// What may be logged of a failed call, when the runner's own words must not be (a taken
    /// runner could write anything in a code or a message): a category that is the broker's
    /// own word (`refused`, `unreachable`), and the HTTP status it refused with, if it answered.
    pub fn shape(&self) -> (&'static str, Option<u16>) {
        match self {
            RunnerError::Refused { status, .. } => ("refused", Some(*status)),
            RunnerError::Unreachable(_) => ("unreachable", None),
            RunnerError::TooBig(_) => ("too_big", None),
            RunnerError::BeforeOwn => ("before_own", None),
            RunnerError::CannotShare => ("cannot_share", None),
            RunnerError::CannotKeepCache => ("cannot_keep_cache", None),
            RunnerError::CannotKillFirst { .. } => ("cannot_kill_first", None),
        }
    }

    /// Why the runner answered `conflict`, in its own closed word (HS-272). `None` for any other
    /// refusal, and for a `conflict` with no word or with one that is not a conflict's here (a
    /// runner from before the words, or with more of them).
    /// Only a final word can answer for the guest, `stopped` or `sealed`: a guest refused for any
    /// other may have ended since, so the caller asks for it, as it does with no word.
    pub fn conflict_reason(&self) -> Option<RefusalReason> {
        match self {
            RunnerError::Refused { code, reason, .. } if code == "conflict" => reason.filter(|r| !matches!(r, RefusalReason::DisksFull | RefusalReason::DeadlineInThePast)),
            _ => None,
        }
    }

    /// A failed create or start that carried a client's own capabilities, as the broker keeps it
    /// from here on (proposal 0013; SPEC.md, *A client's own capabilities*): the runner's closed
    /// `code` and its status, and nothing else it said. A wrong or a taken runner could put
    /// anything in a `message`, a key included, so the message becomes a fixed sentence of the
    /// broker's own ([`OWN_CALL_MESSAGE`]), and a `code` that is not one of the runner API's
    /// ([`CODES`]) becomes [`OTHER_CODE`]: a code reaches a log line, a client's `upstream_code`
    /// and a `Debug` line, so it is closed first. A `grant`/`word` pair is kept when, and only
    /// when, the grant is one of `grants`, the names the broker sent on this call (never a
    /// pattern: a name the call never asked for could be anything a taken runner wrote), and the
    /// word is one of the closed ones ([`grant_word`]): then `map_create_err` passes the refusal
    /// on as it does for a call without a part, and no other call does. A `where`/`word` pair is
    /// kept only when both are the gateway's forms, which is all a client may be told. Nothing
    /// else of it then reaches a log line, a `BrokerError` or a `Debug` line: [`Debug`] prints the
    /// fixed sentence, and `RefusedOwn`'s says a fixed word. The one `Unreachable` whose reason
    /// may quote the runner's answer keeps its start alone, which is the broker's word; the
    /// others (a timeout, the socket, a body that broke off) are the broker's own or hyper's,
    /// and stay. The runner's `bad_request` in serde's words for the `own` field itself, read
    /// once here, is [`BeforeOwn`]: a runner from before the field, said without its words. The
    /// calls that carried no part are never given this: their error is as it always was.
    /// A capability call that carried no part, refused by a runner from before `own_grants`
    /// (HS-206) at that field, in serde's words: [`BeforeOwn`], so the caller says what the host
    /// lacks (its runner's version) as it does for `own`, and not that the broker erred. Every
    /// other error is as it was.
    pub fn before_own_grants(self) -> Self {
        match self {
            RunnerError::Refused { ref code, ref message, .. } if code == "bad_request" && message.contains(UNKNOWN_OWN_GRANTS) => RunnerError::BeforeOwn,
            e => e,
        }
    }

    pub fn closed_for_own(self, grants: &[String]) -> Self {
        match self {
            RunnerError::Refused { status, code, message, grant, own, reason, over } => {
                if code == "bad_request" && (message.contains("unknown field `own`") || message.contains(UNKNOWN_OWN_GRANTS)) {
                    return RunnerError::BeforeOwn;
                }
                RunnerError::Refused {
                    status,
                    // A disk over the host's limit keeps its two numbers: the sentence is the same
                    // with and without an own part. A `too_big` and a `too_long` are said without.
                    over: over.filter(|_| code == "disk_too_big"),
                    code: if CODES.contains(&code.as_str()) { code } else { OTHER_CODE.to_string() },
                    message: OWN_CALL_MESSAGE.into(),
                    grant: grant.filter(|(g, w)| grants.iter().any(|sent| sent == g) && grant_word::closed(w).is_some()),
                    own: own.filter(|o| crate::rules::own_place_ok(&o.0) && crate::error::own_word::closed(&o.1).is_some()),
                    reason,
                }
            }
            RunnerError::Unreachable(why) if why.starts_with(UNREAD) => RunnerError::Unreachable(UNREAD.into()),
            e => e,
        }
    }
}

impl Runner {
    pub fn new(name: &str, socket: &Path) -> Runner {
        Runner {
            name: name.to_string(),
            socket: socket.to_path_buf(),
        }
    }

    /// One call, one connection: the request is built here, the answer read
    /// whole (up to [`JSON_CAP`]), all of it within [`CALL_TIMEOUT`]. The body is written
    /// compact, once.
    pub async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Answer, RunnerError> {
        self.call_bytes(method, path, body.map(|v| Bytes::from(v.to_string()))).await
    }

    /// [`call`](Self::call), with the body already written: the bytes given are the bytes sent,
    /// as a create's and a start's are ([`Self::boot`]).
    async fn call_bytes(&self, method: Method, path: &str, body: Option<Bytes>) -> Result<Answer, RunnerError> {
        let mut req = Request::builder().method(method).uri(path).header("host", "runner");
        if let Some(id) = request_id() {
            req = req.header(REQUEST_ID_HEADER, id);
        }
        let full: Full<Bytes> = match body {
            Some(bytes) => {
                req = req.header("content-type", "application/json");
                Full::new(bytes)
            }
            None => Full::new(Bytes::new()),
        };
        let req = req.body(full).map_err(|_| RunnerError::Unreachable("a request that does not build".into()))?;
        within(tokio::time::Instant::now() + call_timeout(), async {
            let (sender, resp) = self.roundtrip(req).await?;
            let answer = read(resp).await;
            drop(sender);
            answer
        })
        .await
    }

    /// One connection: the request sent and its answer's head read, with no
    /// limit of its own (the caller's [`within`] is the limit). The sender
    /// comes back with it and must outlive an upgrade (a dropped sender ends
    /// the connection).
    async fn roundtrip(
        &self,
        req: Request<Full<Bytes>>,
    ) -> Result<(http1::SendRequest<Full<Bytes>>, hyper::Response<Incoming>), RunnerError> {
        let stream = tokio::net::UnixStream::connect(&self.socket).await.map_err(|e| {
            RunnerError::Unreachable(format!("{}: {}", self.socket.display(), e.kind()))
        })?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| RunnerError::Unreachable(format!("the runner's socket: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| RunnerError::Unreachable(format!("the runner did not answer: {e}")))?;
        Ok((sender, resp))
    }

    /// A call whose 2xx answer is JSON.
    pub async fn json<T: DeserializeOwned>(&self, method: Method, path: &str, body: Option<&Value>) -> Result<T, RunnerError> {
        let (status, _, bytes) = self.call(method, path, body).await?;
        Self::parse(status, &bytes)
    }

    /// A call that must succeed, with no body to read (a delete, a names swap).
    pub async fn done(&self, method: Method, path: &str, body: Option<&Value>) -> Result<StatusCode, RunnerError> {
        let (status, _, bytes) = self.call(method, path, body).await?;
        if status.is_success() {
            return Ok(status);
        }
        Err(Self::refusal(status, &bytes))
    }

    fn parse<T: DeserializeOwned>(status: StatusCode, bytes: &[u8]) -> Result<T, RunnerError> {
        if !status.is_success() {
            return Err(Self::refusal(status, bytes));
        }
        serde_json::from_slice(bytes).map_err(|e| RunnerError::Unreachable(format!("{UNREAD}: {e}")))
    }

    fn refusal(status: StatusCode, bytes: &[u8]) -> RunnerError {
        let v: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
        match (v.pointer("/error/code").and_then(Value::as_str), v.pointer("/error/message").and_then(Value::as_str)) {
            (Some(code), message) => RunnerError::Refused {
                status: status.as_u16(),
                code: code.to_string(),
                message: message.unwrap_or("").to_string(),
                grant: refused_grant(&v),
                own: refused_own(&v),
                reason: refused_reason(&v),
                over: refused_over(&v),
            },
            _ => RunnerError::Unreachable(format!("an error that does not read ({} bytes)", bytes.len())),
        }
    }

    /// `GET /v1/health`.
    pub async fn health(&self) -> Result<Health, RunnerError> {
        self.json(Method::GET, "/v1/health", None).await
    }

    /// `GET /v1/vms`: every guest.
    pub async fn list(&self) -> Result<Vec<Guest>, RunnerError> {
        let l: Listed = self.json(Method::GET, "/v1/vms", None).await?;
        Ok(l.vms)
    }

    /// `GET /v1/vms/{id}`.
    pub async fn get(&self, id: &str) -> Result<Guest, RunnerError> {
        self.json(Method::GET, &format!("/v1/vms/{id}"), None).await
    }

    /// `GET /v1/vms/{id}/connections` (HS-111): a stopped guest's last session's records. The
    /// answer is one body under [`JSON_CAP`]: at most about 1.8 MiB (4096 records at most, of a
    /// 253-byte host and the largest counts; a runner test builds it).
    pub async fn connections(&self, id: &str) -> Result<Connections, RunnerError> {
        self.json(Method::GET, &format!("/v1/vms/{id}/connections"), None).await
    }

    /// `POST /v1/vms`: makes the disk and boots; 201 once the agent said
    /// `ready`, so the broker's create is synchronous.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        id: &str,
        vcpus: i64,
        mem_mib: i64,
        disk: Value,
        names: &[String],
        any_name: bool,
        deadline_ms: Deadline,
        opts: GuestOpts<'_>,
    ) -> Result<Guest, RunnerError> {
        let mut body = json!({
            "id": id, "vcpus": vcpus, "mem_mib": mem_mib, "disk": disk,
            "names": names, "any_name": any_name, "deadline_ms": deadline_ms,
        });
        put_guest_opts(&mut body, opts);
        self.boot(Method::POST, "/v1/vms", body).await
    }

    /// `POST /v1/vms/{id}/start`.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        id: &str,
        vcpus: i64,
        mem_mib: i64,
        names: &[String],
        any_name: bool,
        deadline_ms: Deadline,
        opts: GuestOpts<'_>,
    ) -> Result<Guest, RunnerError> {
        let mut body = json!({"vcpus": vcpus, "mem_mib": mem_mib, "names": names, "any_name": any_name, "deadline_ms": deadline_ms});
        put_guest_opts(&mut body, opts);
        self.boot(Method::POST, &format!("/v1/vms/{id}/start"), body).await
    }

    /// A create's or a start's ([`Self::create`], [`Self::start`]): the body is written once,
    /// compact, measured against the runner's [`BODY_MAX`] and sent as those bytes. Over it, the
    /// call is not sent and fails [`RunnerError::TooBig`] (the runner would refuse it unread). A
    /// call that carried a client's own capabilities (`own`) keeps a failed answer closed
    /// ([`RunnerError::closed_for_own`]): the code and status alone of what the runner said, and
    /// a refused grant only when it is one of the `grants` this call sent, by name.
    async fn boot(&self, method: Method, path: &str, body: Value) -> Result<Guest, RunnerError> {
        let carried_own = body.get("own").is_some();
        let carried_share = body.get("share_base_image").is_some();
        let carried_cache = body.get("guest_cache_keep_mib").is_some();
        let carried_first = body.get("killed_first").is_some();
        let grants = grants_sent(&body);
        let bytes = Bytes::from(body.to_string());
        if bytes.len() > BODY_MAX {
            return Err(RunnerError::TooBig(bytes.len()));
        }
        let (status, _, answer) = self.call_bytes(method, path, Some(bytes)).await?;
        Self::parse(status, &answer).map_err(|e| match e {
            // A runner that refused the field (one from before it, in serde's words; one that
            // cannot, in its own): what the host lacks, as when its health says so.
            RunnerError::Refused { ref code, ref message, .. } if carried_share && code == "bad_request" && message.contains("share_base_image") => RunnerError::CannotShare,
            RunnerError::Refused { ref code, ref message, .. } if carried_cache && code == "bad_request" && message.contains("guest_cache_keep_mib") => RunnerError::CannotKeepCache,
            RunnerError::Refused { ref code, ref message, .. } if carried_first && code == "bad_request" && message.contains("killed_first") => RunnerError::CannotKillFirst { by_create: false },
            e if carried_own => e.closed_for_own(&grants),
            e => e.before_own_grants(),
        })
    }

    /// `POST /v1/vms/{id}/stop`: the guest with `last_end`.
    ///
    /// A stop that ends the guest and could not write its disk to the drive is the runner's
    /// `internal`. The guest reads back `stopped` then, and is answered as any stopped guest,
    /// with `stop_failed`: a delete, an operator's stop and the broker's own stops have what
    /// they asked for, and the end is recorded once, at once. Only the client's own stop is told.
    pub async fn stop(&self, id: &str) -> Result<Guest, RunnerError> {
        let stopped = self.json(Method::POST, &format!("/v1/vms/{id}/stop"), Some(&json!({}))).await;
        if matches!(&stopped, Err(RunnerError::Refused { code, .. }) if code == "internal") {
            if let Ok(guest) = self.get(id).await {
                if guest.state == "stopped" {
                    error!(vm = %id, "the runner stopped a guest and failed the stop: its disk may not be on the drive (the runner's log has the cause)");
                    return Ok(Guest { stop_failed: true, ..guest });
                }
            }
        }
        stopped
    }

    /// `POST /v1/vms/{id}/deadline`.
    pub async fn deadline(&self, id: &str, deadline_ms: i64) -> Result<Guest, RunnerError> {
        self.json(Method::POST, &format!("/v1/vms/{id}/deadline"), Some(&json!({"deadline_ms": deadline_ms})))
            .await
    }

    /// `PUT /v1/vms/{id}/names`.
    pub async fn names(&self, id: &str, names: &[String], any_name: bool) -> Result<Guest, RunnerError> {
        self.json(Method::PUT, &format!("/v1/vms/{id}/names"), Some(&json!({"names": names, "any_name": any_name})))
            .await
    }

    /// `PUT /v1/vms/{id}/grants`.
    pub async fn grants(&self, id: &str, grants: &Value, own_grants: &[String]) -> Result<Guest, RunnerError> {
        let mut own_grants = own_grants.to_vec();
        own_grants.sort();
        own_grants.dedup();
        self.json(Method::PUT, &format!("/v1/vms/{id}/grants"), Some(&json!({"grants": grants, "own_grants": own_grants})))
            .await
            .map_err(RunnerError::before_own_grants)
    }

    /// `PUT /v1/vms/{id}/own/keys`: a renewal of a running guest's own keys. Two 404s are told
    /// apart by their fixed message before the runner's words are closed: the router's fallback
    /// (`not_found`, "no such call") is a runner from before the route, answered as
    /// [`RunnerError::BeforeOwn`], so the caller says the host's runner is from before key
    /// renewals and has no such call (502 `broker_upstream`, with 404 and `not_found`) without
    /// marking the sandbox gone; a missing guest's `not_found` keeps its code, and the caller
    /// maps it through `App::runner_err` to mark the row `gone` (with the sweep's notice) and
    /// answer `broker_not_found`.
    pub async fn own_keys(&self, id: &str, part: &OwnBody) -> Result<Guest, RunnerError> {
        let bytes = Bytes::from(json!({"own": part.0}).to_string());
        if bytes.len() > BODY_MAX {
            return Err(RunnerError::TooBig(bytes.len()));
        }
        let (status, _, answer) = self.call_bytes(Method::PUT, &format!("/v1/vms/{id}/own/keys"), Some(bytes)).await?;
        Self::parse(status, &answer).map_err(|e| {
            // The router fallback is distinct from the guest lookup's 404. Inspect the
            // fixed message before closing the runner's words, and retain none of it.
            if matches!(&e, RunnerError::Refused { status: 404, code, message, .. }
                if code == "not_found" && message == "no such call") {
                RunnerError::BeforeOwn
            } else {
                e.closed_for_own(&[])
            }
        })
    }

    /// `PUT /v1/vms/{id}/grants` as a revoke (proposal 0013, `H-63`): `"revoke": true` beside empty
    /// grants, which takes the sandbox's own capabilities back with its grants. Only a runner since
    /// the field takes it; one from before refuses the call `bad_request`, and the caller fails
    /// closed as it does for any refusal of a revoke's swap (`control::revoke_running`).
    pub async fn revoke_grants(&self, id: &str) -> Result<Guest, RunnerError> {
        self.json(Method::PUT, &format!("/v1/vms/{id}/grants"), Some(&json!({"grants": {}, "own_grants": [], "revoke": true})))
            .await
            .map_err(RunnerError::before_own_grants)
    }

    /// `POST /v1/vms/{id}/disk`: grow a stopped guest's workspace.
    pub async fn disk(&self, id: &str, new_mib: i64) -> Result<Guest, RunnerError> {
        self.json(Method::POST, &format!("/v1/vms/{id}/disk"), Some(&json!({"new_mib": new_mib})))
            .await
    }

    /// `POST /v1/vms/{id}/seal`, no body: the stopped guest is marked sealed (HS-88). Its one
    /// success is a 200 whose guest says `"sealed": true` (SPEC.md, *Making one*, step 3): any
    /// other answer, another 2xx or a guest not sealed, is `Unreachable` (an answer the broker
    /// cannot use). The caller maps the answer itself (an environment's `PUT`, never `map_err`).
    pub async fn seal(&self, id: &str) -> Result<Guest, RunnerError> {
        let (status, _, bytes) = self.call(Method::POST, &format!("/v1/vms/{id}/seal"), None).await?;
        if status.is_success() && status != StatusCode::OK {
            return Err(RunnerError::Unreachable(format!("a seal answered {status}, not 200")));
        }
        let g: Guest = Self::parse(status, &bytes)?;
        if !g.sealed {
            return Err(RunnerError::Unreachable("a seal's answer whose guest is not sealed".into()));
        }
        Ok(g)
    }

    /// `DELETE /v1/vms/{id}`: 204 (a 404 is as good). With `keep_until_ms`, the runner keeps
    /// the guest's console until then (`?keep_until_ms=`).
    pub async fn delete(&self, id: &str, keep_until_ms: Option<i64>) -> Result<(), RunnerError> {
        let path = match keep_until_ms {
            Some(ms) => format!("/v1/vms/{id}?keep_until_ms={ms}"),
            None => format!("/v1/vms/{id}"),
        };
        let (status, _, bytes) = self.call(Method::DELETE, &path, None).await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(Self::refusal(status, &bytes))
    }

    /// `DELETE /v1/vms/{id}` of an environment's disk (one owed, or the one a delete owes now):
    /// `Ok` for the runner's 204 or a 404 with the code `not_found` alone, the answers
    /// that let the broker forget the debt (SPEC.md, *Environments*); anything else, another
    /// 2xx included, is an `Err` and the disk stays owed. With `keep_until_ms` as [`Self::delete`].
    pub async fn delete_disk(&self, id: &str, keep_until_ms: Option<i64>) -> Result<(), RunnerError> {
        let path = match keep_until_ms {
            Some(ms) => format!("/v1/vms/{id}?keep_until_ms={ms}"),
            None => format!("/v1/vms/{id}"),
        };
        let (status, _, bytes) = self.call(Method::DELETE, &path, None).await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(());
        }
        if status.is_success() {
            return Err(RunnerError::Unreachable(format!("a delete answered {status}, not 204")));
        }
        match Self::refusal(status, &bytes) {
            // A 404 with the code, as `sweep::env_gone` and a create's own check: the code on
            // another status is no word that the disk is gone.
            RunnerError::Refused { status: 404, code, .. } if code == "not_found" => Ok(()),
            e => Err(e),
        }
    }

    /// `GET /v1/vms/{id}/console`, `?tail_bytes=N`: whether its start was dropped (the
    /// runner's `console-cut`), and its bytes, unread (guest content: passed on as lines to
    /// the sandbox's own client, never logged, never buffered whole).
    pub async fn console(&self, id: &str, tail_bytes: Option<u64>) -> Result<Console, RunnerError> {
        let path = match tail_bytes {
            Some(n) => format!("/v1/vms/{id}/console?tail_bytes={}", n.min(i64::MAX as u64)),
            None => format!("/v1/vms/{id}/console"),
        };
        let mut req = Request::builder().method(Method::GET).uri(path).header("host", "runner");
        if let Some(id) = request_id() {
            req = req.header(REQUEST_ID_HEADER, id);
        }
        let req = req
            .body(Full::new(Bytes::new()))
            .map_err(|_| RunnerError::Unreachable("a request that does not build".into()))?;
        // The head, and a refusal's body, within the call's limit; a console's own body is a
        // stream, its limit per piece (`Console::next`).
        let by = tokio::time::Instant::now() + call_timeout();
        let (sender, resp) = within(by, self.roundtrip(req)).await?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = within(by, read_body(resp.into_body())).await?;
            return Err(Self::refusal(status, &bytes));
        }
        let cut = match resp.headers().get(CONSOLE_CUT_HEADER).and_then(|v| v.to_str().ok()) {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(RunnerError::Unreachable("a console answer without its console-cut".into())),
        };
        Ok(Console { cut, body: resp.into_body(), _sender: sender })
    }

    /// `GET /v1/vms/{id}/network` (HS-59): a running session's names and caps counts, read
    /// now, else the last session's.
    pub async fn network(&self, id: &str) -> Result<Network, RunnerError> {
        self.json(Method::GET, &format!("/v1/vms/{id}/network"), None).await
    }

    /// `POST /v1/vms/{id}/open` with `Connection: upgrade`, `Upgrade:
    /// hostside-agent`: the 101, then the upgraded connection, which carries the
    /// agent's frames (`agent::Agent`).
    pub async fn open(&self, id: &str) -> Result<hyper::upgrade::Upgraded, RunnerError> {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vms/{id}/open"))
            .header("host", "runner")
            .header("connection", "upgrade")
            .header("upgrade", "hostside-agent");
        if let Some(id) = request_id() {
            req = req.header(REQUEST_ID_HEADER, id);
        }
        let req = req
            .body(Full::new(Bytes::new()))
            .map_err(|_| RunnerError::Unreachable("a request that does not build".into()))?;
        let by = tokio::time::Instant::now() + OPEN_TIMEOUT;
        let (_sender, resp) = within(by, self.roundtrip(req)).await?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let status = resp.status();
            let bytes = within(by, read_body(resp.into_body())).await?;
            return Err(Self::refusal(status, &bytes));
        }
        // A client upgrades from the response, not the request. The sender
        // is still alive: the connection stays until the upgrade.
        tokio::time::timeout(OPEN_TIMEOUT, hyper::upgrade::on(resp))
            .await
            .map_err(|_| RunnerError::Unreachable("the upgrade never came".into()))?
            .map_err(|e| RunnerError::Unreachable(format!("the upgrade failed: {e}")))
    }
}

/// The runner's header on a console's answer: `true` when its start was dropped.
pub const CONSOLE_CUT_HEADER: &str = "console-cut";

/// A console's answer from the runner, its body still to read.
pub struct Console {
    pub cut: bool,
    pub body: Incoming,
    /// The connection's sender, kept while the body is read.
    _sender: http1::SendRequest<Full<Bytes>>,
}

impl Console {
    /// The body's next piece of bytes: `None` at its end, an error when it broke off or
    /// stalled past [`CALL_TIMEOUT`].
    pub async fn next(&mut self) -> Option<Result<Bytes, RunnerError>> {
        loop {
            let frame = match tokio::time::timeout(CALL_TIMEOUT, self.body.frame()).await {
                Err(_) => return Some(Err(RunnerError::Unreachable("the runner's console stalled".into()))),
                Ok(None) => return None,
                Ok(Some(Err(e))) => return Some(Err(RunnerError::Unreachable(format!("the runner's console broke off: {e}")))),
                Ok(Some(Ok(f))) => f,
            };
            if let Ok(data) = frame.into_data() {
                return Some(Ok(data));
            }
        }
    }
}

/// The `grant` and `word` of a `grant_refused` answer, when both are there as
/// short lower-case words (a grant's name is `^[a-z0-9][a-z0-9._-]{0,63}$`).
fn refused_grant(v: &Value) -> Option<(String, String)> {
    let field = |k: &str| {
        v.pointer(&format!("/error/{k}"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)))
            .map(String::from)
    };
    Some((field("grant")?, field("word")?))
}

/// The names of the `grants` a create's or a start's body carries, the ones the broker sent on
/// that call ([`Runner::boot`]): the keys of its `grants` object, none when it carries none.
/// A refused grant the runner answers with is kept for a call that carried a part only when it
/// is one of these, by name ([`RunnerError::closed_for_own`]).
fn grants_sent(body: &Value) -> Vec<String> {
    body.get("grants").and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default()
}

/// The `where` and `word` of an `own_refused` answer, when both are there as short words
/// (`where`: a kind and a name, a plain one or a grant's, or the literal `(name)`; whether
/// they are the gateway's forms is judged where they are passed on, by `own_refusal`).
fn refused_own(v: &Value) -> Option<Box<RefusedOwn>> {
    let text = |k: &str, most: usize, extra: &[u8]| {
        v.pointer(&format!("/error/{k}"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= most && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(&b)))
            .map(String::from)
    };
    Some(Box::new(RefusedOwn(text("where", 80, b" ._()-")?, text("word", 64, b"_")?)))
}

/// A refusal's reason word (HS-232, HS-272), closed as the grant words are: the runner and
/// the broker ship together, and a word off the list is dropped (`None`), so a runner of
/// another wording maps as it always did. One byte, so [`RunnerError`] stays as small as
/// every caller's `Result` clippy allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// `"disks_full"`: the host's total-disk cap (`disks_max_bytes`) is what has no room —
    /// stopped and kept guests and environments count — and only deleting a sandbox or an
    /// environment frees it.
    DisksFull,
    /// The boot deadline has already expired.
    DeadlineInThePast,
    // The words of a `conflict` (HS-272; the runner's `Conflict`, crates/runner/src/error.rs).
    /// The guest's state, which the call does not take.
    Starting,
    Running,
    Stopping,
    Stopped,
    /// The guest is sealed for an environment.
    Sealed,
    /// A process of a start that never finished is still there.
    UnfinishedStart,
    /// The guest a create copies the disk of is not stopped.
    SourceNotStopped,
    /// The session was booted without capabilities.
    NoCapabilities,
}

impl RefusalReason {
    /// Every word the broker reads, and what it is. A `conflict`'s are held to the runner's list
    /// (crates/runner/tests/refusals.json) both ways.
    const WORDS: &'static [(&'static str, Self)] = &[
        ("disks_full", Self::DisksFull),
        ("deadline_in_the_past", Self::DeadlineInThePast),
        ("starting", Self::Starting),
        ("running", Self::Running),
        ("stopping", Self::Stopping),
        ("stopped", Self::Stopped),
        ("sealed", Self::Sealed),
        ("unfinished_start", Self::UnfinishedStart),
        ("source_not_stopped", Self::SourceNotStopped),
        ("no_capabilities", Self::NoCapabilities),
    ];

    /// The word itself when it is one of these.
    pub fn closed(word: &str) -> Option<Self> {
        Self::WORDS.iter().find(|(w, _)| *w == word).map(|(_, reason)| *reason)
    }
}

/// A refusal's reason word ([`RefusalReason`]), kept only in the closed form: [`map_err`] matches
/// the `limit`'s and the deadline's by name, and the readers of a `conflict` its own.
fn refused_reason(v: &Value) -> Option<RefusalReason> {
    v.pointer("/error/reason").and_then(Value::as_str).and_then(RefusalReason::closed)
}

/// The host limit a refused call is over (HS-272), as the runner's `limit`, `max` and `actual` say
/// it: numbers and a closed word, so nothing else of the runner's can be in it. Boxed in the error,
/// as [`RefusedOwn`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverLimit {
    pub limit: HostLimit,
    /// What it is set to, in its key's own unit.
    pub max: u64,
    /// What the call has instead: a `disk_too_big`'s disk, in MiB.
    pub actual: Option<u64>,
}

/// The runner's limits a call can be over (the runner's `Limit`, crates/runner/src/error.rs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostLimit {
    VcpusMax,
    MemMibMax,
    DiskMibMax,
    MemBudgetMib,
    DisksMaxBytes,
    MaxLifetimeSecs,
}

impl HostLimit {
    /// Every key the broker reads, held to the runner's list (crates/runner/tests/refusals.json)
    /// both ways.
    const WORDS: &'static [(&'static str, Self)] = &[
        ("vcpus_max", Self::VcpusMax),
        ("mem_mib_max", Self::MemMibMax),
        ("disk_mib_max", Self::DiskMibMax),
        ("mem_budget_mib", Self::MemBudgetMib),
        ("disks_max_bytes", Self::DisksMaxBytes),
        ("max_lifetime_secs", Self::MaxLifetimeSecs),
    ];
}

/// A refusal's [`OverLimit`]: `None` without a known `limit` and a whole number as its `max` (a
/// runner from before the fields has neither), and the client's sentence then has no number.
fn refused_over(v: &Value) -> Option<Box<OverLimit>> {
    let field = |k: &str| v.pointer(&format!("/error/{k}"));
    let word = field("limit")?.as_str()?;
    let limit = HostLimit::WORDS.iter().find(|(w, _)| *w == word)?.1;
    Some(Box::new(OverLimit { limit, max: field("max")?.as_u64()?, actual: field("actual").and_then(Value::as_u64) }))
}

/// `fut`, or `Unreachable` once `by` has passed: one deadline over a whole exchange.
async fn within<T>(by: tokio::time::Instant, fut: impl std::future::Future<Output = Result<T, RunnerError>>) -> Result<T, RunnerError> {
    tokio::time::timeout_at(by, fut)
        .await
        .unwrap_or_else(|_| Err(RunnerError::Unreachable("the runner did not answer in time".into())))
}

async fn read(resp: hyper::Response<Incoming>) -> Result<Answer, RunnerError> {
    let status = resp.status();
    let headers = HeaderMap::new();
    let bytes = read_body(resp.into_body()).await?;
    Ok((status, headers, bytes))
}

async fn read_body(body: Incoming) -> Result<Bytes, RunnerError> {
    let mut body = body;
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| RunnerError::Unreachable(format!("the runner's answer broke off: {e}")))?;
        if out.len() + frame.data_ref().map_or(0, |d| d.len()) > JSON_CAP {
            return Err(RunnerError::Unreachable("the runner's answer was larger than the broker buffers".into()));
        }
        if let Some(data) = frame.data_ref() {
            out.extend_from_slice(data);
        }
    }
    Ok(out.freeze())
}

/// The broker's refusal for a runner call that failed (the table in
/// SPEC.md, *Refusals*): `bad_request`, `exists` and `conflict`
/// are the broker's own fault and say so in the log — except a boot's `bad_request` whose
/// deadline had run out, which is the `deadline_in_the_past` reason and answered as
/// `deadline_passed` is; `limit` is the host's
/// room; `too_big` is a request over a host maximum; `too_long` is a deadline past the host's
/// `max_lifetime_secs` after the session's start, which the caller can only fix by asking for less;
/// `not_found` is the caller's (`App::runner_err`: the row is `gone`); the rest
/// is `broker_upstream`, always 502. A grant the runner or the gateway refused
/// is the client's to know only for a create that asked for it
/// ([`map_create_err`]): at any other call the answer is the one the runner
/// gave before HS-9, `boot_failed`. A body over the runner's own limit is
/// `broker_bad_request` in one sentence of the broker's ([`RunnerError::TooBig`]):
/// nothing was sent, and nothing of the call is the runner's. Logs contain only
/// the runner's status, closed code and a closed grant refusal word.
pub fn map_err(e: RunnerError, what: &str) -> BrokerError {
    match e {
        RunnerError::TooBig(bytes) => {
            warn!(bytes, limit = BODY_MAX, what, "the body the broker built for the runner is over its limit; it was not sent");
            BrokerError::bad(TOO_BIG_FOR_RUNNER)
        }
        // Made by `closed_for_own` for a call that carried a part, which `own_refusal` answers
        // before any other mapping; a call that carried none never has it.
        RunnerError::BeforeOwn => {
            warn!(what, "this host's runner is from before a client's own capabilities: it refused the call at the own field");
            BrokerError::runner_old(what)
        }
        RunnerError::CannotShare => {
            warn!(what, "the client's share_base_image is on and this host's runner cannot boot from a shared image: refused, nothing booted");
            BrokerError::runner_cannot_share()
        }
        RunnerError::CannotKeepCache => {
            warn!(what, "the client's guest_cache_keep_mib is set and this host's runner cannot boot with it: refused, nothing booted");
            BrokerError::runner_cannot_keep_cache()
        }
        RunnerError::CannotKillFirst { by_create } => {
            warn!(what, by_create, "the sandbox is to be killed first (killed_first) and this host's runner cannot boot it so: refused, nothing booted");
            BrokerError::runner_cannot_kill_first(by_create)
        }
        RunnerError::Refused { status, code, message, grant, own: _, reason, over } => match code.as_str() {
            "deadline_passed" => {
                // The create ran past the deadline the request set while its disk was still
                // being made: the runner made nothing, and the time was the client's to give.
                // The answer is the one a create the broker gives up on already is
                // (SPEC.md, *A call's end*): `broker_upstream`, and what to ask for instead.
                warn!(runner_status = status, code = %closed_code(&code), what, "the deadline passed while the runner made the disk; the create made nothing");
                BrokerError::upstream("the host could not make the sandbox in the time given; ask a longer --timeout")
            }
            "bad_request" | "exists" | "conflict" => {
                // A boot whose deadline had run out by the time the runner read the call — not
                // the bad call the blanket answer below assumes, but the `deadline_passed`
                // case one step earlier (the time was the request's `timeout_ms` to give, and
                // the runner made nothing): under load a create's whole `timeout_ms` can be
                // spent before the boot is even asked (HS-248). A resume that boots, whose
                // deadline passed in its wait, is the same shape. The runner sends the word on a past
                // deadline's extend too, but only a boot's refusal is mapped here.
                if code == "bad_request" && reason == Some(RefusalReason::DeadlineInThePast) && matches!(what, "a create" | "a resume") {
                    warn!(runner_status = status, code = %closed_code(&code), what, "the deadline had run out when the runner read the call; it made nothing");
                    return BrokerError::upstream("the host could not make the sandbox in the time given; ask a longer --timeout");
                }
                error!(runner_status = status, code = %closed_code(&code), what, "the broker made a call the runner refused");
                BrokerError::internal()
            }
            "no_capabilities" => {
                // The runner has no cap_* keys, and this call asked for capabilities. Not the
                // broker's fault and not a client's: `broker_internal` as it was (the runner
                // said `bad_request`), and the cause is in the log rather than "the broker made
                // a call the runner refused". A create is answered otherwise (`map_create_err`).
                error!(runner_status = status, code = %closed_code(&code), what, "the runner has no capability setup: its cap_* keys are missing");
                BrokerError::internal()
            }
            "limit" => {
                warn!(runner_status = status, code = %closed_code(&code), what, "the runner has no room for a call");
                // The runner's `reason` word tells the host's total-disk cap from its other
                // `limit`s (HS-232): a sandbox ending frees no disk, so the general sentence's
                // advice would be false. The same code and cap either way; the disks' sentence
                // has no numbers of the host's (they hold other clients' disks).
                if reason == Some(RefusalReason::DisksFull) {
                    let mut e = BrokerError::quota_cap(
                        "this host's disks are full (stopped sandboxes and environments count); delete a sandbox or an environment to make room",
                        cap::CAPACITY,
                        None,
                    );
                    e.waits_disk = true;
                    e
                } else {
                    BrokerError::quota_cap(
                        format!("the host has no room for {what} now (the runner's limit); wait for a sandbox to end"),
                        cap::CAPACITY,
                        None,
                    )
                }
            }
            "too_long" => {
                // Only the number of a known limit reaches the client.
                warn!(runner_status = status, code = %closed_code(&code), what, "the runner refused a deadline past its max_lifetime_secs");
                BrokerError::bad(too_long_message(over.as_deref()))
            }
            "too_big" => {
                warn!(runner_status = status, code = %closed_code(&code), what, "the runner refused a guest over a host maximum");
                BrokerError::bad(too_big_message(over.as_deref()))
            }
            "grant_refused" => {
                // Only a create's client learns of a refused grant (`map_create_err`). At any
                // other call the answer is the runner's of before HS-9, `boot_failed` (502), so
                // the client reads what it always did. The runner's own words stay in the
                // broker's log: the word, never the grant's name (G-9).
                let word = word_of(&grant);
                warn!(runner_status = status, code = %closed_code(&code), word = ?word, answered = "502 boot_failed", what, "the runner failed a call");
                BrokerError::runner_failed(502, "boot_failed", what)
            }
            _ => failed_call(status, &code, &message, word_of(&grant), what),
        },
        RunnerError::Unreachable(_) => {
            warn!(category = %"unreachable", what, "the runner did not answer");
            BrokerError::upstream(format!("the runner did not answer {what}"))
        }
    }
}

/// A `too_long` of a create or a resume that asked for no end: the host's `max_lifetime_secs`
/// is a number, not `"none"`. Its own sentence, with the host's most where the runner said it;
/// None for any other answer, which is mapped as ever.
pub fn no_end_refused(e: &RunnerError) -> Option<BrokerError> {
    let RunnerError::Refused { code, over, .. } = e else { return None };
    if code != "too_long" {
        return None;
    }
    let most = match over.as_deref() {
        Some(OverLimit { limit: HostLimit::MaxLifetimeSecs, max, .. }) if max % 60 == 0 => format!(" is {} min", max / 60),
        Some(OverLimit { limit: HostLimit::MaxLifetimeSecs, max, .. }) => format!(" is {max} s"),
        _ => String::new(),
    };
    warn!(code = "too_long", "the runner refused a session with no end: its max_lifetime_secs is not \"none\"");
    Some(BrokerError::bad(format!(
        "this host allows no session without an end (the runner's max_lifetime_secs{most}, not \"none\"); ask a --timeout in ms"
    )))
}

/// The client's sentence for a `too_big`: the host's maximum, when the runner named one.
fn too_big_message(over: Option<&OverLimit>) -> String {
    match over {
        Some(OverLimit { limit: HostLimit::VcpusMax, max, .. }) => format!("this host allows at most {max} vCPUs (the runner's vcpus_max)"),
        Some(OverLimit { limit: HostLimit::MemMibMax, max, .. }) => format!("this host allows at most {max} MiB of guest memory (the runner's mem_mib_max)"),
        Some(OverLimit { limit: HostLimit::DiskMibMax, max, .. }) => format!("this host allows at most {max} MiB per disk (the runner's disk_mib_max)"),
        Some(OverLimit { limit: HostLimit::MemBudgetMib, max, .. }) => format!("this host allows at most {max} MiB of memory including overheads (the runner's mem_budget_mib)"),
        Some(OverLimit { limit: HostLimit::DisksMaxBytes, max, .. }) => format!("this host allows at most {max} bytes of disk in total (the runner's disks_max_bytes)"),
        Some(OverLimit { limit: HostLimit::MaxLifetimeSecs, .. }) | None => "this host has a maximum lower than the request (the runner's limits)".into(),
    }
}

/// What a client can do about a `too_long`: ask for a shorter session. The host's most is said
/// in whole minutes when it has them, else in seconds.
fn too_long_message(over: Option<&OverLimit>) -> String {
    let allowed = match over {
        Some(OverLimit { limit: HostLimit::MaxLifetimeSecs, max, .. }) if max % 60 == 0 => format!("at most {} min per session", max / 60),
        Some(OverLimit { limit: HostLimit::MaxLifetimeSecs, max, .. }) => format!("at most {max} s per session"),
        _ => "less per session than was asked for".to_string(),
    };
    format!("this host allows {allowed} (the runner's max_lifetime_secs); ask a shorter --timeout or extend less")
}

/// A resume the runner refused because the sandbox's disk is over the host's limit for a disk
/// (`disk_too_big`, 403): it cannot be started on this host, and the client deletes it. Without
/// the runner's two numbers the sentence says the over-running alone.
pub fn disk_too_big_refusal(sandbox: &str, over: Option<&OverLimit>) -> BrokerError {
    let over = match over {
        Some(OverLimit { limit: HostLimit::DiskMibMax, max, actual: Some(mib) }) => format!(" is {mib} MiB, over this host's limit of {max} MiB a disk"),
        _ => " is over this host's limit of a disk".to_string(),
    };
    BrokerError::refused(format!("{sandbox}'s disk{over}: it cannot be started here; delete it (hostside rm {sandbox})"))
}

/// A call the runner refused because a slot is kept for a process of a last session that
/// survived SIGKILL (`slot_kept`, 403): nothing can happen there until the host's runner
/// restarts, which is the operator's to do. Mapped where the call is known (a resume's start,
/// a resume's growth, a create from a source, a create), one sentence each.
pub fn slot_kept_start(sandbox: &str) -> BrokerError {
    BrokerError::refused(format!(
        "a process of {sandbox}'s last session survived the kill on the host: {sandbox} cannot be started until the host's runner restarts, which is the operator's to do"
    ))
}

/// As [`slot_kept_start`](crate::runner::slot_kept_start), for the resume's growth of the disk.
pub fn slot_kept_grow(sandbox: &str) -> BrokerError {
    BrokerError::refused(format!(
        "a process of {sandbox}'s last session survived the kill on the host: {sandbox}'s disk cannot be grown until the host's runner restarts, which is the operator's to do"
    ))
}

/// As [`slot_kept_start`](crate::runner::slot_kept_start), for a create's copy of a source: `source` is the
/// source sandbox's name when the client named one (`source.from`), `None` for an environment's
/// disk, which is only "the source".
pub fn slot_kept_copy(sandbox: &str, source: Option<&str>) -> BrokerError {
    let whose = match source {
        Some(src) => format!("a process of {src}'s last session"),
        None => "a process of the source's last session".to_string(),
    };
    BrokerError::refused(format!(
        "{whose} survived the kill on the host: {sandbox} cannot be made from it until the host's runner restarts, which is the operator's to do"
    ))
}

/// As [`slot_kept_start`](crate::runner::slot_kept_start), for a create of an id the host keeps a slot for:
/// an earlier guest of that id whose process survived. The broker issues ids anew for every
/// create, so this reaches a client only after a broker's state was remade against a runner
/// that still holds one; the sentence names no id, which the client does not know.
pub fn slot_kept_create(sandbox: &str) -> BrokerError {
    BrokerError::refused(format!(
        "{sandbox} cannot be made: the host's runner keeps a place for a process of an earlier guest that survived its kill, and can make it only once the runner restarts, which is the operator's to do"
    ))
}

/// As [`slot_kept_start`](crate::runner::slot_kept_start), for a delete: the runner's slot stays taken
/// for a process that survived its kill, so the guest (and its disk) stay until a restart of
/// the host's runner clears it and the delete is asked again.
pub fn slot_kept_delete(sandbox: &str) -> BrokerError {
    BrokerError::refused(format!(
        "a process of {sandbox}'s last session survived the kill on the host: {sandbox} cannot be deleted until the host's runner restarts, which is the operator's to do; the delete can be asked again after it"
    ))
}

/// As [`slot_kept_start`](crate::runner::slot_kept_start), for an environment's seal of a stopped
/// sandbox: the runner's slot stays taken for a process that survived its kill, so nothing can
/// be saved from the sandbox until a restart of the host's runner clears it.
pub fn slot_kept_seal(sandbox: &str) -> BrokerError {
    BrokerError::refused(format!(
        "a process of {sandbox}'s last session survived the kill on the host: nothing can be saved from {sandbox} until the host's runner restarts, which is the operator's to do"
    ))
}

/// The `word` of a `grant_refused` answer, for the log: the gateway's word
/// without the grant's name (G-9: no capability name in the shared logs).
fn word_of(grant: &Option<(String, String)>) -> Option<&str> {
    grant.as_ref().and_then(|(_, w)| grant_word::closed(w).map(|(word, _)| word))
}

/// A runner refusal the broker passes on as its own 502 with the runner's
/// status and code. Logs contain only the status, an allowlisted code and an
/// allowlisted refusal word; the runner's message never reaches a client or log.
fn failed_call(status: u16, code: &str, _message: &str, word: Option<&str>, what: &str) -> BrokerError {
    warn!(runner_status = status, code = %closed_code(code), word = ?word, what, "the runner failed a call");
    BrokerError::runner_failed(status, code, what)
}

/// A create's runner call that failed: [`map_err`], but the two answers that
/// are about grants are the client's to know (HS-9), as `broker_grant_refused`
/// (409) with the `grant` and a closed `word`. `grants` is what the create
/// asked for, in its order; `runner` is the runner's name, for the log.
///
/// - `grant_refused`: the gateway refused a grant. The grant is passed on
///   only when it is one of the create's own grants and the runner's word is
///   one of the gateway's closed ones. Anything else (a name the create never
///   asked for, a word that is not closed, a missing field) is 502 with the
///   runner's status and code; the log uses closed values.
///   ([`map_err`] answers any other call `boot_failed`, as before HS-9.)
/// - `no_capabilities`: the runner has no capability setup, so a grant cannot
///   be registered. A create with grants is refused with its first grant and
///   the word `unavailable`; the log names the runner. A create with none
///   still has capabilities on when the client has grants (so that grants can
///   be added while it runs), and cannot be made on this runner either: 502
///   with the runner's code, as any other runner failure, the log naming the
///   runner and its missing keys.
///
/// Each is one error line in the broker's log, with the client, the sandbox,
/// the runner and the word. The grant's name is in the client's answer alone:
/// no capability name goes to the shared logs (G-9, as proposal 0004's
/// acceptance tests hold).
pub fn map_create_err(e: RunnerError, client: &str, sandbox: &str, grants: &[String], runner: &str) -> BrokerError {
    map_grant_refused(e, client, sandbox, grants, runner, "a create", "the gateway refused a grant of a create")
}

/// A runner's `grant_refused` for one of `grants` as the broker's own refusal (409), the log and
/// the fallback naming `what` (a create, a grants change, a resume). The same for every call:
/// the gateway judges all grants before it changes any, so nothing was applied.
pub fn map_grant_refused(e: RunnerError, client: &str, sandbox: &str, grants: &[String], runner: &str, what: &str, how_refused: &str) -> BrokerError {
    if let RunnerError::Refused { status, code, message, grant, .. } = &e {
        let refused = |grant: &str, word: &'static str, gloss: &'static str, how: &str| {
            error!(client = %client, sandbox = %sandbox, runner = %runner, word = %word, runner_status = status, how);
            BrokerError::grant_refused(grant, word, gloss)
        };
        if code == "grant_refused" {
            if let Some((grant, word)) = grant {
                if grants.iter().any(|g| g == grant) {
                    if let Some((word, gloss)) = grant_word::closed(word) {
                        return refused(grant, word, gloss, how_refused);
                    }
                }
            }
            // Not passed on: the log closes the runner's code and refusal word.
            return failed_call(*status, code, message, word_of(grant), what);
        }
        if what == "a create" && code == "no_capabilities" {
            if let Some(grant) = grants.first() {
                let (word, gloss) = grant_word::closed(grant_word::UNAVAILABLE).expect("a closed word");
                return refused(grant, word, gloss, "the runner has no capability setup (its cap_* keys are missing): a grant of a create cannot be registered");
            }
            error!(client = %client, sandbox = %sandbox, runner = %runner, runner_status = status, code = %closed_code(code), "the runner has no capability setup (its cap_* keys are missing), and this create asked for no grant");
            return BrokerError::runner_failed(*status, code, "a create");
        }
    }
    map_err(e, what)
}

/// A create's or a resume's runner call that carried the client's own capabilities, and
/// failed (proposal 0013; SPEC.md, *A client's own capabilities*). `Some` for the two answers
/// that are about the part, `None` for every other, which the call maps as it always did.
///
/// - `own_refused`: the gateway refused a part of them at the registration, and the call fails
///   whole, as a refused grant's does: nothing was booted. `where` and `word` are the client's
///   to know, as `broker_own_refused` (422), only in the gateway's closed forms
///   ([`crate::rules::own_place_ok`], [`crate::error::own_word`]); a field off its form, a
///   word that is not closed, a missing one, is 502 with the runner's status and code.
/// - `BeforeOwn`, a `bad_request` for the field itself in serde's words
///   (``unknown field `own` ``): the runner is from before a client's own capabilities.
///   Fail closed: nothing was booted, and the answer says what the host lacks (502,
///   `broker_upstream`, with the runner's status and code). Any other `bad_request` is the
///   broker's own fault, as ever ([`map_err`]).
///
/// The error is closed before it comes here ([`RunnerError::closed_for_own`], in the runner
/// client): the runner's message is a fixed sentence of the broker's, a `code` off the runner
/// API's list is `other`, a grant is kept only when it is one the call sent, by name, with a
/// closed word, and a `where`/`word` pair is kept only in the gateway's forms. So nothing the
/// runner said beyond its code is in a log line, an error or a `Debug` line, here or in the
/// fallthrough to `map_create_err`: the log's "runner's words" are the broker's own for such a
/// call.
///
/// Each is one error line in the broker's log, with the client, the sandbox, the runner and
/// the word alone: no capability's name, and no byte of a definition, goes to the shared logs
/// (G-9, H-56).
pub fn own_refusal(e: &RunnerError, client: &str, sandbox: &str, runner: &str, what: &str) -> Option<BrokerError> {
    if let RunnerError::BeforeOwn = e {
        // The runner's words are not logged here: a runner from before the field has none of
        // them, and a taken one could say anything.
        error!(client = %client, sandbox = %sandbox, runner = %runner, "this host's runner does not know a client's own capabilities: it refused the call at the own field, as a runner from before them does");
        return Some(BrokerError::runner_old(what));
    }
    let RunnerError::Refused { status, code, message, own, .. } = e else { return None };
    if code == "own_refused" {
        if let Some(RefusedOwn(place, word)) = own.as_deref() {
            if let Some(word) = crate::error::own_word::closed(word).filter(|_| crate::rules::own_place_ok(place)) {
                error!(client = %client, sandbox = %sandbox, runner = %runner, word = %word, runner_status = status, "the gateway refused the sandbox's own capabilities");
                return Some(BrokerError::own_refused(place, word));
            }
        }
        // The word alone, and only a closed one, is for the log: a word off the list may be a
        // definition's own text. The message is the broker's own sentence (the error is closed).
        let word = own.as_deref().and_then(|RefusedOwn(_, w)| crate::error::own_word::closed(w));
        return Some(failed_call(*status, code, message, word, what));
    }
    None
}

#[cfg(test)]
mod guest_tests {
    use super::*;

    /// The CPU so far is read only of a guest that runs: a runner from before the field shows
    /// the session before's in a guest that is starting, and its end's in one that is stopped.
    #[test]
    fn the_cpu_so_far_is_a_running_guests_alone() {
        let guest = |state: &str| -> Guest {
            serde_json::from_value(serde_json::json!({"id": "v-1", "state": state, "vcpus": 1, "mem_mib": 1, "disk_size_bytes": 1,
                "disk_used_bytes": 1, "started_ms": null, "deadline_ms": null, "boot_ms": null, "work": null, "last_end": null,
                "last_cpu_usec": 1_500_999}))
            .unwrap()
        };
        assert_eq!(guest("running").cpu_so_far(), Some(1500));
        assert_eq!(guest("stopping").cpu_so_far(), Some(1500));
        assert_eq!(guest("starting").cpu_so_far(), None);
        assert_eq!(guest("stopped").cpu_so_far(), None);
    }
}

#[cfg(test)]
mod map_err_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn refused(status: u16, code: &str, grant: Option<(&str, &str)>) -> RunnerError {
        RunnerError::Refused {
            status,
            code: code.into(),
            message: "capability registration failed".into(),
            grant: grant.map(|(g, w)| (g.to_string(), w.to_string())),
            own: None,
            reason: None,
            over: None,
        }
    }

    /// What `f` logged (one line or none) and the refusal it made.
    fn logged(f: impl FnOnce() -> BrokerError) -> (String, BrokerError) {
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, f);
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        (out, e)
    }

    #[test]
    fn a_refused_grant_of_the_create_is_a_409_naming_it() {
        let grants = vec!["gh.read".to_string(), "git.push".to_string()];
        let (out, e) = logged(|| {
            map_create_err(refused(400, "grant_refused", Some(("git.push", "over_ceiling"))), "assistant", "sw-assistant-1", &grants, "host1")
        });
        assert_eq!(e.status, StatusCode::CONFLICT);
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_grant_refused",
                "message": "the grant \"git.push\" was refused: over_ceiling (a limit of its is over the menu's ceiling for it)",
                "grant": "git.push",
                "word": "over_ceiling",
            }})
        );
        // One error line, with the client, the sandbox, the runner and the word on it, and the
        // grant's name nowhere in the log (G-9): the client's answer alone has it.
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("ERROR"), "{out}");
        for field in ["client=assistant", "sandbox=sw-assistant-1", "word=over_ceiling", "runner=host1", "runner_status=400"] {
            assert!(out.contains(field), "{field} is missing from:\n{out}");
        }
        assert!(out.contains("the gateway refused a grant of a create"), "{out}");
        assert!(!out.contains("git.push"), "{out}");
    }

    #[test]
    fn a_grant_the_create_did_not_ask_for_is_not_passed_on() {
        for (grant, names_one) in [
            (Some(("git.push", "unknown_capability")), true),
            (Some(("", "unknown_capability")), true),
            (None, false),
        ] {
            let (out, answer) = logged(|| map_create_err(refused(400, "grant_refused", grant), "assistant", "sw-assistant-1", &["gh.read".to_string()], "host1"));
            assert_eq!((answer.status, answer.code), (StatusCode::BAD_GATEWAY, "broker_upstream"), "{grant:?}: {out}");
            assert_eq!(answer.body()["error"]["upstream_code"], "grant_refused", "{grant:?}");
            // The runner's words stay in the broker's log; the name it gave does not (G-9).
            assert!(out.contains("WARN") && out.contains("the runner failed a call") && out.contains("code=grant_refused"), "{grant:?}:\n{out}");
            assert_eq!(out.contains("word=Some(\"unknown_capability\")"), names_one, "{grant:?}:\n{out}");
            assert!(!out.contains("git.push") && !out.contains("grant="), "{grant:?}:\n{out}");
        }
    }

    #[test]
    fn a_word_that_is_not_closed_is_not_passed_on() {
        let grants = vec!["git.push".to_string()];
        for word in ["refused", "principal", "connection", "not_a_word"] {
            let (out, answer) = logged(|| map_create_err(refused(400, "grant_refused", Some(("git.push", word))), "assistant", "sw-assistant-1", &grants, "host1"));
            assert_eq!((answer.status, answer.code), (StatusCode::BAD_GATEWAY, "broker_upstream"), "{word}");
            assert!(out.contains("WARN") && out.contains("the runner failed a call") && out.contains("word=None"), "{word}:\n{out}");
        }
    }

    /// HS-9's word is a create's alone. At a resume (the one other call at which the
    /// runner answers `grant_refused`, 400, where it answered `boot_failed`, 502, before;
    /// `PUT /grants` still answers `internal`) the client is answered exactly as before,
    /// and only the broker's log has the runner's new words. The other calls are here in
    /// case the runner ever answers `grant_refused` at them too.
    #[test]
    fn any_call_but_a_create_is_as_before_for_a_refused_grant() {
        for what in ["a resume", "a grants change", "a read of the session"] {
            let (out, e) = logged(|| map_err(refused(400, "grant_refused", Some(("git.push", "unknown_capability"))), what));
            // Byte for byte what the runner's `boot_failed` (502) made the broker answer.
            assert_eq!(e.body(), BrokerError::runner_failed(502, "boot_failed", what).body(), "{what}");
            assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"), "{what}");
            assert_eq!(
                e.body(),
                serde_json::json!({"error": {
                    "code": "broker_upstream",
                    "message": format!("the runner failed {what} (502, boot_failed)"),
                    "upstream_status": 502,
                    "upstream_code": "boot_failed",
                }}),
                "{what}"
            );
            assert!(e.body()["error"].get("grant").is_none() && e.body()["error"].get("word").is_none(), "{what}");
            // The runner's own words are the broker's log's alone: the word, never the grant's name (G-9).
            assert_eq!(out.lines().count(), 1, "{what}: {out}");
            assert!(out.contains("WARN") && out.contains("the runner failed a call") && out.contains("runner_status=400") && out.contains("code=grant_refused"), "{what}:\n{out}");
            assert!(out.contains("word=Some(\"unknown_capability\")") && out.contains("answered=\"502 boot_failed\"") && out.contains(what), "{what}:\n{out}");
            assert!(!out.contains("git.push") && !out.contains("grant="), "{what}:\n{out}");
        }
        // Without the two fields, or with a word that is not closed: the same answer.
        for grant in [None, Some(("git.push", "not_a_word"))] {
            let (_, e) = logged(|| map_err(refused(400, "grant_refused", grant), "a resume"));
            assert_eq!(e.body(), BrokerError::runner_failed(502, "boot_failed", "a resume").body(), "{grant:?}");
        }
    }

    #[test]
    fn a_runner_with_no_capability_setup_refuses_a_create_with_grants_and_fails_one_without_as_the_runner_said() {
        let (out, e) = logged(|| {
            map_create_err(refused(400, "no_capabilities", None), "assistant", "sw-assistant-1", &["gh.read".to_string(), "git.push".to_string()], "host1")
        });
        assert_eq!((e.status, e.code), (StatusCode::CONFLICT, "broker_grant_refused"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_grant_refused",
                "message": "the grant \"gh.read\" was refused: unavailable (this host's runner offers no capabilities; an operator's fix)",
                "grant": "gh.read",
                "word": "unavailable",
            }})
        );
        assert!(out.contains("ERROR") && out.contains("cap_* keys are missing") && out.contains("runner=host1") && out.contains("word=unavailable") && !out.contains("gh.read"), "{out}");
        // No grant asked for: the create still has capabilities on (a client with grants adds
        // them while it runs), and this runner cannot register any. 502 as any other runner
        // failure, with the runner's code; one error line naming the runner and the keys.
        let (out, e) = logged(|| map_create_err(refused(400, "no_capabilities", None), "assistant", "sw-assistant-1", &[], "host1"));
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        assert_eq!(e.body(), BrokerError::runner_failed(400, "no_capabilities", "a create").body());
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_upstream",
                "message": "the runner failed a create (400, no_capabilities)",
                "upstream_status": 400,
                "upstream_code": "no_capabilities",
            }})
        );
        assert!(e.body()["error"].get("grant").is_none() && e.body()["error"].get("word").is_none());
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("ERROR") && out.contains("runner=host1") && out.contains("client=assistant") && out.contains("sandbox=sw-assistant-1") && out.contains("cap_* keys are missing") && out.contains("asked for no grant"), "{out}");
        assert!(!out.contains("WARN") && !out.contains("the runner failed a call"), "one line, not two:\n{out}");
        // Any other call: 500, as before (the runner's `bad_request` was `broker_internal`), the
        // cause in the log.
        let (out, e) = map_err_logged(refused(400, "no_capabilities", None), "a resume");
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
        assert!(out.contains("ERROR") && out.contains("cap_* keys are missing") && !out.contains("the broker made a call the runner refused"), "{out}");
    }

    fn map_err_logged(e: RunnerError, what: &str) -> (String, BrokerError) {
        logged(|| map_err(e, what))
    }

    #[test]
    fn a_refused_grant_is_read_from_the_runner_s_answer_only_as_two_plain_words() {
        let parse = |body: &str| Runner::refusal(StatusCode::BAD_REQUEST, body.as_bytes());
        let e = parse(r#"{"error":{"code":"grant_refused","message":"capability registration failed","grant":"git.push","word":"unknown_capability"}}"#);
        let RunnerError::Refused { grant, code, status, .. } = e else { panic!("refused") };
        assert_eq!((grant, code.as_str(), status), (Some(("git.push".into(), "unknown_capability".into())), "grant_refused", 400));
        for body in [
            r#"{"error":{"code":"grant_refused","message":"x","grant":"git.push"}}"#,
            r#"{"error":{"code":"grant_refused","message":"x","word":"unknown_capability"}}"#,
            r#"{"error":{"code":"grant_refused","message":"x","grant":"Git Push","word":"unknown_capability"}}"#,
            r#"{"error":{"code":"grant_refused","message":"x","grant":"git.push","word":"a /path of the host"}}"#,
            r#"{"error":{"code":"grant_refused","message":"x","grant":7,"word":"unknown_capability"}}"#,
            r#"{"error":{"code":"boot_failed","message":"x","grant":"git.push","word":"unknown_capability"}}"#,
        ] {
            // The grant's name and the word are read whatever the code says: `map_create_err`
            // and `map_err` look at the code first, and pass a name on for `grant_refused` alone.
            let RunnerError::Refused { grant, .. } = parse(body) else { panic!("refused") };
            let says_both = body.contains("\"grant\":\"git.push\"") && body.contains("\"word\":\"unknown_capability\"");
            assert_eq!(grant.is_some(), says_both, "{body}");
        }
        let RunnerError::Refused { grant, .. } = parse(r#"{"error":{"code":"no_capabilities","message":"x"}}"#) else { panic!("refused") };
        assert!(grant.is_none());
    }

    #[test]
    fn runner_controlled_strings_never_reach_failure_logs() {
        let marker = "private_runner_text_123";
        for code in ["limit", "too_big", "too_long", "bad_request", "no_capabilities", "grant_refused", marker] {
            let (out, _) = logged(|| map_err(RunnerError::Refused {
                status: 500, code: code.into(), message: marker.into(),
                grant: Some(("hidden_grant".into(), marker.into())), own: None, reason: None, over: None,
            }, "a test"));
            assert!(!out.contains(marker) && !out.contains("hidden_grant"), "{code}: {out}");
            if code == marker { assert!(out.contains("code=other"), "{out}"); }
        }
        let (out, _) = logged(|| map_err(RunnerError::Unreachable(marker.into()), "a test"));
        assert!(!out.contains(marker) && out.contains("category=unreachable"), "{out}");
        assert_eq!(closed_state(marker), "other");
        assert_eq!(closed_state("running"), "running");
    }

    #[test]
    fn a_runner_limit_does_not_log_its_message() {
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        tracing::subscriber::with_default(log, || {
            let _ = map_err(
                RunnerError::Refused { status: 429, code: "limit".into(), message: "no slot free: 8 of 8 taken".into(), grant: None, own: None, reason: None, over: None },
                "a create",
            );
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("WARN"), "{out}");
        assert!(!out.contains("no slot free: 8 of 8 taken"), "{out}");
        // The fields by name: a bare "429" is also in a timestamp's microseconds now and then.
        assert!(out.contains("runner_status=429") && out.contains("code=limit") && out.contains("a create"), "{out}");
    }

    /// HS-272: every reason the runner's list has is one the broker reads, on a `conflict` alone; an
    /// unknown word, none, and another refusal's word are no reason, so the guest is asked for.
    #[test]
    fn a_conflicts_reason_is_the_runners_word_or_none() {
        let parse = |code: &str, reason: Value| Runner::refusal(StatusCode::CONFLICT, json!({"error": {"code": code, "message": "x", "reason": reason}}).to_string().as_bytes());
        let rows: Vec<Value> = serde_json::from_str(include_str!("../../runner/tests/refusals.json")).unwrap();
        for (word, _) in RefusalReason::WORDS.iter().filter(|(w, _)| parse("conflict", json!(w)).conflict_reason().is_some()) {
            assert!(rows.iter().any(|r| r["reason"] == *word), "{word} is not a word of the runner's");
        }
        for row in rows.into_iter().filter(|r| r["code"] == "conflict") {
            let e = parse("conflict", row["reason"].clone());
            assert!(e.conflict_reason().is_some(), "{row}");
            assert_eq!(e.closed_for_own(&[]).conflict_reason(), parse("conflict", row["reason"].clone()).conflict_reason(), "kept for a call with an own part: {row}");
        }
        for reason in [json!("paused"), json!("Stopped"), json!(""), json!(7), Value::Null, json!("disks_full"), json!("deadline_in_the_past")] {
            let e = parse("conflict", reason.clone());
            assert!(e.conflict_reason().is_none(), "{reason}");
        }
        let e = parse("slot_kept", json!("stopped"));
        assert!(e.conflict_reason().is_none(), "not a conflict");
    }

    /// HS-232: the runner's total-disk `limit` (its `reason` word) is answered in the disks'
    /// words, since waiting for a sandbox to end frees no disk. The same code and cap as the
    /// general `limit`; the marker is the disk label the wait loops set on the waiting entry.
    #[test]
    fn a_limit_saying_the_disks_are_full_is_answered_in_the_disks_words() {
        let refused = |reason: Option<RefusalReason>| RunnerError::Refused {
            status: 429,
            code: "limit".into(),
            message: "the disks would hold 1000 bytes, over disks_max_bytes".into(),
            grant: None,
            own: None,
            reason,
            over: None,
        };
        let (out, e) = map_err_logged(refused(Some(RefusalReason::DisksFull)), "a create");
        assert_eq!((e.status, e.code), (StatusCode::FORBIDDEN, "broker_quota"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_quota",
                "message": "this host's disks are full (stopped sandboxes and environments count); delete a sandbox or an environment to make room",
                "cap": "capacity",
            }})
        );
        assert!(e.waits_disk, "the wait loops label the waiting entry as waiting on disk");
        assert!(!out.contains("1000"), "no number of the host's disks is logged: {out}");
        // The other `limit`s keep today's words, and never say disk.
        let (_, e) = map_err_logged(refused(None), "a resume");
        assert_eq!(e.message, "the host has no room for a resume now (the runner's limit); wait for a sandbox to end");
        assert!(!e.waits_disk);
        assert_eq!((e.code, e.cap), ("broker_quota", Some((cap::CAPACITY, None))));
        // The word is read only in the closed form, off the body: another word, a word that
        // is not one, and a runner from before the word are all `None`.
        let parse = |body: &str| Runner::refusal(StatusCode::TOO_MANY_REQUESTS, body.as_bytes());
        let RunnerError::Refused { reason, code, .. } = parse(r#"{"error":{"code":"limit","message":"x","reason":"disks_full"}}"#) else { panic!("refused") };
        assert_eq!((reason, code.as_str()), (Some(RefusalReason::DisksFull), "limit"));
        for said in ["no_slot", "Not_A_Word", "disks_full ", "", &format!("x{}", "y".repeat(64))] {
            let body = serde_json::json!({"error": {"code": "limit", "message": "x", "reason": said}}).to_string();
            let RunnerError::Refused { reason, .. } = parse(&body) else { panic!("refused") };
            assert_eq!(reason, None, "{said:?}");
        }
        // The word is kept on other codes as it came, and matched only at `limit`.
        let RunnerError::Refused { reason, code, .. } = Runner::refusal(StatusCode::BAD_REQUEST, r#"{"error":{"code":"too_big","message":"x","reason":"disks_full"}}"#.as_bytes()) else { panic!("refused") };
        assert_eq!((reason, code.as_str()), (Some(RefusalReason::DisksFull), "too_big"));
    }

    /// The runner's refusal with these fields beside its code and message, as it is read.
    fn over_limit(status: u16, code: &str, message: &str, mut fields: Value) -> RunnerError {
        fields["code"] = json!(code);
        fields["message"] = json!(message);
        Runner::refusal(StatusCode::from_u16(status).unwrap(), json!({"error": fields}).to_string().as_bytes())
    }

    /// HS-272: the limits the broker reads are the runner's, both ways, and only a known one with a
    /// whole number is read. With neither (a runner from before the fields) the message is not
    /// read for them.
    #[test]
    fn a_limit_is_the_runners_key_and_a_number_or_nothing() {
        let rows: Vec<Value> = serde_json::from_str(include_str!("../../runner/tests/refusals.json")).unwrap();
        for (word, _) in HostLimit::WORDS {
            assert!(rows.iter().any(|r| r["limit"] == *word), "{word} is not a limit of the runner's");
        }
        let over = |fields: Value| {
            let RunnerError::Refused { over, .. } = over_limit(400, "too_big", "vcpus over vcpus_max (2)", fields) else { panic!("refused") };
            over.map(|o| (o.max, o.actual))
        };
        for limit in rows.iter().map(|r| &r["limit"]).filter(|l| !l.is_null()) {
            assert_eq!(over(json!({"limit": limit, "max": 7})), Some((7, None)), "{limit}");
        }
        for fields in [json!({}), json!({"limit": "vcpus_max"}), json!({"max": 2}), json!({"limit": "gpus_max", "max": 2}), json!({"limit": "vcpus_max", "max": "2"}), json!({"limit": "vcpus_max", "max": -2}), json!({"limit": "vcpus_max", "max": 2.5}), json!({"limit": 2, "max": 2})] {
            assert_eq!(over(fields.clone()), None, "{fields}");
        }
        let e = map_err(over_limit(400, "too_big", "vcpus over vcpus_max (2)", json!({})), "a create");
        assert_eq!((e.code, e.message.as_str()), ("broker_bad_request", "this host has a maximum lower than the request (the runner's limits)"));
    }

    #[test]
    fn each_runner_too_big_key_names_its_maximum_without_runner_words() {
        for (key, said, expected) in [
            ("vcpus_max", "vcpus over vcpus_max (2)", "this host allows at most 2 vCPUs (the runner's vcpus_max)"),
            ("mem_mib_max", "mem_mib over mem_mib_max (2048)", "this host allows at most 2048 MiB of guest memory (the runner's mem_mib_max)"),
            ("disk_mib_max", "disk.new_mib over disk_mib_max (4096)", "this host allows at most 4096 MiB per disk (the runner's disk_mib_max)"),
            ("mem_budget_mib", "a guest takes more than the budget, over mem_budget_mib (3584)", "this host allows at most 3584 MiB of memory including overheads (the runner's mem_budget_mib)"),
            ("disks_max_bytes", "a disk of 209715200 bytes is over disks_max_bytes (104857600)", "this host allows at most 104857600 bytes of disk in total (the runner's disks_max_bytes)"),
        ] {
            let max: u64 = expected.split_whitespace().nth(5).unwrap().parse().unwrap();
            let e = map_err(over_limit(400, "too_big", said, json!({"limit": key, "max": max})), "a create");
            assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"), "{key}");
            assert_eq!(e.message, expected, "{key}");
            assert!(e.message.contains(expected.split_whitespace().nth(5).unwrap()), "the host maximum appears: {key}");
            assert!(!e.message.contains(said), "runner words must not reach the client: {key}");
        }
    }

    #[test]
    fn an_unknown_runner_too_big_message_does_not_leak_a_host_path() {
        let said = "the host path /run/private is over a limit that this broker does not know";
        let e = map_err(RunnerError::Refused { status: 400, code: "too_big".into(), message: said.into(), grant: None, own: None, reason: None, over: None }, "a create");
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.message, "this host has a maximum lower than the request (the runner's limits)");
        assert!(!e.message.contains("/run/private") && !e.message.contains("host path"));
    }

    #[test]
    fn a_deadline_past_the_host_s_max_lifetime_is_the_caller_s_to_shorten() {
        let said = "no deadline further than 3600 s after the session's start";
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, || {
            map_err(over_limit(400, "too_long", said, json!({"limit": "max_lifetime_secs", "max": 3600})), "an extend")
        });
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.upstream, None, "nothing of the runner's travels as fields");
        assert_eq!(
            e.message,
            "this host allows at most 60 min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less"
        );
        // The runner's words are in the log, and the call that was refused.
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("WARN") && !out.contains(said) && out.contains("runner_status=400") && out.contains("code=too_long") && out.contains("an extend"), "{out}");
        // The deploy's limit, said as the docs say it.
        let e = map_err(over_limit(400, "too_long", "x", json!({"limit": "max_lifetime_secs", "max": 691200})), "an extend");
        assert_eq!(
            e.message,
            "this host allows at most 11520 min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less"
        );
    }

    #[test]
    fn a_max_lifetime_without_whole_minutes_is_said_in_seconds() {
        let e = map_err(over_limit(400, "too_long", "x", json!({"limit": "max_lifetime_secs", "max": 90})), "a resume");
        assert_eq!(e.code, "broker_bad_request");
        assert_eq!(e.message, "this host allows at most 90 s per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less");
    }

    /// A runner whose words are not the shape: the code is mapped all the same, and nothing of
    /// its text reaches the client.
    #[test]
    fn a_too_long_of_other_words_is_still_bad_request_and_names_no_number() {
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "a disk's path, private".into(), grant: None, own: None, reason: None, over: None }, "a create");
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.message, "this host allows less per session than was asked for (the runner's max_lifetime_secs); ask a shorter --timeout or extend less");
        assert!(!e.message.contains("private"));
    }

    #[test]
    fn a_boot_past_its_deadline_asks_for_a_longer_timeout_and_any_other_call_stays_internal() {
        let parsed = Runner::refusal(StatusCode::BAD_REQUEST, br#"{"error":{"code":"bad_request","message":"changed","reason":"deadline_in_the_past"}}"#);
        let e = map_err(parsed, "a create");
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        let parsed = Runner::refusal(StatusCode::BAD_REQUEST, br#"{"error":{"code":"bad_request","message":"the deadline is in the past"}}"#);
        let e = map_err(parsed, "a create");
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
        let refused = |reason| RunnerError::Refused { status: 400, code: "bad_request".into(), message: "the deadline is in the past".into(), grant: None, own: None, reason, over: None };
        // A boot whose deadline — the request's own `timeout_ms` — had run out when the runner
        // read the call (HS-248): the `deadline_passed` case one step earlier, answered as that
        // one is, at a resume that boots as at a create.
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        tracing::subscriber::with_default(log, || {
            let e = map_err(refused(Some(RefusalReason::DeadlineInThePast)), "a resume");
            assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
            assert_eq!(e.message, "the host could not make the sandbox in the time given; ask a longer --timeout");
            let e = map_err(refused(Some(RefusalReason::DeadlineInThePast)), "a create");
            assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        });
        // The log says what happened, and never that the broker built a bad call.
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("the deadline had run out when the runner read the call"), "{out}");
        assert!(!out.contains("the broker made a call the runner refused"), "{out}");
        // Only a boot sets a deadline: the same sentence at another call, and another
        // `bad_request` at a boot, are still the broker's own fault.
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, || map_err(refused(Some(RefusalReason::DeadlineInThePast)), "an extend"));
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, || map_err(refused(None), "a create"));
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("the broker made a call the runner refused"), "{out}");
    }
    /// The `where` and `word` of an `own_refused` answer (proposal 0013): read as two short
    /// words, passed on to a client only in the gateway's closed forms, and logged as the word
    /// alone. A runner from before the field refuses the body in serde's words: fail closed, in
    /// a sentence of the broker's own. Any other answer is none of this. As a create's or a
    /// start's call goes: the error is closed in the runner client first (`closed_for_own`),
    /// then read here.
    #[test]
    fn a_refused_own_part_is_passed_on_only_in_the_gateway_s_closed_forms() {
        let parse = |body: &str| Runner::refusal(StatusCode::BAD_REQUEST, body.as_bytes()).closed_for_own(&[]);
        let said = r#""message":"capability registration failed: the gateway refused the sandbox's own capabilities""#;
        let e = parse(&format!(r#"{{"error":{{"code":"own_refused",{said},"where":"capability own.x","word":"per_day"}}}}"#));
        let RunnerError::Refused { own, code, .. } = &e else { panic!("refused") };
        assert_eq!(own.as_deref(), Some(&RefusedOwn("capability own.x".into(), "per_day".into())));
        assert_eq!(code, "own_refused");
        let printed = format!("{e:?}");
        // HS-227: the Debug line is the category, the status and the closed code alone: never
        // the message, the grant, the `where` or the word.
        assert!(printed.contains("own_refused") && !printed.contains("own.x") && !printed.contains("per_day"), "a capability's name is never in a Debug line: {printed}");
        // A create's: 422 with where and the word; one ERROR line with the word, never the place
        // (G-9).
        let (out, e) = logged(|| own_refusal(&e, "maker", "sw-maker-1", "host1", "a create").unwrap());
        assert_eq!((e.status, e.code), (StatusCode::UNPROCESSABLE_ENTITY, "broker_own_refused"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_own_refused",
                "message": "the sandbox's own capabilities were refused at capability own.x: per_day",
                "where": "capability own.x",
                "word": "per_day",
            }})
        );
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("ERROR") && out.contains("word=per_day") && out.contains("runner=host1") && out.contains("client=maker") && out.contains("sandbox=sw-maker-1"), "{out}");
        assert!(!out.contains("own.x"), "no capability's name in the log: {out}");
        // Off the forms, or a word not closed: 502 with the runner's status and code, and neither
        // the place nor a word off the list in the log or the answer; the message in the log is
        // the broker's own, never the runner's.
        for body in [
            r#"{"error":{"code":"own_refused","message":"m","where":"capability own.x","word":"per day"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"capability own.x","word":"s3cr3t"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"capability Own.X","word":"per_day"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"upstream api.ownsandbox.example/v1?key=1","word":"no_key"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"part","word":"s3cr3t"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","word":"per_day"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"part"}}"#,
        ] {
            let e = parse(body);
            let (out, e) = logged(|| own_refusal(&e, "maker", "sw-maker-1", "host1", "a create").unwrap());
            assert_eq!((e.status, e.code, e.upstream.clone()), (StatusCode::BAD_GATEWAY, "broker_upstream", Some((Some(400), Some("own_refused".into())))), "{body}");
            assert!(out.contains("WARN") && out.contains("the runner failed a call"), "{body}: {out}");
            assert!(!out.contains("own.x") && !out.contains("api.ownsandbox.example") && !out.contains("s3cr3t") && !out.contains("per day"), "{body}: {out}");
            assert!(e.body()["error"].get("where").is_none() && e.body()["error"].get("word").is_none(), "{body}");
        }
        // A runner from before the field: 502 `broker_upstream` with the runner's status and code,
        // in a sentence that says what the host lacks; the runner's words are not logged, and the
        // closed error holds none (its Debug prints a fixed word).
        let e = parse(
            r#"{"error":{"code":"bad_request","message":"the body: Failed to deserialize the JSON body into the target type: unknown field `own`, expected one of `id`, `vcpus`, `mem_mib`, `disk`, `names`, `any_name`, `deadline_ms`, `daemon_entrypoint`, `bundle`, `cap_enabled`, `principal`, `grants`, `audit_connections`"}}"#,
        );
        assert!(matches!(&e, RunnerError::BeforeOwn) && !format!("{e:?}").contains("unknown field"), "{e:?}");
        let (out, e) = logged(|| own_refusal(&e, "maker", "sw-maker-1", "host1", "a create").unwrap());
        assert_eq!((e.status, e.code, e.upstream.clone()), (StatusCode::BAD_GATEWAY, "broker_upstream", Some((Some(400), Some("bad_request".into())))));
        assert_eq!(e.message, "this host's runner is from before a client's own capabilities: it refused a create at the body's own field. An operator's fix: the runner's version");
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("ERROR") && out.contains("does not know a client's own capabilities") && out.contains("runner=host1") && !out.contains("unknown field") && !out.contains("daemon_entrypoint"), "{out}");
        // Any other answer is none of this: the call maps it as it always did, on the closed error.
        for e in [
            parse(r#"{"error":{"code":"bad_request","message":"the deadline is in the past"}}"#),
            parse(r#"{"error":{"code":"bad_request","message":"own must be a JSON object"}}"#),
            parse(r#"{"error":{"code":"grant_refused","message":"m","grant":"g","word":"kind"}}"#),
            parse(r#"{"error":{"code":"boot_failed","message":"unknown field `own`"}}"#),
            RunnerError::Unreachable("unknown field `own`".into()),
        ] {
            assert!(own_refusal(&e, "maker", "sw-maker-1", "host1", "a create").is_none(), "{e:?}");
        }
        // Read from the answer only as two short words.
        for body in [
            r#"{"error":{"code":"own_refused","message":"m","where":"capability own.x"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","word":"per_day"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"capability own.x?x=https://api.ownsandbox.example","word":"per_day"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"","word":"per_day"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":"part","word":"per_day!"}}"#,
            r#"{"error":{"code":"own_refused","message":"m","where":7,"word":"per_day"}}"#,
        ] {
            let RunnerError::Refused { own, .. } = parse(body) else { panic!("refused") };
            assert!(own.is_none(), "{body}");
        }
    }

    /// A call that carried a client's own capabilities keeps of a failed answer the code and the
    /// status alone (SPEC.md, *A client's own capabilities*): a wrong or a taken runner's
    /// message, a grant, a place or a word off the forms, and the text of an answer that did not
    /// read, are in no `Debug` line and no log line, and in no answer a client gets. Every
    /// mapping the call goes through (`own_refusal`, `map_create_err`, `map_err`) logs the fixed
    /// sentence in the message's place. A call that carried no part is not touched: its error is
    /// as it was, the runner's words and all.
    #[test]
    fn a_failed_call_that_carried_a_part_keeps_the_code_alone() {
        let secret = "t_0wn-K9e2F6a1B4c7D8e3F5a0";
        // The same key in lower case: a plain word to the grant's filter, so what a raw error keeps.
        let low = secret.to_lowercase();
        let parse = |status: StatusCode, body: &str| Runner::refusal(status, body.as_bytes());
        // (a) `own_refused` with a bad `where` and the key in the message: the pair is kept only
        // in the gateway's forms (a place that is not one is dropped, with a closed word).
        let raw = parse(
            StatusCode::BAD_REQUEST,
            &format!(r#"{{"error":{{"code":"own_refused","message":"at api.ownsandbox.example with {secret}","where":"upstream api.ownsandbox.example","word":"no_key"}}}}"#),
        );
        // HS-227: even the raw error's Debug line holds no word of the runner's.
        assert!(!format!("{raw:?}").contains(secret), "the raw error's Debug line holds the runner's words no more: {raw:?}");
        let e = raw.closed_for_own(&[]);
        let RunnerError::Refused { status, code, message, grant, own, .. } = &e else { panic!("refused") };
        assert_eq!((*status, code.as_str(), message.as_str()), (400, "own_refused", OWN_CALL_MESSAGE));
        assert!(grant.is_none() && own.is_none(), "a place off the forms is dropped: {own:?}");
        let printed = format!("{e:?}");
        assert!(printed.contains("own_refused") && !printed.contains(OWN_CALL_MESSAGE), "{printed}");
        for not in [secret, "api.ownsandbox.example", "no_key", "with"] {
            assert!(!printed.contains(not), "{not:?} is in a Debug line: {printed}");
        }
        // (a) with a place and a word in the forms: both kept, for the client's answer alone.
        let e = parse(StatusCode::BAD_REQUEST, &format!(r#"{{"error":{{"code":"own_refused","message":"{secret}","where":"capability own.x","word":"per_day"}}}}"#)).closed_for_own(&[]);
        let RunnerError::Refused { own, .. } = &e else { panic!("refused") };
        assert_eq!(own.as_deref(), Some(&RefusedOwn("capability own.x".into(), "per_day".into())));
        // (b) another code with the key in the message, and a grant the broker never asked for
        // (the lower-case key, which the plain-word filter takes).
        let e = parse(StatusCode::INTERNAL_SERVER_ERROR, &format!(r#"{{"error":{{"code":"internal","message":"{secret} at /run/private","grant":"{low}","word":"{low}"}}}}"#)).closed_for_own(&[]);
        let RunnerError::Refused { status, code, message, grant, own, .. } = &e else { panic!("refused") };
        assert_eq!((*status, code.as_str(), message.as_str()), (500, "internal", OWN_CALL_MESSAGE));
        assert!(grant.is_none() && own.is_none(), "{}", format!("{e:?}"));
        let printed = format!("{e:?}");
        assert!(printed.contains("internal") && !printed.contains(secret) && !printed.contains(&low) && !printed.contains("/run/private"), "{printed}");
        // (c) a body that is not JSON: as unreachable, with the byte count alone, as ever.
        let not_json = format!("{secret} is not JSON");
        let e = parse(StatusCode::BAD_GATEWAY, &not_json).closed_for_own(&[]);
        assert!(matches!(&e, RunnerError::Unreachable(why) if *why == format!("an error that does not read ({} bytes)", not_json.len())), "{e:?}");
        // A 2xx answer that does not read: serde's words may hold a value of it; the start of the
        // reason stays, the rest does not.
        let unread = Runner::parse::<Guest>(StatusCode::CREATED, br#"{"id":"v-1-1","state":"running","vcpus":"t_0wn-K9e2F6a1B4c7D8e3F5a0"}"#).unwrap_err();
        assert!(!format!("{unread:?}").contains(secret), "Debug must not quote the answer: {unread:?}");
        let e = unread.closed_for_own(&[]);
        assert!(matches!(&e, RunnerError::Unreachable(why) if why == UNREAD), "{e:?}");
        // Every mapping logs the fixed sentence in the message's place, and nothing of the key.
        let raw = || {
            parse(
                StatusCode::BAD_REQUEST,
                &format!(r#"{{"error":{{"code":"own_refused","message":"{secret}","where":"upstream api.ownsandbox.example","word":"no_key"}}}}"#),
            )
        };
        for (out, _) in [
            logged(|| own_refusal(&raw().closed_for_own(&[]), "maker", "sw-maker-1", "host1", "a create").unwrap()),
            logged(|| map_create_err(raw().closed_for_own(&[]), "maker", "sw-maker-1", &[], "host1")),
            logged(|| map_err(raw().closed_for_own(&[]), "a create")),
        ] {
            assert!(!out.contains(secret) && !out.contains("api.ownsandbox.example"), "{out}");
        }
        // A `too_big` or a `too_long` is said without its maximum on such a call.
        let e = parse(StatusCode::BAD_REQUEST, r#"{"error":{"code":"too_big","message":"mem_mib over mem_mib_max (2048)","limit":"mem_mib_max","max":2048}}"#).closed_for_own(&[]);
        let e = map_err(e, "a create");
        assert_eq!((e.status, e.code, e.message.as_str()), (StatusCode::BAD_REQUEST, "broker_bad_request", "this host has a maximum lower than the request (the runner's limits)"));
        // A call that carried no part: as it was.
        let raw = parse(StatusCode::BAD_REQUEST, &format!(r#"{{"error":{{"code":"too_big","message":"{secret}: mem_mib over mem_mib_max (2048)","limit":"mem_mib_max","max":2048}}}}"#));
        let e = map_err(raw, "a create");
        assert_eq!(e.message, "this host allows at most 2048 MiB of guest memory (the runner's mem_mib_max)");
        let RunnerError::Refused { grant, own, message, .. } = parse(StatusCode::BAD_REQUEST, &format!(r#"{{"error":{{"code":"grant_refused","message":"{secret}","grant":"{low}","word":"{low}"}}}}"#)) else { panic!("refused") };
        assert_eq!((grant.is_some(), own.is_none(), message.contains(secret)), (true, true, true), "a lower-case key is a plain word to the raw filter");
    }

    /// A `code` that is not one of the runner API's is not kept for a call that carried a part
    /// ([`CODES`], docs/runner.md, *The API*): a taken runner could write a key there, and a
    /// code reaches a log line, a client's `upstream_code` and a `Debug` line as it is (`clean_code`
    /// takes any plain word). It becomes [`OTHER_CODE`] before the error is formatted, logged or
    /// mapped; each of the runner API's codes is kept as it came.
    #[test]
    fn a_code_off_the_runner_api_s_list_becomes_other_for_a_call_that_carried_a_part() {
        let secret = "t_0wn-K9e2F6a1B4c7D8e3F5a0";
        let parse = |code: &str| Runner::refusal(StatusCode::BAD_REQUEST, format!(r#"{{"error":{{"code":"{code}","message":"m"}}}}"#).as_bytes());
        let raw = parse(secret);
        // HS-227: the Debug line closes the code itself, so the raw error's line holds no word
        // off the list either.
        assert!(!format!("{raw:?}").contains(secret), "the raw error's Debug line holds the runner's words no more: {raw:?}");
        let e = raw.closed_for_own(&[]);
        let printed = format!("{e:?}");
        assert!(printed.contains(OTHER_CODE) && !printed.contains(secret), "{printed}");
        // The client's answer carries the fallback as `upstream_code`, and its message names it; the
        // log has the fallback in the code's place. Through every mapping of such a call.
        let (out, e) = logged(|| own_refusal(&e, "maker", "sw-maker-1", "host1", "a create").unwrap_or_else(|| map_err(e, "a create")));
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {"code": "broker_upstream", "message": "the runner failed a create (400, other)", "upstream_status": 400, "upstream_code": "other"}})
        );
        assert!(out.contains("WARN") && out.contains("code=other") && !out.contains(secret), "{out}");
        let (out, e) = logged(|| map_err(parse(secret).closed_for_own(&[]), "a resume"));
        assert_eq!(e.body()["error"]["upstream_code"], "other");
        assert!(out.contains("code=other") && !out.contains(secret), "{out}");
        // Each code of the list is kept as it came: `own_refused` among them, so the gateway's
        // refusal is still the client's, and `bad_request` still says a runner from before.
        for code in CODES {
            let RunnerError::Refused { code: kept, .. } = parse(code).closed_for_own(&[]) else { panic!("refused") };
            assert_eq!(kept, *code);
        }
        // A call that carried no part is not touched: the runner's code travels as it came.
        let e = map_err(parse(secret), "a create");
        assert_eq!(
            (e.body()["error"]["upstream_code"].as_str(), e.message.as_str()),
            (Some(secret), format!("the runner failed a create (400, {secret})").as_str()),
            "without a part, the runner's code travels as it came"
        );
    }

    /// A refused grant is kept for a call that carried a part when, and only when, it is one of
    /// the grants the call sent, by name, and its word is a closed one: then a create's client
    /// learns of it as it does without a part (409, naming it), and any other call is answered as
    /// it is without a part. Anything else (a grant the call did not ask for, the key included; a
    /// word off the list; a missing field) is dropped, and nothing of it reaches a `Debug` line, a
    /// log line or an answer.
    #[test]
    fn a_refused_grant_of_the_call_is_kept_for_a_part_carrying_call_and_nothing_else_is() {
        let secret = "t_0wn-K9e2F6a1B4c7D8e3F5a0".to_lowercase();
        let grants = ["gh.read".to_string(), "git.push".to_string()];
        let parse = |sent: &[String], grant: &str, word: &str| {
            Runner::refusal(
                StatusCode::BAD_REQUEST,
                format!(r#"{{"error":{{"code":"grant_refused","message":"the gateway refused {grant}","grant":"{grant}","word":"{word}"}}}}"#).as_bytes(),
            )
            .closed_for_own(sent)
        };
        // (1) One of the call's grants, with a closed word: kept, and the create's answer is the 409
        // it is without a part; the grant's name is in the answer alone (G-9).
        let e = parse(&grants, "git.push", "over_ceiling");
        let RunnerError::Refused { grant, message, .. } = &e else { panic!("refused") };
        assert_eq!(
            (grant.as_ref().map(|(g, w)| (g.as_str(), w.as_str())), message.as_str()),
            (Some(("git.push", "over_ceiling")), OWN_CALL_MESSAGE),
            "the runner's words are not kept"
        );
        let (out, e) = logged(|| map_create_err(e, "maker", "sw-maker-1", &grants, "host1"));
        assert_eq!((e.status, e.code), (StatusCode::CONFLICT, "broker_grant_refused"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_grant_refused",
                "message": "the grant \"git.push\" was refused: over_ceiling (a limit of its is over the menu's ceiling for it)",
                "grant": "git.push",
                "word": "over_ceiling",
            }})
        );
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("word=over_ceiling") && !out.contains("git.push") && !out.contains("the gateway refused git.push"), "the runner's words and the grant's name are not in the log: {out}");
        // A resume: the answer it gets without a part, 502 `boot_failed`; the word in the log alone.
        let (out, e) = logged(|| map_err(parse(&grants, "git.push", "over_ceiling"), "a resume"));
        assert_eq!(e.body(), BrokerError::runner_failed(502, "boot_failed", "a resume").body());
        assert!(out.contains("word=Some(\"over_ceiling\")") && !out.contains("git.push"), "{out}");
        // (2) A grant the call did not ask for (the key in lower case, a plain word to the raw
        // filter), a word off the list, a missing field: dropped, and the plain failure, with
        // nothing of it in a `Debug` line, the log or the answer.
        for (grant, word) in [("docs.search", "over_ceiling"), (secret.as_str(), "over_ceiling"), ("git.push", "refused"), ("", "over_ceiling")] {
            let e = parse(&grants, grant, word);
            let RunnerError::Refused { grant: kept, .. } = &e else { panic!("refused") };
            assert!(kept.is_none(), "{grant} {word}: {e:?}");
            let printed = format!("{e:?}");
            assert!(!printed.contains(&secret) && !printed.contains("docs.search") && !printed.contains("over_ceiling"), "{grant} {word}: {printed}");
            let (out, e) = logged(|| map_create_err(e, "maker", "sw-maker-1", &grants, "host1"));
            assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"), "{grant} {word}");
            assert_eq!(e.body()["error"]["upstream_code"], "grant_refused", "{grant} {word}");
            assert!(e.body()["error"].get("grant").is_none() && e.body()["error"].get("word").is_none(), "{grant} {word}");
            assert!(out.contains("word=None") && !out.contains(&secret) && !out.contains("docs.search") && !out.contains("over_ceiling"), "{grant} {word}: {out}");
            let (out, e) = logged(|| map_err(parse(&grants, grant, word), "a resume"));
            assert_eq!(e.body(), BrokerError::runner_failed(502, "boot_failed", "a resume").body(), "{grant} {word}");
            assert!(out.contains("word=None") && !out.contains(&secret) && !out.contains("git.push"), "{grant} {word}: {out}");
        }
        // (3) A call that sent no grants: none is kept, however plain the pair.
        let RunnerError::Refused { grant, .. } = parse(&[], "git.push", "over_ceiling") else { panic!("refused") };
        assert!(grant.is_none());
        // A call that carried no part is not touched: the raw error keeps the pair whatever it
        // says, and the mapping judges it as ever.
        let RunnerError::Refused { grant, .. } = Runner::refusal(
            StatusCode::BAD_REQUEST,
            format!(r#"{{"error":{{"code":"grant_refused","message":"m","grant":"{secret}","word":"over_ceiling"}}}}"#).as_bytes(),
        ) else {
            panic!("refused")
        };
        assert_eq!(grant.as_ref().map(|(g, w)| (g.as_str(), w.as_str())), Some((secret.as_str(), "over_ceiling")));
    }

    /// A create's or a start's body over the runner's limit is not sent, and is one sentence of
    /// the broker's, `broker_bad_request`: nothing of the runner's, for there is no answer.
    #[test]
    fn a_body_over_the_runner_s_limit_is_refused_by_the_broker_first() {
        let (out, e) = logged(|| map_err(RunnerError::TooBig(64 * 1024 + 1), "a create"));
        assert_eq!((e.status, e.code, e.message.as_str()), (StatusCode::BAD_REQUEST, "broker_bad_request", TOO_BIG_FOR_RUNNER));
        assert_eq!(e.body(), serde_json::json!({"error": {"code": "broker_bad_request", "message": TOO_BIG_FOR_RUNNER}}));
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("WARN") && out.contains("not sent") && out.contains("bytes=65537") && out.contains("limit=65536") && out.contains("a create"), "{out}");
        // Through a create's own mapping, as a part-carrying call that fit no more would go.
        let (out, e) = logged(|| own_refusal(&RunnerError::TooBig(70_000), "maker", "sw-maker-1", "host1", "a create").unwrap_or_else(|| map_create_err(RunnerError::TooBig(70_000), "maker", "sw-maker-1", &[], "host1")));
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.body()["error"].as_object().unwrap().len(), 2, "{}", e.body());
        assert_eq!(out.lines().count(), 1, "{out}");
    }

    fn said(status: u16, code: &str, message: &str) -> RunnerError {
        RunnerError::Refused { status, code: code.into(), message: message.into(), grant: None, own: None, reason: None, over: None }
    }

    /// A create that ran past its deadline while its disk was made: the same answer a create
    /// the broker gives up on already is, and what to ask for instead. Any other `bad_request`
    /// stays the broker's own fault.
    #[test]
    fn a_create_whose_deadline_passed_while_the_disk_was_made_asks_for_a_longer_one() {
        let (out, e) = logged(|| map_create_err(said(400, "deadline_passed", "the deadline passed while the disk was made"), "assistant", "sw-assistant-1", &[], "host1"));
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        assert_eq!(e.message, "the host could not make the sandbox in the time given; ask a longer --timeout");
        assert_eq!(e.upstream, Some((None, None)), "nothing mirrored: the broker's own sentence");
        assert_eq!(out.lines().count(), 1, "{out}");
        let e = map_create_err(said(400, "bad_request", "a body of the wrong shape"), "assistant", "sw-assistant-1", &[], "host1");
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"), "the neighbour stays the broker's fault");
    }

    /// A resume of a disk over the host's limit: the runner's two numbers, and the way out. A call
    /// that carried a client's own capabilities keeps them too.
    #[test]
    fn a_disk_over_the_hosts_limit_is_refused_with_both_numbers() {
        let e = disk_too_big_refusal("sw-1", Some(&OverLimit { limit: HostLimit::DiskMibMax, max: 4096, actual: Some(4097) }));
        assert_eq!((e.status, e.code), (StatusCode::FORBIDDEN, "broker_refused"));
        assert_eq!(
            e.message,
            "sw-1's disk is 4097 MiB, over this host's limit of 4096 MiB a disk: it cannot be started here; delete it (hostside rm sw-1)"
        );
        // Without both, or of another limit: the code and the way out stay, the numbers do not.
        for over in [None, Some(OverLimit { limit: HostLimit::DiskMibMax, max: 4096, actual: None }), Some(OverLimit { limit: HostLimit::MemMibMax, max: 4096, actual: Some(4097) })] {
            let e = disk_too_big_refusal("sw-1", over.as_ref());
            assert_eq!(e.message, "sw-1's disk is over this host's limit of a disk: it cannot be started here; delete it (hostside rm sw-1)");
        }
        let RunnerError::Refused { over, .. } = over_limit(409, "disk_too_big", "x", json!({"limit": "disk_mib_max", "max": 4096, "actual": 4097})).closed_for_own(&[]) else { panic!("refused") };
        assert_eq!(over.as_deref(), Some(&OverLimit { limit: HostLimit::DiskMibMax, max: 4096, actual: Some(4097) }));
    }

    /// A slot kept for a process that survived SIGKILL: one sentence per call, each saying
    /// what cannot happen until the host's runner restarts, and whose the fix is.
    #[test]
    fn a_survivors_slot_is_refused_as_the_operators_fix() {
        let e = slot_kept_start("sw-1");
        assert_eq!((e.status, e.code), (StatusCode::FORBIDDEN, "broker_refused"));
        assert_eq!(
            e.message,
            "a process of sw-1's last session survived the kill on the host: sw-1 cannot be started until the host's runner restarts, which is the operator's to do"
        );
        let e = slot_kept_grow("sw-1");
        assert_eq!(
            e.message,
            "a process of sw-1's last session survived the kill on the host: sw-1's disk cannot be grown until the host's runner restarts, which is the operator's to do"
        );
        let e = slot_kept_copy("sw-new", Some("sw-src"));
        assert_eq!(
            e.message,
            "a process of sw-src's last session survived the kill on the host: sw-new cannot be made from it until the host's runner restarts, which is the operator's to do"
        );
        let e = slot_kept_copy("sw-new", None);
        assert!(e.message.starts_with("a process of the source's last session"), "{}", e.message);
        let e = slot_kept_create("sw-new");
        assert!(e.message.contains("cannot be made") && e.message.contains("the operator's to do"), "{}", e.message);
        // A plain `conflict` is still the broker's own fault, at a start as at a growth.
        for what in ["a resume", "a growth of its disk"] {
            let e = map_err(said(409, "conflict", "busy"), what);
            assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"), "{what}");
        }
    }
}

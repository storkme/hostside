//! The broker's own API, `/v1`. Sandboxes are addressed by the broker's name;
//! the runner's ids, the agent's frames and the guest's paths stay inside.

use crate::agent::{Agent, AgentError};
use crate::audit::kind;
use crate::config::Profile;
use crate::db::{CmdRow, Row, LIVE, VISIBLE};
use crate::error::{cap, BrokerError};
use crate::narrow;
use crate::sandbox_limits;
use crate::profiles;
use crate::rules::{self, printable};
use crate::runner::{Guest, RunnerError};
use crate::sweep::Unsettled;
use crate::{agent, day, month, now, now_ms, rfc3339, rfc3339_ms, runner, App};
use axum::body::{Body, HttpBody};
use axum::extract::State;
use axum::http::header::{self, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use rusqlite::params;
use serde_json::{json, Map, Value};
use hostside_proto::proto::{self, ty};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, OwnedMutexGuard};
use tracing::{error, info, warn};

mod environments;

const JSON_BODY_MAX: usize = 1 << 20;
const TAIL: usize = 8192;
/// The tail of git's stderr `broker_clone_failed` carries.
const CLONE_TAIL: usize = 2048;
const NOTICE_WAIT_MAX: u64 = 120;
/// `?wait=<s>` on a command: at most this many seconds.
const CMD_WAIT_MAX: u64 = 20;
/// How long the broker waits for the agent's `pong` before its fields are absent.
const PONG_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum `sun_path` length on Linux (`sizeof(sockaddr_un.sun_path) - 1`).
const UNIX_PATH_MAX: usize = 107;
/// Minimum interval between `last_used` database updates driven by `/stream` I/O, either way
/// (`Q-35`; guest→client bytes count too since HS-140, which took back `F-9`).
const STREAM_TOUCH_INTERVAL: Duration = Duration::from_secs(30);
/// Default half-close linger timeout (ms) for `/stream` once the client closes (`F-8`).
pub(crate) const STREAM_LINGER_MS: u64 = 30_000;
/// Host-bridge HTTP proxy TCP port inside the guest (`H-13`, `Q-4`).
const BRIDGE_PORT: u16 = 1080;
/// Guest agent vsock control port (`H-13`, `Q-4`).
const AGENT_PORT: u16 = 2500;
/// The capability gateway's port in the guest (`HOSTSIDE_CAP_URL`, the runner's `cap.sock`):
/// the broker's own clients' calls go to it with their grants judged; a stream to it would be
/// a way around the judgment (H-13, SEC-VM-07).
const CAP_PORT: u16 = 18787;

/// One per listener. The listener fixes the client (its socket and the peer's
/// uid); nothing in a request can change it, and no header is read for it.
#[derive(Clone)]
pub struct Ctx {
    pub app: Arc<App>,
    pub client: Arc<str>,
    /// The client's uploads that may hold a body at once: as many as it may have sandboxes
    /// (`workspaces_max`). A ceiling only: see the upload's own turn in `files_put`.
    pub uploads: Arc<tokio::sync::Semaphore>,
}

/// What a call spent, per step, in ms: `Server-Timing`.
#[derive(Default)]
struct Timings(BTreeMap<&'static str, u128>);

impl Timings {
    async fn timed<T>(&mut self, step: &'static str, f: impl std::future::Future<Output = T>) -> T {
        let t = Instant::now();
        let out = f.await;
        *self.0.entry(step).or_default() += t.elapsed().as_millis();
        out
    }

    /// A step's time measured elsewhere (an environment's delete, whose runner call is inside
    /// the lock the call waits for first).
    fn add(&mut self, step: &'static str, d: std::time::Duration) {
        *self.0.entry(step).or_default() += d.as_millis();
    }

    /// One call under two steps (a create's boot is a runner call too).
    async fn timed_both<T>(&mut self, a: &'static str, b: &'static str, f: impl std::future::Future<Output = T>) -> T {
        let t = Instant::now();
        let out = f.await;
        let d = t.elapsed().as_millis();
        *self.0.entry(a).or_default() += d;
        *self.0.entry(b).or_default() += d;
        out
    }

    /// Every step into `hostside_step_seconds{op,step}`: what
    /// `Server-Timing` told the one client, kept for everyone.
    fn observe(&self, app: &App, op: &str) {
        for (step, ms) in &self.0 {
            let l = [("op", op), ("step", *step)];
            app.metrics
                .observe_new("hostside_step_seconds", &l, &crate::CALL_BUCKETS, *ms as f64 / 1000.0);
        }
    }

    /// Every step the call took, a quick one too (`dur=0`).
    fn header(&self) -> Option<HeaderValue> {
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|(s, d)| format!("{s};dur={d}"))
            .collect();
        (!parts.is_empty()).then(|| HeaderValue::from_str(&parts.join(", ")).expect("steps are plain"))
    }
}

struct Meta {
    op: &'static str,
    sandbox: Option<String>,
    bytes_in: u64,
    /// Set once the client has hung up before its answer (see `handle`).
    gone: Arc<AtomicBool>,
    /// The same moment as a future (`unless_gone`): its sender is `Gone`'s.
    hangup: watch::Receiver<()>,
    timings: Timings,
    request_id: String,
    /// The call's audit row is written (ADR-0009): a refusal after it adds
    /// none.
    audited: bool,
    /// The call's place in a room queue, while it has one (see `waiting::Entry::stage`).
    queue_entry: Option<Arc<crate::waiting::Entry>>,
}

impl Meta {
    /// The attempt has got to `stage`: it no longer waits for what that stage has taken.
    fn admit(&self, app: &App, stage: u8) {
        if let Some(entry) = &self.queue_entry {
            app.waiting.admit(entry, stage);
        }
    }
}

/// The call's audit row (ADR-0009, `crate::audit`), written by its handler
/// once the call has done what it asked: in the table alone, never logged.
fn audit(ctx: &Ctx, meta: &mut Meta, kind: &'static str, cmd: Option<&str>, details: Value) {
    ctx.app.audit(&ctx.client, meta.sandbox.as_deref(), kind, cmd, details);
    meta.audited = true;
}

/// Sets its flag when dropped, and drops its sender, which wakes every
/// `unless_gone`: held by `handle`, so both happen the moment the
/// connection's future is dropped. (Dropped at a normal return too, by when
/// the request's task has finished and nothing reads either.)
struct Gone(Arc<AtomicBool>, #[allow(dead_code)] watch::Sender<()>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// `call`, unless the client hangs up first (2026-11-14, the fence's second
/// review, N1). Then `call` is dropped: its connection to the client closes,
/// and the client's long-call slot it was holding comes back. Only for calls
/// that only READ: a `wait` status, a logs stream's start, a file read's
/// start. A call that changes something is never raced: `handle` lets it run
/// to its end and record it. `None` is the hang-up.
async fn unless_gone<T, E>(
    hangup: &watch::Receiver<()>,
    call: impl std::future::Future<Output = Result<T, E>>,
) -> Option<Result<T, E>> {
    let mut rx = hangup.clone();
    tokio::select! {
        r = call => Some(r),
        // Nothing is ever sent, so this ends only when the sender drops with
        // `Gone` (at once, if it already has).
        _ = async { while rx.changed().await.is_ok() {} } => None,
    }
}

/// Whether the call's query asks to wait (`?wait`, `?wait=…`): a long-poll
/// or a command's wait, whose time is the client's choice.
fn asked_to_wait(uri: &Uri) -> bool {
    uri.query()
        .is_some_and(|q| q.split('&').any(|p| p == "wait" || p.starts_with("wait=")))
}

/// Marks a response whose event is written when its stream ends.
#[derive(Clone)]
struct Streamed;

/// Each request runs in its own task, which the connection only awaits. A
/// client that hangs up drops the connection's future, not the task, so a
/// call that has changed something always goes on to record it. A call that
/// only reads is dropped instead (`unless_gone`). (A streamed body still
/// ends with its connection; `Finish` cleans up.) Every answer carries the
/// request's id and its timings.
pub async fn handle(
    State(ctx): State<Ctx>,
    mut req: axum::extract::Request,
) -> Response {
    let on_upgrade = req.extensions_mut().remove::<OnUpgrade>();
    let (parts, body) = req.into_parts();
    let (tx, rx) = watch::channel(());
    let gone = Gone(Arc::default(), tx);
    let request_id = crate::random_hex(16);
    tokio::spawn(serve(
        ctx,
        gone.0.clone(),
        rx,
        parts.method,
        parts.uri,
        parts.headers,
        body,
        on_upgrade,
        request_id,
    ))
    .await
    .unwrap_or_else(|e| {
        error!(error = %e, "request task failed");
        BrokerError::internal().into_response()
    })
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    ctx: Ctx,
    gone: Arc<AtomicBool>,
    hangup: watch::Receiver<()>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
    on_upgrade: Option<OnUpgrade>,
    request_id: String,
) -> Response {
    let mut meta = Meta {
        op: "unknown",
        sandbox: None,
        bytes_in: 0,
        gone,
        hangup,
        timings: Timings::default(),
        request_id,
        audited: false,
        queue_entry: None,
    };
    let began = Instant::now();
    let res = crate::REQUEST_ID
        .scope(meta.request_id.clone(), dispatch(&ctx, &mut meta, &method, &uri, &headers, body, on_upgrade))
        .await;
    let took = began.elapsed().as_secs_f64();
    let mut resp = match res {
        Ok(r) => r,
        Err(e) => {
            let l = [("client", &*ctx.client), ("code", e.code)];
            ctx.app.metrics.inc("hostside_refusals_total", &l);
            // A refused call is kept by its kind, its sandbox and its code
            // alone: never what it asked with (a secret-shaped argument
            // among them).
            if let Some(kind) = crate::audit::of_op(meta.op).filter(|_| !meta.audited) {
                ctx.app.audit(&ctx.client, meta.sandbox.as_deref(), kind, None, json!({"refused": e.code}));
            }
            if e.code == "broker_client_gone" {
                // Nobody receives it: the log and the counter are its whole life.
                info!(request_id = %meta.request_id, client = %ctx.client, op = meta.op, sandbox = ?meta.sandbox, "broker_client_gone: the client hung up; the read was dropped");
            } else {
                info!(request_id = %meta.request_id, client = %ctx.client, op = meta.op, code = e.code, sandbox = ?meta.sandbox, "refused");
            }
            e.into_response()
        }
    };
    let status = resp.status().as_u16();
    resp.headers_mut().insert(
        "broker-request-id",
        HeaderValue::from_str(&meta.request_id).expect("hex"),
    );
    if let Some(v) = meta.timings.header() {
        resp.headers_mut().insert("server-timing", v);
    }
    let streamed = resp.extensions().get::<Streamed>().is_some();
    let st = status.to_string();
    let l = [
        ("client", &*ctx.client),
        ("op", meta.op),
        ("status", st.as_str()),
    ];
    ctx.app.metrics.inc("hostside_requests_total", &l);
    meta.timings.observe(&ctx.app, meta.op);
    // The call's own time, to its answer (a stream's: to its head). Not a
    // call the client asked to wait (`?wait`: the time is the wait's), and
    // not one refused as the caller's own (4xx: quick, and counted above).
    if !asked_to_wait(&uri) && !(400..500).contains(&status) {
        ctx.app
            .metrics
            .observe_new("hostside_request_seconds", &[("op", meta.op)], &crate::CALL_BUCKETS, took);
    }
    if !streamed {
        info!(request_id = %meta.request_id, client = %ctx.client, op = meta.op, status, sandbox = ?meta.sandbox, "call");
        let out = resp.body().size_hint().exact().unwrap_or(0);
        let sandbox = meta.sandbox.as_deref();
        ctx.app.event(
            &ctx.client,
            meta.op,
            sandbox,
            status,
            None,
            meta.bytes_in,
            out,
        );
    } else {
        info!(request_id = %meta.request_id, client = %ctx.client, op = meta.op, status, sandbox = ?meta.sandbox, "call: streaming");
    }
    resp
}

/// Query parameters, percent-decoded.
struct Query(Vec<(String, String)>);

fn pct(s: &str) -> Option<String> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        match b[i] {
            b'%' => {
                out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

impl Query {
    fn parse(q: Option<&str>) -> Result<Self, BrokerError> {
        let mut out = vec![];
        for kv in q.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let bad = || BrokerError::bad("a malformed query string");
            out.push((pct(k).ok_or_else(bad)?, pct(v).ok_or_else(bad)?));
        }
        Ok(Query(out))
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    }
    /// A `cwd` or `path`: printable ASCII.
    fn text(&self, k: &str) -> Result<Option<&str>, BrokerError> {
        match self.get(k) {
            Some(v) if !printable(v) => {
                Err(BrokerError::bad(format!("{k} must be printable ASCII")))
            }
            v => Ok(v),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch(
    ctx: &Ctx,
    meta: &mut Meta,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
    on_upgrade: Option<OnUpgrade>,
) -> Result<Response, BrokerError> {
    let segs: Vec<&str> = uri
        .path()
        .strip_prefix('/')
        .unwrap_or("")
        .split('/')
        .collect();
    let q = Query::parse(uri.query())?;
    match (method, segs.as_slice()) {
        (&Method::POST, ["v1", "sandboxes"]) => {
            meta.op = "create";
            create(ctx, meta, body).await
        }
        (&Method::GET, ["v1", "sandboxes"]) => {
            meta.op = "list";
            let rows = {
                let db = ctx.app.db();
                db.rows(&format!("agent = ?1 AND {VISIBLE}"), params![&*ctx.client])?
            };
            let live = live_map(ctx.app.as_ref(), &rows).await;
            let a = ctx.app.client(&ctx.client);
            let all: Vec<Value> = rows
                .iter()
                .map(|r| object(r, live.get(&r.id), a.has_caps() || !r.grant_names().is_empty()))
                .collect();
            Ok(Json(json!({"sandboxes": all})).into_response())
        }
        (m, ["v1", "sandboxes", name, rest @ ..]) => {
            sandbox_op(ctx, meta, m, name, rest, headers, &q, body, on_upgrade).await
        }
        (&Method::GET, ["v1", "notices"]) => {
            meta.op = "notices";
            notices(ctx, &q).await
        }
        (&Method::POST, ["v1", "notices", id, "ack"]) => {
            meta.op = "ack";
            let id: i64 = id
                .parse()
                .map_err(|_| BrokerError::bad("notice ids are integers"))?;
            match ctx.app.db().ack(&ctx.client, id, now())? {
                true => Ok(StatusCode::NO_CONTENT.into_response()),
                false => Err(BrokerError::not_found("notice")),
            }
        }
        (&Method::GET, ["v1", "status"]) => {
            meta.op = "status";
            status(ctx).await
        }
        (&Method::GET, ["v1", "environments"]) => {
            meta.op = "environment_list";
            environments::list(ctx)
        }
        (&Method::GET, ["v1", "environments", name]) => {
            meta.op = "environment_get";
            environments::get(ctx, name)
        }
        (&Method::PUT, ["v1", "environments", name]) => {
            meta.op = "environment_put";
            environments::put(ctx, meta, name, body).await
        }
        (&Method::DELETE, ["v1", "environments", name]) => {
            meta.op = "environment_delete";
            environments::delete(ctx, meta, name).await
        }
        _ => Err(BrokerError::not_allowed()),
    }
}

/// A request's body, whole, at most `max` bytes and within `BODY_TIMEOUT`: a client that
/// sends a head and then nothing, or its body a byte at a time, does not keep a task, a
/// connection and what was read of it for as long as it likes.
pub(crate) async fn body_bytes(body: Body, max: usize, too_large: &str) -> Result<Bytes, BrokerError> {
    match tokio::time::timeout(crate::agent::waits(crate::BODY_TIMEOUT), axum::body::to_bytes(body, max)).await {
        Ok(Ok(b)) => Ok(b),
        Ok(Err(_)) => Err(BrokerError::too_large(too_large)),
        Err(_) => Err(BrokerError::bad(format!(
            "the request's body did not arrive within {} s",
            crate::BODY_TIMEOUT.as_secs()
        ))),
    }
}

async fn read_json(body: Body, empty_ok: bool) -> Result<(Map<String, Value>, u64), BrokerError> {
    let b = body_bytes(body, JSON_BODY_MAX, "JSON bodies are capped at 1 MiB").await?;
    if b.is_empty() && empty_ok {
        return Ok((Map::new(), 0));
    }
    match serde_json::from_slice(&b) {
        Ok(Value::Object(m)) => Ok((m, b.len() as u64)),
        _ => Err(BrokerError::bad("body must be a JSON object")),
    }
}

/// What the runner (and, for a running guest, its agent) says of a sandbox
/// now, joined into its object.
#[derive(Debug, Default, Clone)]
struct Live {
    /// The guest is not on the runner any more.
    missing: bool,
    state: Option<String>,
    disk_used_bytes: Option<i64>,
    work_free_bytes: Option<u64>,
    mem_available_bytes: Option<u64>,
}

impl Live {
    fn of(g: &Guest) -> Live {
        Live {
            missing: false,
            state: Some(g.state.clone()),
            disk_used_bytes: Some(g.disk_used_bytes),
            work_free_bytes: None,
            mem_available_bytes: None,
        }
    }
}

/// `/v1`'s `status` from the row's and the runner's.
fn shown_status(r: &Row, live: Option<&Live>) -> &'static str {
    use std::borrow::Cow;
    let s: Cow<'_, str> = match (r.status.as_str(), live) {
        ("running" | "starting", Some(l)) if l.missing => "gone".into(),
        ("running" | "starting", Some(Live { state: Some(st), .. })) => match st.as_str() {
            "starting" => "starting".into(),
            "running" | "stopping" => "running".into(),
            _ => "stopped".into(),
        },
        ("stopped", Some(l)) if l.missing => "gone".into(),
        (s, _) => s.into(),
    };
    match s.as_ref() {
        "starting" => "starting",
        "running" => "running",
        "stopped" => "stopped",
        _ => "gone",
    }
}

/// The sandbox object every sandbox call returns. Nothing from the runner's
/// or the agent's side (ids, frames, paths) is in it.
// Validate against the list in this request, before any runner or database writes.
fn grant_end_times(m: &Map<String, Value>, at: i64) -> Result<BTreeMap<String, i64>, BrokerError> {
    if !m.contains_key("for_ms") && !m.contains_key("until") {
        return Ok(BTreeMap::new());
    }
    let key = if m.contains_key("for_ms") { "for_ms" } else { "until" };
    let grants = m.get("grants").and_then(Value::as_array).filter(|_| !m.contains_key("grant_set"))
        .ok_or_else(|| BrokerError::bad(format!("{key} limits names of a grants list, and this request has none")))?;
    let named = |key: &str, name: &str| -> Result<(), BrokerError> {
        if grants.iter().any(|g| g.as_str() == Some(name)) { Ok(()) } else { Err(BrokerError::bad(format!("{key} names a capability that grants does not"))) }
    };
    let mut result = BTreeMap::new();
    if let Some(value) = m.get("for_ms") {
        let obj = value.as_object().ok_or_else(|| BrokerError::bad("for_ms must map each name to whole milliseconds above 0"))?;
        for (name, value) in obj {
            let ms = value.as_u64().filter(|n| *n > 0)
                .ok_or_else(|| BrokerError::bad("for_ms must map each name to whole milliseconds above 0"))?;
            named("for_ms", name)?;
            if ms > rules::TIME_CEILING_MS {
                return Err(rules::past_ceiling("for_ms", ms, rules::TIME_CEILING_MS));
            }
            result.insert(name.clone(), at + ms as i64);
        }
    }
    if let Some(value) = m.get("until") {
        const SHAPE: &str = "until must map each name to a time as the sandbox object shows it";
        let obj = value.as_object().ok_or_else(|| BrokerError::bad(SHAPE))?;
        for (name, value) in obj {
            let end = value.as_str().and_then(until_ms).ok_or_else(|| BrokerError::bad(SHAPE))?;
            named("until", name)?;
            if result.contains_key(name) {
                return Err(BrokerError::bad("for_ms and until both limit one name"));
            }
            if end <= at {
                return Err(BrokerError::bad("until names a time already passed"));
            }
            if end - at > rules::TIME_CEILING_MS as i64 {
                return Err(BrokerError::bad(format!("until is over {} ms from now, the most any host allows", rules::TIME_CEILING_MS)));
            }
            result.insert(name.clone(), end);
        }
    }
    Ok(result)
}

/// A time as the sandbox object shows a grant's `until` (`rfc3339_ms`), to unix ms: UTC, the
/// seconds whole or with up to three digits of fraction. Anything else is `None`.
fn until_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b.last() != Some(&b'Z') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok()).flatten()
    };
    let (y, mo, d, h, mi, sec) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let month_days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > month_days[(mo - 1) as usize] || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let frac = &s[19..s.len() - 1];
    let ms = match frac.len() {
        0 => 0,
        2..=4 if frac.starts_with('.') => num(20..s.len() - 1)? * 10_i64.pow(4 - frac.len() as u32),
        _ => return None,
    };
    Some((crate::admin::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec) * 1000 + ms)
}

fn object(r: &Row, live: Option<&Live>, show_grants: bool) -> Value {
    let ms = |t: i64| rfc3339(t.div_euclid(1000));
    let status = shown_status(r, live);
    let snapshot = (r.persistent && status == "stopped" && r.vm_id.is_some()).then(|| {
        json!({"size_bytes": live.and_then(|l| l.disk_used_bytes).or(r.snapshot_size),
               "expires_at": r.snapshot_expires.map(ms)})
    });
    let expires = r.expires_ms.filter(|_| status == "running").map(ms);
    let mut o = json!({
        "name": r.name, "task": r.task, "status": status,
        "persistent": r.persistent, "vcpus": r.vcpus,
        "cwd": r.cwd.clone().unwrap_or_else(|| rules::SANDBOX_CWD.to_string()),
        "created_at": rfc3339(r.created), "last_used_at": rfc3339(r.last_used),
        "expires_at": expires, "snapshot": snapshot,
        "snapshot_expiry_ms": r.persistent.then_some(r.snapshot_expiry_ms.unwrap_or(0)),
        // The sizes under both names: `_mib` since 2026-12-06, `_mb` the old
        // one, kept for now (SPEC.md, *The sandbox object*).
        "mem_mb": r.mem_mb, "disk_mb": r.disk_mb,
        "mem_mib": r.mem_mb, "disk_mib": r.disk_mb,
        "disk_used_bytes": live.and_then(|l| l.disk_used_bytes),
        "timeout_ms": r.timeout_ms,
        // The image its last boot ran on (HS-257): null from before, or when the runner named none.
        "base": r.base,
    });
    // The stored list, by the key rule (SPEC.md, *Profiles that compose*).
    o = profiles::with_keys(o, &profiles::decode(&r.profile), &profiles::decode_names(r.allow.as_deref()));
    // Shown to a client with grants on its menu, and to any whose sandbox is granted a name,
    // its own capabilities among them.
    let granted = r.grant_names();
    if show_grants || !granted.is_empty() {
        o["grants"] = json!(granted);
    }
    if let Ok(until) = r.grant_until() {
        if !until.is_empty() {
            o["until"] = json!(until.into_iter().map(|(name, end)| (name, crate::rfc3339_ms(end))).collect::<BTreeMap<_, _>>());
        }
    }
    if r.held {
        o["held"] = json!(true);
    }
    if r.protected {
        o["protected"] = json!(true);
    }
    // The client's own capabilities the sandbox holds (proposal 0013, stage 2): their names,
    // sorted, running or stopped (proposal 0016, `R-104`), and only when it has some (as `held`
    // and `protected` are left out when they say nothing). A name of `grants` is the client's
    // exactly when this has it.
    let own = r.own_names();
    if !own.is_empty() {
        o["own"] = json!(own);
    }
    // The environment's lines for the names it has now (proposal 0016, `R-108`), when any.
    let describe = r.describe_now();
    if !describe.is_empty() {
        o["describe"] = Value::Object(describe);
    }
    // The environment it was made from, and its build then (HS-88).
    if let Some(env) = &r.environment {
        o["environment"] = json!({"name": env, "build": r.environment_build});
    }
    if let Some(l) = live {
        if status == "running" {
            if let Some(w) = l.work_free_bytes {
                o["work_free_bytes"] = json!(w);
            }
            if let Some(m) = l.mem_available_bytes {
                o["mem_available_bytes"] = json!(m);
            }
        }
    }
    o
}

/// Names granted, sorted: grants of the host's menu and the client's own capabilities granted
/// (proposal 0016, `R-90`). What a row stores as its `grants`, and every list of granted names on
/// a sandbox object and an audit row; the `own` beside it says which are the client's (`R-104`).
pub(crate) fn with_own(menu: &[String], own_granted: &[String]) -> Vec<String> {
    menu.iter().chain(own_granted).cloned().collect::<std::collections::BTreeSet<String>>().into_iter().collect()
}

/// The `grants` a runner is sent: the menu's alone, each with its scope and limits. The client's
/// names granted go beside them in `own_grants`, never as keys of this map (HS-206): the gateway
/// takes every key of it for the menu's capability.
pub(crate) fn runner_grants(a: &crate::config::ClientCfg, menu: &[String], scopes: &narrow::Scopes, limits: &sandbox_limits::Limits) -> Value {
    a.resolve_grants_json_with(menu, scopes, limits)
}

/// The delete of a create whose client hung up before the answer could say the name: counted,
/// its event, the row deleted and its guest with it, under `end::CREATE_UNDONE`. Taken once,
/// when either read of the flag saw the hang-up: the one before the pong and the one after it
/// (HS-230) — the hang-up may land in either.
async fn undo_create(app: &App, client: &str, name: &str, row: &Row) {
    warn!(client = %client, sandbox = %name, "created, but the client had hung up before the answer; deleting it");
    let l = [("client", client)];
    app.metrics.inc("hostside_creates_undone_total", &l);
    app.event(client, "create_undone", Some(name), 200, None, 0, 0);
    if let Err(e) = app.delete_row(row, crate::end::CREATE_UNDONE).await {
        warn!(sandbox = %name, code = e.code, "could not delete it; the sweep stops it once idle");
    }
}

/// A running guest's `pong`, in 2 s or not at all.
async fn pong(app: &App, r: &Row) -> Option<proto::Pong> {
    let id = r.vm_id.clone()?;
    let p = async {
        let runner = app.runner_of(r).ok()?;
        let mut a = Agent::open(runner, &id).await.ok()?;
        a.roundtrip::<proto::Pong, proto::Pong>(ty::PING, &proto::Pong::default(), ty::PONG).await.ok()
    };
    tokio::time::timeout(PONG_TIMEOUT, p).await.ok().flatten()
}

/// The row's guest's agent, opened for one operation, the agent's own errors
/// kept (a caller that has words to say about them).
async fn open_agent_raw(app: &App, row: &Row) -> Result<Agent, AgentError> {
    let vm = row.vm_id.clone().ok_or(AgentError::Gone)?;
    let runner = app.runner_of(row).map_err(|_| AgentError::Gone)?;
    Agent::open(runner, &vm).await
}

/// The row's guest's agent, opened for one operation. A guest the runner
/// will not open (it is not running) is `broker_not_running`.
async fn open_agent(app: &App, row: &Row) -> Result<Agent, BrokerError> {
    open_agent_raw(app, row).await.map_err(|e| on_guest(app, e, row, "an agent call"))
}

/// An agent operation's failure, by the table, with what the runner's
/// refusal of `open` means for this sandbox: a guest that is not running
/// (`conflict`: its deadline, a crash, before the sweep has seen it) is
/// `broker_not_running`; one the runner does not have makes the row `gone`
/// and the call `broker_not_found`.
fn on_guest(app: &App, e: AgentError, row: &Row, what: &str) -> BrokerError {
    match e {
        AgentError::Runner(RunnerError::Refused { code, .. }) if code == "conflict" => {
            BrokerError::not_running(row)
        }
        AgentError::Runner(r) => app.runner_err(row, r, what),
        e => agent::map_refusal(e, what),
    }
}

/// The live fields of one row: the runner's guest (or that it is gone), and
/// the agent's `pong` while it runs.
async fn live_of(app: &App, r: &Row) -> Live {
    let Some(id) = r.vm_id.clone() else { return Live::default() };
    let Some(runner) = app.runner_of(r).ok() else { return Live::default() };
    let mut live = match runner.get(&id).await {
        Ok(g) => Live::of(&g),
        Err(RunnerError::Refused { code, .. }) if code == "not_found" => Live { missing: true, ..Default::default() },
        Err(_) => Live::default(),
    };
    if r.status == "running" && !live.missing && live.state.as_deref().is_some_and(|s| s == "running") {
        if let Some(p) = pong(app, r).await {
            live.work_free_bytes = p.work_free_bytes;
            live.mem_available_bytes = p.mem_available_bytes;
        }
    }
    live
}

/// The live fields of many rows from one `GET /v1/vms` of each runner the
/// rows are on (a sandbox stays on the runner its disk is on, so one client's
/// rows may be on several), and the pongs of those that run. A runner that
/// does not answer leaves its rows' live fields unknown, as `live_of` does:
/// never `missing`, which would show them `gone`.
async fn live_map(app: &App, rows: &[Row]) -> BTreeMap<i64, Live> {
    let mut out = BTreeMap::new();
    let with_guest: Vec<&Row> = rows.iter().filter(|r| r.vm_id.is_some() && matches!(r.status.as_str(), "running" | "starting" | "stopped")).collect();
    if with_guest.is_empty() {
        return out;
    }
    // Each runner's guests by id, or None where its list did not come.
    let mut listed: BTreeMap<&str, Option<std::collections::HashMap<String, Guest>>> = BTreeMap::new();
    for r in &with_guest {
        let Some(name) = r.runner.as_deref() else { continue };
        if listed.contains_key(name) {
            continue;
        }
        let list = match app.runner_of(r) {
            Ok(runner) => runner.list().await.ok(),
            Err(_) => None,
        };
        listed.insert(name, list.map(|l| l.into_iter().map(|g| (g.id.clone(), g)).collect()));
    }
    let mut pings = Vec::new();
    for r in with_guest {
        let Some(id) = r.vm_id.as_deref() else { continue };
        let live = match r.runner.as_deref().map(|n| listed.get(n)) {
            // A row with a guest and no runner: nowhere to find it (`runner_of`'s "gone").
            None => Live { missing: true, ..Default::default() },
            Some(Some(Some(by_id))) => match by_id.get(id) {
                Some(g) => Live::of(g),
                None => Live { missing: true, ..Default::default() },
            },
            Some(_) => Live::default(),
        };
        if r.status == "running" && !live.missing && live.state.as_deref() == Some("running") {
            pings.push((r.id, pong(app, r)));
        }
        out.insert(r.id, live);
    }
    // All at once: a guest whose agent says nothing costs the call one `PONG_TIMEOUT`, however
    // many of them there are (they are at most the client's running sandboxes).
    let (ids, pongs): (Vec<i64>, Vec<_>) = pings.into_iter().unzip();
    for (id, p) in ids.into_iter().zip(futures_util::future::join_all(pongs).await) {
        if let Some(p) = p {
            if let Some(l) = out.get_mut(&id) {
                l.work_free_bytes = p.work_free_bytes;
                l.mem_available_bytes = p.mem_available_bytes;
            }
        }
    }
    out
}

/// The row read again and answered with its live fields.
async fn reply(app: &App, id: i64) -> Result<Response, BrokerError> {
    let row = app.row(id)?;
    let live = live_of(app, &row).await;
    let show_grants = app.client_has_caps(&row.client) || !row.grant_names().is_empty();
    Ok(Json(object(&row, Some(&live), show_grants)).into_response())
}

/// A plain exec on the row's guest: the connection is the command's life.
/// Output is kept only as tails (stdout and stderr), for the clone's answer.
struct PlainExit {
    code: Option<i64>,
    signal: Option<String>,
    spawn_failed: bool,
    stdout_tail: Vec<u8>,
    stderr_tail: Vec<u8>,
    timed_out: bool,
}

async fn exec_plain(
    app: &App,
    row: &Row,
    exec: proto::Exec,
    budget: Duration,
) -> Result<PlainExit, AgentError> {
    let id = row.vm_id.clone().ok_or(AgentError::Gone)?;
    let runner = app.runner_of(row).map_err(|_| AgentError::Gone)?;
    let mut a = Agent::open(runner, &id).await?;
    a.send_json(ty::EXEC, &exec).await?;
    a.expect_within(crate::agent::ANSWER_TIMEOUT, ty::STARTED, |_, _| Ok(())).await?;
    let mut out = PlainExit {
        code: None,
        signal: None,
        spawn_failed: false,
        stdout_tail: vec![],
        stderr_tail: vec![],
        timed_out: false,
    };
    let r = tokio::time::timeout(budget, a.expect(ty::EXIT, |t, payload| {
        let tail = if t == ty::STDOUT { &mut out.stdout_tail } else { &mut out.stderr_tail };
        tail.extend_from_slice(&payload);
        if tail.len() > TAIL {
            let cut = tail.len() - TAIL;
            tail.drain(..cut);
        }
        Ok(())
    }))
    .await;
    match r {
        Ok(Ok(payload)) => {
            if let Some(e) = proto::parse::<proto::Exit>(&payload) {
                // As every command's end is read: a signal's exit is 128 + n.
                let (code, signal, ..) = crate::exit_fields(&e);
                out.code = code;
                out.signal = signal;
                out.spawn_failed = e.error.as_deref() == Some("spawn");
            }
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            // The budget is spent: closing the connection ends the command.
            a.close();
            out.timed_out = true;
        }
    }
    Ok(out)
}

/// Undo a create that failed after the guest was made: stopped (its usage
/// ledgered) and deleted, like any non-persistent sandbox.
async fn abandon(app: &App, row: &Row, why: &str) {
    error!(sandbox = %row.name, why, "create abandoned");
    let row = app.row(row.id).unwrap_or_else(|_| row.clone());
    if let Err(e) = app.delete_row(&row, crate::end::CREATE_FAILED).await {
        warn!(sandbox = %row.name, code = e.code, "an abandoned create could not be deleted; the sweep's orphan rule will");
    }
}

async fn create(ctx: &Ctx, meta: &mut Meta, body: Body) -> Result<Response, BrokerError> {
    let (mut m, bytes) = read_json(body, true).await?;
    let wait_ms = parse_wait_ms(&m)?;
    m.remove("wait_ms");
    // The client's own capabilities (proposal 0013), taken out of the body here, before it is
    // echoed or logged by anything below, and held apart from the body every attempt re-reads
    // (H-56): who may send it and its shape are judged here, once for the whole call.
    let own_part = rules::take_own(ctx.app.client(&ctx.client), &mut m)?;
    meta.bytes_in = bytes;
    let payload = serde_json::to_vec(&Value::Object(m)).map_err(|_| BrokerError::internal())?;
    let arrived = tokio::time::Instant::now();
    let arrived_wall = std::time::SystemTime::now();
    let deadline = wait_ms.map(|ms| arrived + Duration::from_millis(ms));
    let arrival = ctx.app.waiting.arrival();
    let mut place: Option<crate::waiting::QueuePlace<'_>> = None;
    let mut _slot = None;
    let mut newly_queued = false;
    loop {
        if let Some(p) = &place {
            p.entry.stage.store(0, Ordering::SeqCst);
            meta.queue_entry = Some(p.entry.clone());
        }
        let body = Body::from(payload.clone());
        let result = create_attempt(ctx, meta, body, arrival, wait_ms.is_some(), own_part.as_ref()).await;
        meta.bytes_in = bytes;
        let Err(e) = result else {
            return result;
        };
        let Some((cap, scope)) = e.cap else {
            return Err(e);
        };
        if !matches!(cap, crate::error::cap::RUNNING | crate::error::cap::CAPACITY) || wait_ms.is_none() {
            return Err(e);
        }
        let key = if cap == crate::error::cap::RUNNING {
            crate::waiting::WaitFor::Running(ctx.app.cfg.budget_name(&ctx.client).to_string())
        } else {
            crate::waiting::WaitFor::Capacity(ctx.app.cfg.runner(&ctx.client).to_string())
        };
        if meta.gone.load(Ordering::SeqCst) {
            return Err(BrokerError::client_gone());
        }
        if tokio::time::Instant::now() >= deadline.expect("wait_ms supplied") {
            return Err(waiting_refusal(cap, scope, arrived.elapsed(), true));
        }
        if _slot.is_none() {
            _slot = Some(ctx.app.long_call(&ctx.client)?);
        }
        if let Some(p) = place.as_mut() {
            if p.entry.waits_for != key {
                p.move_to(key.clone(), e.waits_disk);
                newly_queued = true;
            } else {
                p.entry.waits_disk.store(e.waits_disk, Ordering::SeqCst);
            }
        } else {
            #[cfg(feature = "test-hooks")]
            ctx.app.wait_join_gate().await;
            let entry = ctx.app.waiting.join(
                arrival,
                &ctx.client,
                crate::waiting::Kind::Create,
                key.clone(),
                arrived,
                arrived_wall,
                deadline.expect("wait_ms supplied"),
                e.waits_disk,
            );
            place = Some(crate::waiting::QueuePlace::new(&ctx.app.waiting, entry));
            newly_queued = true;
        }
        let place_ref = place.as_ref().expect("queue place");
        if tokio::time::Instant::now() >= place_ref.entry.wait_until {
            return Err(waiting_refusal(cap, scope, arrived.elapsed(), true));
        }
        // The call is in its queue before it checks whether it may try again.
        // A wake delivered during this check is retained by Notify's permit.
        if std::mem::take(&mut newly_queued) && ctx.app.waiting.is_head(&key, arrival) {
            continue;
        }
        let mut wake = wait_for_room(&place_ref.entry, ctx.app.wait_recheck_interval(), meta.hangup.clone()).await;
        // A call that is not first and wakes on its timer waits again without an attempt: an attempt
        // takes the client's locks and writes before the queue check, and a call behind takes none.
        while matches!(wake, RoomWake::Recheck) && !ctx.app.waiting.is_head(&key, arrival) {
            #[cfg(feature = "test-hooks")]
            ctx.app.waiting.count_not_first_timer_wake();
            wake = wait_for_room(&place_ref.entry, ctx.app.wait_recheck_interval(), meta.hangup.clone()).await;
        }
        match wake {
            RoomWake::Deadline => return Err(waiting_refusal(cap, scope, arrived.elapsed(), true)),
            RoomWake::Gone => return Err(BrokerError::client_gone()),
            RoomWake::Notified | RoomWake::Recheck => continue,
        }
    }
}

fn parse_wait_ms(m: &Map<String, Value>) -> Result<Option<u64>, BrokerError> {
    match m.get("wait_ms") {
        None => Ok(None),
        Some(v) => match v.as_u64().filter(|n| (1..=3_600_000).contains(n)) {
            Some(n) => Ok(Some(n)),
            None => Err(BrokerError::bad("wait_ms must be a whole number from 1 to 3600000")),
        },
    }
}

fn waiting_refusal(cap: &'static str, scope: Option<&'static str>, elapsed: Duration, timed_out: bool) -> BrokerError {
    let rounded = (elapsed.as_secs_f64()).round() as u64;
    let msg = if timed_out {
        if cap == crate::error::cap::RUNNING {
            format!("waited {rounded} s and this budget still has no running place free")
        } else {
            format!("waited {rounded} s and this host still has no room")
        }
    } else if cap == crate::error::cap::RUNNING {
        "other calls are waiting for one of this budget's running places; send wait_ms to wait with them".to_string()
    } else {
        "other calls are waiting for room on this host; send wait_ms to wait with them".to_string()
    };
    BrokerError::quota_cap(msg, cap, scope)
}

enum RoomWake {
    Notified,
    Deadline,
    Gone,
    Recheck,
}

/// Waits until the call's queue wakes it, its deadline passes, or the client hangs up. The slow
/// timer wakes it too (`RoomWake::Recheck`), first or not: a wake-up can be lost, and a call behind
/// may have become first without one. Whether a timer wake leads to an attempt is the caller's
/// decision: a call that is still not first waits again without one (the loops in `create` and
/// `resume_wait`).
async fn wait_for_room(entry: &Arc<crate::waiting::Entry>, recheck: Duration, hangup: watch::Receiver<()>) -> RoomWake {
    let wake = entry.wake.notified();
    tokio::pin!(wake);
    wake.as_mut().enable();
    let mut hangup = hangup;
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(entry.wait_until) => RoomWake::Deadline,
        _ = async { while hangup.changed().await.is_ok() {} } => RoomWake::Gone,
        _ = &mut wake => RoomWake::Notified,
        _ = tokio::time::sleep(recheck) => RoomWake::Recheck,
    }
}

/// One attempt of a create. `own_part` is the client's own capabilities the call carried
/// (proposal 0013), taken out of its body by [`rules::take_own`] before the first attempt and
/// held in memory alone: carried to the runner here, and written nowhere but the audit row's
/// list of names (H-56).
struct GrantChange {
    next: Vec<String>,
    own_granted: Vec<String>,
    scopes: narrow::Scopes,
    limits: sandbox_limits::Limits,
    until: BTreeMap<String, i64>,
    widened: bool,
    timed_out: bool,
}

/// Whether the row's running session can be given these grants, the menu's (`next`) and the
/// client's (`own_granted`): one booted without capability support can be given none. A grants
/// change and a resume of a running sandbox both ask here.
fn session_takes_grants(row: &Row, next: &[String], own_granted: &[String]) -> Result<(), BrokerError> {
    if row.cap_enabled || (next.is_empty() && own_granted.is_empty()) {
        return Ok(());
    }
    Err(BrokerError::new(
        StatusCode::CONFLICT,
        "broker_conflict",
        "capabilities are not enabled on this sandbox's running session",
    ))
}

/// What a refusal of a live change of grants calls the call that made it.
struct GrantCall {
    what: &'static str,
    refused: &'static str,
    /// A resume's and an expiry's: at a `conflict` the guest is read before any stop, and one
    /// that had ended has its end recorded instead. Without it (a grants change) such a guest
    /// makes the call `broker_not_running`, and its end is the sweep's to record (HS-97).
    record_ended: bool,
}

pub(crate) fn conflict(e: &RunnerError) -> bool {
    matches!(e, RunnerError::Refused { code, .. } if code == "conflict")
}

/// The runner's side of a live change of grants, for a session with capability support: a
/// grants change's, an expiry's and a running resume's. The guest as the runner then has it;
/// a refusal of one of the grants, or a guest the runner does not have, leaves it as it was,
/// and any other failure stops it (fail closed) and is the answer. `None` for an expiry
/// (`timed_out`) whose guest was stopped and whose row is still to be written, and for a call
/// (`record_ended`) whose guest had ended by itself and is now recorded so.
#[allow(clippy::too_many_arguments)]
async fn swap_grants(app: &App, row: &Row, next: &[String], grants: &Value, own_granted: &[String], timed_out: bool, call: GrantCall, timings: Option<&mut Timings>) -> Result<Option<runner::Guest>, BrokerError> {
    let swap = app.runner_of(row)?.grants(row.vm_id.as_deref().unwrap_or(""), grants, own_granted);
    let res = match timings { Some(t) => t.timed("runner", swap).await, None => swap.await };
    let e = match res {
        Ok(g) => return Ok(Some(g)),
        Err(e) => e,
    };
    if !timed_out && matches!(e, RunnerError::Refused { ref code, .. } if code == "not_found") {
        return Err(app.runner_err(row, e, call.what));
    }
    if !timed_out && matches!(e, RunnerError::Refused { ref code, .. } if code == "grant_refused") {
        return Err(runner::map_grant_refused(e, &row.client, &row.name, next, &row.runner.clone().unwrap_or_default(), call.what, call.refused));
    }
    // Asked before the stop: after one, a guest that is down may be down by our own hand.
    if call.record_ended && conflict(&e) && crate::sweep::reconcile_ended(app, row.id).await {
        return Ok(None);
    }
    // A `conflict` is also the runner's word for a running guest without capabilities, so the
    // guest is read: only one that has ended has nothing left to stop.
    if !call.record_ended && conflict(&e) && app.guest_ended(row).await {
        return Err(BrokerError::not_running(row));
    }
    warn!(sandbox = %row.name, what = call.what, "grants swap failed; stopping guest to fail closed");
    let stopped = app.stop_row(row, crate::end::CUT_NETWORK).await;
    if stopped {
        let body = json!({"type": "stopped", "reason": "sweep", "sandbox": row.name, "persistent": row.persistent});
        app.notice(&row.client, body);
        app.after_stop(row).await;
    } else if timed_out {
        error!(sandbox = %row.name, "expired grant could not be removed and guest could not be stopped");
    }
    if timed_out && stopped {
        return Ok(None);
    }
    Err(app.runner_err(row, e, call.what))
}

// Caller holds the row's turn. Expiry and PUT share the runner, fail-closed write and audit.
async fn change_grants(app: &App, row: &Row, change: GrantChange, timings: Option<&mut Timings>) -> Result<(), BrokerError> {
    let GrantChange { next, own_granted, scopes, limits, until, widened, timed_out } = change;
    let client = app.cfg.clients.get(&row.client);
    let cur = row.menu_grants();
    let cur_scopes = row.grant_scopes()?;
    let cur_limits = row.grant_limits()?;
    let own = row.own_names();
    let mut running = row.status == "running";
    // A removed client has no policy from which to construct a safe runner update.
    // Stop its running guest first; stopped rows need no policy to drop names.
    if running && client.is_none() {
        if !app.stop_row(row, crate::end::CUT_NETWORK).await {
            error!(sandbox = %row.name, "expired grant could not be removed without client policy and guest could not be stopped");
            return Err(BrokerError::internal());
        }
        app.notice(&row.client, json!({"type":"stopped", "reason":"sweep", "sandbox":row.name, "persistent":row.persistent}));
        app.after_stop(row).await;
        running = false;
    }
    if running && row.cap_enabled {
        let a = client.ok_or_else(BrokerError::internal)?;
        let grants = runner_grants(a, &next, &scopes, &limits);
        let call = GrantCall { what: "a grants change", refused: "the gateway refused a grant of a grants change", record_ended: timed_out };
        running = swap_grants(app, row, &next, &grants, &own_granted, timed_out, call, timings).await?.is_some();
    }
    let to = with_own(&next, &own_granted);
    let written = app.db().set_grants_scoped(row.id, &to, &scopes, &limits, &until);
    if let Err(e) = written {
        if running && row.cap_enabled && app.stop_row(row, crate::end::CUT_NETWORK).await {
            let body = json!({"type": "stopped", "reason": "sweep", "sandbox": row.name, "persistent": row.persistent});
            app.notice(&row.client, body);
            app.after_stop(row).await;
        }
        return Err(e.into());
    }
    if !until.is_empty() { app.grant_due.notify_one(); }
    if row.tainted && client.is_some_and(|a| !a.has_egress_grant(&cur) && a.has_egress_grant(&next)) {
        app.tainted_open(&row.client, &row.name, &profiles::decode(&row.profile), &profiles::decode_names(row.allow.as_deref()), "added egress grant");
    }
    let mut details = json!({"from": row.grant_names(), "to": to});
    if !own.is_empty() { details["own"] = json!(own); }
    if scopes != cur_scopes { details["scopes"] = Value::Object(scopes); }
    if limits != cur_limits { details["limits"] = Value::Object(limits); }
    if timed_out { details["by"] = json!("time_limit"); }
    else if !until.is_empty() { details["until"] = json!(until); }
    if widened { details["widened"] = json!(true); }
    app.audit(&row.client, Some(&row.name), kind::GRANTS, None, details);
    Ok(())
}

// Caller owns the turn and has reread the row. This is also used before a resume.
pub(crate) async fn expire_grants(app: &App, row: &Row) -> Result<bool, BrokerError> {
    let mut until = row.grant_until()?;
    let at = now_ms();
    let expired: Vec<String> = until.iter().filter(|(_, end)| **end <= at).map(|(name, _)| name.clone()).collect();
    if expired.is_empty() { return Ok(false); }
    until.retain(|name, _| !expired.contains(name));
    let next: Vec<String> = row.menu_grants().into_iter().filter(|g| !expired.contains(g)).collect();
    let own_granted: Vec<String> = row.own_granted().into_iter().filter(|g| !expired.contains(g)).collect();
    let mut scopes = row.grant_scopes()?;
    let mut limits = row.grant_limits()?;
    scopes.retain(|name, _| next.contains(name));
    limits.retain(|name, _| next.contains(name));
    change_grants(app, row, GrantChange { next, own_granted, scopes, limits, until, widened: false, timed_out: true }, None).await?;
    Ok(true)
}

/// A wanted name on the menu, judged alone (`HS-216`): the same functions, against the same
/// limit, at the same place, as the create's whole list of grants is judged — one name at a
/// time, so that one a `broker_widen` refuses is left out where any other refusal is the
/// create's, as ever. A name left out takes its scope, its limits and its time limit with it:
/// nothing of it is stored, sent to the runner or counted as a widening. What stays is judged
/// with the rest of the list by the caller, as today.
#[allow(clippy::too_many_arguments)]
fn judge_wanted(
    a: &crate::config::ClientCfg,
    cur: &[String],
    cur_scopes: &narrow::Scopes,
    revoked: bool,
    plan: &mut rules::CreatePlan,
    until: &mut BTreeMap<String, i64>,
    wanted: &[String],
    left_out: &mut Vec<(String, String)>,
) -> Result<(), BrokerError> {
    for name in wanted {
        let one = std::slice::from_ref(name);
        match rules::judge_grant_switch(a, cur, one, None, revoked, narrow::widens(a, cur, cur_scopes, one, &plan.scopes)) {
            Err(e) if e.code == "broker_widen" => {
                // The refusal's own message, shown to clients today, is the reason.
                left_out.push((name.clone(), format!("not allowed on this sandbox: {}", e.message)));
                plan.grants.retain(|g| g != name);
                plan.scopes.remove(name);
                plan.limits.remove(name);
                until.remove(name);
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
    }
    Ok(())
}

async fn create_attempt(ctx: &Ctx, meta: &mut Meta, body: Body, arrival: u64, waiting: bool, own_part: Option<&runner::OwnBody>) -> Result<Response, BrokerError> {
    meta.sandbox = None;
    // `hostside_create_seconds`: from here to the guest running.
    let asked = Instant::now();
    let app = &ctx.app;
    let a = app.client(&ctx.client);
    let (mut m, n) = read_json(body, true).await?;
    meta.bytes_in = n;
    // A create from an environment (SPEC.md, *A create from an environment*): its `source`
    // alone first, then the client's environments lock shared, held until the runner answers
    // the copy, then the environment read, its runner, its defaults merged by group.
    let mut from_env: Option<(crate::db::Env, tokio::sync::OwnedRwLockReadGuard<()>)> = None;
    // A stated `wants` names a list too: `for_ms` and `until` may go beside it (HS-216).
    if !m.get("grants").is_some_and(Value::is_array) && !m.contains_key("wants") || m.contains_key("grant_set") {
        if let Some(key) = ["for_ms", "until"].into_iter().find(|k| m.contains_key(*k)) {
            return Err(BrokerError::bad(format!("{key} limits names of a grants list, and this request has none")));
        }
    }
    if let Some(Value::Object(source)) = m.get("source") {
        if source.contains_key("environment") {
            let env_name = match source.get("environment").and_then(Value::as_str) {
                Some(n) if source.len() == 1 && rules::valid_env_name(n) => n.to_string(),
                _ => {
                    return Err(BrokerError::refused(
                        "source.environment is {\"environment\": \"<name>\"}, a name matching ^[a-z0-9][a-z0-9-]{0,39}$, alone",
                    ))
                }
            };
            let hold = app.env_lock(&ctx.client).read_owned().await;
            let env = app.db().env(&ctx.client, &env_name)?.ok_or_else(|| BrokerError::not_found("environment"))?;
            if env.runner != app.cfg.runner(&ctx.client) {
                return Err(BrokerError::refused(
                    "this environment's disk is on another host than the one this client's sandboxes now run on; a disk is not copied between hosts",
                ));
            }
            rules::apply_defaults(&mut m, &env.defaults_map());
            from_env = Some((env, hold));
        }
    }
    let disk_stated = m.contains_key("disk_mb") || m.contains_key("disk_mib");
    // In this sandbox a name its own part has is the client's capability (proposal 0016, `R-88`).
    let own_names = own_part.map(|own| rules::own_names(own.get())).unwrap_or_default();
    // A create's `wants` (HS-216), its own field as sent or the environment's stored one, which
    // a create that states no list reads as its own (`R-106`, merged by the group's rule in
    // `apply_defaults` above): each wanted name granted where the create's own part or the
    // client's menu has it, left out with a reason where neither does. What the create states
    // is `grants`, judged as ever; the names the menu has among the kept ones are judged alone
    // against the create's limit, at its judging place below.
    let mut wants = rules::take_wants(a, &mut m, &own_names)?;
    let mut left_out = std::mem::take(&mut wants.left_out);
    let mut plan = rules::plan_create(&app.cfg, &ctx.client, &app.secrets, &m, &own_names)?;
    // The time limits are judged over every name the create listed, the ones left out above too:
    // a bad entry is refused whoever it is for. Then those names' go with them.
    let mut listed = m.clone();
    if let Some(Value::Array(names)) = listed.get_mut("grants") {
        names.extend(left_out.iter().map(|(name, _)| json!(name)));
    }
    let mut until = grant_end_times(&listed, now_ms())?;
    until.retain(|name, _| !left_out.iter().any(|(gone, _)| gone == name));
    // A trusted client with no `widen`: a change `tighten-only` would have refused.
    let mut widened = false;
    if let Some((env, _)) = &from_env {
        // A copy is never smaller than its environment's disk.
        if disk_stated && plan.disk_mb < env.disk_mb {
            return Err(BrokerError::bad(format!(
                "disk_mib {} is below the environment's disk ({} MiB); a copy is never smaller",
                plan.disk_mb, env.disk_mb
            )));
        }
        // Judged against the record, as a `source.from` copy against its source.
        widened |= profiles::judge_switch(a, &profiles::now(&app.cfg, &ctx.client, &env.profile, env.allow.as_deref()), &plan.profiles, &plan.names, &plan.profile, false)?;
        let (env_grants, env_scopes) = (env.grant_names(), env.grant_scopes()?);
        // Each wanted name on the menu, judged alone against the record (`HS-216`): one a
        // `broker_widen` refuses is left out; the list that remains is judged whole, as today.
        judge_wanted(a, &env_grants, &env_scopes, false, &mut plan, &mut until, &wants.menu, &mut left_out)?;
        widened |= rules::judge_grant_switch(
            a,
            &env_grants,
            &plan.grants,
            plan.grant_set.as_deref(),
            false,
            narrow::widens(a, &env_grants, &env_scopes, &plan.grants, &plan.scopes),
        )?
        .1;
    }
    let runner = app.runner(&ctx.client);

    // Capabilities are on when the client has grants, or when the call carries the client's
    // own: the runner takes `own` only with `cap_enabled`.
    let cap_enabled = a.has_caps() || own_part.is_some();
    // F-22: take the source sandbox's turn lock before reading its state so a
    // concurrent `PUT /grants`, `control revoke`, or `resume` cannot race.
    let src_held = match &plan.source_from {
        Some(from) => {
            let cond = format!("agent = ?1 AND name = ?2 AND {LIVE} AND persistent = 1 AND vm_id IS NOT NULL");
            let src = app.db().one(&cond, params![&*ctx.client, from])?.ok_or_else(|| {
                BrokerError::not_owner(
                    "source.from is not one of this client's persistent sandboxes",
                )
            })?;
            Some(app.lock(src.id).await)
        }
        None => None,
    };

    let (id, name, vm_id, sid, copy_of, tainted, disk_mb, _creating) = {
        let mut db = app.db();
        // A copy's workspace is the source's size.
        let (copy_of, tainted, revoked, disk_mb) = match plan.source_from.clone() {
            Some(from) => {
                let cond = format!("agent = ?1 AND name = ?2 AND {LIVE} AND persistent = 1 AND vm_id IS NOT NULL");
                let src = db.one(&cond, params![&*ctx.client, from])?.ok_or_else(|| {
                    BrokerError::not_owner(
                        "source.from is not one of this client's persistent sandboxes",
                    )
                })?;
                // Under the source's turn: a copy of a held workspace would be a
                // sandbox the operator does not hold.
                if src.held {
                    return Err(BrokerError::source_held());
                }
                if src.status != "stopped" {
                    return Err(BrokerError::refused(
                        "source.from must name a stopped sandbox: stop it first",
                    ));
                }
                widened |= profiles::judge_switch(a, &profiles::now(&app.cfg, &ctx.client, &src.profile, src.allow.as_deref()), &plan.profiles, &plan.names, &plan.profile, src.revoked)?;
                // Each wanted name on the menu, judged alone against the source, under its
                // turn (`HS-216`): one a `broker_widen` refuses is left out; the list that
                // remains is judged whole, as today.
                judge_wanted(a, &src.menu_grants(), &src.grant_scopes()?, src.revoked, &mut plan, &mut until, &wants.menu, &mut left_out)?;
                widened |= rules::judge_grant_switch(
                    a,
                    &src.menu_grants(),
                    &plan.grants,
                    plan.grant_set.as_deref(),
                    src.revoked,
                    // A copy takes the scopes this create gives it, not the source's.
                    narrow::widens(a, &src.menu_grants(), &src.grant_scopes()?, &plan.grants, &plan.scopes),
                )?
                .1;
                // H-63: a sandbox an operator revoked gains nothing new, and a copy of it is
                // its client's way to the same network otherwise. A copy carries only what its
                // own create sends, so a part sent here is refused, before a row is written: a
                // widening's refusal, as any other way to add to a revoked sandbox is.
                if src.revoked && own_part.is_some() {
                    return Err(rules::own_after_revoke(
                        "source.from is a sandbox an operator revoked: a copy of it may not carry the client's own capabilities",
                    ));
                }
                (src.vm_id.clone(), src.tainted, src.revoked, src.disk_mb.unwrap_or(plan.disk_mb))
            }
            None => match &from_env {
                // The copy is the environment's size, or larger when the create says so.
                Some((env, _)) => (
                    Some(env.vm_id.clone()),
                    env.tainted,
                    false,
                    if disk_stated { plan.disk_mb.max(env.disk_mb) } else { env.disk_mb },
                ),
                None => (None, false, false, plan.disk_mb),
            },
        };
        app.check_caps(&db, &ctx.client, plan.vcpus, plan.persistent, arrival)?;
        let n = db.next_id()?;
        let vm_id = format!("v-{}-{n}", db.tag());
        let s = db.next_id()?;
        let sid = format!("s-{s}");
        let env: Value = plan.env.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<Map<_, _>>().into();
        let (id, name) = db.insert_starting(
            &ctx.client,
            plan.task.as_deref(),
            &sid,
            &profiles::encode(&plan.profiles),
            profiles::encode_names(&plan.names).as_deref(),
            plan.persistent,
            plan.vcpus,
            now(),
            &vm_id,
            &runner.name,
            plan.timeout_ms as i64,
            &env.to_string(),
            plan.mem_mb,
            disk_mb,
            plan.snapshot_expiry_ms as i64,
            &plan.grants,
            cap_enabled,
            revoked,
            // HS-111: the operator's ask for this session's boot (the client's setting alone),
            // remembered apart from whether the field can be sent to this runner, as the guest
            // options below say it.
            app.asks_connections(&ctx.client),
        )?;
        // Register while the database lock still protects the newly inserted row from the sweep.
        let creating = app.creating(id);
        if !plan.scopes.is_empty() || !plan.limits.is_empty() {
            db.set_grants_scoped(id, &plan.grants, &plan.scopes, &plan.limits, &BTreeMap::new())?;
        }
        // What the source was given travels in its workspace.
        if tainted {
            db.taint(id)?;
        }
        if let Some((env, _)) = &from_env {
            db.set_origin(id, &env.name, env.build)?;
            db.set_last_create(&ctx.client, &env.name, env.build, now_ms())?;
        }
        (id, name, vm_id, sid, copy_of, tainted, disk_mb, creating)
    };
    meta.sandbox = Some(name.clone());
    // The budget's running place is taken (a `starting` row counts): this call no longer waits for it.
    meta.admit(app, 1);
    let _held = app.lock(id).await;

    // The runner makes the disk and boots, and answers once the agent said
    // ready: 201 only once the guest runs.
    let (names, any_name) = plan.profile.runner_names();
    let disk = match &copy_of {
        // A grown copy of an environment's disk: only when the create asks for more.
        Some(src) if from_env.as_ref().is_some_and(|(env, _)| disk_mb > env.disk_mb) => json!({"copy_of": src, "new_mib": disk_mb}),
        Some(src) => json!({"copy_of": src}),
        None => json!({"new_mib": plan.disk_mb}),
    };
    // The session's lifetime runs from here, on the broker's clock: the
    // deadline's base, and the start its extends are measured from.
    let started_ms = now_ms();
    let deadline_ms = started_ms + plan.timeout_ms as i64;
    let guest_opts = runner::GuestOpts {
        daemon_entrypoint: a.daemon_entrypoint.as_deref(),
        bundle: a.bundle.as_deref(),
        cap_enabled,
        principal: cap_enabled.then(|| {
            let mut p = json!({
                "client": &*ctx.client,
                "sandbox": &name,
                "session": &sid,
            });
            if a.trusted {
                p["trusted"] = json!(true);
            }
            p
        }),
        grants: cap_enabled.then(|| runner_grants(a, &plan.grants, &plan.scopes, &plan.limits)),
        own_grants: plan.own_granted.clone(),
        // HS-111: the client's setting, to a runner whose health said it keeps records.
        audit_connections: app.audits_connections(&ctx.client, &runner.name),
        own: own_part.cloned(),
    };
    let made = meta
        .timings
        .timed_both("runner", "boot", runner.create(&vm_id, plan.vcpus, plan.mem_mb, disk, &names, any_name, deadline_ms, guest_opts))
        .await;
    drop(src_held);
    // The environment's disk gone from its runner (SPEC.md, *A disk gone*): the create removes
    // it under its own shared hold, by the build it read, and is `broker_not_found`.
    if let (Some((env, _)), Err(RunnerError::Refused { status: 404, code, .. })) = (&from_env, &made) {
        if code == "not_found" {
            app.db().set_status(id, "failed")?;
            app.room_freed_by(&ctx.client, Some(&runner.name), Some(arrival));
            if app.db().remove_env_build(&ctx.client, &env.name, env.build)? {
                warn!(client = %ctx.client, environment = %env.name, build = env.build, "the runner no longer has this environment's disk; the environment is removed");
                let body = json!({"type": "environment_deleted", "environment": env.name, "build": env.build, "reason": "sweep"});
                app.notice(&ctx.client, body);
            }
            return Err(BrokerError::not_found("environment"));
        }
    }
    // The environment's lines for its names (proposal 0016, `R-108`), kept for the row below.
    let env_describe: serde_json::Map<String, Value> = from_env.as_ref().and_then(|(env, _)| env.defaults_map().get("describe").and_then(Value::as_object).cloned()).unwrap_or_default();
    let origin = from_env.take().map(|(env, hold)| {
        drop(hold);
        (env.name, env.build)
    });
    let row = app.row(id)?;
    let guest = match made {
        Ok(g) if g.running() => {
            // The runner has room for it: nothing is waited for any more, whatever the clone does.
            meta.admit(app, 2);
            g
        }
        Ok(_) => {
            app.db().set_status(id, "failed")?;
            app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
            abandon(app, &row, "the runner made the guest but it is not running").await;
            return Err(BrokerError::upstream("the runner made the sandbox's guest but it is not running"));
        }
        Err(e) => {
            app.db().set_status(id, "failed")?;
            if waiting && matches!(&e, RunnerError::Refused { code, .. } if code == "limit") {
                app.db().discard_failed_create(id)?;
                meta.sandbox = None;
                // The probe row held one of the budget's running places while the runner was asked:
                // calls waiting for that place are woken now, whatever this call does next.
                if app.cfg.clients.contains_key(&*ctx.client) {
                    let budget = app.cfg.budget_name(&ctx.client).to_string();
                    app.waiting.wake_head(&crate::waiting::WaitFor::Running(budget), Some(arrival));
                }
            } else {
                app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
            }
            // A slot kept for a process of a last session that survived SIGKILL (a create's
            // copy of its source, or an earlier guest of this id): only the operator's restart
            // lifts it, so the broker's own refusal, the act in the client's words.
            if matches!(&e, RunnerError::Refused { code, .. } if code == "slot_kept") {
                warn!(what = "a create", "the runner refused the create: a process of a last session survived its kill and holds the slot");
                return Err(match plan.source_from.as_deref() {
                    Some(_) => runner::slot_kept_copy(&name, plan.source_from.as_deref()),
                    None if copy_of.is_some() => runner::slot_kept_copy(&name, None),
                    None => runner::slot_kept_create(&name),
                });
            }
            return Err(match own_part {
                // A call that carried the client's own: the gateway's refusal of it is the
                // client's to know; every other answer is mapped as ever.
                Some(_) => runner::own_refusal(&e, &ctx.client, &name, &runner.name, "a create")
                    .unwrap_or_else(|| runner::map_create_err(e, &ctx.client, &name, &plan.grants, &runner.name)),
                None => runner::map_create_err(e, &ctx.client, &name, &plan.grants, &runner.name),
            });
        }
    };
    let t = now();
    // The promotion finds the row `starting` or not at all (HS-224): a row failed meanwhile
    // (a create given up on) is never made `running` again by this write.
    let row_write: rusqlite::Result<bool> = (|| {
        let db = app.db();
        let tx = db.conn.unchecked_transaction()?;
        let promoted = db.conn.execute(
            "UPDATE sandboxes SET status = 'running', session_id = ?1, last_used = ?2, net_since = ?3, reminded = ?2,
             started_ms = ?4, expires_ms = ?5, work = ?6, cwd = ?7, base = ?9 WHERE id = ?8 AND status = 'starting'",
            params![sid, t, (plan.profile != Profile::DenyAll).then_some(t), started_ms,
                    guest.deadline_ms, guest.work, rules::SANDBOX_CWD, id, guest.image],
        )? == 1;
        if !promoted {
            // Rolled back with the transaction: nothing of this session is written to a row
            // that is no longer the create's `starting` one.
            return Ok(false);
        }
        // The session's own capability names (proposal 0013, stage 2) are kept once the boot that
        // carried them succeeded, and never before: the names alone, sorted. The ones granted join
        // the row's grants then too (proposal 0016, `R-111`), so a row the runner refused stores
        // the menu's alone, and a stored granted name is the client's exactly when `own` has it.
        db.set_own(id, &own_names)?;
        // The environment's lines for the names this sandbox has, granted or held (`R-108`).
        let has: Vec<&String> = plan.grants.iter().chain(&own_names).collect();
        db.set_describe(id, &env_describe.into_iter().filter(|(n, _)| has.contains(&n)).collect())?;
        db.set_grants_scoped(id, &with_own(&plan.grants, &plan.own_granted), &plan.scopes, &plan.limits, &until)?;
        tx.commit()?;
        Ok(true)
    })();
    // The session's row in one transaction (HS-206): running, its session, its client's names and
    // its grants together, so no request reads a running row whose `own` or grants are not this
    // session's. One the database did not take is undone as any create that failed after the
    // guest was made: the guest stopped and the row deleted, failed if that cannot be written.
    match row_write {
        Ok(true) => {}
        Ok(false) => {
            // The row is no longer `starting` (HS-224): failed, or deleted, by another hand
            // while the runner made the guest. The guest is let go and the row is left as it
            // stands: a failed create is not resurrected, and a deleted one stays deleted.
            drop(_creating);
            if let Ok(now) = app.row(id) {
                app.room_freed_by(&ctx.client, now.runner.as_deref(), Some(arrival));
                abandon(app, &now, "the row left 'starting' while the runner made its guest").await;
            } else {
                app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
                abandon(app, &row, "the row was deleted while the runner made its guest").await;
            }
            return Err(match app.row(id) {
                Ok(_) => BrokerError::new(StatusCode::CONFLICT, "broker_conflict", "the sandbox's create did not complete; retry"),
                Err(e) => e,
            });
        }
        Err(e) => {
            let _ = app.db().set_status(id, "failed");
            app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
            abandon(app, &row, "the database did not take the running row").await;
            return Err(e.into());
        }
    }
    if !until.is_empty() { app.grant_due.notify_one(); }
    app.observe_create(&ctx.client, asked.elapsed().as_secs_f64());
    let row = app.row(id)?;

    // Then over `open`: the sandbox's directory, and the clone.
    let mkdir = proto::Exec {
        argv: vec!["mkdir".into(), "-p".into(), rules::SANDBOX_CWD.into()],
        env: Default::default(),
        cwd: rules::WORK.into(),
        uid: 1000,
        id: None,
        detach: false,
    };
    let made_dir = meta
        .timings
        .timed("exec", exec_plain(app, &row, mkdir, Duration::from_secs(30)))
        .await;
    match made_dir {
        Ok(d) if d.code == Some(0) => {}
        Ok(_) => {
            abandon(app, &row, "the sandbox's directory could not be made").await;
            return Err(BrokerError::upstream("the sandbox's workspace could not be prepared"));
        }
        Err(e) => {
            abandon(app, &row, "the sandbox's guest did not answer").await;
            return Err(agent::map_refusal(e, "the sandbox's directory"));
        }
    }
    if let Some(git) = &plan.source_git {
        // One budget for every step (the clone alone, or the four of a commit id: `GitSource::steps`),
        // so a create from a commit takes no longer than one from a branch.
        let until = Instant::now() + Duration::from_secs(app.cfg.limits.clone_secs);
        // A step's answer when the budget before it was spent: as one that ran out of it.
        let spent = || {
            Ok(PlainExit { code: None, signal: None, spawn_failed: false, stdout_tail: vec![], stderr_tail: vec![], timed_out: true })
        };
        let mut r = spent();
        for argv in git.steps(rules::SANDBOX_CWD) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                r = spent();
                break;
            }
            let exec = proto::Exec {
                argv,
                env: Default::default(),
                cwd: rules::WORK.into(),
                uid: 1000,
                id: None,
                detach: false,
            };
            r = meta.timings.timed("clone", exec_plain(app, &row, exec, left)).await;
            if !matches!(&r, Ok(c) if c.code == Some(0)) {
                break;
            }
        }
        let failed = |code: Option<i64>, tail: Vec<u8>| {
            // Git's words from the guest, bounded as before and blanked as every guest text is.
            let stderr_tail = {
                let text = String::from_utf8_lossy(&tail);
                let mut from = text.len().saturating_sub(CLONE_TAIL);
                while !text.is_char_boundary(from) {
                    from += 1;
                }
                crate::agent::shown_lines(&text[from..])
            };
            let mut e = BrokerError::clone_failed(code, stderr_tail);
            // A revision shaped like a short commit id was cloned as a name, and git found
            // none (its own exit): say what a commit takes.
            if let (Some(128), Some(hint)) = (code, git.revision.as_deref().and_then(rules::abbreviated_hint)) {
                e.message = format!("{}; {hint}", e.message);
            }
            e
        };
        match r {
            Ok(c) if c.code == Some(0) => {}
            Ok(c) => {
                // git's own words go back to the caller and are never logged.
                abandon(app, &row, "the clone failed").await;
                return Err(failed(c.code, c.stderr_tail));
            }
            Err(e) => {
                abandon(app, &row, "the clone could not run").await;
                return Err(match e {
                    AgentError::Refused { code, .. } if code == proto::code::SPAWN => failed(None, vec![]),
                    e => agent::map_refusal(e, "the clone"),
                });
            }
        }
    }
    let row = app.row(id)?;
    info!(client = %ctx.client, sandbox = %name, profile = %profiles::network_text(&plan.profiles, &plan.names), persistent = plan.persistent, "created");
    if tainted && (plan.profile != Profile::DenyAll || a.has_egress_grant(&plan.grants)) {
        let how = if plan.profile != Profile::DenyAll {
            "created off deny-all from a tainted sandbox"
        } else {
            "created with egress grants from a tainted sandbox"
        };
        app.tainted_open(&ctx.client, &name, &plan.profiles, &plan.names, how);
    }
    // The client hung up before it could hear the name, so its client can't
    // know this sandbox exists: deleted, rather than left to idle and (if
    // persistent) be kept. The lock is still held. A hang-up not seen yet is
    // waited for through the pong's round-trip, and the flag is read again
    // when it returns (HS-230); one seen already skips the pong.
    let mut undone = meta.gone.load(Ordering::SeqCst);
    let mut live = Live::of(&guest);
    if !undone {
        if let Some(p) = pong(app, &row).await {
            live.work_free_bytes = p.work_free_bytes;
            live.mem_available_bytes = p.mem_available_bytes;
        }
        // The pong's round-trip may be when the client hung up (HS-230): the flag is read once
        // more, so a sandbox is never left running and budget-counted for a client that never
        // heard its name, and its audit row carries `undone`. A client that stays connected is
        // answered as before.
        if meta.gone.load(Ordering::SeqCst) {
            undone = true;
        }
    }
    // What a client supplies as a string is cut (`audit::put`): the row is bounded.
    let mut details = profiles::with_keys(
        json!({
            "persistent": plan.persistent, "vcpus": plan.vcpus,
            "mem_mb": plan.mem_mb, "disk_mb": disk_mb, "timeout_ms": plan.timeout_ms,
        }),
        &plan.profiles,
        &plan.names,
    );
    if let Some(o) = details.as_object_mut() {
        crate::audit::put_opt(o, "task", plan.task.as_deref());
        crate::audit::env_names(plan.env.keys(), o);
        if let Some(found) = &plan.secret {
            // A trusted client's shape, named and not refused; never the value.
            crate::audit::secret_found(o, found);
        }
        if widened {
            o.insert("widened".into(), json!(true));
        }
        let git = plan.source_git.as_ref().map(|g| {
            let mut m = serde_json::Map::new();
            crate::audit::put(&mut m, "url", &g.url);
            crate::audit::put_opt(&mut m, "revision", g.revision.as_deref());
            m.insert("depth".into(), json!(g.depth));
            Value::Object(m)
        });
        o.insert("git".into(), json!(git));
        crate::audit::put_opt(o, "from", plan.source_from.as_deref());
        if let Some((env, build)) = &origin {
            o.insert("environment".into(), json!({"name": env, "build": build}));
        }
        // The client's own capabilities the sandbox was made with: their names, sorted, and
        // nothing else of the part (H-56). At most eight, of at most 68 bytes each, by the
        // field's own check: no cap of its own.
        let own = &own_names;
        let granted = with_own(&plan.grants, &plan.own_granted);
        if a.has_caps() || !granted.is_empty() {
            o.insert("grants".into(), json!(granted));
        }
        if !plan.scopes.is_empty() {
            o.insert("scopes".into(), Value::Object(plan.scopes.clone()));
        }
        if !until.is_empty() { o.insert("until".into(), json!(until)); }
        if !plan.limits.is_empty() {
            o.insert("limits".into(), Value::Object(plan.limits.clone()));
        }
        if !own.is_empty() {
            o.insert("own".into(), json!(own));
        }
    }
    if undone {
        details["undone"] = json!(true);
    }
    audit(ctx, meta, kind::CREATE, None, details);
    if undone {
        undo_create(app, &ctx.client, &name, &row).await;
    }
    let show_grants = a.has_caps() || !row.grant_names().is_empty();
    // A create that read a `wants` says what was left out, its names in order (HS-216): the
    // key is the create's answer's alone — not stored, and in no other sandbox object.
    let mut answer = object(&row, Some(&live), show_grants);
    if wants.read {
        left_out.sort();
        answer["left_out"] = json!(left_out.iter().map(|(name, reason)| json!({"name": name, "reason": reason})).collect::<Vec<_>>());
    }
    Ok((StatusCode::CREATED, Json(answer)).into_response())
}

#[allow(clippy::too_many_arguments)]
async fn sandbox_op(
    ctx: &Ctx,
    meta: &mut Meta,
    method: &Method,
    name: &str,
    rest: &[&str],
    headers: &HeaderMap,
    q: &Query,
    body: Body,
    on_upgrade: Option<OnUpgrade>,
) -> Result<Response, BrokerError> {
    meta.op = match (method, rest) {
        (&Method::GET, []) => "get",
        (&Method::DELETE, []) => "delete",
        (&Method::POST, ["stop"]) => "stop",
        (&Method::POST, ["resume"]) => "resume",
        (&Method::POST, ["extend"]) => "extend",
        (&Method::PUT, ["profile"]) => "profile",
        (&Method::PUT, ["grants"]) => "grants",
        (&Method::PUT, ["own", "keys"]) => "own_keys",
        (&Method::PUT, ["protected"]) => "protected",
        (&Method::PUT, ["files"]) => "files_put",
        (&Method::GET, ["files"]) => "files_get",
        (&Method::POST, ["commands"]) => "cmd",
        (&Method::GET, ["commands"]) => "cmd_list",
        (&Method::GET, ["commands", _]) => "cmd_get",
        (&Method::GET, ["commands", _, "logs"]) => "logs",
        (&Method::POST, ["commands", _, "kill"]) => "kill",
        (&Method::POST, ["stream"]) => "stream",
        (&Method::GET, ["console"]) => "console",
        (&Method::GET, ["network"]) => "network",
        _ => return Err(BrokerError::not_allowed()),
    };
    // Reads of a deleted sandbox too, within its retention: their own lookup.
    if meta.op == "console" {
        return console(ctx, meta, name, q).await;
    }
    if meta.op == "network" {
        return network(ctx, meta, name).await;
    }
    let app = &ctx.app;
    if meta.op == "own_keys" {
        let (body, n) = read_json(body, false).await?;
        meta.bytes_in = n;
        // Who may, first, in the create's exact sentence, before the body's shape is judged (`H-62`).
        let mut permission = Map::new();
        permission.insert("own".into(), json!({}));
        rules::take_own(app.client(&ctx.client), &mut permission)?;
        // The body is the sandbox's own part as its client sends it now (proposal 0016,
        // `R-112`): every table, the keys fresh. A body that leaves one out (HS-197's `keys`
        // alone among them) is refused, naming what it lacks.
        let missing: Vec<&str> = ["upstreams", "capabilities", "keys"].into_iter().filter(|k| !body.contains_key(*k)).collect();
        if !missing.is_empty() {
            return Err(BrokerError::bad(format!(
                "a renewal's body is the sandbox's own part with fresh keys: upstreams, capabilities and keys; it has no {}",
                missing.join(" and no ")
            )));
        }
        if !body.get("keys").and_then(Value::as_object).is_some_and(|m| m.values().all(Value::is_string)) {
            return Err(BrokerError::bad("a renewal's keys must be an object of strings"));
        }
        // The create's rules for a part.
        let mut given = Map::new();
        given.insert("own".into(), Value::Object(body));
        let part = rules::take_own(app.client(&ctx.client), &mut given)?.expect("own given");
        let row = app.own(&ctx.client, name)?;
        meta.sandbox = Some(row.name.clone());
        app.touch(row.id);
        let (_held, row) = locked(ctx, &row).await?;
        // A revoked sandbox takes no fresh keys of its client's: a revoke takes them back, and
        // where its call failed, the guest is to stop.
        if row.revoked {
            return Err(BrokerError::refused("this sandbox was revoked by an operator: its client's keys are not renewed"));
        }
        let not_running = || BrokerError::new(StatusCode::CONFLICT, "broker_not_running", format!("{} is not running; a resume carries own capabilities", row.name));
        session(&row).map_err(|_| not_running())?;
        if row.runner.is_none() {
            return Err(not_running());
        }
        let runner = app.runner_of(&row)?;
        let result = meta.timings.timed("runner", runner.own_keys(row.vm_id.as_deref().unwrap_or(""), &part)).await;
        if let Err(e) = result {
            if matches!(e, RunnerError::TooBig(_)) {
                return Err(BrokerError::bad("this request is too big for the host's runner once its keys are written out"));
            }
            if let RunnerError::Refused { status, code, .. } = &e {
                if *status >= 500 {
                    return Err(BrokerError::runner_failed(*status, code, "a key renewal"));
                }
            }
            if matches!(&e, RunnerError::Refused { code, .. } if code == "no_own") {
                return Err(BrokerError::refused("this sandbox has no own capabilities to renew"));
            }
            if matches!(&e, RunnerError::Refused { code, .. } if code == "conflict") {
                return Err(not_running());
            }
            if matches!(&e, RunnerError::Refused { code, .. } if code == "not_found") {
                return Err(app.runner_err(&row, e, "a key renewal"));
            }
            if matches!(e, RunnerError::BeforeOwn) {
                // The runner's words are not logged here: a runner from before key renewals
                // answered with its router's 404, and a taken one could say anything.
                error!(client = %ctx.client, sandbox = %row.name, runner = %runner.name, "this host's runner is from before key renewals and has no such call");
                return Err(BrokerError::runner_old_renewal());
            }
            if let Some(refused) = runner::own_refusal(&e, &ctx.client, &row.name, &runner.name, "a key renewal") {
                return Err(refused);
            }
            return Err(match e {
                RunnerError::Refused { status, code, .. } => BrokerError::runner_failed(status, &code, "a key renewal"),
                _ => BrokerError::upstream("the runner did not answer a key renewal"),
            });
        }
        let names = part.key_names();
        audit(ctx, meta, kind::OWN_KEYS, None, json!({"upstreams": names}));
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if meta.op == "resume" {
        // Validate wait_ms with the request body before looking up or touching
        // the sandbox, and re-read that row for every later attempt.
        let (mut m, n) = read_json(body, true).await?;
        meta.bytes_in = n;
        let wait_ms = parse_wait_ms(&m)?;
        m.remove("wait_ms");
        // The client's own capabilities (proposal 0013): taken out of the body here and judged
        // once for the whole call, as a create's is; held in memory alone, per attempt (H-56).
        let own_part = rules::take_own(app.client(&ctx.client), &mut m)?;
        let row = app.own(&ctx.client, name)?;
        meta.sandbox = Some(row.name.clone());
        app.touch(row.id);
        return resume_wait(ctx, meta, row, m, wait_ms, own_part.as_ref()).await;
    }
    let row = app.own(&ctx.client, name)?;
    meta.sandbox = Some(row.name.clone());
    app.touch(row.id);
    // A command's id, valid and the sandbox's own. `daemon` is no command's: it is the
    // boot daemon's output, which `logs` alone reads (HS-58), and the table's ids are
    // `c-<n>`, so it is never a command's id either.
    let op = meta.op;
    let cmd_id = || -> Result<String, BrokerError> {
        let Some(c) = (match rest {
            ["commands", c, ..] => Some(*c),
            _ => None,
        }) else {
            return Err(BrokerError::internal());
        };
        if !rules::valid_id(c) {
            return Err(BrokerError::bad("command IDs must match ^[A-Za-z0-9_-]+$"));
        }
        if op == "logs" && c == proto::DAEMON_ID {
            return Ok(c.to_string());
        }
        if app.db().command_on(c, row.id)?.is_none() {
            return Err(BrokerError::not_found("command"));
        }
        Ok(c.to_string())
    };
    match meta.op {
        "get" => return reply(app, row.id).await,
        // The table's record, whatever the sandbox's state: a stopped
        // sandbox's commands are read as they ended.
        "cmd_list" => return command_list(app, &row),
        "cmd_get" => {
            let c = cmd_id()?;
            return command_get(ctx, meta, &row, c, q).await;
        }
        "delete" => {
            let (_held, row) = locked(ctx, &row).await?;
            if row.held {
                return Err(BrokerError::held());
            }
            if row.protected {
                return Err(BrokerError::protected(&row.name));
            }
            meta.timings
                .timed("runner", app.delete_row(&row, crate::end::DELETE))
                .await?;
            audit(ctx, meta, kind::DELETE, None, json!({"was": row.status}));
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        "stop" => {
            let (_held, row) = locked(ctx, &row).await?;
            // The sandbox object, plus the stopped session's usage (null
            // fields if it wasn't running).
            let mut usage = json!({"active_cpu_ms": null, "duration_ms": null, "ingress_bytes": null, "egress_bytes": null});
            let mut live = None;
            if row.status == "running" {
                let (u, reason, guest) = meta.timings.timed("runner", app.stop_session(&row, crate::end::STOP)).await?;
                usage = u;
                live = Some(Live::of(&guest));
                // A guest that had already ended on its own (its deadline, a
                // crash) is told of as the sweep would.
                if let Some(r) = reason.filter(|r| r != "halt") {
                    app.notice_ended(&row, &r);
                }
                app.spawn_after_stop(app.row(row.id)?);
            } else if row.status == "stopped" {
                live = Some(live_of(app, &row).await);
            }
            let session = row.session_id.as_deref().filter(|_| row.status == "running");
            audit(ctx, meta, kind::STOP, None, json!({"was": row.status, "session": session}));
            let stopped_row = app.row(row.id)?;
            let show_grants = app.client(&ctx.client).has_caps() || !stopped_row.grant_names().is_empty();
            let mut o = object(&stopped_row, live.as_ref(), show_grants);
            o["usage"] = usage;
            return Ok(Json(o).into_response());
        }
        "protected" => {
            let (m, n) = read_json(body, false).await?;
            meta.bytes_in = n;
            let on = match (m.len(), m.get("protected")) {
                (1, Some(Value::Bool(b))) => *b,
                _ => return Err(BrokerError::bad("body must be {\"protected\": true} or {\"protected\": false}")),
            };
            // Judged on the row as it stands once this call's turn comes.
            let (_held, row) = locked(ctx, &row).await?;
            if row.protected != on {
                if on {
                    if !row.persistent {
                        return Err(BrokerError::refused("only a persistent sandbox can be protected"));
                    }
                    if row.status != "stopped" || row.vm_id.is_none() {
                        return Err(BrokerError::refused("only a stopped sandbox can be protected: stop it first"));
                    }
                }
                // Checked and written under one guard: two calls on different sandboxes of the
                // client cannot both take the last place.
                let db = app.db();
                if on {
                    app.check_protect_cap(&db, &row.client)?;
                } else {
                    app.check_unprotect_cap(&db, &row.client)?;
                }
                db.set_protected(row.id, on)?;
            }
            audit(ctx, meta, kind::PROTECT, None, json!({"protected": on, "was": row.protected}));
            return reply(app, row.id).await;
        }
        _ => {}
    }
    // Everything else needs a running guest: logs and files live in it.
    let sid = session(&row)?;
    let a = app.client(&ctx.client);
    let cmd = match rest {
        ["commands", _, ..] => Some(cmd_id()?),
        _ => None,
    };
    match meta.op {
        "extend" => {
            let (m, n) = read_json(body, false).await?;
            meta.bytes_in = n;
            let asked = m.get("ms").and_then(Value::as_u64);
            let ms = match (m.len(), asked) {
                (1, Some(ms)) if ms > 0 => match a.extend_max_ms() {
                    Some(max) => ms.min(max),
                    // A trusted client with no extend limit: not clamped, and refused only past
                    // the broker's ceiling; the runner's `too_long` judges the session's end.
                    None if ms > rules::TIME_CEILING_MS => {
                        return Err(rules::past_ceiling("ms", ms, rules::TIME_CEILING_MS))
                    }
                    None => ms,
                },
                _ => {
                    return Err(BrokerError::bad(
                        "body must be {\"ms\": <positive integer>}",
                    ))
                }
            };
            let (_held, row) = locked(ctx, &row).await?;
            // The body was read before the turn came: a stop may have landed meanwhile.
            session(&row)?;
            fill_legacy_times(app, &row).await?;
            // The refresh above may have filled in the expiry from the guest (a row from before
            // the broker kept it): build the deadline from the stored one, not the stale read.
            let expires = app.row(row.id)?.expires_ms.ok_or_else(|| {
                BrokerError::upstream("the runner didn't say when the session started or times out")
            })?;
            // The guest's deadline passed before the sweep marked the row: the session has
            // ended, or is ending, whatever the runner has done about it yet, and an extend does
            // not bring it back. Ask the runner nothing.
            if expires <= now_ms() {
                return Err(BrokerError::not_running(&row));
            }
            // Only now the lifetime cap: a session past its end is not running, whatever room it had.
            // At the cap, a guest that has ended or is ending (the sweep has not marked it) is also
            // not running, which comes first: the runner is asked, on this path only.
            let left = match lifetime_left(app, &row).await {
                Ok(left) => left,
                Err(e) => {
                    // The read fails as any runner call does (a guest the runner no longer has is
                    // broker_not_found, and its row is marked), so a quota is never said in its place.
                    if let Some(id) = row.vm_id.as_deref() {
                        let g = app
                            .runner_of(&row)?
                            .get(id)
                            .await
                            .map_err(|re| app.runner_err(&row, re, "a read of the session"))?;
                        if g.state != "running" {
                            return Err(BrokerError::not_running(&row));
                        }
                    }
                    return Err(e);
                }
            };
            // `left` is `None` for a trusted client with no `timeout_max_ms`.
            let ms = left.map_or(ms, |left| ms.min(left));
            let deadline = expires + ms as i64;
            let r = meta
                .timings
                .timed("runner", app.runner_of(&row)?.deadline(row.vm_id.as_deref().unwrap_or(""), deadline))
                .await;
            match r {
                Ok(g) => {
                    app.db().conn.execute(
                        "UPDATE sandboxes SET expires_ms = ?1 WHERE id = ?2",
                        params![g.deadline_ms, row.id],
                    )?;
                    audit(ctx, meta, kind::EXTEND, None, json!({"asked_ms": asked, "ms": ms, "expires_ms": g.deadline_ms}));
                }
                // The runner moves only a running guest's deadline (docs/runner.md): a guest that
                // has ended, or is ending, is not running.
                Err(RunnerError::Refused { code, .. }) if code == "conflict" => {
                    return Err(BrokerError::not_running(&row))
                }
                Err(e) => return Err(app.runner_err(&row, e, "an extend")),
            }
            reply(app, row.id).await
        }
        "profile" => {
            let (m, n) = read_json(body, false).await?;
            meta.bytes_in = n;
            // Checks 1 and 2 on the body, before the turn (SPEC.md, *Profiles that compose*):
            // one of the two keys and nothing else.
            // `allow` beside them (SPEC.md, *A client's own hosts*): a change states the whole
            // network, profiles and names together.
            let named = profiles::parse(&m, "")?;
            let new_names = profiles::parse_allow(a, &m, "")?;
            let named = match named {
                None if !new_names.is_empty() => vec!["deny-all".to_string()],
                Some(named) => named,
                None => Vec::new(),
            };
            if named.is_empty() || m.keys().any(|k| !matches!(k.as_str(), "profile" | "profiles" | profiles::ALLOW)) {
                // A client that may not name its own hosts is told what it always was.
                return Err(BrokerError::bad(match a.may_name_own() {
                    true => "body must be {\"profile\": \"<name>\"} or {\"profiles\": [\"<name>\", ...]}, or {\"allow\": [\"<host>\", ...]}, or a profile key and allow",
                    false => "body must be {\"profile\": \"<name>\"} or {\"profiles\": [\"<name>\", ...]}",
                }));
            }
            // Checked against the list as it stands once this call's turn comes.
            let (_held, row) = locked(ctx, &row).await?;
            session(&row)?;
            let (list, new) = profiles::judge(a, &named, &new_names)?;
            // An upload under way on this sandbox (SEC-NET-07): the upload read the row's
            // profile under this lock and is writing to the guest outside it, so the network
            // cannot be made `allow-all` under it until that ends.
            if new == Profile::AllowAll && app.upload_in_flight(row.id) {
                return Err(BrokerError::new(
                    StatusCode::CONFLICT,
                    "broker_conflict",
                    "files are being written to this sandbox; its network cannot be allow-all until that ends",
                ));
            }
            let cur = profiles::now(&app.cfg, &ctx.client, &row.profile, row.allow.as_deref());
            let widened = profiles::judge_switch(a, &cur, &list, &new_names, &new, row.revoked)?;
            let (names, any_name) = new.runner_names();
            let res = meta
                .timings
                .timed("runner", app.runner_of(&row)?.names(row.vm_id.as_deref().unwrap_or(""), &names, any_name))
                .await;
            if let Err(e) = res {
                // The runner's `conflict` to a swap of names is a guest that is not running:
                // its session ended and the sweep has not recorded it (HS-97).
                if conflict(&e) {
                    return Err(BrokerError::not_running(&row));
                }
                // The runner refuses a swap it will not make (4xx) before it touches the
                // proxy. Its own failure, or an answer that never came whole, may be a swap
                // the proxy took all the same (its `ok` came late): the row would then say
                // less than the proxy allows, and nothing compares the two afterwards. Fail
                // closed, as a grants change does: the guest is stopped, so no list the row
                // does not record stays in force.
                let applied_maybe = match &e {
                    RunnerError::Refused { status, .. } => *status >= 500,
                    RunnerError::Unreachable(_) => true,
                    // A names swap builds no body over the runner's limit, and carries no part.
                    RunnerError::TooBig(_) | RunnerError::BeforeOwn => false,
                };
                if applied_maybe {
                    warn!(sandbox = %row.name, "a profile change failed at the runner; stopping the guest to fail closed");
                    if app.stop_row(&row, crate::end::CUT_NETWORK).await {
                        let body = json!({"type": "stopped", "reason": "sweep", "sandbox": row.name,
                                          "persistent": row.persistent});
                        app.notice(&row.client, body);
                        app.after_stop(&row).await;
                    } else if let Some(state) = app.runner_of(&row)?.get(row.vm_id.as_deref().unwrap_or("")).await.ok().map(|g| g.state).filter(|s| s != "running") {
                        // The runner ends a guest whose proxy did not confirm a swap itself (its
                        // proxy killed, the guest with it): the stop found it ended or ending,
                        // and its end comes to the row as any end of its own does.
                        warn!(sandbox = %row.name, state = runner::closed_state(&state), "a profile change failed at the runner, which ended the guest itself");
                    } else {
                        // Neither the swap nor the stop is known to have been made: the guest
                        // may run on with the list that was asked for while its row names
                        // the one before. Nothing in the row can say so; the operator is told.
                        error!(sandbox = %row.name, row_profile = %profiles::network_text(&cur.list, &cur.names), asked_profile = %profiles::network_text(&list, &new_names),
                               "a profile change failed at the runner and the guest could not be stopped: its proxy may allow what the asked profile does while its row says the other; stop or revoke it by hand");
                    }
                }
                return Err(app.runner_err(&row, e, "a profile change"));
            }
            // The clock runs from when the network last left deny-all. The limit it is
            // held against is the sweep's to read from the new list (the smallest of its
            // profiles', `open_secs` else the sweep's), and the warning stays as it was
            // while the network is open: the sweep gives it again when the limit it was
            // given under is not the one in force. Deny-all clears it.
            let since = (new != Profile::DenyAll).then(|| row.net_since.unwrap_or_else(crate::now));
            app.db().conn.execute(
                "UPDATE sandboxes SET profile = ?1, names = ?4, net_since = ?2,
                 net_warned = CASE WHEN ?2 IS NULL THEN 0 ELSE net_warned END
                 WHERE id = ?3",
                params![profiles::encode(&list), since, row.id, profiles::encode_names(&new_names)],
            )?;
            if row.tainted && !cur.off_deny_all() && since.is_some() {
                app.tainted_open(&ctx.client, &row.name, &list, &new_names, "moved off deny-all");
            }
            let mut details = profiles::change_keys(&cur.list, &cur.names, &list, &new_names);
            if widened {
                details.insert("widened".into(), json!(true));
            }
            audit(ctx, meta, kind::PROFILE, None, Value::Object(details));
            reply(app, row.id).await
        }
        "grants" => {
            let (m, n) = read_json(body, false).await?;
            meta.bytes_in = n;
            if m.is_empty() || m.keys().any(|k| !matches!(k.as_str(), "grants" | "grant_set" | "narrow" | "limits" | "for_ms" | "until")) {
                return Err(BrokerError::bad(
                    "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}, and may carry \"narrow\", \"limits\", \"for_ms\" and \"until\"",
                ));
            }
            grant_end_times(&m, now_ms())?;
            // In this sandbox a name its session's own part has is the client's capability
            // (proposal 0016, `R-88`): taken as the client's, never the menu's. Judged on the row
            // as it is now, and again once its turn is held, on the row as it then stands.
            if rules::parse_grant_selection(a, &m, &row.own_names())?.is_none() {
                return Err(BrokerError::bad(
                    "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}",
                ));
            }
            let (_held, row) = locked(ctx, &row).await?;
            session(&row)?;
            let at = now_ms();
            let until = grant_end_times(&m, at)?;
            let own = row.own_names();
            let Some((req, req_set)) = rules::parse_grant_selection(a, &m, &own)? else {
                return Err(BrokerError::bad(
                    "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}",
                ));
            };
            // The menu's are judged as ever; the client's it names are granted, the rest of the
            // part held (proposal 0016, `R-91`).
            let req_own = rules::own_granted(&m, &own);
            rules::own_regrant_after_revoke(row.revoked, &req_own, &row.own_granted())?;
            let cur = row.menu_grants();
            let cur_scopes = row.grant_scopes()?;
            let scopes = narrow::effective(a, &cur, &req, narrow::parse(&m, &own)?, &cur_scopes)?;
            let cur_limits = row.grant_limits()?;
            let limits = sandbox_limits::effective(a, &cur, &req, sandbox_limits::parse(&m, &own)?, &cur_limits)?;
            let widens = narrow::widens(a, &cur, &cur_scopes, &req, &scopes);
            let (next, widened) = rules::judge_grant_switch(a, &cur, &req, req_set.as_deref(), row.revoked, widens)?;
            session_takes_grants(&row, &next, &req_own)?;
            let change = GrantChange { next, own_granted: req_own, scopes, limits, until, widened, timed_out: false };
            change_grants(app, &row, change, Some(&mut meta.timings)).await?;
            meta.audited = true;
            reply(app, row.id).await
        }
        "files_put" => {
            if profiles::now(&app.cfg, &ctx.client, &row.profile, row.allow.as_deref()).union == Profile::AllowAll {
                return Err(BrokerError::refused(
                    "files can't be written while the network is allow-all",
                ));
            }
            let cwd = q.text("cwd")?.map(String::from);
            let dest = rules::resolve_path(cwd.as_deref().or(row.cwd.as_deref()), "");
            if under_sb_dir(&dest) {
                return Err(BrokerError::bad("the agent refused the request (not_under_work)"));
            }
            // In flight from here (SEC-NET-07): while an upload is under way, `PUT /profile` on
            // this sandbox refuses a switch to `allow-all` under the row's lock, and the row's
            // profile is read under that lock below, before the guest is written to.
            let _active = app.upload_active(row.id);
            let max = app.cfg.limits.upload_max_bytes;
            // Uploads to one sandbox take turns among themselves (`upload_turn`), and a body
            // is read only by the one whose turn it is: a body is kept in memory until the
            // guest has it, and the guest sets that pace, so each sandbox holds one body at
            // most and an upload waits (its body unread) on nothing but its own sandbox's.
            // The client's count after it is a ceiling, as many as it may have sandboxes: its
            // guests cannot take it all, since each holds one place at most and they are
            // fewer than that with another sandbox to upload to. It holds only against a
            // client that keeps sending bodies for sandboxes it has since stopped or deleted.
            let _upload = app.upload_turn(row.id).await;
            let _room = ctx.uploads.clone().acquire_owned().await.map_err(|_| BrokerError::internal())?;
            let data = body_bytes(body, max, &format!("uploads are capped at {max} bytes")).await?;
            meta.bytes_in = data.len() as u64;
            let (app2, d, cap) = (
                app.clone(),
                data.clone(),
                app.cfg.limits.upload_unpacked_max_bytes,
            );
            // By default an upload is taken with a secret shape in it, and its audit row names
            // the first one found; a client with `uploads_secret_check` on is refused. The
            // other checks are the same for both.
            let check = a.uploads_secret_check;
            let found: Option<rules::FoundShape> = tokio::task::spawn_blocking(move || {
                if check {
                    app2.secrets.check_targz(&d, cap).map(|()| None)
                } else {
                    app2.secrets.scan_targz(&d, cap)
                }
            })
            .await
            .map_err(|_| BrokerError::internal())??;
            // The body is in and checked. The sandbox's own turn is held only to judge the row
            // and record the taint. The exchange with the guest's agent, whose pace the guest
            // sets, is outside it: a stop, a delete, a revoke or the sweep's cut never waits
            // on it, and an upload whose guest is taken away meanwhile fails as any call on a
            // guest that went. (A sandbox that is not allow-all here cannot become it: no
            // switch widens to allow-all, `profiles::check_switch`.)
            let row = {
                let (_held, row) = locked(ctx, &row).await?;
                session(&row)?;
                if profiles::now(&app.cfg, &ctx.client, &row.profile, row.allow.as_deref()).union == Profile::AllowAll {
                    return Err(BrokerError::refused(
                        "files can't be written while the network is allow-all",
                    ));
                }
                // Recorded before the write, so one that fails part-way still counts.
                if a.uploads_taint && app.db().taint(row.id)? {
                    info!(client = %ctx.client, sandbox = %row.name, "tainted: an upload from its client");
                    let off_deny = app.off_deny_all(&ctx.client, &row.profile, row.allow.as_deref());
                    // The menu's grants alone: a granted name of the client's is no menu grant, egress or not
                    // (proposal 0016, `R-88`).
                    if off_deny || a.has_egress_grant(&row.menu_grants()) {
                        let how = if off_deny {
                            "an upload while off deny-all"
                        } else {
                            "an upload while holding an egress grant"
                        };
                        app.tainted_open(&ctx.client, &row.name, &profiles::decode(&row.profile), &profiles::decode_names(row.allow.as_deref()), how);
                    }
                }
                row
            };
            // In use while the client has it, as a file read is: the sandbox is not idle.
            let _in_use = InUse::begin(app, row.id);
            let put = proto::FilesPut {
                path: dest.trim_end_matches('/').to_string(),
                format: proto::Format::TarGz,
                size: Some(data.len() as u64),
            };
            let r = meta.timings.timed("files", async {
                let mut ag = open_agent(app, &row).await?;
                // The sends and the `ok` under one end: a guest that stops reading holds the
                // request no longer than one that stops answering.
                crate::agent::within(crate::agent::UPLOAD_TIMEOUT, "an upload", async {
                    ag.send_json(ty::FILES_PUT, &put).await?;
                    for chunk in data.chunks(hostside_proto::frame::DATA_MAX) {
                        ag.send(ty::DATA, chunk).await?;
                    }
                    ag.send(ty::END, b"{}").await?;
                    ag.expect_json::<proto::Ok>(ty::OK).await
                })
                .await
                .map_err(|e| agent::map_refusal(e, "an upload"))
            }).await;
            match r {
                Ok(_) => {
                    let mut d = serde_json::Map::new();
                    crate::audit::put(&mut d, "path", &put.path);
                    d.insert("size".into(), json!(data.len()));
                    if let Some(f) = &found {
                        crate::audit::put(&mut d, "secret_shape", &f.shape);
                        if let Some(file) = &f.file {
                            crate::audit::put(&mut d, "secret_shape_file", file);
                        }
                    }
                    audit(ctx, meta, kind::FILES_PUT, None, Value::Object(d));
                    Ok(StatusCode::NO_CONTENT.into_response())
                }
                Err(e) => Err(e),
            }
        }
        "files_get" => {
            let path = q
                .text("path")?
                .ok_or_else(|| BrokerError::bad("path is required"))?;
            let full = rules::resolve_path(q.text("cwd")?.or(row.cwd.as_deref()), path);
            // The agent's own directory under `/work` (SEC-BOUND-02): never read through the
            // broker, whatever `cwd` and `path` are written as.
            if under_sb_dir(&full) {
                return Err(BrokerError::bad("the agent refused the request (not_under_work)"));
            }
            // Streamed for as long as the client reads: a long call. It only
            // reads, so a hang-up before the client answers drops it.
            let slot = app.long_call(&ctx.client)?;
            let app2 = app.clone();
            let row2 = row.clone();
            let path = full.clone();
            let opened = async move {
                let mut ag = open_agent(&app2, &row2).await?;
                let get = proto::FilesGet { path: full };
                ag.send_json(ty::FILES_GET, &get).await.map_err(|e| agent::map_refusal(e, "a download"))?;
                let file: proto::File = ag
                    .expect_json_prompt(ty::FILE)
                    .await
                    .map_err(|e| agent::map_refusal(e, "a download"))?;
                Ok::<_, BrokerError>((ag, file.size))
            };
            let (ag, size) = meta
                .timings
                .timed("files", async { unless_gone(&meta.hangup, opened).await })
                .await
                .unwrap_or_else(|| Err(BrokerError::client_gone()))?;
            let cap = app.cfg.limits.stream_byte_cap;
            if size > cap {
                return Err(BrokerError::too_large(format!("the file is over the broker's limit of {cap} bytes")));
            }
            // The body may end later or be dropped by its client. Its finish guard audits
            // the bytes actually forwarded and whether the guest's END was complete.
            meta.audited = true;
            Ok(raw_stream(ctx, &row, ag, slot, size, path))
        }
        "cmd" => return command(ctx, meta, &row, &sid, body).await,
        "logs" => return logs(ctx, meta, &row, cmd.unwrap_or_default(), q).await,
        "kill" => {
            let (m, n) = read_json(body, true).await?;
            meta.bytes_in = n;
            let signal = match m.get("signal") {
                None => 15,
                Some(v) => v
                    .as_u64()
                    .filter(|s| (1..=64).contains(s))
                    .ok_or_else(|| BrokerError::bad("signal must be 1..=64"))? as i64,
            };
            let name = crate::signal_name(signal).map(str::to_string).unwrap_or_else(|| signal.to_string());
            let cid = cmd.unwrap_or_default();
            let r = meta.timings.timed("exec", async {
                let opened = crate::agent::within(crate::agent::ANSWER_TIMEOUT, "a kill", async {
                    let mut ag = open_agent_raw(app, &row).await?;
                    let k = proto::CmdKill { id: cid.clone(), signal: name };
                    ag.send_json(ty::CMD_KILL, &k).await?;
                    Ok::<_, AgentError>(ag)
                }).await;
                if signal == 9 {
                    // A failed open or send still leaves the command's end due.
                    app.kill_sent(&row, &cid);
                }
                match opened {
                    Ok(mut ag) => ag.expect_json_prompt::<proto::Ok>(ty::OK).await,
                    Err(e) => Err(e),
                }
            }).await;
            match r {
                // A command the agent no longer has is nothing left to kill.
                Ok(_) => Ok(StatusCode::NO_CONTENT.into_response()),
                Err(AgentError::Refused { code, .. }) if code == proto::code::NO_SUCH_COMMAND => {
                    Ok(StatusCode::NO_CONTENT.into_response())
                }
                Err(e) => Err(on_guest(app, e, &row, "a kill")),
            }
        }
        "stream" => return stream(ctx, meta, &row, headers, q, body, on_upgrade).await,
        _ => Err(BrokerError::not_allowed()),
    }
}

/// The stream token the request upgrades to: `hostside-stream`, or `sb-stream` (its old name;
/// compat(HS-36): drop the old with the compat release), when the request upgrades at all.
fn wanted_stream_token(headers: &HeaderMap) -> Option<&'static str> {
    let has_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    let has = |want: &str| {
        headers
            .get_all(header::UPGRADE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(want)))
    };
    if !has_upgrade {
        return None;
    }
    if has("hostside-stream") {
        Some("hostside-stream")
    } else if has("sb-stream") {
        Some("sb-stream")
    } else {
        None
    }
}

fn parse_stream_target(q: &Query) -> Result<proto::Connect, BrokerError> {
    let unix = q.text("unix")?;
    let port_str = q.text("port")?;
    match (unix, port_str) {
        (Some(path), None) => {
            if path.len() > UNIX_PATH_MAX || !path.starts_with('/') || path.ends_with('/') {
                return Err(BrokerError::bad(
                    "unix must be an absolute socket path of at most 107 bytes",
                ));
            }
            for seg in path[1..].split('/') {
                if seg.is_empty() || seg == "." {
                    return Err(BrokerError::bad(
                        "unix path contains empty or '.' component",
                    ));
                }
                if seg == ".." {
                    return Err(BrokerError::refused("unix path must not contain '..'"));
                }
            }
            if !(path.starts_with("/run/") || path.starts_with("/work/")) {
                return Err(BrokerError::refused(
                    "unix socket path must be under /run/ or /work/",
                ));
            }
            if path == "/run/hostside"
                || path.starts_with("/run/hostside/")
                || path == "/run/sb" // compat(HS-36): the old name of /run/hostside
                || path.starts_with("/run/sb/")
                || path == "/work/.sb"
                || path.starts_with("/work/.sb/")
            {
                return Err(BrokerError::refused("reserved unix socket path"));
            }
            Ok(proto::Connect { unix: Some(path.to_string()), tcp_port: None })
        }
        (None, Some(p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| BrokerError::bad("port must be an integer 1..=65535"))?;
            if matches!(port, 0 | BRIDGE_PORT | AGENT_PORT | CAP_PORT) {
                return Err(BrokerError::refused(format!("guest port {port} is refused")));
            }
            Ok(proto::Connect { unix: None, tcp_port: Some(port) })
        }
        _ => Err(BrokerError::bad("stream requires exactly one of unix or port")),
    }
}

/// `POST /v1/sandboxes/{name}/stream`: persistent bidirectional stream into a
/// guest Unix socket or loopback TCP port (`R-12`, `H-13`, `Q-35`).
async fn stream(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    headers: &HeaderMap,
    q: &Query,
    body: Body,
    on_upgrade: Option<OnUpgrade>,
) -> Result<Response, BrokerError> {
    let Some(token) = wanted_stream_token(headers) else {
        return Err(BrokerError::bad(
            "stream needs `Connection: upgrade` and `Upgrade: hostside-stream` (`sb-stream` is accepted through 0.3.x and removed in 0.4.0)",
        ));
    };
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(BrokerError::bad("stream does not accept a request body"));
    }
    for cl in headers.get_all(header::CONTENT_LENGTH) {
        let n: u64 = cl
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| BrokerError::bad("invalid Content-Length"))?;
        if n > 0 {
            return Err(BrokerError::bad("stream does not accept a request body"));
        }
    }
    let connect_req = parse_stream_target(q)?;
    let on_upgrade = on_upgrade.ok_or_else(|| {
        BrokerError::bad("stream requires an HTTP/1.1 upgradeable connection")
    })?;
    let app = &ctx.app;
    let slot = app.long_call(&ctx.client)?;
    let app2 = app.clone();
    let row2 = row.clone();
    let req2 = connect_req.clone();
    let opened = async move {
        let mut ag = open_agent_raw(&app2, &row2).await?;
        let _: proto::Ok = ag.roundtrip(ty::CONNECT, &req2, ty::OK).await?;
        Ok::<_, AgentError>(ag)
    };
    let ag = match meta
        .timings
        .timed("stream", async { unless_gone(&meta.hangup, opened).await })
        .await
    {
        Some(Ok(ag)) => ag,
        Some(Err(AgentError::Refused { code, .. })) if code == proto::code::IO_ERROR => {
            return Err(BrokerError::upstream("could not connect to the guest target"));
        }
        Some(Err(e)) => return Err(on_guest(app, e, row, "a stream")),
        None => return Err(BrokerError::client_gone()),
    };
    if meta.gone.load(Ordering::SeqCst) {
        return Err(BrokerError::client_gone());
    }

    let mut details = Map::new();
    if let Some(u) = &connect_req.unix {
        crate::audit::put(&mut details, "unix", u);
    }
    if let Some(p) = connect_req.tcp_port {
        details.insert("port".into(), json!(p));
    }
    audit(ctx, meta, kind::STREAM, None, Value::Object(details));
    // Q-35: touch on open, never hold busy() (`begin_use`), never cap bytes. Bytes either way
    // touch too, in the relay (`maybe_touch`): HS-140.
    app.touch(row.id);
    drop(body);

    let app_relay = app.clone();
    let client_name = ctx.client.clone();
    let sandbox_name = row.name.clone();
    let row_id = row.id;
    tokio::spawn(async move {
        relay_stream(on_upgrade, ag, app_relay, client_name, sandbox_name, row_id, slot).await;
    });

    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    resp.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static(token)); // the token the client sent
    resp.extensions_mut().insert(Streamed);
    Ok(resp)
}

struct StreamFinish {
    app: Arc<App>,
    client: Arc<str>,
    sandbox: String,
    bytes_in: Arc<AtomicU64>,
    bytes_out: Arc<AtomicU64>,
    upgraded: bool,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for StreamFinish {
    fn drop(&mut self) {
        let status = if self.upgraded { 101 } else { 502 };
        self.app.event(
            &self.client,
            "stream",
            Some(&self.sandbox),
            status,
            None,
            self.bytes_in.load(Ordering::Relaxed),
            self.bytes_out.load(Ordering::Relaxed),
        );
    }
}

/// A `/stream`'s I/O touches the row's `last_used`, at most once every `STREAM_TOUCH_INTERVAL`
/// whichever way the bytes went (HS-140): a stream that moves is use, as a client that sends
/// is, and a guest that keeps sending keeps its sandbox from the idle stop.
fn maybe_touch(app: &App, row_id: i64, last_touch: &std::sync::Mutex<Option<Instant>>) {
    let now = Instant::now();
    let should_touch = {
        let mut g = last_touch.lock().unwrap_or_else(|e| e.into_inner());
        match *g {
            Some(prev) if now.duration_since(prev) < STREAM_TOUCH_INTERVAL => false,
            _ => {
                *g = Some(now);
                true
            }
        }
    };
    if should_touch {
        app.touch(row_id);
    }
}

async fn relay_stream(
    on_upgrade: OnUpgrade,
    ag: Agent,
    app: Arc<App>,
    client_name: Arc<str>,
    sandbox: String,
    row_id: i64,
    slot: tokio::sync::OwnedSemaphorePermit,
) {
    let bytes_in = Arc::new(AtomicU64::new(0));
    let bytes_out = Arc::new(AtomicU64::new(0));
    let mut fin = StreamFinish {
        app: app.clone(),
        client: client_name,
        sandbox,
        bytes_in: bytes_in.clone(),
        bytes_out: bytes_out.clone(),
        upgraded: false,
        _slot: slot,
    };
    let upgraded = match tokio::time::timeout(crate::runner::OPEN_TIMEOUT, on_upgrade).await {
        Ok(Ok(u)) => u,
        Ok(Err(e)) => {
            warn!(client = %fin.client, sandbox = %fin.sandbox, error = %e, "stream upgrade failed");
            return;
        }
        Err(_) => {
            warn!(client = %fin.client, sandbox = %fin.sandbox, "stream upgrade timed out");
            return;
        }
    };
    fin.upgraded = true;
    let linger = app.stream_linger();
    let (mut client_r, mut client_w) = tokio::io::split(TokioIo::new(upgraded));
    // The framed reader hands the connection over with what it had already read from it
    // buffered (`into_io`): the down half reads its frames through those bytes first, or a
    // frame would begin where another ended.
    let (io, agent_handover) = ag.into_io();
    let (mut agent_r, mut agent_w) = tokio::io::split(io);
    let last_touch = Arc::new(std::sync::Mutex::new(None));
    let kill_up = Arc::new(tokio::sync::Notify::new());
    let kill_down = Arc::new(tokio::sync::Notify::new());
    let want_rst = Arc::new(AtomicBool::new(false));
    let (up_done_tx, mut up_done_rx) = watch::channel(false);
    let (down_done_tx, mut down_done_rx) = watch::channel(false);

    struct SendTrueOnDrop(watch::Sender<bool>);
    impl Drop for SendTrueOnDrop {
        fn drop(&mut self) {
            let _ = self.0.send(true);
        }
    }

    /// The most of a client's bytes held for a guest that is not taking them, a stream: the
    /// frame being written and what is read ahead of it, sixteen frames (1 MiB) in all.
    const AHEAD_MAX: usize = 16 * hostside_proto::frame::DATA_MAX;

    /// The client's `fin` toward the guest, taken within the stream's linger: the client has
    /// closed its side, and a guest that takes no frame would keep the stream otherwise.
    async fn tunnel_write<W: tokio::io::AsyncWrite + Unpin>(within: Duration, w: &mut W, t: u8, payload: &[u8]) -> Result<(), AgentError> {
        tokio::time::timeout(within, agent::write_frame(w, t, payload))
            .await
            .map_err(|_| AgentError::TimedOut("a tunnel frame the agent did not take"))?
    }

    async fn send_rst<W: tokio::io::AsyncWrite + Unpin>(w: &mut W) {
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            agent::write_frame(w, ty::TUNNEL_RST, &[]),
        )
        .await;
    }

    let up = {
        let app = app.clone();
        let last_touch = last_touch.clone();
        let bytes_in = bytes_in.clone();
        let kill_up = kill_up.clone();
        let kill_down = kill_down.clone();
        let want_rst = want_rst.clone();
        async move {
            let mut buf = vec![0u8; hostside_proto::frame::DATA_MAX];
            // The client's bytes read ahead of a frame the guest has not taken yet (below), and
            // their count, the frame being written included.
            let mut ahead: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
            let mut ahead_bytes = 0usize;
            // The client closed its side: what was read ahead is still owed to the guest, then
            // the `fin`.
            let mut closed = false;
            // How long the guest has to take the frame it is being written (see below).
            let mut owed: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
            loop {
                let Some(chunk) = ahead.pop_front() else {
                    if closed {
                        let wrote = tokio::select! {
                            r = tunnel_write(linger, &mut agent_w, ty::TUNNEL_FIN, &[]) => r,
                            _ = kill_up.notified() => return,
                        };
                        if wrote.is_err() {
                            kill_down.notify_one();
                        } else {
                            let _ = up_done_tx.send(true);
                            // F-8: linger for a bounded duration waiting for the guest to finish
                            // sending or close; if the guest stays silent, send TUNNEL_RST and
                            // tear down both halves so the long_calls_max permit is never leaked.
                            if !*down_done_rx.borrow() {
                                let sleep = tokio::time::sleep(linger);
                                tokio::pin!(sleep);
                                loop {
                                    tokio::select! {
                                        _ = kill_up.notified() => {
                                            if want_rst.load(Ordering::SeqCst) {
                                                send_rst(&mut agent_w).await;
                                            }
                                            return;
                                        }
                                        res = down_done_rx.changed() => {
                                            if res.is_err() || *down_done_rx.borrow() {
                                                if want_rst.load(Ordering::SeqCst) {
                                                    send_rst(&mut agent_w).await;
                                                }
                                                return;
                                            }
                                        }
                                        _ = &mut sleep => {
                                            send_rst(&mut agent_w).await;
                                            kill_down.notify_one();
                                            return;
                                        }
                                    }
                                }
                            } else if want_rst.load(Ordering::SeqCst) {
                                send_rst(&mut agent_w).await;
                            }
                        }
                        return;
                    }
                    let read = tokio::select! {
                        r = client_r.read(&mut buf) => r,
                        _ = kill_up.notified() => {
                            if want_rst.load(Ordering::SeqCst) {
                                send_rst(&mut agent_w).await;
                            }
                            return;
                        }
                    };
                    match read {
                        Ok(0) => closed = true,
                        Ok(n) => {
                            bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                            maybe_touch(&app, row_id, &last_touch);
                            ahead_bytes += n;
                            ahead.push_back(buf[..n].to_vec());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => {
                            send_rst(&mut agent_w).await;
                            kill_down.notify_one();
                            return;
                        }
                    }
                    continue;
                };
                // One frame toward the guest. While the client is there, a guest that is slow
                // to take it is waited for (its reader may honestly pause), and the client is
                // read on meanwhile for one reason: to see it go. A client that hangs up ends
                // the stream at once. One that closes its side leaves the guest the linger to
                // take each frame owed. And once no further read fits in `AHEAD_MAX` (this frame
                // counted) the client is read no more, so its going would not be seen: from
                // then the guest has the linger to take a frame. Without these a guest that stops reading would keep the
                // stream, and its long-call slot, with nobody attached.
                let wrote = {
                    let write = agent::write_frame(&mut agent_w, ty::TUNNEL_DATA, &chunk);
                    tokio::pin!(write);
                    loop {
                        let room = ahead_bytes + hostside_proto::frame::DATA_MAX <= AHEAD_MAX;
                        if owed.is_none() && (closed || !room) {
                            owed = Some(Box::pin(tokio::time::sleep(linger)));
                        }
                        tokio::select! {
                            r = &mut write => break r.is_ok(),
                            _ = kill_up.notified() => return,
                            r = client_r.read(&mut buf), if !closed && room => match r {
                                Ok(0) => closed = true,
                                Ok(n) => {
                                    bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                                    maybe_touch(&app, row_id, &last_touch);
                                    ahead_bytes += n;
                                    ahead.push_back(buf[..n].to_vec());
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                                Err(_) => break false,
                            },
                            _ = async { owed.as_mut().expect("armed").await }, if owed.is_some() => break false,
                        }
                    }
                };
                // A frame taken is a guest that reads: the next has its own time.
                ahead_bytes -= chunk.len();
                owed = None;
                if !wrote {
                    kill_down.notify_one();
                    return;
                }
            }
        }
    };

    let down = {
        let bytes_out = bytes_out.clone();
        let app = app.clone();
        let last_touch = last_touch.clone();
        async move {
            let _down_done = SendTrueOnDrop(down_done_tx);
            // What the framed reader had already read from the connection is read first, and
            // what a read brings past the frame it completes stays for the next one (`recv_frame`
            // is cancel-safe on this buffer: this select's losing arm drops it mid-frame when
            // the relay is killed after `fin`, and the loop reads on after an `up_done`).
            let mut agent_buf = agent_handover;
            enum Ev {
                Frame(Result<Option<(u8, Vec<u8>)>, AgentError>),
                UpDone,
                Kill,
            }
            let mut fin_seen = false;
            loop {
                if fin_seen && *up_done_rx.borrow() {
                    return;
                }
                let ev = tokio::select! {
                    f = agent::recv_frame(&mut agent_r, &mut agent_buf) => Ev::Frame(f),
                    res = up_done_rx.changed(), if fin_seen => {
                        match res {
                            Ok(()) => Ev::UpDone,
                            Err(_) => Ev::Kill,
                        }
                    }
                    _ = kill_down.notified() => Ev::Kill,
                };
                match ev {
                    Ev::UpDone => {
                        if *up_done_rx.borrow() {
                            return;
                        }
                    }
                    Ev::Kill => break,
                    Ev::Frame(Ok(Some((ty::TUNNEL_DATA, payload)))) => {
                        if fin_seen {
                            want_rst.store(true, Ordering::SeqCst);
                            kill_up.notify_one();
                            break;
                        }
                        bytes_out.fetch_add(payload.len() as u64, Ordering::Relaxed);
                        // The guest's bytes are use too (HS-140), under the relay's one throttle.
                        maybe_touch(&app, row_id, &last_touch);
                        let written = tokio::select! {
                            r = client_w.write_all(&payload) => r,
                            _ = kill_down.notified() => break,
                        };
                        if written.is_err() {
                            want_rst.store(true, Ordering::SeqCst);
                            kill_up.notify_one();
                            break;
                        }
                    }
                    Ev::Frame(Ok(Some((ty::TUNNEL_FIN, _)))) => {
                        if fin_seen {
                            want_rst.store(true, Ordering::SeqCst);
                            kill_up.notify_one();
                            break;
                        }
                        fin_seen = true;
                        let _ = tokio::select! {
                            r = client_w.shutdown() => r,
                            _ = kill_down.notified() => break,
                        };
                    }
                    Ev::Frame(Ok(Some((ty::TUNNEL_RST, _))))
                    | Ev::Frame(Ok(None))
                    | Ev::Frame(Ok(Some(_)))
                    | Ev::Frame(Err(_)) => {
                        let _ = tokio::select! {
                            r = client_w.shutdown() => r,
                            _ = kill_down.notified() => break,
                        };
                        kill_up.notify_one();
                        break;
                    }
                }
            }
        }
    };

    tokio::join!(up, down);
}
/// `POST …/commands`: every command is a detached agent command, so one
/// whose client hangs up runs on, and any command can be listed, waited on,
/// read and killed by id. An attached call streams the exec connection's
/// frames as ND-JSON lines; `detach: true` answers at once and sends a
/// `done` notice at the end.
async fn command(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    _sid: &str,
    body: Body,
) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let a = app.client(&ctx.client);
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    // The body was read off the socket, which may have taken a while: the row and its session
    // are read again before anything is written or the agent is opened (SEC-STATE-01), so a
    // command is never attributed to a row's earlier session (a resume's, a delete's).
    let row = &app.own(&ctx.client, &row.name)?;
    let sid = session(row)?;
    let plan = rules::plan_command(a, &app.secrets, &m)?;
    app.check_cpu(&app.db(), &ctx.client)?;
    // As the exec below has it: a guest whose workspace is not known to be `rw` (none
    // recorded, as an older row) runs a plain exec, which keeps no log to detach from.
    if plan.detach && row.work.as_deref() != Some("rw") {
        return Err(BrokerError::workspace_unavailable(
            "the sandbox's workspace is not writable (the guest found it damaged, or has none), so a detached command cannot keep its log; run it attached",
        ));
    }
    // A command the agent keeps (a workspace that is `rw`) is watched, and a sandbox's
    // watchers are at most `proto::DETACHED_MAX` (`App::watch_slot`): the agent's own bound on
    // what it runs detached, held here from the broker's count, since what speaks as the agent
    // may be the guest's root and never say `too_many`. At the bound the agent is not asked and
    // the command goes exactly as if it had said `too_many` (below).
    let rw = row.work.as_deref() == Some("rw");
    let mut watch = if rw { app.watch_slot(row.id, false) } else { None };
    let at_bound = rw && watch.is_none();
    // Attached, the stream lasts as long as the command: a long call, its
    // slot taken before the agent is asked so a stream never runs uncounted.
    // Detached, nothing is held: the broker's watcher takes no slot.
    let slot = if plan.detach { None } else { Some(app.long_call(&ctx.client)?) };
    let cwd = plan.cwd.clone().unwrap_or_else(|| row.cwd.clone().unwrap_or_else(|| rules::SANDBOX_CWD.into()));
    let cid = {
        let mut db = app.db();
        let cid = format!("c-{}", db.next_cmd_id()?);
        let started_ms = crate::now_ms();
        let timeout_at = plan.timeout_ms.map(|t| started_ms + t as i64);
        db.insert_command(&cid, row.id, &sid, now(), started_ms, timeout_at, if plan.detach { "detached" } else { "attached" })?;
        cid
    };
    // Its audit row, written once the guest's agent is open and before the
    // exec is sent: the broker's own checks have passed by then (a
    // secret-shaped argument was refused by `plan_command`, and a guest that
    // would not open leaves only the refusal's code, `serve`), and from the
    // first byte sent a command that may have run is recorded. Its env by its
    // names; what a client supplies is bounded (`audit::argv`, `audit::put`).
    // An end already recorded (a stop raced it) is in it from the first; a
    // later one is filled in by `App::end_command`, under the same lock. The
    // agent's answer sets the outcome below if it is a refusal or never came
    // whole.
    let written = std::sync::atomic::AtomicBool::new(false);
    let write_row = || {
        if written.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut details = serde_json::Map::new();
        details.insert("cmd".into(), json!(cid));
        match &plan.secret {
            Some(found) => {
                // A trusted client's shape: each matching span of `argv` is `[secret]`
                // before the row is cut to its bound, so the audit holds none.
                let argv = app.secrets.redact_argv(&plan.argv);
                details.extend(crate::audit::argv(&argv));
                crate::audit::secret_found(&mut details, found);
            }
            None => details.extend(crate::audit::argv(&plan.argv)),
        }
        crate::audit::put(&mut details, "cwd", &cwd);
        details.insert("root".into(), json!(plan.sudo));
        crate::audit::env_names(plan.env.keys(), &mut details);
        if !plan.secret_env_used.is_empty() {
            // Names only: the value of an exempt name is never kept.
            details.insert("secret_env_allowed".into(), json!(plan.secret_env_used));
        }
        details.insert("detach".into(), json!(plan.detach));
        details.insert("timeout_ms".into(), json!(plan.timeout_ms));
        let db = app.db();
        if let Some(c) = db.command_on(&cid, row.id).ok().flatten().filter(|c| c.status != "running") {
            details.extend(crate::audit::command_end(&c));
        }
        App::audit_in(&db, &ctx.client, Some(&row.name), kind::COMMAND, Some(&cid), Value::Object(details));
    };
    // The create's env under the command's.
    let mut env = row.env_map();
    for (k, v) in &plan.env {
        env.insert(k.clone(), json!(v));
    }
    let env: std::collections::BTreeMap<String, String> =
        env.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect();
    let mut exec = proto::Exec {
        argv: plan.argv.clone(),
        env,
        cwd: cwd.clone(),
        uid: if plan.sudo { 0 } else { 1000 },
        // A guest whose workspace is not rw takes a plain exec (attached only).
        id: rw.then_some(cid.clone()),
        detach: rw,
    };
    // A command being started changes something: never raced with a hang-up
    // (the stream is dropped with the client; the watcher keeps the record).
    let sent = std::sync::atomic::AtomicBool::new(false);
    let mut started = if at_bound {
        // A detach is recorded and answered as the agent's own refusal is. An attached
        // command's row waits, as ever, for the agent to be open (its plain exec, below).
        if plan.detach {
            write_row();
        }
        Err(AgentError::Refused { code: proto::code::TOO_MANY.into(), message: String::new() })
    } else {
        meta.timings.timed("exec", async {
            let mut ag = open_agent_raw(app, row).await?;
            // From here the agent may have spawned it, whatever comes back.
            write_row();
            sent.store(true, Ordering::SeqCst);
            ag.send_json(ty::EXEC, &exec).await?;
            let started = ag.expect_within(crate::agent::ANSWER_TIMEOUT, ty::STARTED, |_, _| Ok(())).await?;
            Ok::<_, AgentError>((ag, started))
        })
        .await
    };
    // Eight detached commands run in the guest already: an attached command
    // still runs, as a plain exec (its connection is its life, so a client
    // that hangs up on it ends it). Only a `/v1` detach meets `cap: "detached"`.
    if !plan.detach
        && exec.detach
        && matches!(&started, Err(AgentError::Refused { code, .. }) if code == proto::code::TOO_MANY)
    {
        exec.id = None;
        exec.detach = false;
        watch = None;
        sent.store(false, Ordering::SeqCst);
        started = meta.timings.timed("exec", async {
            let mut ag = open_agent_raw(app, row).await?;
            write_row();
            sent.store(true, Ordering::SeqCst);
            ag.send_json(ty::EXEC, &exec).await?;
            let started = ag.expect_within(crate::agent::ANSWER_TIMEOUT, ty::STARTED, |_, _| Ok(())).await?;
            Ok::<_, AgentError>((ag, started))
        })
        .await;
    }
    meta.audited = written.load(Ordering::SeqCst);
    let ag = match started {
        Ok((ag, _)) => ag,
        // The agent could not spawn the command: the command's exit (a null
        // code, `finished`), not a refusal.
        Err(AgentError::Refused { code, .. }) if code == proto::code::SPAWN => {
            app.end_command(&cid, None, None, false, false, false, false);
            let line = exit_line(None, None, Some(0));
            if plan.detach {
                app.notice(&ctx.client, json!({"type": "done", "action": "cmd_finished", "sandbox": row.name, "cmd": cid, "exit_code": null, "timed_out": false}));
                return Ok(with_command_id(Json(json!({"id": cid, "status": "finished", "exit_code": null, "timed_out": false})).into_response(), &cid));
            }
            return Ok(with_command_id(one_line(ctx, row, n, slot.unwrap(), line), &cid));
        }
        // Nothing ran if the exec was never sent (the guest would not open:
        // the command is forgotten, its id is not given out again, and only
        // the refusal's code is kept, `serve`), or if the agent refused it
        // (eight run already, the guest went): the row, written when the exec
        // was sent, says `refused: <code>`. Any other failure after the exec
        // was sent (the connection broke, a frame was bad) leaves it unknown
        // whether it ran: the row says `unknown`, never that nothing did.
        Err(e) => {
            let by_agent = match &e {
                AgentError::Refused { code, .. } => Some(crate::audit::refused(code)),
                _ => None,
            };
            // A frame the broker could not even build (the request's command does not fit in
            // one frame) wrote no byte to the guest: nothing can have run.
            let may_have_run = sent.load(Ordering::SeqCst) && !matches!(e, AgentError::OutgoingTooLarge);
            // The exec was sent and the agent never said `started`: the guest may have run it
            // (a slow start, or an agent that starts it and says nothing). A kept command
            // (the agent's own, with an id) is not forgotten: it is watched and its timeout
            // armed like any other, and the broker asks the agent to end it (SIGKILL), best
            // effort. The row says what happened to it (`running` until the watcher hears
            // its exit, `finished` by SIGKILL, or `lost`), and its audit outcome is `unknown`.
            // A plain exec has no id to keep: its connection is dropped here, which ends it.
            let kept = may_have_run && exec.detach && matches!(e, AgentError::TimedOut(_));
            let err = on_guest(app, e, row, "a command");
            if kept {
                if let Ok(Some(cmd)) = app.db().command_on(&cid, row.id) {
                    if let Some(at) = cmd.timeout_at {
                        app.arm_timeout(&cid, row.id, at);
                    }
                }
                if let Some(w) = watch.take() {
                    app.spawn_watcher(ctx.client.to_string(), row.clone(), cid.clone(), false, w);
                }
                kill_quietly(app, row, &cid);
            }
            {
                let db = app.db();
                if !kept {
                    if let Err(e) = db.forget_command(&cid, row.id) {
                        error!(error = %e, cmd = %cid, "a refused command was not forgotten");
                    }
                }
                if meta.audited {
                    let outcome = by_agent.unwrap_or_else(|| {
                        if may_have_run { crate::audit::UNKNOWN.to_string() } else { crate::audit::refused(err.code) }
                    });
                    let mut end = serde_json::Map::new();
                    end.insert("outcome".into(), json!(outcome));
                    if let Err(e) = db.audit_end(&cid, &end) {
                        error!(kind = kind::COMMAND, error = %e, "an audit row's outcome was not stored");
                    }
                }
            }
            return Err(err);
        }
    };
    // The agent took the command: it is watched, and its timeout is armed
    // (a plain exec's is its stream's, below).
    let cmd = app.db().command_on(&cid, row.id)?.ok_or_else(BrokerError::internal)?;
    if exec.detach {
        if let Some(at) = cmd.timeout_at {
            app.arm_timeout(&cid, row.id, at);
        }
        if let Some(w) = watch.take() {
            app.spawn_watcher(ctx.client.to_string(), row.clone(), cid.clone(), plan.detach, w);
        }
        if plan.detach {
            // The agent's connection is an attach from the first byte:
            // closing it ends nothing, and the broker reads no output it is
            // not streaming.
            ag.close();
            return Ok(with_command_id(Json(json!({"id": cid, "status": "running"})).into_response(), &cid));
        }
    }
    let deadline = (!exec.detach)
        .then_some(cmd.timeout_at)
        .flatten()
        .map(|at| Instant::now() + Duration::from_millis((at - crate::now_ms()).max(0) as u64));
    Ok(with_command_id(lines(ctx, row, &cid, ag, n, slot.unwrap(), deadline, Kind::Cmd { plain: !exec.detach }, None), &cid))
}

/// Every successful `POST …/commands` answer names the command it started in
/// `Broker-Command-Id`, so an attached stream's client has the id from the head.
fn with_command_id(mut resp: Response, cid: &str) -> Response {
    resp.headers_mut().insert(
        "broker-command-id",
        HeaderValue::from_str(cid).expect("command id is ASCII"),
    );
    resp
}

/// Asks the guest's agent, in the background and without caring how it goes, to SIGKILL a
/// command whose start it never confirmed.
fn kill_quietly(app: &Arc<App>, row: &Row, cid: &str) {
    let (app, row, cid) = (app.clone(), row.clone(), cid.to_string());
    tokio::spawn(async move {
        let go = async {
            let mut ag = open_agent_raw(&app, &row).await?;
            let k = proto::CmdKill { id: cid, signal: "SIGKILL".into() };
            ag.roundtrip::<_, proto::Ok>(ty::CMD_KILL, &k, ty::OK).await.map(|_| ())
        };
        let _ = go.await;
    });
}

/// A command stream of one line: the exit of a command that never ran.
fn one_line(
    ctx: &Ctx,
    row: &Row,
    bytes_in: u64,
    slot: tokio::sync::OwnedSemaphorePermit,
    line: Value,
) -> Response {
    let fin = Arc::new(Finish::new(ctx, "cmd", row, bytes_in, slot));
    let body = format!("{line}\n");
    let mut r = streamed(Body::from(body), "application/x-ndjson");
    r.extensions_mut().insert(fin);
    r
}

/// `GET …/commands/{id}`: from the table if it has ended; otherwise the
/// agent's `wait`, to the end (`?wait=true`) or for `?wait=<s>` (1 to 20,
/// clamped), answering the status at the end of the wait. The command runs
/// on whatever the wait does.
async fn command_get(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    cid: String,
    q: &Query,
) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    // `None`: no wait; `Some(None)`: to the end; `Some(Some(s))`: s seconds.
    let wait: Option<Option<u64>> = match q.get("wait") {
        None | Some("false") | Some("0") => None,
        Some("true") => Some(None),
        Some(s) => Some(Some(
            s.parse::<u64>()
                .map_err(|_| BrokerError::bad("wait is true or whole seconds (1 to 20)"))?
                .clamp(1, CMD_WAIT_MAX),
        )),
    };
    let c = app.db().command_on(&cid, row.id)?.ok_or_else(|| BrokerError::not_found("command"))?;
    let Some(secs) = wait.filter(|_| c.status == "running" && row.status == "running") else {
        return Ok(Json(command_object(&c)).into_response());
    };
    // While it waits, the sandbox is in use and the client holds a long
    // call's slot, given back when the answer comes or the client hangs up
    // (it only reads; the command runs on).
    let _slot = app.long_call(&ctx.client)?;
    app.begin_use(row.id);
    // A guest whose workspace keeps no log ran it as a plain exec, which the
    // agent cannot be asked about: its stream records the end, and the table
    // is watched for it.
    let plain = row.work.as_deref() != Some("rw");
    let (app2, row2, cid2) = (app.clone(), row.clone(), cid.clone());
    let waited = async move {
        if plain {
            let until = secs.map(|s| Instant::now() + Duration::from_secs(s));
            loop {
                let ended = app2.db().command_on(&cid2, row2.id).ok().flatten().is_none_or(|c| c.status != "running");
                if ended || until.is_some_and(|u| Instant::now() >= u) {
                    return Ok(None);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        let mut ag = open_agent_raw(&app2, &row2).await?;
        ag.send_json(ty::WAIT, &proto::Wait { id: cid2.clone() }).await?;
        // Only the command's `exit` ends the wait (SEC-BOUND-01): any other frame is a guest
        // speaking out of turn, and the wait fails rather than reading on past its time.
        let exit = ag.expect(ty::EXIT, |_, _| Err(AgentError::Bad("a frame on a wait that is not its exit")));
        match secs {
            None => exit.await.map(Some),
            Some(s) => match tokio::time::timeout(Duration::from_secs(s), exit).await {
                Ok(r) => r.map(Some),
                Err(_) => Ok(None),
            },
        }
    };
    // For as long as the command's row says `running` (`while_running`, SEC-BOUND-01): its end
    // written by another hand (the watcher's `lost` after a SIGKILL, a stop) ends the wait here
    // and now, never `timeout_ms` and `KILL_END_WAIT` past it.
    let mut rx = meta.hangup.clone();
    let r: Option<Option<Result<Option<Vec<u8>>, AgentError>>> = tokio::select! {
        // `Some(None)`: the row's end was written by another hand meanwhile; the table answers.
        r = app.while_running(&cid, row.id, meta.timings.timed("exec", waited)) => Some(r),
        _ = async { while rx.changed().await.is_ok() {} } => None,
    };
    app.end_use(row.id);
    let Some(r) = r else {
        return Err(BrokerError::client_gone());
    };
    let r = r.unwrap_or(Ok(None));
    match r {
        Ok(Some(payload)) => {
            if let Some(e) = proto::parse::<proto::Exit>(&payload) {
                let (code, signal, capped, log_full, oom, lost) = crate::exit_fields(&e);
                if app.end_command(&cid, code, signal.as_deref(), capped, log_full, oom, lost) {
                    app.touch(row.id);
                }
            }
        }
        Ok(None) => {}
        // The agent has no such command though it runs in the table: the
        // guest ended under it.
        Err(AgentError::Refused { code, .. }) if code == proto::code::NO_SUCH_COMMAND => {
            app.end_command(&cid, None, None, false, false, false, true);
        }
        // The guest went meanwhile (a stop, a deadline): the table says what
        // is known, and the stop or the sweep says the rest.
        Err(AgentError::Gone) => {}
        Err(AgentError::Runner(RunnerError::Refused { code, .. })) if code == "conflict" || code == "not_found" => {}
        Err(e) => return Err(agent::map_refusal(e, "a wait")),
    }
    let c = app.db().command_on(&cid, row.id)?.ok_or_else(BrokerError::internal)?;
    Ok(Json(command_object(&c)).into_response())
}

async fn resume_wait(
    ctx: &Ctx,
    meta: &mut Meta,
    initial: Row,
    mut m: Map<String, Value>,
    wait_ms: Option<u64>,
    own_part: Option<&runner::OwnBody>,
) -> Result<Response, BrokerError> {
    let arrived = tokio::time::Instant::now();
    let arrived_wall = std::time::SystemTime::now();
    let deadline = wait_ms.map(|ms| arrived + Duration::from_millis(ms));
    let arrival = ctx.app.waiting.arrival();
    let mut place: Option<crate::waiting::QueuePlace<'_>> = None;
    let mut _slot = None;
    let mut newly_queued = false;
    let mut grew_disk: Option<i64> = None;
    let mut row = initial;
    loop {
        if let Some(p) = &place {
            p.entry.stage.store(0, Ordering::SeqCst);
            meta.queue_entry = Some(p.entry.clone());
        }
        let result = {
            let (_held, fresh) = locked(ctx, &row).await?;
            row = fresh;
            resume_attempt(ctx, meta, row.clone(), m.clone(), arrival, wait_ms.is_some(), &mut grew_disk, own_part).await
        };
        let Err(e) = result else { return result };
        let Some((cap, scope)) = e.cap else { return Err(e) };
        if !matches!(cap, crate::error::cap::RUNNING | crate::error::cap::CAPACITY) || wait_ms.is_none() {
            return Err(e);
        }
        if cap == crate::error::cap::CAPACITY && grew_disk.is_some() {
            // Growth is durable even when start has no room. The next attempt
            // must skip the same disk request instead of trying to grow twice.
            if let Some(k) = if m.contains_key("disk_mib") { Some("disk_mib") } else if m.contains_key("disk_mb") { Some("disk_mb") } else { None } {
                if let Some(wanted) = m.get(k).and_then(Value::as_i64) {
                    let _ = wanted;
                    m.remove(k);
                }
            }
        }
        let key = if cap == crate::error::cap::RUNNING {
            crate::waiting::WaitFor::Running(ctx.app.cfg.budget_name(&ctx.client).to_string())
        } else {
            crate::waiting::WaitFor::Capacity(row.runner.clone().unwrap_or_else(|| ctx.app.cfg.runner(&ctx.client).to_string()))
        };
        if meta.gone.load(Ordering::SeqCst) {
            return Err(BrokerError::client_gone());
        }
        if tokio::time::Instant::now() >= deadline.expect("wait_ms supplied") {
            return Err(waiting_refusal(cap, scope, arrived.elapsed(), true));
        }
        if _slot.is_none() {
            _slot = Some(ctx.app.long_call(&ctx.client)?);
        }
        if let Some(p) = place.as_mut() {
            if p.entry.waits_for != key {
                p.move_to(key.clone(), e.waits_disk);
                newly_queued = true;
            } else {
                p.entry.waits_disk.store(e.waits_disk, Ordering::SeqCst);
            }
        } else {
            #[cfg(feature = "test-hooks")]
            ctx.app.wait_join_gate().await;
            let entry = ctx.app.waiting.join(
                arrival,
                &ctx.client,
                crate::waiting::Kind::Resume(row.name.clone()),
                key.clone(), arrived, arrived_wall, deadline.expect("wait_ms supplied"), e.waits_disk,
            );
            place = Some(crate::waiting::QueuePlace::new(&ctx.app.waiting, entry));
            newly_queued = true;
        }
        let place_ref = place.as_ref().expect("queue place");
        if tokio::time::Instant::now() >= place_ref.entry.wait_until { return Err(waiting_refusal(cap, scope, arrived.elapsed(), true)); }
        if std::mem::take(&mut newly_queued) && ctx.app.waiting.is_head(&key, arrival) {
            continue;
        }
        let mut wake = wait_for_room(&place_ref.entry, ctx.app.wait_recheck_interval(), meta.hangup.clone()).await;
        // A call that is not first and wakes on its timer waits again without an attempt: an attempt
        // takes the client's locks and writes before the queue check, and a call behind takes none.
        while matches!(wake, RoomWake::Recheck) && !ctx.app.waiting.is_head(&key, arrival) {
            #[cfg(feature = "test-hooks")]
            ctx.app.waiting.count_not_first_timer_wake();
            wake = wait_for_room(&place_ref.entry, ctx.app.wait_recheck_interval(), meta.hangup.clone()).await;
        }
        match wake {
            RoomWake::Deadline => return Err(waiting_refusal(cap, scope, arrived.elapsed(), true)),
            RoomWake::Gone => return Err(BrokerError::client_gone()),
            RoomWake::Notified | RoomWake::Recheck => continue,
        }
    }
}

fn nothing_to_resume() -> BrokerError {
    BrokerError::refused("a non-persistent sandbox has nothing to resume")
}

/// One attempt of a resume ([`resume_wait`]). `own_part` is the client's own capabilities
/// the call carried, for a resume that boots: taken out of its body before the first attempt
/// and held in memory alone (H-56).
#[allow(clippy::too_many_arguments)]
async fn resume_attempt(ctx: &Ctx, meta: &mut Meta, mut row: Row, m: Map<String, Value>, arrival: u64, waiting: bool, grew_disk: &mut Option<i64>, own_part: Option<&runner::OwnBody>) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    if row.held {
        return Err(BrokerError::held());
    }
    if row.protected {
        return Err(BrokerError::protected(&row.name));
    }
    match row.status.as_str() {
        "gone" | "starting" => return Err(BrokerError::not_running(&row)),
        "stopped" if !row.persistent => return Err(nothing_to_resume()),
        _ => {}
    }
    // A session that ended by itself leaves its row `running` until a sweep pass: the end is
    // recorded first, so that the path below is chosen from what the runner says now.
    if row.status == "running" && crate::sweep::reconcile_ended(app, row.id).await {
        if !row.persistent {
            return Err(nothing_to_resume());
        }
        row = app.row(row.id)?;
    }
    let vm_id = row.vm_id.clone().ok_or_else(|| BrokerError::no_guest(&row))?;
    let runner = app.runner_of(&row)?;
    // HS-251: a boot an earlier resume asked for, whose answer the broker never heard, is
    // settled before this one writes its own session id and mark over it: a retry after the
    // crash must not lose the session the crashed one booted. Not settled yet: this resume is
    // refused here, as its own start would be, with the mark left as it is. A guest the runner no
    // longer has goes on: the start's `not_found` marks the row `gone`, as ever.
    match crate::sweep::settle_boot_asked(app, &row).await {
        Ok(()) => {}
        Err(Unsettled::Runner(RunnerError::Refused { code, .. })) if code == "not_found" => {}
        Err(Unsettled::Runner(e)) => return Err(app.runner_err(&row, e, "a resume")),
        Err(Unsettled::Busy | Unsettled::Db) => return Err(BrokerError::internal()),
    }
    let a = app.client(&row.client);
    // `disk_mib` is the name since 2026-12-06; `disk_mb` the old one, kept for now.
    if m.keys().any(|k| !matches!(k.as_str(), "disk_mb" | "disk_mib" | "timeout_ms" | "grants" | "grant_set" | "narrow" | "limits" | "for_ms" | "until")) {
        return Err(BrokerError::bad(
            "body may only contain disk_mib (disk_mb), timeout_ms, grants, grant_set, narrow, limits, for_ms, or until",
        ));
    }
    // The client's own capabilities (proposal 0013) go to a resume that boots, never to one of a
    // sandbox already running: its guest was booted with what it has, and a registration is the
    // boot's. Refused here, before anything is written.
    if own_part.is_some() && row.status == "running" {
        return Err(BrokerError::new(
            StatusCode::CONFLICT,
            "broker_not_running",
            format!("{}: a resume of a running sandbox boots nothing, so its own capabilities are given when a resume boots it, from stopped", row.name),
        ));
    }
    // H-63: a sandbox an operator revoked gains nothing new, at a resume no more than at a copy:
    // a widening's refusal (`broker_widen`), as every other way to add to one is.
    if own_part.is_some() && row.revoked {
        return Err(rules::own_after_revoke(
            "this sandbox was revoked by an operator: a resume may not give it the client's own capabilities",
        ));
    }
    // The session's length, judged as a create judges its `timeout_ms` (HS-169): the same type
    // check, the clamp to the client's `timeout_max_ms`, a refusal past the ceiling where a trusted
    // client has no cap (the runner's `too_long` judges the rest at the boot). It becomes the
    // stored number once the boot has succeeded. A running guest boots nothing, so it has no
    // session to give a length to: refused, as its `disk_mib` is.
    let new_timeout = rules::opt_time(&m, "timeout_ms", a.timeout_max_ms())?;
    if new_timeout.is_some() && row.status == "running" {
        return Err(BrokerError::new(
            StatusCode::CONFLICT,
            "broker_not_running",
            format!("{}: a session's length is given when a resume boots it, so a timeout_ms goes with a resume of a stopped sandbox", row.name),
        ));
    }
    let requested_until = grant_end_times(&m, now_ms())?;
    // A boot, and a running resume which keeps the stored list, must not carry an
    // already expired grant into the resumed session. The caller owns the turn.
    if (row.status != "running" || (!m.contains_key("grants") && !m.contains_key("grant_set")))
        && expire_grants(app, &row).await?
    {
        let was_running = row.status == "running";
        row = app.row(row.id)?;
        if was_running && row.status != "running" {
            return Err(BrokerError::not_running(&row));
        }
    }
    let until = if m.contains_key("grants") || m.contains_key("grant_set") { requested_until.clone() } else { row.grant_until()? };
    // Both names of the size: one field, so one of them.
    let disk = rules::either(&m, "disk_mb", "disk_mib")?;
    // The stored grants of the host's menu: what a resume's own are judged against.
    let cur_grants = row.menu_grants();
    let mut widened = false;
    // The names of the session's own part: the part this resume boots with, or, for a resume of
    // a running sandbox (which boots nothing), the part its session has. In this sandbox each is
    // the client's capability (proposal 0016, `R-88`).
    let session_own = match own_part {
        Some(part) => rules::own_names(part.get()),
        None if row.status == "running" => row.own_names(),
        None => Vec::new(),
    };
    let named_grants = rules::parse_grant_selection(a, &m, &session_own)?;
    let grants_named = named_grants.is_some();
    // The client's capabilities granted after this resume (proposal 0016, `R-111`): the ones a
    // `grants` written out names; with none written out, the stored ones, each only where the
    // session's part has it. A grant set selects none of them (`R-90`).
    let mut own_active = rules::own_granted(&m, &session_own);
    let active_grants = match named_grants {
        Some((req_grants, _)) => {
            let (names, w) = rules::judge_grant_narrow(a, &cur_grants, &req_grants, row.revoked)?;
            widened |= w;
            names
        }
        None => {
            let stored: Vec<String> = cur_grants.iter().filter(|g| a.grants.contains_key(*g)).cloned().collect();
            // The stored grants of the menu's: one the part has a name of is refused, as a grant
            // set's would be (it was the host's); a resume that means the client's writes grants out.
            rules::own_in_stored(&stored, &session_own)?;
            // The stored client's that were granted: granted again where the part has them, and
            // refused, by name, where it does not. One only held is not granted (the part replaces
            // the held names whole).
            for name in row.own_granted() {
                if !session_own.contains(&name) {
                    return Err(rules::own_not_sent(&name));
                }
                own_active.push(name);
            }
            stored
        }
    };
    // A revoked sandbox (running: a revoke whose stop failed) is given none of its client's it
    // was not granted already.
    rules::own_regrant_after_revoke(row.revoked, &own_active, &row.own_granted())?;
    // The stored scopes stay unless a narrow takes keys of them further in; it may not
    // take a key past what is stored.
    let cur_scopes = row.grant_scopes()?;
    let scopes = narrow::effective(a, &cur_grants, &active_grants, narrow::parse(&m, &session_own)?, &cur_scopes)?;
    // The sandbox's own limits: kept unless the request gives them, and judged again against the
    // client's grant now. Raising or removing one is not a widen (SPEC.md, *Limits for one sandbox*).
    let cur_limits = row.grant_limits()?;
    let limits = sandbox_limits::effective(a, &cur_grants, &active_grants, sandbox_limits::parse(&m, &session_own)?, &cur_limits)?;
    if narrow::widens(a, &cur_grants, &cur_scopes, &active_grants, &scopes) {
        // A trusted client with no `widen` may; a revoked sandbox never.
        if row.revoked || a.widen_rule().is_some() {
            return Err(BrokerError::new(
                StatusCode::FORBIDDEN,
                "broker_widen",
                "resume may not widen a grant's scope past its stored scope",
            ));
        }
        widened = true;
    }
    // A running resume that names grants is judged as a grants change is, whether or not they
    // differ from the row's, here, before anything is written or sent. One that names none
    // asks for nothing new.
    if row.status == "running" && grants_named {
        session_takes_grants(&row, &active_grants, &own_active)?;
    }
    // Whether the grants after this resume are other than the row's: what a running guest is
    // then sent.
    let grants_changed = with_own(&active_grants, &own_active) != row.grant_names() || scopes != cur_scopes || limits != cur_limits;
    // An optional body grows the stopped workspace first: the runner's disk
    // grows (grow only), and the agent grows the filesystem at the boot.
    let grow_to = match disk {
        None => None,
        Some(v) => {
            let k = if m.contains_key("disk_mb") { "disk_mb" } else { "disk_mib" };
            let mb = v
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or_else(|| BrokerError::bad(format!("{k} must be a positive integer")))?;
            rules::size_within(&row.client, "disk", mb, a.disk_mib_max(), rules::DISK_MIB_CEILING)?;
            if mb <= row.disk_mb.unwrap_or(0) {
                return Err(BrokerError::bad(format!("{k} can only grow")));
            }
            if row.status != "stopped" {
                return Err(BrokerError::disk_needs_stopped(&row));
            }
            Some(mb)
        }
    };
    // A resume in flight counts against the caps until its row says running.
    let mut slot = match row.status.as_str() {
        "running" => None,
        _ => {
            // Checked and claimed under one guard: between the two, another resume (or a
            // create) of the same cap group would pass the same check.
            let mut db = app.db();
            app.check_resume_caps(&db, &row.client, row.runner.as_deref().unwrap_or(&runner.name), arrival)?;
            #[cfg(feature = "test-hooks")]
            app.resume_pause();
            db.resuming.insert(row.id, (row.client.clone(), row.vcpus));
            drop(db);
            meta.admit(app, 1);
            Some(Resuming(app, row.id, arrival, row.runner.clone(), false, true))
        }
    };
    if let Some(mb) = grow_to {
        let grown = meta.timings.timed("runner", runner.disk(&vm_id, mb)).await;
        if let Err(e) = grown {
            if waiting && matches!(&e, RunnerError::Refused { code, .. } if code == "limit") {
                if let Some(slot) = slot.as_mut() {
                    slot.5 = false;
                }
            }
            return Err(resume_refused(app, meta, &row, runner, &vm_id, e, "a growth of its disk", None).await);
        }
        app.db().conn.execute(
            "UPDATE sandboxes SET disk_mb = ?1 WHERE id = ?2",
            params![mb, row.id],
        )?;
        *grew_disk = Some(mb);
    }
    let t = now();
    // The stored list, read now: one that would now fail the list's rules (a profile since
    // removed from config, one that now stands alone, a union past 100) is deny-all, the whole
    // list (SPEC.md, *A stored list, under the config as it is now*).
    let (list, own, profile) = profiles::now(&app.cfg, &row.client, &row.profile, row.allow.as_deref()).booted();
    let (names, any_name) = profile.runner_names();
    let already_running = row.status == "running";
    // Capabilities are on when the sandbox was booted with them, or when the client has
    // grants, or when the call carries the client's own: the runner takes `own` only with
    // `cap_enabled`. (A resume with own of a running sandbox was refused above.)
    let cap_enabled = if already_running { row.cap_enabled } else { a.has_caps() || own_part.is_some() };
    // A new session's lifetime runs from here, on the broker's clock.
    let started_ms = if already_running { row.started_ms } else { Some(now_ms()) };
    // HS-111: a boot's ask is the session's own; a resume of a running guest boots nothing.
    // The operator's ask is the row's own to remember before the boot, whether or not this
    // runner can be sent the field (a runner from before is not, and the session is then off
    // and lost at its end, never a complete empty record).
    let mut audit_asked = row.audit_asked;
    let sid = if already_running {
        None
    } else {
        let s = format!("s-{}", app.db().next_id()?);
        audit_asked = app.asks_connections(&row.client);
        // F-17 & F-6: record the pending session id and boot-time cap_enabled before
        // runner.start, so a timed-out boot that leaves a running guest is stopped under
        // the new sid matching the capability service's audit principal. HS-111: the ask is
        // written with them, so that guest ends, when the sweep stops it, under the setting
        // its boot was asked, never the earlier session's.
        // HS-251: with them, the mark that this boot was asked, a time read just now: the
        // broker asked the runner to boot this session and has not yet settled what came of
        // it. The start's answer lost, or the write below that would record the boot failed,
        // the sweep, the next resume and a delete settle the mark; a start the runner refused
        // leaves it, to be cleared as one that never ran.
        let boot_asked = now_ms();
        app.db().conn.execute(
            "UPDATE sandboxes SET session_id = ?1, cap_enabled = ?2, audit_asked = ?4, boot_asked_ms = ?5 WHERE id = ?3",
            params![&s, cap_enabled, row.id, audit_asked, boot_asked],
        )?;
        Some(s)
    };
    let started = if already_running {
        // Already running: the proxy's list is the policy, so it is set again
        // and nothing is booted.
        // `None`: the guest had ended since it was asked for above, and its end is now recorded.
        // Only the runner's `conflict` says it may have: after any other failure a guest found
        // down may be one this resume stopped.
        let live: Result<Option<runner::Guest>, BrokerError> = async {
            let g = match meta.timings.timed("runner", runner.names(&vm_id, &names, any_name)).await {
                Ok(g) => g,
                Err(e) if conflict(&e) && crate::sweep::reconcile_ended(app, row.id).await => return Ok(None),
                Err(e) => return Err(app.runner_err(&row, e, "a resume")),
            };
            if !(row.cap_enabled && grants_changed) {
                return Ok(Some(g));
            }
            // As a grants change: a refusal of a grant of this resume applied nothing, so the
            // guest keeps running and its grants, and the row (no write has been made for an
            // already-running resume) is as it was.
            let grants = runner_grants(a, &active_grants, &scopes, &limits);
            let call = GrantCall { what: "a resume", refused: "the gateway refused a grant of a resume", record_ended: true };
            swap_grants(app, &row, &active_grants, &grants, &own_active, false, call, Some(&mut meta.timings)).await
        }
        .await;
        match live? {
            Some(g) => g,
            // Made again, of a stopped sandbox. Nothing of this one is written.
            None => {
                if !row.persistent {
                    return Err(nothing_to_resume());
                }
                let row = app.row(row.id)?;
                return Box::pin(resume_attempt(ctx, meta, row, m, arrival, waiting, grew_disk, own_part)).await;
            }
        }
    } else {
        // A new lifetime: now plus the row's timeout, capped at timeout_max_ms from now (a trusted
        // client with none: not capped; the runner's `too_long` judges it).
        let timeout_ms = new_timeout.map(|t| t as i64).or(row.timeout_ms).unwrap_or(0).max(1);
        let cap = a.timeout_max_ms().unwrap_or(rules::TIME_CEILING_MS);
        let timeout_ms = timeout_ms.min(cap as i64);
        let deadline_ms = started_ms.unwrap_or_else(now_ms) + timeout_ms;
        let guest_opts = runner::GuestOpts {
            daemon_entrypoint: a.daemon_entrypoint.as_deref(),
            bundle: a.bundle.as_deref(),
            cap_enabled,
            principal: cap_enabled.then(|| {
                let mut p = json!({
                    "client": &row.client,
                    "sandbox": &row.name,
                    "session": sid.as_deref().unwrap_or(""),
                });
                if a.trusted {
                    p["trusted"] = json!(true);
                }
                p
            }),
            grants: cap_enabled.then(|| runner_grants(a, &active_grants, &scopes, &limits)),
            own_grants: own_active.clone(),
            // The field goes only to a runner whose health said it keeps records.
            audit_connections: audit_asked && app.runner_audit(&runner.name),
            // A resume that boots takes the client's own; the runner client writes the body
            // once and measures it against the runner's limit before it is sent
            // ([`runner::Runner::boot`]).
            own: own_part.cloned(),
        };
        let booted = meta
            .timings
            .timed_both(
                "runner",
                "boot",
                runner.start(&vm_id, row.vcpus, row.mem_mb.unwrap_or(1024), &names, any_name, deadline_ms, guest_opts),
            )
            .await;
        match booted {
            Ok(g) => g,
            Err(e) => {
                if waiting && matches!(&e, RunnerError::Refused { code, .. } if code == "limit") {
                        if let Some(slot) = slot.as_mut() {
                        slot.5 = false;
                    }
                }
                // HS-251: a start refused before it booted anything needs no mark: cleared here,
                // so that a guest whose `started_ms` stands at the mark (the same millisecond, a
                // runner's clock a hair ahead) is never taken for this boot, and the session
                // before it charged again. Every 4xx of the runner's `start` comes before its
                // `boot` (runtime.rs). Not a `conflict`: it says the guest runs, or is sealed
                // (`resume_refused` tells the two apart). After a 5xx or no answer it may have
                // booted: the mark stays, to be settled.
                let refused_before_boot = match &e {
                    RunnerError::TooBig(_) | RunnerError::BeforeOwn => true,
                    RunnerError::Refused { status, code, .. } => *status < 500 && code != "conflict",
                    RunnerError::Unreachable(_) => false,
                };
                if refused_before_boot {
                    if let Err(db) = app.db().conn.execute(
                        "UPDATE sandboxes SET boot_asked_ms = NULL WHERE id = ?1",
                        params![row.id],
                    ) {
                        error!(error = %db, sandbox = %row.name, "a refused start's boot mark was not cleared; the sweep settles it");
                    }
                }
                return Err(resume_refused(app, meta, &row, runner, &vm_id, e, "a start", own_part).await);
            }
        }
    };
    // A resume of a session already running keeps its network clock, so
    // resuming can't hold a network open past the sweep's limit. It keeps the
    // warning too, which the sweep then judges against the limit in force.
    let same = already_running;
    // The client's own capabilities this resume gives the session when it boots: their names,
    // sorted, and nothing else of the part (H-56), as a create's row has them.
    let own_caps = own_part.map(|own| rules::own_names(own.get())).unwrap_or_default();
    let (since, warned) = match (profile == Profile::DenyAll, same) {
        (true, _) => (None, 0),
        (false, true) => (Some(row.net_since.unwrap_or(t)), row.net_warned),
        (false, false) => (Some(t), 0),
    };
    let mut until = until;
    let written_names = with_own(&active_grants, &own_active);
    until.retain(|name, _| written_names.contains(name));
    let row_write: rusqlite::Result<()> = (|| {
        let mut db = app.db();
        let tx = db.conn.unchecked_transaction()?;
        db.conn.execute(
            "UPDATE sandboxes SET status = 'running', session_id = COALESCE(?1, session_id), profile = ?2, last_used = ?3,
             net_since = ?4, net_warned = ?5, started_ms = ?6, expires_ms = ?7, work = ?8, names = ?10, audit_asked = ?11,
             timeout_ms = COALESCE(?12, timeout_ms), boot_asked_ms = NULL WHERE id = ?9",
            params![sid, profiles::encode(&list), t, since, warned, started_ms.or(started.started_ms), started.deadline_ms, started.work, row.id, profiles::encode_names(&own), audit_asked, new_timeout.map(|t| t as i64)],
        )?;
        db.set_grants_scoped(row.id, &with_own(&active_grants, &own_active), &scopes, &limits, &until)?;
        // A resume that booted keeps the own capability names it gave the session, or none when it
        // gave none: the part replaces the stored names whole (proposal 0016, `R-111`); a resume
        // of a running sandbox booted nothing, and the session's names stand as they are.
        if !already_running {
            db.set_own(row.id, &own_caps)?;
            // The image this boot ran on (HS-257); a running sandbox's resume boots nothing.
            db.conn.execute("UPDATE sandboxes SET base = ?1 WHERE id = ?2", params![started.image, row.id])?;
        }
        tx.commit()?;
        db.resuming.remove(&row.id);
        Ok(())
    })();
    // The row in one transaction (HS-206): running, the session, the grants and the client's
    // names together, so no request reads a running row whose `own` or grants are another
    // session's. One the database did not take leaves the row as it was, and the guest is
    // stopped (fail closed): a booted session never runs on a row that does not say it.
    if let Err(e) = row_write {
        let stopped = if already_running {
            app.stop_row(&row, crate::end::CUT_NETWORK).await
        } else {
            runner.stop(&vm_id).await.is_ok()
        };
        if !stopped {
            error!(sandbox = %row.name, "the resume's row was not written and its guest could not be stopped: stop or revoke it by hand");
        }
        return Err(e.into());
    }
    if !until.is_empty() { app.grant_due.notify_one(); }
    meta.admit(app, 2);
    if let Some(slot) = slot.as_mut() {
        slot.4 = true;
    }
    drop(slot);
    if row.tainted && !same && (profile != Profile::DenyAll || a.has_egress_grant(&active_grants)) {
        let how = if profile != Profile::DenyAll {
            "resumed off deny-all"
        } else {
            "resumed with egress grants"
        };
        app.tainted_open(&row.client, &row.name, &list, &own, how);
    }
    info!(sandbox = %row.name, profile = %profiles::network_text(&list, &own), "resumed");
    let mut details = profiles::with_keys(json!({"was": row.status, "disk_mb": grow_to.or(*grew_disk)}), &list, &own);
    // What the sandbox holds from its client after this resume: the part it booted with, or,
    // for a running sandbox, its session's (proposal 0016, `R-104`).
    let held = if already_running { session_own.clone() } else { own_caps.clone() };
    let granted = with_own(&active_grants, &own_active);
    if cap_enabled || !granted.is_empty() || grants_named {
        details["grants"] = json!(granted);
    }
    if scopes != cur_scopes {
        details["scopes"] = Value::Object(scopes.clone());
    }
    if limits != cur_limits {
        details["limits"] = Value::Object(limits.clone());
    }
    if widened {
        details["widened"] = json!(true);
    }
    // The client's own capabilities the sandbox holds after this resume: their names on the row.
    if !held.is_empty() {
        details["own"] = json!(held);
    }
    if !requested_until.is_empty() { details["until"] = json!(requested_until); }
    audit(ctx, meta, kind::RESUME, None, details);
    reply(app, row.id).await
}

/// A resume's growth or start the runner refused. Its `conflict` may be a guest an
/// environment's `PUT` sealed and never committed (K-97): the guest is asked for, under the
/// resume's turn, and only a guest that says `sealed` makes the resume `broker_refused`. Any
/// other end of that ask leaves the conflict's own mapping (`broker_internal`); a `not_found`
/// of the ask marks nothing gone. A start that carried the client's own capabilities
/// (`own_part`) has the gateway's refusal of them as its own answer
/// ([`runner::own_refusal`]), as a refused grant's is; every other answer is mapped as ever.
#[allow(clippy::too_many_arguments)]
async fn resume_refused(app: &App, meta: &mut Meta, row: &Row, runner: &runner::Runner, vm_id: &str, e: RunnerError, what: &'static str, own_part: Option<&runner::OwnBody>) -> BrokerError {
    if own_part.is_some() {
        if let Some(e) = runner::own_refusal(&e, &row.client, &row.name, &runner.name, "a resume") {
            return e;
        }
    }
    if let RunnerError::Refused { status, code, message, .. } = &e {
        // A disk grown past the host's limit outside the runner (or under a higher limit
        // before): the guest cannot boot here. The broker's own refusal, with the numbers.
        if code == "disk_too_big" {
            warn!(runner_status = status, code = "disk_too_big", what, "the runner refused a start whose disk is over the host's limit for a disk");
            return runner::disk_too_big_refusal(&row.name, message);
        }
        // A process of the last session survived SIGKILL and holds the slot: only the
        // operator's restart lifts it. The sentence says which act was refused.
        if code == "slot_kept" {
            warn!(runner_status = status, what, "the runner refused the call: a process of a last session survived its kill and holds the slot");
            return match what {
                "a growth of its disk" => runner::slot_kept_grow(&row.name),
                _ => runner::slot_kept_start(&row.name),
            };
        }
    }
    if matches!(&e, RunnerError::Refused { code, .. } if code == "conflict") {
        if let Ok(g) = meta.timings.timed("runner", runner.get(vm_id)).await {
            if g.sealed {
                // Never started again: no boot to settle (HS-251).
                let _ = app.db().conn.execute("UPDATE sandboxes SET boot_asked_ms = NULL WHERE id = ?1", params![row.id]);
                return BrokerError::refused(format!(
                    "{}'s guest was sealed by an environment PUT that did not finish; send the PUT again, or delete the sandbox",
                    row.name
                ));
            }
        }
    }
    app.runner_err(row, e, "a resume")
}

/// A resume's place in `Db::resuming`, given up when this is dropped, however
/// the resume ends (an error, a panic, or its row written).
struct Resuming<'a>(&'a App, i64, u64, Option<String>, bool, bool);

impl Drop for Resuming<'_> {
    fn drop(&mut self) {
        let client = {
            let mut db = self.0.db();
            db.resuming.remove(&self.1).map(|(client, _)| client)
        };
        if let (Some(client), false) = (client, self.4) {
            if self.5 {
                self.0.room_freed_by(&client, self.3.as_deref(), Some(self.2));
            } else if self.0.cfg.clients.contains_key(&client) {
                let budget = self.0.cfg.budget_name(&client);
                self.0.waiting.wake_head(&crate::waiting::WaitFor::Running(budget.to_string()), Some(self.2));
            }
        }
    }
}

/// A call open on a sandbox that is no stream (`Finish` has a stream's): counted from `begin`
/// until this is dropped, however the call ends, so the sweep's idle rule sees it (`busy`).
struct InUse<'a>(&'a App, i64);

impl<'a> InUse<'a> {
    fn begin(app: &'a App, id: i64) -> Self {
        app.begin_use(id);
        InUse(app, id)
    }
}

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        self.0.end_use(self.1);
    }
}

/// The sandbox's lock, and its row read again once the lock is held: a call
/// that had it first may have changed the row, or deleted it.
async fn locked(ctx: &Ctx, row: &Row) -> Result<(OwnedMutexGuard<()>, Row), BrokerError> {
    let held = ctx.app.lock(row.id).await;
    Ok((held, ctx.app.own(&ctx.client, &row.name)?))
}

/// The sandbox's running session, or `broker_not_running`.
fn session(row: &Row) -> Result<String, BrokerError> {
    match (row.status.as_str(), row.session_id.as_deref(), row.vm_id.as_deref()) {
        ("running", Some(sid), Some(_)) => Ok(sid.to_string()),
        (_, _, _) => Err(BrokerError::not_running(row)),
    }
}

/// A session from before the broker kept its start and expiry: reads the guest and records
/// them. A guest that is not `running` (ended, or stopping) is `broker_not_running`, and
/// nothing is recorded.
async fn fill_legacy_times(app: &App, row: &Row) -> Result<(), BrokerError> {
    if row.started_ms.is_some() && row.expires_ms.is_some() {
        return Ok(());
    }
    let id = row.vm_id.clone().ok_or_else(BrokerError::internal)?;
    let g = app
        .runner_of(row)?
        .get(&id)
        .await
        .map_err(|e| app.runner_err(row, e, "a read of the session"))?;
    if g.state != "running" {
        return Err(BrokerError::not_running(row));
    }
    app.db().conn.execute(
        "UPDATE sandboxes SET started_ms = ?1, expires_ms = ?2 WHERE id = ?3",
        params![g.started_ms, g.deadline_ms, row.id],
    )?;
    Ok(())
}

/// How much longer the running session may be extended. A session's whole
/// lifetime, from its start to its expiry across every extend, stays within
/// the client's `timeout_max_ms`; a resume starts a new session and a new
/// lifetime. With no room left, `broker_quota` (`cap: lifetime`). The caller has run
/// `fill_legacy_times` and checked the session has not already expired.
async fn lifetime_left(app: &App, row: &Row) -> Result<Option<u64>, BrokerError> {
    let now = app.row(row.id)?;
    let (Some(start), Some(end)) = (now.started_ms, now.expires_ms) else {
        return Err(BrokerError::upstream(
            "the runner didn't say when the session started or times out",
        ));
    };
    // No `timeout_max_ms` (a trusted client's): no room to compute; the runner's
    // `max_lifetime_secs` bounds the deadline and its `too_long` says so.
    let Some(max) = app.client(&row.client).timeout_max_ms() else { return Ok(None) };
    let max = max as i64;
    match max - (end - start) {
        left if left > 0 => Ok(Some(left as u64)),
        _ => Err(BrokerError::quota_cap(
            format!(
                "{}'s session has reached its maximum lifetime of {max} ms (timeout_max_ms); {}",
                row.name,
                match row.persistent {
                    true => "stop and resume it to start a new session",
                    false => "a stop and resume starts a new session, but only a persistent sandbox can be resumed",
                }
            ),
            cap::LIFETIME,
            None,
        )),
    }
}

/// A command object, as `GET …/commands/{id}` and the list answer. `timed_out` is there,
/// `true` or `false`, once the command has ended; a running command's object has no
/// `timed_out` (its `exit_code` is null).
pub(crate) fn command_object(c: &CmdRow) -> Value {
    let mut v = json!({
        "id": c.id, "status": c.status, "exit_code": c.exit_code, "signal": c.signal,
        "capped": c.capped, "log_full": c.log_full, "oom": c.oom,
        "started_at": c.started_ms.map(rfc3339_ms), "ended_at": c.ended_ms.map(rfc3339_ms),
    });
    if c.status != "running" {
        v["timed_out"] = json!(ended_timed_out(c));
    }
    v
}

/// Whether a command's end says `timed_out`: it still ran, as far as the broker knew, when
/// its `timeout_ms` passed (`App::mark_timed_out`), and its end is written now. The mark
/// does not say what wrote the end, which is reported as always: SIGKILL's, the main
/// process's own exit code if only its output was held open (by a child), or `lost`.
pub(crate) fn ended_timed_out(c: &CmdRow) -> bool {
    c.timed_out && c.status != "running"
}

/// A command's last stream line; `timed_out` is always on it, `true` or `false`.
fn exit_line(c: Option<&CmdRow>, code: Option<i64>, duration_ms: Option<i64>) -> Value {
    json!({"exit_code": code, "duration_ms": duration_ms, "timed_out": c.is_some_and(ended_timed_out)})
}

fn command_list(app: &App, row: &Row) -> Result<Response, BrokerError> {
    let cmds = app.db().commands_of(row.id)?;
    let all: Vec<Value> = cmds.iter().map(command_object).collect();
    Ok(Json(json!({"commands": all})).into_response())
}

/// `GET …/commands/{id}/logs`: `attach` from 0 or the last `tail_bytes`,
/// streamed as ND-JSON lines, then the exit line if it ended (while it runs,
/// the stream follows it).
async fn logs(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    cid: String,
    q: &Query,
) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let tail = match q.get("tail_bytes") {
        None => None,
        Some(s) => Some(s.parse::<u64>().map_err(|_| BrokerError::bad("tail_bytes is a whole number of bytes"))?),
    };
    // `follow=false` (HS-169): what there is now, then the end of the stream. Anything but
    // `true` and `false` is a bad request; no key is `true`, today's behaviour.
    let follow = match q.get("follow") {
        None | Some("true") => true,
        Some("false") => false,
        Some(_) => return Err(BrokerError::bad("follow is true or false")),
    };
    let attach = proto::Attach { id: cid.clone(), offset: tail.is_none().then_some(0), tail };
    // Streamed until the command ends: a long call. It only reads, so a
    // hang-up before the client answers drops it.
    let slot = app.long_call(&ctx.client)?;
    let app2 = app.clone();
    let row2 = row.clone();
    let opened = async move {
        let mut ag = open_agent_raw(&app2, &row2).await?;
        let attached: proto::Attached = ag.roundtrip(ty::ATTACH, &attach, ty::ATTACHED).await?;
        Ok::<_, AgentError>((ag, attached))
    };
    let mut rx = meta.hangup.clone();
    let r: Option<Result<(Agent, proto::Attached), AgentError>> = tokio::select! {
        r = meta.timings.timed("exec", opened) => Some(r),
        _ = async { while rx.changed().await.is_ok() {} } => None,
    };
    let (ag, attached) = match r {
        Some(Ok(v)) => v,
        // The daemon's log is the guest's alone: no daemon configured, none started (or a
        // guest from before the daemon's log, which has no such id) is a command unknown.
        Some(Err(AgentError::Refused { code, .. })) if code == proto::code::NO_SUCH_COMMAND && cid == proto::DAEMON_ID => {
            return Err(BrokerError::no_daemon())
        }
        // Logs the agent pruned (or never kept: a plain exec's) are gone;
        // the command's object stays in the table.
        Some(Err(AgentError::Refused { code, .. })) if code == proto::code::NO_SUCH_COMMAND => {
            return Err(BrokerError::logs_gone(
                "the guest no longer keeps this command's logs (it keeps the 64 most recent, and 256 MiB of them)",
            ))
        }
        Some(Err(e)) => return Err(on_guest(app, e, row, "a logs read")),
        // The hang-up: no answer to give.
        None => return Err(BrokerError::client_gone()),
    };
    // A snapshot of a command that still runs ends once the bytes the agent said it had at the
    // attach have come (`size` less where they start), with `{"running": true}`; one that has
    // ended is read as always, and ends with its exit line.
    let snapshot = (!follow && attached.running).then(|| attached.size.saturating_sub(attached.offset));
    Ok(lines(ctx, row, &cid, ag, 0, slot, None, Kind::Logs { follow }, snapshot))
}

/// `GET …/console`, `?tail_bytes=N` (SPEC.md, *The console*): the sandbox's serial console
/// as the runner keeps it, a snapshot, in a command's line shapes: `{"stream": "console",
/// "data"}` lines, then `{"cut": bool}`, the last line, which a stream that broke lacks. The
/// caller's own sandbox alone (another client's is none): one it can see, or one deleted whose
/// `logs_until` has not passed. A read of what the runner should keep and does not (its pool
/// dropped it early) is `broker_logs_gone`. A long call, as a file read is. The bytes are
/// guest content: passed on, never logged, never in a notice.
async fn console(ctx: &Ctx, meta: &mut Meta, name: &str, q: &Query) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    if !rules::valid_id(name) {
        return Err(BrokerError::bad("names must match ^[A-Za-z0-9_-]+$"));
    }
    let tail = match q.get("tail_bytes") {
        None => None,
        Some(s) => Some(s.parse::<u64>().map_err(|_| BrokerError::bad("tail_bytes is a whole number of bytes"))?),
    };
    let row = app
        .db()
        .one(
            &format!("agent = ?1 AND name = ?2 AND ({VISIBLE} OR (status = 'deleted' AND logs_until > ?3))"),
            params![&*ctx.client, name, now()],
        )?
        .ok_or_else(|| BrokerError::not_found("sandbox"))?;
    meta.sandbox = Some(row.name.clone());
    // A read of what a gone or deleted sandbox left is no use of it: not touched, as a network
    // read's is not (its last_used then dates its network counts' drop, HS-59).
    if row.status != "deleted" && row.status != "gone" {
        app.touch(row.id);
    }
    let id = row.vm_id.clone().ok_or_else(|| BrokerError::not_found("sandbox"))?;
    let runner = app.runner_of(&row)?;
    let slot = app.long_call(&ctx.client)?;
    let read = meta
        .timings
        .timed("runner", async { unless_gone(&meta.hangup, runner.console(&id, tail)).await })
        .await;
    let con = match read {
        None => return Err(BrokerError::client_gone()),
        Some(Ok(c)) => c,
        Some(Err(crate::runner::RunnerError::Refused { status, code, .. })) if code == "not_found" => {
            return Err(console_not_found(&row, status))
        }
        // A read changes nothing, whatever the runner says: never `runner_err`, whose
        // `not_found` marks the row gone.
        Some(Err(e)) => return Err(crate::runner::map_err(e, "a console read")),
    };
    Ok(console_lines(ctx, &row, con, slot))
}

/// `GET /v1/sandboxes/{name}/network` (HS-59, ADR-0010): the names its proxy granted and
/// refused and its capabilities' counts, in the audit's `session` shapes, with `live`. A
/// sandbox the runner has (starting, running, stopped) is read from the runner: a running
/// session's counts now, else its last session's. One gone or deleted is answered from the
/// last session's its end kept on the row, until its `logs_until` (the console's gate and
/// refusals). Guest-chosen strings, kept as the audit keeps them and never logged. A read
/// changes nothing: never `runner_err`, whose `not_found` marks the row gone.
async fn network(ctx: &Ctx, meta: &mut Meta, name: &str) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    if !rules::valid_id(name) {
        return Err(BrokerError::bad("names must match ^[A-Za-z0-9_-]+$"));
    }
    let row = app
        .db()
        .one(
            &format!("agent = ?1 AND name = ?2 AND ({VISIBLE} OR (status = 'deleted' AND logs_until > ?3))"),
            params![&*ctx.client, name, now()],
        )?
        .ok_or_else(|| BrokerError::not_found("sandbox"))?;
    meta.sandbox = Some(row.name.clone());
    if row.status == "gone" || row.status == "deleted" {
        return kept_network(app, &row);
    }
    app.touch(row.id);
    let id = row.vm_id.clone().ok_or_else(|| BrokerError::not_found("sandbox"))?;
    let runner = app.runner_of(&row)?;
    // A read the runner answers may wait for a session's end (two minutes at the most): a
    // long call, as the console's is, so a client cannot stack them.
    let _slot = app.long_call(&ctx.client)?;
    let read = meta
        .timings
        .timed("runner", async { unless_gone(&meta.hangup, runner.network(&id)).await })
        .await;
    match read {
        None => Err(BrokerError::client_gone()),
        Some(Ok(n)) if n.counts_lost => Err(BrokerError::logs_gone(
            "the host lost the network counts of this sandbox's last session: its runner restarted while it ran, or its proxy or the capability gateway did not give them at its end",
        )),
        Some(Ok(n)) => Ok(network_answer(n.live, &n.names, &n.caps)),
        Some(Err(RunnerError::Refused { status, code, .. })) if code == "not_found" => {
            if row.logs_until.is_some_and(|u| u > now()) {
                // Ended for good, its guest deleted under the read: what its end kept.
                return kept_network(app, &row);
            }
            if row.status == "starting" {
                // A create the runner has not taken yet: no session so far.
                return Ok(network_answer(false, &Value::Null, &Value::Null));
            }
            warn!(
                sandbox = %row.name,
                runner_status = status,
                "the runner answered not_found to a network read of a sandbox the table has: a runner from before the network call (it is served once the runner restarts), or a guest that has just ended (the sweep will see)"
            );
            Err(BrokerError::runner_failed(status, "not_found", "a network read"))
        }
        Some(Err(e)) => Err(crate::runner::map_err(e, "a network read")),
    }
}

/// A sandbox's last session's network counts as its end kept them on the row: until its
/// `logs_until`, past which it is none; `broker_logs_gone` when its end kept none (a guest the
/// runner lost, or an end before HS-59).
fn kept_network(app: &App, row: &Row) -> Result<Response, BrokerError> {
    if !row.logs_until.is_some_and(|u| u > now()) {
        return Err(BrokerError::not_found("sandbox"));
    }
    let kept = app.db().network_of(row.id)?.and_then(|s| serde_json::from_str::<Value>(&s).ok());
    match kept {
        Some(v) => Ok(network_answer(false, &v["names"], &v["caps"])),
        None => Err(BrokerError::logs_gone("the host keeps no network counts of this sandbox's last session")),
    }
}

/// The answer: `names` and `caps` kept as the audit's `session` row keeps them (name-shaped
/// keys, closed words, whole counts, within its byte bounds), whatever gave them.
fn network_answer(live: bool, names: &Value, caps: &Value) -> Response {
    let names = crate::audit::fit(crate::audit::names(names).0, crate::audit::NAMES_BYTES_MAX);
    let caps = crate::audit::fit(crate::audit::caps(caps).0, crate::audit::CAPS_BYTES_MAX);
    Json(json!({"live": live, "names": names, "caps": caps})).into_response()
}

/// The runner's `not_found` to a console read, answered without touching the row: a read
/// never marks a sandbox gone or ends it. A sandbox whose `logs_until` is still to come
/// ended for good and its console was to be kept: the host dropped it (its pool's room), or
/// never had it to keep (a guest that vanished, a runner from before the console). A
/// sandbox that is gone or deleted (past its time, as the gate let through) is none. A
/// sandbox the table has as live is the runner's failure: one built before the console call
/// answers every guest so, and a guest that has just vanished the sweep will mark gone.
fn console_not_found(row: &Row, status: u16) -> BrokerError {
    if row.logs_until.is_some_and(|u| u > now()) {
        return BrokerError::logs_gone("the host no longer keeps this sandbox's console: it keeps the most recent within its room");
    }
    if row.status == "gone" || row.status == "deleted" {
        return BrokerError::not_found("sandbox");
    }
    warn!(
        sandbox = %row.name,
        runner_status = status,
        "the runner answered not_found to a console read of a sandbox the table has: a runner from before the console call (it is served once the runner restarts), or a guest that has just ended (the sweep will see)"
    );
    BrokerError::runner_failed(status, "not_found", "a console read")
}

/// The console's bytes as lines: each piece the runner sends, decoded as a command's output
/// is ([`take_text`], an incomplete character carried to the next), then the rest of the
/// carry and the `cut` line. A body that breaks off ends the stream without its last line.
fn console_lines(ctx: &Ctx, row: &Row, con: crate::runner::Console, slot: tokio::sync::OwnedSemaphorePermit) -> Response {
    struct State {
        con: crate::runner::Console,
        carry: Vec<u8>,
        ended: bool,
        fin: Finish,
    }
    let line = |v: Value| {
        let mut b = serde_json::to_vec(&v).expect("a line serializes");
        b.push(b'\n');
        Bytes::from(b)
    };
    let fin = Finish::new(ctx, "console", row, 0, slot);
    let state = State { con, carry: Vec::new(), ended: false, fin };
    let s = futures_util::stream::unfold(state, move |mut st| async move {
        if st.ended {
            return None;
        }
        loop {
            let out = match st.con.next().await {
                Some(Ok(piece)) => {
                    let text = take_text(&mut st.carry, &piece);
                    if text.is_empty() {
                        continue;
                    }
                    line(json!({"stream": "console", "data": text}))
                }
                None => {
                    st.ended = true;
                    let rest = std::mem::take(&mut st.carry);
                    let mut b = Vec::new();
                    if !rest.is_empty() {
                        b.extend_from_slice(&line(json!({"stream": "console", "data": String::from_utf8_lossy(&rest)})));
                    }
                    b.extend_from_slice(&line(json!({"cut": st.con.cut})));
                    Bytes::from(b)
                }
                Some(Err(e)) => {
                    st.ended = true;
                    let (category, status) = e.shape();
                    warn!(sandbox = %st.fin.sandbox, category, status = status.unwrap_or(0), "a console read broke off: its stream ends without its last line");
                    return Some((Err(std::io::Error::other("the runner's console broke off")), st));
                }
            };
            st.fin.sent += out.len() as u64;
            return Some((Ok::<Bytes, std::io::Error>(out), st));
        }
    });
    streamed(Body::from_stream(s), "application/x-ndjson")
}

/// What a `Lines` stream is: an attached command's (`plain` on a guest whose
/// workspace cannot keep a detached command's log), or a logs read (`follow`,
/// as the request asked it — the guest's `attached.running` is no proof of it).
#[derive(Clone, Copy)]
enum Kind {
    Cmd { plain: bool },
    Logs { follow: bool },
}

/// Written when a streamed response ends, however it ends: the event, the
/// sandbox released for the idle rule, and the client's long-call slot freed.
struct Finish {
    app: Arc<App>,
    client: Arc<str>,
    op: &'static str,
    row_id: i64,
    sandbox: String,
    bytes_in: u64,
    sent: u64,
    exit: Option<i64>,
    /// A plain exec's command (a guest whose workspace keeps no log): its
    /// connection is its life, so a stream that ends before its exit (the
    /// client hung up) leaves it ended, `lost`.
    plain_cmd: Option<String>,
    /// File transfer audit is finalized on completion or client disconnect.
    file_audit: Option<(String, bool)>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl Finish {
    fn new(
        ctx: &Ctx,
        op: &'static str,
        row: &Row,
        bytes_in: u64,
        slot: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        ctx.app.begin_use(row.id);
        let (app, client, sandbox) = (ctx.app.clone(), ctx.client.clone(), row.name.clone());
        Finish {
            app,
            client,
            op,
            row_id: row.id,
            sandbox,
            bytes_in,
            sent: 0,
            exit: None,
            plain_cmd: None,
            file_audit: None,
            _slot: slot,
        }
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        if let Some(c) = &self.plain_cmd {
            self.app.end_command(c, None, None, false, false, false, true);
        }
        if let Some((path, complete)) = &self.file_audit {
            let mut details = serde_json::Map::new();
            crate::audit::put(&mut details, "path", path);
            details.insert("size".into(), json!(self.sent));
            if !complete { details.insert("aborted".into(), json!(true)); }
            self.app.audit(&self.client, Some(&self.sandbox), kind::FILES_GET, None, Value::Object(details));
        }
        self.app.end_use(self.row_id);
        let sb = Some(self.sandbox.as_str());
        self.app.event(
            &self.client,
            self.op,
            sb,
            200,
            self.exit,
            self.bytes_in,
            self.sent,
        );
    }
}

fn streamed(body: Body, ctype: &'static str) -> Response {
    let mut r = Response::new(body);
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(ctype));
    r.extensions_mut().insert(Streamed);
    r
}

/// Whether a guest path is the agent's own directory under `/work`: `/work/.sb` itself or
/// anything beneath it (SEC-BOUND-02), as the agent's own `not_under_work` sees it: empty
/// segments and `.` dropped and `..` resolved, so `/work/./.sb`, `/work//.sb/cmd` and
/// `/work/x/../.sb` are refused as well as the plain form.
fn under_sb_dir(path: &str) -> bool {
    use std::path::Component;
    let mut parts: Vec<&std::ffi::OsStr> = vec![];
    for c in std::path::Path::new(path).components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(p) => parts.push(p),
            Component::Prefix(_) => return true,
        }
    }
    parts.len() >= 2 && parts[0] == "work" && parts[1] == ".sb"
}

/// A file's bytes from the agent's `data` frames, unbuffered. The agent
/// announced the file's `size`: a
/// transfer that ends without its `end` frame, that sends more than `size`,
/// that ends with less, or that stalls past the idle deadline is aborted the
/// same way (SEC-BOUND-03), never closed as a clean 200 that a client would
/// take for the whole file.
fn raw_stream(
    ctx: &Ctx,
    row: &Row,
    ag: Agent,
    slot: tokio::sync::OwnedSemaphorePermit,
    size: u64,
    path: String,
) -> Response {
    let mut finish = Finish::new(ctx, "files_get", row, 0, slot);
    finish.file_audit = Some((path, false));
    let fin = Arc::new(std::sync::Mutex::new(finish));
    let sandbox = row.name.clone();
    let deadline = tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT);
    let s = futures_util::stream::unfold((ag, 0u64, deadline), move |(mut ag, mut got, mut deadline)| {
        let (fin, sandbox) = (fin.clone(), sandbox.clone());
        async move {
            let broken = |why: &'static str, next: (Agent, u64, tokio::time::Instant)| {
                warn!(sandbox = %sandbox, why, "file read aborted; the body is broken off");
                Some((Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, why)), next))
            };
            if tokio::time::Instant::now() >= deadline {
                return broken("the guest stopped sending the file", (ag, got, deadline));
            }
            let frame = match tokio::time::timeout_at(deadline, ag.recv()).await {
                Ok(frame) => frame,
                Err(_) => return broken("the guest stopped sending the file", (ag, got, deadline)),
            };
            match frame {
                Ok(Some((ty::DATA, payload))) => {
                    if got.saturating_add(payload.len() as u64) > size {
                        return broken("more bytes than the file's announced size", (ag, got, deadline));
                    }
                    let mut f = fin.lock().unwrap_or_else(|e| e.into_inner());
                    f.sent += payload.len() as u64;
                    drop(f);
                    got += payload.len() as u64;
                    if !payload.is_empty() {
                        deadline = tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT);
                    }
                    Some((Ok(Bytes::from(payload)), (ag, got, deadline)))
                }
                Ok(Some((ty::END, _))) => match got == size {
                    true => {
                        if let Some((_, complete)) = &mut fin.lock().unwrap_or_else(|e| e.into_inner()).file_audit {
                            *complete = true;
                        }
                        None
                    }
                    false => broken("fewer bytes than the file's announced size", (ag, got, deadline)),
                },
                // The connection closed before the file's end: a guest that went, or one that
                // would not finish. Never a clean end of a 200.
                Ok(None) => broken("the connection closed before the file's end", (ag, got, deadline)),
                Ok(Some((ty::ERROR, payload))) => {
                    let e = agent::error_of(&payload).map(|e| e.code).unwrap_or_default();
                    // The agent's word if it is shaped like one: never a guest's own text as a log field.
                    warn!(sandbox = %sandbox, code = agent::word(&e), "the agent refused mid-read; the body is aborted");
                    Some((Err(std::io::Error::other("the agent refused")), (ag, got, deadline)))
                }
                Ok(Some(_)) | Err(_) => Some((Err(std::io::Error::other("a broken transfer")), (ag, got, deadline))),
            }
        }
    });
    streamed(Body::from_stream(s), "application/octet-stream")
}

/// How many bytes at the end of `b` are the start of a UTF-8 sequence that
/// the next frame may finish: a lead byte (and its continuation bytes so
/// far) short of its length. Anything else is decoded now.
fn incomplete_tail(b: &[u8]) -> usize {
    for back in 1..=b.len().min(3) {
        let c = b[b.len() - back];
        if c & 0xC0 == 0x80 {
            continue; // a continuation byte: its lead is further back
        }
        let need = match c {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return 0,
        };
        return if back < need { back } else { 0 };
    }
    0
}

/// A stream's next frame as text: the bytes carried from its frame before,
/// then this one's, decoded as UTF-8 up to an incomplete sequence at the end,
/// which is carried to the next frame (so a line never splits a character).
/// Invalid bytes become U+FFFD. Empty when the frame held only a part of a
/// character.
fn take_text(carry: &mut Vec<u8>, payload: &[u8]) -> String {
    carry.extend_from_slice(payload);
    let cut = carry.len() - incomplete_tail(carry);
    let text = String::from_utf8_lossy(&carry[..cut]).into_owned();
    carry.drain(..cut);
    text
}

/// Translates the agent's output frames into the broker's lines: one
/// `{"stream","data"}` per frame, then a last `{"exit_code","duration_ms"}`
/// or `{"error"}`. The bytes are decoded as UTF-8 with an incomplete sequence
/// at a frame's end carried to that stream's next frame, so a line never
/// splits a character; invalid bytes become U+FFFD. A line may still split an
/// escape sequence or a text line (a client joins lines before it strips).
/// Only the envelope is made here; the data passes through unread.
struct Lines {
    agent: Agent,
    /// The sandbox and the command, for timeouts and the record.
    app: Arc<App>,
    client_name: Arc<str>,
    sandbox: String,
    cid: String,
    /// The bytes of an unfinished character, per stream (stdout, stderr).
    carry: [Vec<u8>; 2],
    out: VecDeque<Bytes>,
    done: bool,
    /// The next line would pass the cap.
    pending_cap: bool,
    stream_capped: bool,
    cap: u64,
    started: Instant,
    fin: Finish,
    /// When a plain command's `timeout_ms` is up (a detached command is
    /// killed by the broker's own timer).
    deadline: Option<Instant>,
    kill_sent: bool,
    /// Idle deadline for draining output after a command finishes or following the daemon log.
    end_read_deadline: Option<tokio::time::Instant>,
    kind: Kind,
    /// A snapshot of a running command's log (`follow=false`): the output bytes still to come
    /// before the stream ends with `{"running": true}`. `None`: a follow.
    snapshot_left: Option<u64>,
}

fn nd(v: &Value) -> Bytes {
    Bytes::from(format!("{v}\n"))
}

impl Lines {
    fn last(&mut self, v: Value) {
        let line = nd(&v);
        self.fin.sent += line.len() as u64;
        self.out.push_back(line);
        self.done = true;
    }

    fn fail(&mut self, e: BrokerError) {
        self.last(e.body());
    }

    /// One frame of output: one line, with an incomplete character carried
    /// to the stream's next frame. A line that would pass the cap is not
    /// sent: the stream is cut there.
    fn output(&mut self, stream: &'static str, payload: &[u8]) {
        if self.pending_cap || self.stream_capped || self.done {
            return;
        }
        let i = usize::from(stream == "stderr");
        let text = take_text(&mut self.carry[i], payload);
        self.line(stream, &text);
        if let Some(left) = self.snapshot_left.as_mut() {
            *left = left.saturating_sub(payload.len() as u64);
        }
        self.snapshot_end();
    }

    /// A snapshot of a running command has all it was to have: the stream ends, with the one
    /// line that says the command did not (`{"running": true}`).
    fn snapshot_end(&mut self) {
        if self.snapshot_left == Some(0) && !self.done && !self.pending_cap {
            self.flush_carry();
            if !self.pending_cap {
                self.last(json!({"running": true}));
            }
        }
    }

    fn line(&mut self, stream: &str, text: &str) {
        if text.is_empty() || self.pending_cap || self.stream_capped {
            return;
        }
        let l = nd(&json!({"stream": stream, "data": text}));
        if self.fin.sent + l.len() as u64 > self.cap {
            self.pending_cap = true;
            return;
        }
        self.fin.sent += l.len() as u64;
        self.out.push_back(l);
    }

    /// A character left unfinished at the stream's end: U+FFFD, a line of
    /// its own, before the last line.
    fn flush_carry(&mut self) {
        for (i, stream) in ["stdout", "stderr"].into_iter().enumerate() {
            let rest = std::mem::take(&mut self.carry[i]);
            if !rest.is_empty() {
                let text = String::from_utf8_lossy(&rest).into_owned();
                self.line(stream, &text);
            }
        }
    }

    /// A logs read ends at the cap; a command stream keeps draining until exit.
    fn capped(&mut self) {
        let l = [("client", &*self.client_name), ("op", self.fin.op)];
        self.app.metrics.inc("hostside_stream_truncated_total", &l);
        if matches!(self.kind, Kind::Logs { .. }) {
            let who = if self.cid == proto::DAEMON_ID { "the daemon" } else { "the command" };
            warn!(sandbox = %self.sandbox, cap = self.cap, "a logs read was cut at the byte cap");
            let msg = format!("output cut at {} bytes; the read ended ({who} was not touched)", self.cap);
            self.last(json!({"error": {"code": "broker_stream_cap", "message": msg}}));
        } else {
            warn!(sandbox = %self.sandbox, cap = self.cap, "command output stopped at the byte cap; the command continues");
            self.stream_capped = true;
        }
    }

    fn plain(&self) -> bool {
        matches!(self.kind, Kind::Cmd { plain: true })
    }

    /// The agent's next frame. A detached-backed command's is read for as long as its row says
    /// `running` (`App::while_running`): `None` once it does not, its end written by another
    /// hand (the watcher's `lost` after a SIGKILL, a stop), so a stream never hangs on a guest
    /// that will not speak past its command's end (SEC-BOUND-01). A plain exec has no watcher:
    /// its connection is its life.
    async fn recv(&mut self) -> Option<Result<Option<(u8, Vec<u8>)>, AgentError>> {
        let is_logs = matches!(self.kind, Kind::Logs { .. });
        let follow = matches!(self.kind, Kind::Logs { follow: true });
        // Only a follow of the daemon log is the client's own open-ended call on a service
        // that may stay quiet for hours: no idle deadline, as before (the client ends it).
        // A `follow=false` read of it is a snapshot like any other.
        if self.plain() || (follow && self.cid == proto::DAEMON_ID) {
            return Some(self.agent.recv().await);
        }
        if self.end_read_deadline.is_none() {
            // Any non-follow logs read is its idle deadline's, not the row's `running` and
            // not the guest's `attached.running` (root in the guest can say either): a
            // snapshot of a command that runs, one the guest claims has ended, and a daemon
            // log's snapshot are all bounded, and a read that keeps receiving non-empty
            // frames resets the deadline as it drains (SEC-BOUND-01).
            let snapshot = matches!(self.kind, Kind::Logs { follow: false });
            if !snapshot {
                if let Some(frame) = self.app.while_running(&self.cid, self.fin.row_id, self.agent.recv()).await {
                    return Some(frame);
                }
                let row = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
                let finished = if is_logs {
                    // Historical logs drain with an idle deadline, including untracked logs.
                    row.as_ref().is_none_or(|c| c.status == "finished")
                } else {
                    row.is_some_and(|c| c.status == "finished")
                };
                if !finished {
                    return None;
                }
            }
            self.end_read_deadline = Some(tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT));
        }
        let deadline = self.end_read_deadline?;
        let why = if is_logs { "logs output" } else { "command output after its end" };
        if tokio::time::Instant::now() >= deadline {
            return Some(Err(AgentError::TimedOut(why)));
        }
        match tokio::time::timeout_at(deadline, self.agent.recv()).await {
            Ok(frame) => {
                if !self.stream_capped
                    && !self.pending_cap
                    && matches!(&frame, Ok(Some((ty::STDOUT | ty::STDERR, payload))) if !payload.is_empty())
                {
                    self.end_read_deadline = Some(tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT));
                }
                Some(frame)
            }
            Err(_) => Some(Err(AgentError::TimedOut(why))),
        }
    }

    /// A plain exec that did not say its `exit` within `KILL_END_WAIT` of its SIGKILL: the
    /// command is lost, its row ended here, and the stream ends with that said.
    async fn abort_lost(&mut self) {
        warn!(sandbox = %self.sandbox, cmd = %self.cid, "a command did not end within KILL_END_WAIT of its SIGKILL; it is lost");
        self.app.end_command(&self.cid, None, None, false, false, false, true);
        self.fail(BrokerError::upstream("the command did not end after its SIGKILL; it is lost"));
    }

    /// A detached-backed command whose row ended while this stream read it: the table's exit
    /// if there is one, else an error line. Nothing is read from the agent after it.
    async fn ended_elsewhere(&mut self) {
        self.flush_carry();
        if self.pending_cap {
            self.pending_cap = false;
            self.capped();
            if self.done { return; }
        }
        let c = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
        match c {
            Some(c) if c.status == "finished" => {
                let d = c.ended_ms.zip(c.started_ms).map(|(e, s)| e - s);
                self.agent_capped(c.capped);
                self.fin.exit = c.exit_code;
                let mut line = exit_line(Some(&c), c.exit_code, d);
                if self.stream_capped || c.capped { line["capped"] = json!(true); }
                self.last(line);
            }
            _ => self.fail(BrokerError::upstream("the command ended before its end was read; it is lost")),
        }
    }

    /// A plain exec is killed on its own connection (`kill`); a detached
    /// command by `cmd_kill`, the first frame of a connection of its own (the
    /// one this stream reads looks for nothing).
    async fn kill_now(&mut self, signal: &str) {
        if self.plain() {
            let _ = self.agent.send_json(ty::KILL, &proto::Signal { signal: signal.into() }).await;
            return;
        }
        let k = proto::CmdKill { id: self.cid.clone(), signal: signal.into() };
        let app = self.app.clone();
        let r = async {
            let row = app.row(self.fin.row_id).map_err(|_| AgentError::Gone)?;
            let mut a = open_agent_raw(&app, &row).await?;
            a.roundtrip::<_, proto::Ok>(ty::CMD_KILL, &k, ty::OK).await
        }
        .await;
        if let Err(e) = r {
            // The shape of the failure alone (SEC-LOG-01): never the guest's own words.
            let (category, code, status) = e.shape();
            warn!(sandbox = %self.sandbox, cmd = %self.cid, category, code = code.unwrap_or("-"), status = status.unwrap_or(0),
                  "could not kill the command");
        }
    }

    /// Count an agent log cut once for a command stream, unless its own cap already did.
    fn agent_capped(&self, capped: bool) {
        if capped && !self.stream_capped && matches!(self.kind, Kind::Cmd { .. }) {
            let l = [("client", &*self.client_name), ("op", self.fin.op)];
            self.app.metrics.inc("hostside_stream_truncated_total", &l);
        }
    }

    /// The agent's `exit`: the last line, and the record.
    async fn exited(&mut self, payload: &[u8]) {
        self.flush_carry();
        let e = proto::parse::<proto::Exit>(payload).unwrap_or_default();
        let (code, signal, capped, log_full, oom, lost) = crate::exit_fields(&e);
        // The daemon is no row of the table: its end is the guest's word, said as it is.
        if self.cid == proto::DAEMON_ID {
            self.fin.exit = code;
            return self.last(json!({"exit_code": code, "duration_ms": null, "timed_out": false}));
        }
        if self.app.end_command(&self.cid, code, signal.as_deref(), capped, log_full, oom, lost) {
            self.app.touch(self.fin.row_id);
        }
        if self.pending_cap {
            self.pending_cap = false;
            self.capped();
            if self.done { return; }
        }
        self.agent_capped(capped);
        // A command's stream: the time it was followed; a logs read: the
        // command's own, as the table has it.
        let c = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
        let d = match self.kind {
            Kind::Cmd { .. } => Some(self.started.elapsed().as_millis() as i64),
            Kind::Logs { .. } => c.as_ref().and_then(|c| Some(c.ended_ms? - c.started_ms?)),
        };
        self.fin.exit = code;
        let mut line = exit_line(c.as_ref(), code, d);
        if self.stream_capped || capped { line["capped"] = json!(true); }
        self.last(line);
    }

    /// The connection ended without an `exit`: a plain exec's command died
    /// with it (lost); a detached one is the agent's, and its watcher has the
    /// last word, so the stream ends with the table's exit if there is one,
    /// or an error line.
    async fn gone(&mut self) {
            self.flush_carry();
        if self.pending_cap {
            self.pending_cap = false;
            self.capped();
            if self.done { return; }
        }
        if self.plain() {
            self.app.end_command(&self.cid, None, None, false, false, false, true);
            return self.fail(BrokerError::upstream("the sandbox's guest closed the connection before the command ended"));
        }
        let c = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
        match c {
            Some(c) if c.status == "finished" => {
                let d = c.ended_ms.zip(c.started_ms).map(|(e, s)| e - s);
                self.agent_capped(c.capped);
                self.fin.exit = c.exit_code;
                let mut line = exit_line(Some(&c), c.exit_code, d);
                if self.stream_capped || c.capped { line["capped"] = json!(true); }
                self.last(line);
            }
            _ => self.fail(BrokerError::upstream(
                "the sandbox's guest closed the connection before the command ended",
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lines(
    ctx: &Ctx,
    row: &Row,
    cid: &str,
    agent: Agent,
    bytes_in: u64,
    slot: tokio::sync::OwnedSemaphorePermit,
    deadline: Option<Instant>,
    kind: Kind,
    snapshot: Option<u64>,
) -> Response {
    let op = match kind {
        Kind::Cmd { .. } => "cmd",
        Kind::Logs { .. } => "logs",
    };
    let mut fin = Finish::new(ctx, op, row, bytes_in, slot);
    if matches!(kind, Kind::Cmd { plain: true }) {
        fin.plain_cmd = Some(cid.to_string());
    }
    let st = Lines {
        agent,
        app: ctx.app.clone(),
        client_name: ctx.client.clone(),
        sandbox: row.name.clone(),
        cid: cid.to_string(),
        carry: [Vec::new(), Vec::new()],
        out: VecDeque::new(),
        done: false,
        pending_cap: false,
        stream_capped: false,
        cap: ctx.app.cfg.limits.stream_byte_cap,
        started: Instant::now(),
        fin,
        deadline,
        kill_sent: false,
        end_read_deadline: None,
        kind,
        snapshot_left: snapshot,
    };
    let s = futures_util::stream::unfold(st, |mut st| async move {
        // A snapshot with nothing to come (a running command with no output so far).
        st.snapshot_end();
        loop {
            if let Some(b) = st.out.pop_front() {
                return Some((Ok::<Bytes, std::io::Error>(b), st));
            }
            if st.done {
                return None;
            }
            if st.pending_cap {
                st.pending_cap = false;
                st.capped();
                continue;
            }
            let deadline = st.deadline;
            let sleep = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = sleep, if st.deadline.is_some() => {
                    if st.kill_sent {
                        st.abort_lost().await;
                        continue;
                    }
                    st.kill_sent = true;
                    info!(sandbox = %st.sandbox, cmd = %st.cid, "a command reached its timeout_ms; killing it");
                    // Marked before the kill goes, as the broker's own timer does
                    // (`App::arm_timeout`).
                    st.app.mark_timed_out(&st.cid, st.fin.row_id);
                    st.kill_now("SIGKILL").await;
                    // The kill went, so the end is due now: a second deadline of `KILL_END_WAIT`
                    // (SEC-BOUND-01), past which a guest that has not said `exit` has the command lost.
                    st.deadline = Some(Instant::now() + crate::agent::waits(crate::KILL_END_WAIT));
                }
                frame = st.recv() => match frame {
                    None => st.ended_elsewhere().await,
                    Some(Ok(Some((ty::STDOUT, p)))) => st.output("stdout", &p),
                    Some(Ok(Some((ty::STDERR, p)))) => st.output("stderr", &p),
                    Some(Ok(Some((ty::EXIT, p)))) => st.exited(&p).await,
                    Some(Ok(Some((ty::ERROR, p)))) => {
                        // An `error` frame whose body does not read is a frame the protocol
                        // does not have, the guest speaking it: the same answer a bad frame
                        // the broker reads itself takes (`Agent::expect`'s), not the
                        // broker's own fault.
                        let e = agent::error_of(&p)
                            .map(|e| agent::map_word(&e.code, e.message, "a command's stream"))
                            .unwrap_or_else(|| {
                                agent::map_refusal(AgentError::Bad("an error that does not read"), "a command's stream")
                            });
                        st.fail(e);
                    }
                    Some(Ok(Some(_))) => {}
                    // A frame cut in two is the guest going mid-write: the same end a clean
                    // close takes (the carry flushed, a plain command lost, a detached one's
                    // table the last word). A whole-but-wrong frame is the guest speaking:
                    // the arm below.
                    Some(Ok(None)) | Some(Err(AgentError::Gone)) => st.gone().await,
                    Some(Err(e)) => st.fail(agent::map_refusal(e, "a command's stream")),
                },
            }
        }
    });
    streamed(Body::from_stream(s), "application/x-ndjson")
}

async fn notices(ctx: &Ctx, q: &Query) -> Result<Response, BrokerError> {
    let wait = match q.get("wait") {
        None => 0,
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| BrokerError::bad("wait is whole seconds"))?
            .min(NOTICE_WAIT_MAX),
    };
    let notify = &ctx.app.notify[&*ctx.client];
    let woken = notify.notified();
    tokio::pin!(woken);
    woken.as_mut().enable();
    let mut list = ctx.app.db().unacked(&ctx.client)?;
    if list.is_empty() && wait > 0 {
        let _ = tokio::time::timeout(Duration::from_secs(wait), woken).await;
        list = ctx.app.db().unacked(&ctx.client)?;
    }
    Ok(Json(json!({"notices": list})).into_response())
}

/// `/v1/status`, with the spec's stable keys. Caps that don't apply are null.
async fn status(ctx: &Ctx) -> Result<Response, BrokerError> {
    let (app, client) = (&ctx.app, &*ctx.client);
    let (a, b) = (app.client(client), app.cfg.budget(client));
    let members = app.cfg.budget_clients(client);
    let all: Vec<&str> = app.cfg.clients.keys().map(String::as_str).collect();
    let t = now();
    let (m, d) = (month(t), day(t));
    let (rows, disk_bytes, workspaces, protected, cpu, group_cpu, today, pool, environments) = {
        let db = app.db();
        // An environment holds a disk too: it counts in the workspaces and their bytes
        // (SPEC.md, *Caps and accounting*); a disk awaiting deletion counts in neither.
        let environments = db.env_count(client)?;
        let env_bytes = db.env_disk_mb(client)? << 20;
        let rows = db.rows(&format!("agent = ?1 AND {VISIBLE}"), params![client])?;
        let workspaces = rows
            .iter()
            .filter(|r| matches!(r.status.as_str(), "starting" | "running" | "stopped") && r.vm_id.is_some())
            .count();
        let protected = rows
            .iter()
            .filter(|r| r.protected && matches!(r.status.as_str(), "starting" | "running" | "stopped"))
            .count();
        let disk_bytes: i64 = rows
            .iter()
            .filter(|r| matches!(r.status.as_str(), "starting" | "running" | "stopped") && r.vm_id.is_some())
            .filter_map(|r| r.disk_mb)
            .map(|mb| mb << 20)
            .sum::<i64>()
            + env_bytes;
        (
            rows,
            disk_bytes,
            workspaces + environments as usize,
            protected,
            db.usage(&[client], &m)?,
            db.usage(&members, &m)?,
            db.usage(&members, &d)?,
            db.usage(&all, &m)?,
            environments,
        )
    };
    let live = live_map(app.as_ref(), &rows).await;
    let profiles = a.profile_names();
    // `None` for a trusted client that wrote no `widen`: no rule judges it, so none is shown.
    let rule = a.widen_rule().map(|w| match w {
        crate::config::Widen::TightenOnly => "tighten-only",
        crate::config::Widen::OwnProfiles => "own-profiles",
    });
    // The client's profiles that allow every host (BTreeMap keys: sorted). `deny-all` is none.
    let allow_all: Vec<&String> = a.profiles.keys().filter(|n| a.profile(n) == Some(Profile::AllowAll)).collect();
    // What the config says of each profile the client may name (`profiles`, above), in the config's
    // words: `allow` (the hosts, sorted), or `mode`; and `open_secs`, how long a sandbox on it may
    // keep the network open (the profile's own, else `[sweep] network_open_secs`), only where a limit is
    // enforced: not for a profile whose mode is `deny-all` (no network to close), and not at all when
    // the sweep does not run (`[sweep] interval_secs = 0`), which is what cuts a network.
    let profile_networks: serde_json::Map<String, Value> = profiles
        .iter()
        .filter_map(|name| {
            let mut entry = serde_json::Map::new();
            match a.profile(name)? {
                Profile::DenyAll => {
                    entry.insert("mode".into(), json!("deny-all"));
                }
                Profile::AllowAll => {
                    entry.insert("mode".into(), json!("allow-all"));
                }
                Profile::Allow(hosts) => {
                    entry.insert("allow".into(), json!(hosts));
                }
            }
            if app.cfg.sweep.interval_secs > 0 && !entry.get("mode").is_some_and(|m| m == "deny-all") {
                entry.insert("open_secs".into(), json!(app.cfg.open_limit(client, name)));
            }
            Some((name.clone(), Value::Object(entry)))
        })
        .collect();
    let mut answer = json!({
        // What the host runs, the broker's own: its version and, if the build was stamped, the
        // commit it was built from (null if not). Both keys are always there, for every client.
        "version": crate::build_stamp::VERSION,
        "commit": crate::build_stamp::commit(),
        // What its sandboxes run on (HS-257), as the sweep last read the runner's health: the
        // architecture and the image's hash, null without a reading.
        "arch": app.runner_arch(app.cfg.runner(client)),
        "base": app.runner_image(app.cfg.runner(client)),
        "client": client,
        // The stable key keeps its name; a client with no budget has none.
        // `budget` is the config's word (2026-12-06), beside it, the same value.
        "cap_group": a.budget,
        "budget": a.budget,
        "profile_rule": rule,
        "profiles": profiles,
        "allow_all_profiles": allow_all,
        "profile_networks": profile_networks,
        // Names only: a grant's scope and limits are the gateway's to show.
        // BTreeMap keys are sorted; a set's list is sorted and deduplicated.
        "grants": a.grants.keys().collect::<Vec<_>>(),
        "grant_sets": a.grant_sets.iter().map(|(set, names)| {
            let mut names: Vec<&String> = names.iter().collect();
            names.sort();
            names.dedup();
            (set.clone(), json!(names))
        }).collect::<serde_json::Map<String, Value>>(),
        "default_grant_set": a.default_grant_set,
        "usage": {
            "cpu_ms": cpu,
            "group_cpu_ms": group_cpu,
            "group_cpu_ms_today": today,
            "pool_cpu_ms": pool,
            "disk_bytes": disk_bytes,
            "workspaces": workspaces,
            "protected": protected,
            "environments": environments,
        },
        "caps": {
            "cpu_ms_month": b.cpu_ms_month,
            "cpu_ms_day": b.cpu_ms_day,
            // No pool on the runner: reserved, always null.
            "cpu_ms_month_pool": Value::Null,
            "running": b.max_running,
            "vcpus_per_sandbox": b.vcpus(),
            // For a trusted client, a limit it left out is removed below.
            "timeout_max_ms": a.timeout_max_ms,
            "extend_max_ms": a.extend_max_ms,
            "upload_max_bytes": app.cfg.limits.upload_max_bytes,
            "stream_byte_cap": app.cfg.limits.stream_byte_cap,
            "persistent_allowed": a.persistent_allowed,
            "max_persistent": a.persistent_allowed.then_some(a.max_persistent),
            "protected_max": a.persistent_allowed.then_some(a.protected_max),
            // Each size under both its names (2026-12-06), the same value.
            "mem_mb_max": a.mem_mib_max,
            "disk_mb_max": a.disk_mib_max,
            "mem_mib_max": a.mem_mib_max,
            "disk_mib_max": a.disk_mib_max,
            "workspaces_max": app.cfg.workspaces_max(client),
            "environments_max": a.persistent_allowed.then(|| a.environments_max()),
        },
        "waiting": waiting_calls(app, client),
        "sandboxes": rows.iter().map(|r| object(r, live.get(&r.id), a.has_caps() || !r.grant_names().is_empty())).collect::<Vec<_>>(),
    });
    if a.trusted {
        // SPEC.md, *Trusted clients*, "What it shows": `trusted`, no `profile_rule` unless `widen`
        // is written, and each cap the client has no limit of its own for left out (a `null`
        // keeps its meaning: a cap that does not apply). A client without the key gets none of
        // this: its answer is as it was.
        let Value::Object(o) = &mut answer else { unreachable!("json! of an object") };
        o.insert("trusted".into(), json!(true));
        // Whether it may name host names of its own (SPEC.md, *A client's own hosts*).
        o.insert("own_hosts".into(), json!(a.may_name_own()));
        if rule.is_none() {
            o.remove("profile_rule");
        }
        if let Some(Value::Object(caps)) = o.get_mut("caps") {
            let keeps = a.persistent_allowed;
            let left_out: [(&[&str], bool); 9] = [
                (&["vcpus_per_sandbox"], app.cfg.vcpus_max(client).is_none()),
                (&["mem_mib_max", "mem_mb_max"], a.mem_mib_max().is_none()),
                (&["disk_mib_max", "disk_mb_max"], a.disk_mib_max().is_none()),
                (&["timeout_max_ms"], a.timeout_max_ms().is_none()),
                (&["extend_max_ms"], a.extend_max_ms().is_none()),
                (&["max_persistent"], keeps && a.max_persistent().is_none()),
                (&["protected_max"], keeps && a.protected_max().is_none()),
                (&["environments_max"], keeps && a.environments_max().is_none()),
                (&["workspaces_max"], app.cfg.workspaces_cap(client).is_none()),
            ];
            for (keys, out) in left_out {
                if out {
                    keys.iter().for_each(|k| drop(caps.remove(*k)));
                }
            }
        }
    }
    Ok(Json(answer).into_response())
}

/// `GET /v1/status`'s `waiting`: the client's own creates and resumes waiting for room, in
/// the order they arrived, each with how many calls are ahead of it in its queue.
fn waiting_calls(app: &App, client: &str) -> Vec<Value> {
    let at = |t: std::time::SystemTime| {
        rfc3339(t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64))
    };
    app.waiting
        .of_client(client)
        .into_iter()
        .map(|(e, ahead)| {
            // `wait_until` is the arrival plus `wait_ms` (kept on the monotonic clock).
            let wait = e.wait_until.saturating_duration_since(e.arrived_at);
            let mut o = Map::new();
            match &e.kind {
                crate::waiting::Kind::Create => o.insert("kind".into(), json!("create")),
                crate::waiting::Kind::Resume(name) => {
                    o.insert("kind".into(), json!("resume"));
                    o.insert("sandbox".into(), json!(name))
                }
            };
            o.insert("waits_for".into(), json!(e.waits_word()));
            o.insert("arrived_at".into(), json!(at(e.arrived_wall)));
            o.insert("wait_until".into(), json!(at(e.arrived_wall + wait)));
            o.insert("ahead".into(), json!(ahead));
            Value::Object(o)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{pct, shown_status, take_text, until_ms, Live};
    use crate::db::Row;

    /// Proposal 0016, `R-92`: an `until` in a request is the object's form, and only real times.
    #[test]
    fn until_ms_takes_the_objects_form_and_real_dates_only() {
        for t in [0_i64, 1_830_297_599_999, 1_835_481_599_000, 4_102_444_800_123] {
            assert_eq!(until_ms(&crate::rfc3339_ms(t)), Some(t), "{}", crate::rfc3339_ms(t));
        }
        assert_eq!(until_ms("2028-02-29T23:59:59Z"), Some(1_835_481_599_000));
        assert_eq!(until_ms("2028-02-29T23:59:59.5Z"), Some(1_835_481_599_500));
        assert_eq!(until_ms("2028-02-29T23:59:59.05Z"), Some(1_835_481_599_050));
        for bad in ["2027-02-29T00:00:00Z", "2100-02-29T00:00:00Z", "2027-04-31T00:00:00Z", "2027-00-10T00:00:00Z", "2027-01-00T00:00:00Z",
            "2027-01-01T24:00:00Z", "2027-01-01T00:00:60Z", "2027-01-01T00:00:00.Z", "2027-01-01T00:00:00.1234Z", "2027-01-01T00:00:00",
            "2027-01-01T00:00:00+00:00", "2027-01-01 00:00:00Z", "+027-01-01T00:00:00Z", "2027-01-01T00:00:00.-1Z"] {
            assert_eq!(until_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(pct("%2Fvercel%2Fsandbox").as_deref(), Some("/vercel/sandbox"));
        assert_eq!(pct("a+b%20c").as_deref(), Some("a b c"));
        assert_eq!(pct("%zz"), None);
        assert_eq!(pct("%2"), None);
    }

    fn row(status: &str) -> Row {
        Row {
            id: 1,
            name: "sw-assistant-1".into(),
            client: "assistant".into(),
            task: None,
            session_id: Some("s-1".into()),
            profile: "deny-all".into(),
            persistent: false,
            vcpus: 1,
            created: 0,
            last_used: 0,
            status: status.into(),
            net_since: None,
            net_warned: 0,
            delete_warned: false,
            reminded: 0,
            snapshot_size: None,
            snapshot_expires: None,
            cwd: None,
            expires_ms: None,
            started_ms: None,
            tainted: false,
            vm_id: Some("v-abcdef-1".into()),
            runner: Some("host1".into()),
            timeout_ms: Some(1000),
            env: None,
            mem_mb: Some(1024),
            disk_mb: Some(2048),
            snapshot_expiry_ms: None,
            work: Some("rw".into()),
            grants: None,
            cap_enabled: false,
            revoked: false,
            held: false,
            logs_until: None,
            grant_scopes: None,
            grant_limits: None,
            grant_until: None,
            protected: false,
            environment: None,
            environment_build: None,
            audit_asked: false,
            allow: None,
            own: None,
            describe: None,
            boot_asked_ms: None,
            base: None,
        }
    }

    #[test]
    fn statuses_as_the_runner_has_them() {
        assert_eq!(shown_status(&row("running"), None), "running");
        assert_eq!(shown_status(&row("running"), Some(&Live { state: Some("starting".into()), ..Default::default() })), "starting");
        assert_eq!(shown_status(&row("running"), Some(&Live { state: Some("stopping".into()), ..Default::default() })), "running");
        assert_eq!(shown_status(&row("running"), Some(&Live { state: Some("stopped".into()), ..Default::default() })), "stopped");
        assert_eq!(shown_status(&row("running"), Some(&Live { missing: true, ..Default::default() })), "gone");
        assert_eq!(shown_status(&row("stopped"), Some(&Live { missing: true, ..Default::default() })), "gone");
        assert_eq!(shown_status(&row("stopped"), Some(&Live { state: Some("stopped".into()), ..Default::default() })), "stopped");
        assert_eq!(shown_status(&row("gone"), None), "gone");
        assert_eq!(shown_status(&row("failed"), None), "gone");
    }

    #[test]
    fn a_line_never_splits_a_character() {
        let mut carry = vec![];
        // "é\n" as [0xC3] and [0xA9, 0x0A]: the first frame holds no whole
        // character, and the second completes it.
        assert_eq!(take_text(&mut carry, &[0xC3]), "");
        assert_eq!(carry, vec![0xC3]);
        assert_eq!(take_text(&mut carry, &[0xA9, 0x0A]), "é\n");
        assert!(carry.is_empty());
        // A frame is a line whatever its newlines: nothing else is held back.
        assert_eq!(take_text(&mut carry, b"out"), "out");
        assert_eq!(take_text(&mut carry, b"\nerr\npartial"), "\nerr\npartial");
        assert!(carry.is_empty());
        // Three- and four-byte characters cut anywhere.
        let euro = "€".as_bytes();
        assert_eq!(take_text(&mut carry, &[b'a', euro[0], euro[1]]), "a");
        assert_eq!(take_text(&mut carry, &euro[2..]), "€");
        let crab = "🦀".as_bytes();
        assert_eq!(take_text(&mut carry, &crab[..1]), "");
        assert_eq!(take_text(&mut carry, &crab[1..3]), "");
        assert_eq!(take_text(&mut carry, &crab[3..]), "🦀");
        // Invalid bytes become U+FFFD at once, and are never carried.
        assert_eq!(take_text(&mut carry, &[0xFF, b'x']), "\u{FFFD}x");
        assert_eq!(take_text(&mut carry, &[b'x', 0x80]), "x\u{FFFD}");
        assert!(carry.is_empty());
        // A lead byte followed by a byte that cannot continue it: U+FFFD, then the byte.
        assert_eq!(take_text(&mut carry, &[0xE2]), "");
        assert_eq!(take_text(&mut carry, b"z"), "\u{FFFD}z");
        // A character cut at a frame's end and never finished stays carried
        // (the stream's end flushes it as U+FFFD).
        assert_eq!(take_text(&mut carry, &[0xE2, 0x82]), "");
        assert_eq!(String::from_utf8_lossy(&carry), "\u{FFFD}");
    }

    #[test]
    fn timings_header() {
        let mut t = super::Timings::default();
        assert!(t.header().is_none());
        *t.0.entry("runner").or_default() += 12;
        *t.0.entry("boot").or_default() += 0;
        assert_eq!(t.header().unwrap(), "boot;dur=0, runner;dur=12");
    }
}

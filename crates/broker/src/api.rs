//! The broker's own API, `/v1`. Sandboxes are addressed by the broker's name;
//! the runner's ids, the agent's frames and the guest's paths stay inside.

use crate::agent::{Agent, AgentError};
use crate::audit::kind;
use crate::db::{Row, VISIBLE};
use crate::error::{cap, BrokerError};
use crate::narrow;
use crate::sandbox_limits;
use crate::profiles;
use crate::rules::{self, printable};
use crate::runner::{Guest, RunnerError};
use crate::{agent, now, now_ms, rfc3339, runner, App};
use axum::body::{Body, HttpBody};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use hyper::upgrade::OnUpgrade;
use rusqlite::params;
use serde_json::{json, Map, Value};
use hostside_proto::proto::{self, ty};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, OwnedMutexGuard};
use tracing::{error, info, warn};

mod boot;
mod command;
mod create;
mod environments;
mod files;
mod kill;
mod lifecycle;
mod lines;
mod net;
mod own_keys;
mod resume;
mod status;
mod stream;
mod switch;

pub(crate) use command::ended_timed_out;
pub(crate) use net::{swap_network, Change, send_network};
use lines::take_text;
pub(crate) use stream::STREAM_LINGER_MS;

/// The log target of the lines that moved from here to a file of their own (HS-312): what the log
/// shows, and what a `RUST_LOG` filter names, stays as it was.
const LOG: &str = "hostsided::api";
const JSON_BODY_MAX: usize = 1 << 20;
const TAIL: usize = 8192;
const NOTICE_WAIT_MAX: u64 = 120;
/// How long a call about one sandbox waits for the agent's `pong` before its fields are absent. A
/// create too: it is when a client that hung up is noticed (HS-230).
const PONG_TIMEOUT: Duration = Duration::from_secs(2);

/// The same for the list and `GET /v1/status`, which are asked often and need no guest's word: a
/// guest too busy to answer does not hold them up (HS-273).
const LIST_PONG_TIMEOUT: Duration = Duration::from_millis(250);

/// One per listener. The listener fixes the client (its socket and the peer's
/// uid); nothing in a request can change it, and no header is read for it.
#[derive(Clone)]
pub struct Ctx {
    pub app: Arc<App>,
    pub client: Arc<str>,
    /// The client's uploads that may hold a body at once: as many as it may have sandboxes
    /// (`workspaces_max`). A ceiling only: see the upload's own turn in `files::put`.
    pub(crate) uploads: Arc<crate::places::Places>,
}

/// What a call spent, per step, in ms: `Server-Timing`.
#[derive(Default)]
pub(crate) struct Timings(BTreeMap<&'static str, u128>);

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
            create::create(ctx, meta, body).await
        }
        (&Method::GET, ["v1", "sandboxes"]) => {
            meta.op = "list";
            let rows = {
                let db = ctx.app.db();
                db.rows(&format!("agent = ?1 AND {VISIBLE}"), params![&*ctx.client])?
            };
            let live = live_map(ctx.app.as_ref(), &rows).await;
            // The answer's version, read after the runner's: every object in it by the same.
            let cfg = ctx.app.cfg();
            let a = cfg.client(&ctx.client);
            let all: Vec<Value> = rows
                .iter()
                .map(|r| object(&cfg, r, live.get(&r.id), a.has_caps() || !r.grant_names().is_empty()))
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
            status::status(ctx).await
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
    mem_peak_bytes: Option<u64>,
    /// How a guest the runner has stopped ended, in the `stopped_reason` words, when it ended on
    /// its own or under the runner (never a `halt` or a `killed`: whose stop that was is the
    /// broker's to say, and the stop may be under way).
    ended: Option<&'static str>,
}

impl Live {
    fn of(g: &Guest) -> Live {
        Live {
            missing: false,
            state: Some(g.state.clone()),
            ended: g.last_end.as_ref().filter(|e| e.reason != "halt" && e.reason != "killed").and_then(|e| crate::App::runner_word(&e.reason)),
            disk_used_bytes: Some(g.disk_used_bytes),
            work_free_bytes: None,
            mem_available_bytes: None,
            mem_peak_bytes: None,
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

/// `stopped_reason` of the object: the row's, once the end is recorded. A guest the runner has
/// stopped that the row still says runs (the sweep has not seen it) has the guest's own end, as
/// the sweep will record it, or none.
fn stopped_reason(r: &Row, live: Option<&Live>, shown: &str) -> Option<String> {
    if shown != "stopped" {
        return None;
    }
    match r.status.as_str() {
        "stopped" => r.stopped_reason.clone(),
        _ => live.and_then(|l| l.ended).map(str::to_string),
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
pub(crate) fn until_ms(s: &str) -> Option<i64> {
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

fn object(cfg: &crate::config::Config, r: &Row, live: Option<&Live>, show_grants: bool) -> Value {
    let ms = |t: i64| rfc3339(t.div_euclid(1000));
    let status = shown_status(r, live);
    let snapshot = (r.persistent && status == "stopped" && r.vm_id.is_some()).then(|| {
        json!({"size_bytes": live.and_then(|l| l.disk_used_bytes).or(r.snapshot_size),
               "expires_at": r.snapshot_expires.map(ms)})
    });
    // A session with no end says so, as its runner did: never read from a missing deadline.
    let expires = if status == "running" && r.expires_none { json!(rules::NO_END) } else { json!(r.expires_ms.filter(|_| status == "running").map(ms)) };
    let mut o = json!({
        "name": r.name, "task": r.task, "status": status,
        // Why it is stopped, when it is (`null` otherwise): the `stopped` notice's `reason`, or `stop`.
        "stopped_reason": stopped_reason(r, live, status),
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
        "timeout_ms": r.length(),
        // The image its last boot ran on (HS-257): null from before, or when the runner named none.
        "base": r.base,
    });
    // The whole network, every grant's, by the key rule (SPEC.md, *Profiles that compose*,
    // *Network grants*).
    let whole = crate::net_grants::now(cfg, r);
    o = profiles::with_keys(o, &whole.list, &whole.names);
    // Each grant, to a client no rule judges and of any sandbox that holds one (as `grants`).
    if cfg.clients.get(&r.client).is_some_and(|a| a.widen_rule().is_none()) || r.net_grants.is_some() {
        o["network"] = crate::net_grants::shown_object(cfg, r);
    }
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
            // The guest's word: more than it has is no reading of it.
            if let Some(m) = l.mem_peak_bytes.filter(|m| i64::try_from(*m).is_ok_and(|m| r.mem_mb.is_none_or(|mib| m <= mib << 20))) {
                o["mem_peak_bytes"] = json!(m);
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

/// A running guest's `pong`, within `wait` or not at all.
async fn pong(app: &App, r: &Row, wait: Duration) -> Option<proto::Pong> {
    let id = r.vm_id.clone()?;
    let p = async {
        let runner = app.runner_of(r).ok()?;
        let mut a = Agent::open(runner, &id).await.ok()?;
        a.roundtrip::<proto::Pong, proto::Pong>(ty::PING, &proto::Pong::default(), ty::PONG).await.ok()
    };
    tokio::time::timeout(wait, p).await.ok().flatten()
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
        if let Some(p) = pong(app, r, PONG_TIMEOUT).await {
            live.work_free_bytes = p.work_free_bytes;
            live.mem_available_bytes = p.mem_available_bytes;
            live.mem_peak_bytes = p.mem_peak_bytes;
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
            pings.push((r.id, pong(app, r, LIST_PONG_TIMEOUT)));
        }
        out.insert(r.id, live);
    }
    // All at once: a guest whose agent says nothing costs the call one `LIST_PONG_TIMEOUT`, however
    // many of them there are (they are at most the client's running sandboxes).
    let (ids, pongs): (Vec<i64>, Vec<_>) = pings.into_iter().unzip();
    for (id, p) in ids.into_iter().zip(futures_util::future::join_all(pongs).await) {
        if let Some(p) = p {
            if let Some(l) = out.get_mut(&id) {
                l.work_free_bytes = p.work_free_bytes;
                l.mem_available_bytes = p.mem_available_bytes;
                l.mem_peak_bytes = p.mem_peak_bytes;
            }
        }
    }
    out
}

/// The row read again and answered with its live fields, by `cfg`: the version of the decision
/// it answers.
async fn reply(app: &App, cfg: &crate::config::Config, id: i64) -> Result<Response, BrokerError> {
    let row = app.row(id)?;
    let live = live_of(app, &row).await;
    let show_grants = App::client_has_caps(cfg, &row.client) || !row.grant_names().is_empty();
    Ok(Json(object(cfg, &row, Some(&live), show_grants)).into_response())
}

/// A create's or a resume's wait for room, over all of its attempts. The call makes an attempt
/// and hands a refusal to [`wait`](Self::wait), which says whether to try again.
struct RoomWait<'a> {
    ctx: &'a Ctx,
    kind: crate::waiting::Kind,
    /// The runner whose room the call needs.
    runner: &'a str,
    arrived: tokio::time::Instant,
    arrived_wall: std::time::SystemTime,
    /// None for a call that sent no `wait_ms`: it never waits.
    deadline: Option<tokio::time::Instant>,
    /// The call's place in the order of every queue.
    arrival: u64,
    /// Both from the call's first wait until its end, over the attempts between: see `Drop`.
    place: Option<crate::waiting::QueuePlace<'a>>,
    slot: Option<crate::places::Place>,
}

impl Drop for RoomWait<'_> {
    /// The long-call slot goes back before the queue is left: who sees the call gone from its
    /// queue finds its slot free.
    fn drop(&mut self) {
        self.slot = None;
        self.place = None;
    }
}

impl<'a> RoomWait<'a> {
    fn new(ctx: &'a Ctx, wait_ms: Option<u64>, kind: crate::waiting::Kind, runner: &'a str) -> Self {
        let arrived = tokio::time::Instant::now();
        RoomWait {
            ctx,
            kind,
            runner,
            arrived,
            arrived_wall: std::time::SystemTime::now(),
            deadline: wait_ms.map(|ms| arrived + Duration::from_millis(ms)),
            arrival: ctx.app.waiting.arrival(),
            place: None,
            slot: None,
        }
    }

    /// Before each attempt: a call already in a queue counts as waiting there again, until the
    /// attempt gets further (`Meta::admit`).
    fn attempt_begins(&self, meta: &mut Meta) {
        if let Some(p) = &self.place {
            p.entry.stage.store(0, Ordering::SeqCst);
            meta.queue_entry = Some(p.entry.clone());
        }
    }

    /// After an attempt that was refused with `e`. A refusal for room, of a call that sent
    /// `wait_ms`, waits in that room's queue: `Ok` when the call is to try again, and an error
    /// when its time is up or its client has hung up. Any other refusal comes straight back.
    /// The caller holds no lock over this. `cfg` is the attempt's, whose refusal `e` is: the
    /// queue is the one of the room it was refused by.
    async fn wait(&mut self, cfg: &crate::config::Config, meta: &Meta, e: BrokerError) -> Result<(), BrokerError> {
        let app = &self.ctx.app;
        let (Some((cap, scope)), Some(deadline)) = (e.cap, self.deadline) else {
            return Err(e);
        };
        let key = match cap {
            crate::error::cap::RUNNING => crate::waiting::WaitFor::Running(cfg.budget_name(&self.ctx.client).to_string()),
            // The operator's drain waits in the queue a full host has.
            crate::error::cap::CAPACITY | crate::error::cap::DRAINING => crate::waiting::WaitFor::Capacity(self.runner.to_string()),
            _ => return Err(e),
        };
        let draining = cap == crate::error::cap::DRAINING;
        let drain = e.drain.clone();
        let waited = |elapsed| waited_out(cap, scope, elapsed, drain.as_ref());
        if meta.gone.load(Ordering::SeqCst) {
            return Err(BrokerError::client_gone());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(waited(self.arrived.elapsed()));
        }
        if self.slot.is_none() {
            self.slot = Some(app.long_call(&self.ctx.client)?);
        }
        let mut newly_queued = false;
        if let Some(p) = self.place.as_mut() {
            if p.entry.waits_for != key {
                p.move_to(key.clone(), e.waits_disk, draining);
                newly_queued = true;
            } else {
                p.entry.waits_disk.store(e.waits_disk, Ordering::SeqCst);
                p.entry.waits_drain.store(draining, Ordering::SeqCst);
            }
        } else {
            #[cfg(feature = "test-hooks")]
            app.wait_join_gate().await;
            let entry = app.waiting.join(
                self.arrival,
                &self.ctx.client,
                self.kind.clone(),
                key.clone(),
                self.arrived,
                self.arrived_wall,
                deadline,
                e.waits_disk,
                draining,
            );
            self.place = Some(crate::waiting::QueuePlace::new(&app.waiting, entry));
            newly_queued = true;
        }
        let entry = &self.place.as_ref().expect("queue place").entry;
        if tokio::time::Instant::now() >= deadline {
            return Err(waited(self.arrived.elapsed()));
        }
        // The call is in its queue before it checks whether it may try again.
        // A wake delivered during this check is retained by Notify's permit.
        if newly_queued && app.waiting.is_head(&key, self.arrival) {
            return Ok(());
        }
        // A call refused by the drain also wakes when the drain's time is out, whatever else
        // happens: nothing else need tell the queue.
        let mut drain_ends = drain.as_ref().map(|(until, _)| drain_end(*until));
        let mut wake = wait_for_room(entry, app.wait_recheck_interval(), meta.hangup.clone(), drain_ends).await;
        // A call that is not first and wakes on its timer waits again without an attempt: an attempt
        // takes the client's locks and writes before the queue check, and a call behind takes none.
        while matches!(wake, RoomWake::Recheck | RoomWake::DrainEnded) && !app.waiting.is_head(&key, self.arrival) {
            #[cfg(feature = "test-hooks")]
            app.waiting.count_not_first_timer_wake();
            if matches!(wake, RoomWake::DrainEnded) {
                // Its time has passed: waiting for it again would end at once, and for ever.
                drain_ends = None;
            }
            wake = wait_for_room(entry, app.wait_recheck_interval(), meta.hangup.clone(), drain_ends).await;
        }
        match wake {
            RoomWake::Deadline => Err(waited(self.arrived.elapsed())),
            RoomWake::Gone => Err(BrokerError::client_gone()),
            RoomWake::Notified | RoomWake::Recheck | RoomWake::DrainEnded => Ok(()),
        }
    }
}

/// When the clock says a drain that ends at `until` (Unix seconds) has ended, on the monotonic
/// clock a wait is measured by. A little past it, so that the time has passed when the call
/// looks again.
fn drain_end(until: i64) -> tokio::time::Instant {
    let at = std::time::UNIX_EPOCH + Duration::from_secs(until.max(0) as u64) + Duration::from_millis(20);
    tokio::time::Instant::now() + at.duration_since(std::time::SystemTime::now()).unwrap_or_default()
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

/// The refusal of a call whose `wait_ms` ran out before there was room. `drain` is the last
/// draining refusal's end and reason, for a call that was waiting on the drain.
fn waited_out(cap: &'static str, scope: Option<&'static str>, elapsed: Duration, drain: Option<&(i64, Option<String>)>) -> BrokerError {
    let rounded = (elapsed.as_secs_f64()).round() as u64;
    if let (crate::error::cap::DRAINING, Some((until, reason))) = (cap, drain) {
        return BrokerError::draining_waited(rounded, *until, reason.as_deref());
    }
    let msg = if cap == crate::error::cap::RUNNING {
        format!("waited {rounded} s and this budget still has no running place free")
    } else {
        format!("waited {rounded} s and this host still has no room")
    };
    BrokerError::quota_cap(msg, cap, scope)
}

enum RoomWake {
    Notified,
    Deadline,
    Gone,
    Recheck,
    /// The operator's drain, which the call was refused by, has run out its time.
    DrainEnded,
}

/// Waits until the call's queue wakes it, its deadline passes, or the client hangs up. The slow
/// timer wakes it too (`RoomWake::Recheck`), first or not: a wake-up can be lost, and a call behind
/// may have become first without one. Whether a timer wake leads to an attempt is the caller's
/// decision: a call that is still not first waits again without one (`RoomWait::wait`).
async fn wait_for_room(entry: &Arc<crate::waiting::Entry>, recheck: Duration, hangup: watch::Receiver<()>, drain_ends: Option<tokio::time::Instant>) -> RoomWake {
    let wake = entry.wake.notified();
    tokio::pin!(wake);
    wake.as_mut().enable();
    let mut hangup = hangup;
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(entry.wait_until) => RoomWake::Deadline,
        _ = async { while hangup.changed().await.is_ok() {} } => RoomWake::Gone,
        _ = &mut wake => RoomWake::Notified,
        _ = async { match drain_ends { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => RoomWake::DrainEnded,
        _ = tokio::time::sleep(recheck) => RoomWake::Recheck,
    }
}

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
    // A `conflict` is also the runner's word for a running guest without capabilities, so unless
    // its reason is `stopped` the guest is read: only one that has ended has nothing left to stop.
    if !call.record_ended && conflict(&e) && app.guest_ended(row, &e).await {
        return Err(BrokerError::not_running(row));
    }
    warn!(client = %row.client, sandbox = %row.name, what = call.what, "grants swap failed; stopping guest to fail closed");
    let stopped = app.stop_fail_closed(row, "sweep").await;
    if !stopped && timed_out {
        error!(client = %row.client, sandbox = %row.name, "expired grant could not be removed and guest could not be stopped");
    }
    if timed_out && stopped {
        return Ok(None);
    }
    Err(app.runner_err(row, e, call.what))
}

// Caller holds the row's turn. Expiry and PUT share the runner, fail-closed write and audit.
// `cfg` is read under that turn: the grants it writes are of the version in force there.
async fn change_grants(app: &App, cfg: &crate::config::Config, row: &Row, change: GrantChange, timings: Option<&mut Timings>) -> Result<(), BrokerError> {
    let GrantChange { next, own_granted, scopes, limits, until, widened, timed_out } = change;
    let client = cfg.clients.get(&row.client);
    let cur = row.menu_grants();
    let cur_scopes = row.grant_scopes()?;
    let cur_limits = row.grant_limits()?;
    let own = row.own_names();
    let mut running = row.status == "running";
    // A removed client has no policy from which to construct a safe runner update.
    // Stop its running guest first; stopped rows need no policy to drop names. A stop that found
    // the guest ended by itself has that end recorded instead.
    if running && client.is_none() {
        if !app.stop_fail_closed(row, "sweep").await && !crate::sweep::reconcile_ended(app, row.id).await {
            error!(client = %row.client, sandbox = %row.name, "expired grant could not be removed without client policy and guest could not be stopped");
            return Err(BrokerError::internal());
        }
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
        if running && row.cap_enabled {
            app.stop_fail_closed(row, "sweep").await;
        }
        return Err(e.into());
    }
    if !until.is_empty() { app.grant_due.notify_one(); }
    if row.tainted && client.is_some_and(|a| !a.has_egress_grant(&cur) && a.has_egress_grant(&next)) {
        let whole = crate::net_grants::now(cfg, row);
        app.tainted_open(&row.client, &row.name, &whole.list, &whole.names, "added egress grant");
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

// Caller owns the turn, has reread the row, and read `cfg` under the turn. This is also used
// before a resume.
pub(crate) async fn expire_grants(app: &App, cfg: &crate::config::Config, row: &Row) -> Result<bool, BrokerError> {
    // The named network grants first (proposal 0019), then the capabilities, on the row as it
    // then stands.
    let net = net::expire_net_grants(app, cfg, row).await?;
    let fresh;
    let row = if net {
        fresh = app.row(row.id)?;
        &fresh
    } else {
        row
    };
    let mut until = row.grant_until()?;
    let expired = row.overdue_grants(now_ms())?;
    if expired.is_empty() { return Ok(net); }
    // Not settled yet: nothing is written, and the end is tried again.
    resume::settle_stopped(app, row, "a grant's end").await?;
    until.retain(|name, _| !expired.contains(name));
    let next: Vec<String> = row.menu_grants().into_iter().filter(|g| !expired.contains(g)).collect();
    let own_granted: Vec<String> = row.own_granted().into_iter().filter(|g| !expired.contains(g)).collect();
    let mut scopes = row.grant_scopes()?;
    let mut limits = row.grant_limits()?;
    scopes.retain(|name, _| next.contains(name));
    limits.retain(|name, _| next.contains(name));
    change_grants(app, cfg, row, GrantChange { next, own_granted, scopes, limits, until, widened: false, timed_out: true }, None).await?;
    Ok(true)
}

/// A call on one sandbox, by its method and what its path has after the name. A command's id is
/// the path's text, not judged yet.
enum SandboxOp<'a> {
    Get,
    Delete,
    Stop,
    Resume,
    Extend,
    Profile,
    Grants,
    OwnKeys,
    Protected,
    FilesPut,
    FilesGet,
    Cmd,
    CmdList,
    CmdGet(&'a str),
    Logs(&'a str),
    Kill(&'a str),
    Stream,
    Console,
    Network,
    NetGrantPut(&'a str),
    NetGrantDelete(&'a str),
}

impl<'a> SandboxOp<'a> {
    /// `None` for a path there is not, and for a method its path does not take.
    fn parse(method: &Method, rest: &[&'a str]) -> Option<Self> {
        Some(match (method, rest) {
            (&Method::GET, []) => Self::Get,
            (&Method::DELETE, []) => Self::Delete,
            (&Method::POST, ["stop"]) => Self::Stop,
            (&Method::POST, ["resume"]) => Self::Resume,
            (&Method::POST, ["extend"]) => Self::Extend,
            (&Method::PUT, ["profile"]) => Self::Profile,
            (&Method::PUT, ["grants"]) => Self::Grants,
            (&Method::PUT, ["own", "keys"]) => Self::OwnKeys,
            (&Method::PUT, ["protected"]) => Self::Protected,
            (&Method::PUT, ["files"]) => Self::FilesPut,
            (&Method::GET, ["files"]) => Self::FilesGet,
            (&Method::POST, ["commands"]) => Self::Cmd,
            (&Method::GET, ["commands"]) => Self::CmdList,
            (&Method::GET, ["commands", c]) => Self::CmdGet(c),
            (&Method::GET, ["commands", c, "logs"]) => Self::Logs(c),
            (&Method::POST, ["commands", c, "kill"]) => Self::Kill(c),
            (&Method::POST, ["stream"]) => Self::Stream,
            (&Method::GET, ["console"]) => Self::Console,
            (&Method::GET, ["network"]) => Self::Network,
            (&Method::PUT, ["network", "grants", g]) => Self::NetGrantPut(g),
            (&Method::DELETE, ["network", "grants", g]) => Self::NetGrantDelete(g),
            _ => return None,
        })
    }

    /// The call's word in the log, the metrics and the events (`Meta::op`).
    fn word(&self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Delete => "delete",
            Self::Stop => "stop",
            Self::Resume => "resume",
            Self::Extend => "extend",
            Self::Profile => "profile",
            Self::Grants => "grants",
            Self::OwnKeys => "own_keys",
            Self::Protected => "protected",
            Self::FilesPut => "files_put",
            Self::FilesGet => "files_get",
            Self::Cmd => "cmd",
            Self::CmdList => "cmd_list",
            Self::CmdGet(_) => "cmd_get",
            Self::Logs(_) => "logs",
            Self::Kill(_) => "kill",
            Self::Stream => "stream",
            Self::Console => "console",
            Self::Network => "network",
            Self::NetGrantPut(_) => "network_grant_put",
            Self::NetGrantDelete(_) => "network_grant_delete",
        }
    }
}

/// Under the sandbox's turn, record a session that ended before the sweep saw it.
async fn source_with_its_end(app: &App, row: Row) -> Result<Row, BrokerError> {
    if row.status == "running" && crate::sweep::reconcile_ended(app, row.id).await {
        return app.row(row.id);
    }
    Ok(row)
}

/// The caller's sandbox a call names, which is a use of it.
fn own_row(ctx: &Ctx, meta: &mut Meta, name: &str) -> Result<Row, BrokerError> {
    let row = ctx.app.own(&ctx.client, name)?;
    meta.sandbox = Some(row.name.clone());
    ctx.app.touch(row.id);
    Ok(row)
}

/// As [`own_row`], for a call that needs a running guest: logs and files live in it.
fn running_row(ctx: &Ctx, meta: &mut Meta, name: &str) -> Result<Row, BrokerError> {
    let row = own_row(ctx, meta, name)?;
    session(&row)?;
    Ok(row)
}

/// A command's id, valid and the sandbox's own.
fn command_id(app: &App, row: &Row, c: &str) -> Result<String, BrokerError> {
    if !rules::valid_id(c) {
        return Err(BrokerError::bad("command IDs must match ^[A-Za-z0-9_-]+$"));
    }
    if app.db().command_on(c, row.id)?.is_none() {
        return Err(BrokerError::not_found("command"));
    }
    Ok(c.to_string())
}

/// Each call says here which row it needs, and is refused in that order: the row, its session,
/// the command's id, and then what the call itself judges. `own_keys` and a resume judge their
/// body before the row; the console and the network look a deleted sandbox up too.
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
    let op = SandboxOp::parse(method, rest).ok_or_else(BrokerError::not_allowed)?;
    meta.op = op.word();
    let app = &ctx.app;
    match op {
        SandboxOp::Console => console(ctx, meta, name, q).await,
        SandboxOp::Network => network(ctx, meta, name).await,
        SandboxOp::OwnKeys => own_keys::own_keys(ctx, meta, name, body).await,
        SandboxOp::Resume => resume::resume(ctx, meta, name, body).await,
        SandboxOp::Get => {
            let row = own_row(ctx, meta, name)?;
            reply(app, &app.cfg(), row.id).await
        }
        // The table's record, whatever the sandbox's state: a stopped
        // sandbox's commands are read as they ended.
        SandboxOp::CmdList => {
            let row = own_row(ctx, meta, name)?;
            command::command_list(app, &row)
        }
        SandboxOp::CmdGet(c) => {
            let row = own_row(ctx, meta, name)?;
            let cid = command_id(app, &row, c)?;
            command::command_get(ctx, meta, &row, cid, q).await
        }
        SandboxOp::Delete => {
            let row = own_row(ctx, meta, name)?;
            lifecycle::delete(ctx, meta, row).await
        }
        SandboxOp::Stop => {
            let row = own_row(ctx, meta, name)?;
            lifecycle::stop(ctx, meta, row).await
        }
        SandboxOp::Protected => {
            let row = own_row(ctx, meta, name)?;
            lifecycle::protected(ctx, meta, row, body).await
        }
        SandboxOp::Extend => {
            let row = running_row(ctx, meta, name)?;
            lifecycle::extend(ctx, meta, row, body).await
        }
        SandboxOp::Profile => {
            let row = running_row(ctx, meta, name)?;
            switch::profile(ctx, meta, row, body).await
        }
        SandboxOp::Grants => {
            let row = running_row(ctx, meta, name)?;
            switch::grants(ctx, meta, row, body).await
        }
        SandboxOp::NetGrantPut(g) => {
            let row = own_row(ctx, meta, name)?;
            net::put(ctx, meta, row, g, body).await
        }
        SandboxOp::NetGrantDelete(g) => {
            let row = own_row(ctx, meta, name)?;
            net::delete(ctx, meta, row, g).await
        }
        SandboxOp::FilesPut => {
            let row = running_row(ctx, meta, name)?;
            files::put(ctx, meta, row, q, body).await
        }
        SandboxOp::FilesGet => {
            let row = running_row(ctx, meta, name)?;
            files::get(ctx, meta, row, q).await
        }
        SandboxOp::Cmd => {
            let row = running_row(ctx, meta, name)?;
            command::command(ctx, meta, &row, body).await
        }
        SandboxOp::Logs(c) => {
            let row = running_row(ctx, meta, name)?;
            // `daemon` is no command's: it is the boot daemon's output, read here alone (HS-58),
            // and the table's ids are `c-<n>`, so it is never a command's id either.
            let cid = if c == proto::DAEMON_ID { c.to_string() } else { command_id(app, &row, c)? };
            command::logs(ctx, meta, &row, cid, q).await
        }
        SandboxOp::Kill(c) => {
            let row = running_row(ctx, meta, name)?;
            let cid = command_id(app, &row, c)?;
            kill::kill(ctx, meta, row, cid, body).await
        }
        SandboxOp::Stream => {
            let row = running_row(ctx, meta, name)?;
            stream::stream(ctx, meta, &row, headers, q, body, on_upgrade).await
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
    if row.started_ms.is_some() && (row.expires_ms.is_some() || row.expires_none) {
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
    app.db().set_session_times(row.id, g.started_ms, g.deadline_at(), g.no_end())?;
    Ok(())
}

/// How much longer the running session may be extended. A session's whole
/// lifetime, from its start to its expiry across every extend, stays within
/// the client's `timeout_max_ms`; a resume starts a new session and a new
/// lifetime. With no room left, `broker_quota` (`cap: lifetime`). The caller has run
/// `fill_legacy_times` and checked the session has not already expired.
async fn lifetime_left(app: &App, cfg: &crate::config::Config, row: &Row) -> Result<Option<u64>, BrokerError> {
    let now = app.row(row.id)?;
    let (Some(start), Some(end)) = (now.started_ms, now.expires_ms) else {
        return Err(BrokerError::upstream(
            "the runner didn't say when the session started or times out",
        ));
    };
    // No `timeout_max_ms` (a trusted client's): no room to compute; the runner's
    // `max_lifetime_secs` bounds the deadline and its `too_long` says so.
    let Some(max) = cfg.client(&row.client).timeout_max_ms() else { return Ok(None) };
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
                client = %row.client, sandbox = %row.name,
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
        client = %row.client, sandbox = %row.name,
        runner_status = status,
        "the runner answered not_found to a console read of a sandbox the table has: a runner from before the console call (it is served once the runner restarts), or a guest that has just ended (the sweep will see)"
    );
    BrokerError::runner_failed(status, "not_found", "a console read")
}

/// The console's bytes as lines: each piece the runner sends, decoded as a command's output
/// is ([`take_text`], an incomplete character carried to the next), then the rest of the
/// carry and the `cut` line. A body that breaks off ends the stream without its last line.
fn console_lines(ctx: &Ctx, row: &Row, con: crate::runner::Console, slot: crate::places::Place) -> Response {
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
                    warn!(client = %st.fin.client, sandbox = %st.fin.sandbox, category, status = status.unwrap_or(0), "a console read broke off: its stream ends without its last line");
                    return Some((Err(std::io::Error::other("the runner's console broke off")), st));
                }
            };
            st.fin.sent += out.len() as u64;
            return Some((Ok::<Bytes, std::io::Error>(out), st));
        }
    });
    streamed(Body::from_stream(s), "application/x-ndjson")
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
    /// A plain exec's command: its connection, which this stream holds, is its life.
    plain: Option<crate::PlainExec>,
    /// File transfer audit is finalized on completion or client disconnect.
    file_audit: Option<(String, bool)>,
    _slot: crate::places::Place,
}

impl Finish {
    fn new(
        ctx: &Ctx,
        op: &'static str,
        row: &Row,
        bytes_in: u64,
        slot: crate::places::Place,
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
            plain: None,
            file_audit: None,
            _slot: slot,
        }
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        // A stream that ends before its plain command does (the client hung up) ends it.
        drop(self.plain.take());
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
    slot: crate::places::Place,
    size: u64,
    path: String,
) -> Response {
    let mut finish = Finish::new(ctx, "files_get", row, 0, slot);
    finish.file_audit = Some((path, false));
    let fin = Arc::new(std::sync::Mutex::new(finish));
    let client = row.client.clone();
    let sandbox = row.name.clone();
    let deadline = tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT);
    let s = futures_util::stream::unfold((ag, 0u64, deadline), move |(mut ag, mut got, mut deadline)| {
        let (fin, client, sandbox) = (fin.clone(), client.clone(), sandbox.clone());
        async move {
            let broken = |why: &'static str, next: (Agent, u64, tokio::time::Instant)| {
                warn!(client = %client, sandbox = %sandbox, why, "file read aborted; the body is broken off");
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
                    warn!(client = %client, sandbox = %sandbox, code = agent::word(&e), "the agent refused mid-read; the body is aborted");
                    Some((Err(std::io::Error::other("the agent refused")), (ag, got, deadline)))
                }
                Ok(Some(_)) | Err(_) => Some((Err(std::io::Error::other("a broken transfer")), (ag, got, deadline))),
            }
        }
    });
    streamed(Body::from_stream(s), "application/octet-stream")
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

#[cfg(test)]
mod tests {
    use super::{pct, shown_status, until_ms, Live, SandboxOp};
    use crate::db::Row;
    use axum::http::Method;

    /// HS-278: every call on a sandbox, its method, its path and its word; and no other method
    /// on one of those paths, nor a longer path, is a call.
    #[test]
    fn a_sandbox_call_is_its_method_and_path() {
        let calls: [(Method, &[&str], &str); 19] = [
            (Method::GET, &[], "get"),
            (Method::DELETE, &[], "delete"),
            (Method::POST, &["stop"], "stop"),
            (Method::POST, &["resume"], "resume"),
            (Method::POST, &["extend"], "extend"),
            (Method::PUT, &["profile"], "profile"),
            (Method::PUT, &["grants"], "grants"),
            (Method::PUT, &["own", "keys"], "own_keys"),
            (Method::PUT, &["protected"], "protected"),
            (Method::PUT, &["files"], "files_put"),
            (Method::GET, &["files"], "files_get"),
            (Method::POST, &["commands"], "cmd"),
            (Method::GET, &["commands"], "cmd_list"),
            (Method::GET, &["commands", "c-1"], "cmd_get"),
            (Method::GET, &["commands", "c-1", "logs"], "logs"),
            (Method::POST, &["commands", "c-1", "kill"], "kill"),
            (Method::POST, &["stream"], "stream"),
            (Method::GET, &["console"], "console"),
            (Method::GET, &["network"], "network"),
        ];
        let word = |m: &Method, path: &[&str]| SandboxOp::parse(m, path).map(|op| op.word());
        for (_, path, _) in &calls {
            for m in [Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::HEAD, Method::PATCH] {
                let want = calls.iter().find(|(cm, cp, _)| *cm == m && cp == path).map(|(_, _, w)| *w);
                assert_eq!(word(&m, path), want, "{m} {path:?}");
                let longer = [path, &["more", "still"][..]].concat();
                assert_eq!(word(&m, &longer), None, "{m} {longer:?}");
            }
        }
        assert_eq!(word(&Method::GET, &[""]), None);
        assert_eq!(word(&Method::PUT, &["own"]), None);
    }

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
            delete_warned: 0,
            reminded: 0,
            snapshot_size: None,
            snapshot_expires: None,
            cwd: None,
            expires_ms: None,
            expires_none: false,
            started_ms: None,
            tainted: false,
            vm_id: Some("v-abcdef-1".into()),
            runner: Some("host1".into()),
            timeout_ms: Some(1000),
            timeout_none: false,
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
            stopped_reason: None,
            net_grants: None,
            killed_first: false,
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
    fn timings_header() {
        let mut t = super::Timings::default();
        assert!(t.header().is_none());
        *t.0.entry("runner").or_default() += 12;
        *t.0.entry("boot").or_default() += 0;
        assert_eq!(t.header().unwrap(), "boot;dur=0, runner;dur=12");
    }
}

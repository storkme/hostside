//! The API: HTTP/1.1 on the Unix socket, JSON bodies of at most 64 KiB, the
//! broker alone (a peer whose uid is not the configured one is closed before
//! a byte is read), and `open`, which relays bytes to the agent without
//! reading them. Handlers call the runtime; nothing here logs a name a
//! guest asked for, a byte of a body, or a line of a console (which
//! `console` passes to the broker as it is, unread).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, MatchedPath, Path, RawQuery, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::io::copy_bidirectional;
use tokio::net::unix::SocketAddr;
use tokio::net::{UnixListener, UnixStream};
use tracing::Instrument;

use crate::cap::{OwnPart, Principal};
use crate::config::Config;
use crate::error::ApiError;
use crate::meta::Deadline;
use crate::runtime::DiskSpec;
use crate::proxy::Policy;
use crate::runtime::{CreateReq, Runtime, StartReq};

/// The most one body may hold.
pub const BODY_MAX: usize = 64 * 1024;

pub type Shared = Arc<Runtime>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    pub id: String,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk: DiskBody,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub any_name: bool,
    /// Required: milliseconds since the Unix epoch, or `"none"` for a session with no end
    /// ([`Deadline`]), which a host whose `max_lifetime_secs` is a number refuses (`too_long`).
    pub deadline_ms: Deadline,
    #[serde(default)]
    pub daemon_entrypoint: Option<String>,
    #[serde(default)]
    pub bundle: Option<String>,
    #[serde(default)]
    pub cap_enabled: bool,
    #[serde(default)]
    pub principal: Option<Principal>,
    #[serde(default)]
    pub grants: serde_json::Value,
    /// HS-206: the names of the own part granted, `[]` when none. Required with `cap_enabled`
    /// (an older broker's body, which sends a client's names as keys of `grants`, is refused,
    /// never read as the menu's), refused without it.
    #[serde(default)]
    pub own_grants: Option<Vec<String>>,
    /// HS-111: the session's connection attempts are kept by its proxy, for the broker's
    /// `GET /v1/vms/{id}/connections` once it has ended. Off unless asked.
    #[serde(default)]
    pub audit_connections: bool,
    /// A trusted client's own capabilities (proposal 0013): an object the runner carries to
    /// the gateway with the slot's registration and reads nowhere (`cap.rs`, `OwnPart`). Absent
    /// is none. Anything else given is `bad_request` in a fixed sentence that quotes nothing
    /// of the body: a string, an array, and a JSON `null` too. Which is why this is a `Value`
    /// under [`given`] and not an `OwnPart`: serde's own refusal would quote the body's value,
    /// and serde's own `Option` reads `null` as absent.
    #[serde(default, deserialize_with = "given")]
    pub own: Option<serde_json::Value>,
    /// The broker's key for the client (the SHA-256 of its name, 64 lower-case hex), when its
    /// guests share one read-only copy of the image as their root (`share_base_image`).
    /// Absent: the guest boots as ever. A runner that cannot (its health's
    /// `share_base_image` false) refuses it.
    #[serde(default)]
    pub share_base_image: Option<String>,
    /// The client's `guest_cache_keep_mib`: the balloon device with free page reporting in
    /// 4 KiB blocks, and the agent told to keep the guest's file cache near this many MiB.
    /// Absent: the guest boots as ever. Below 64 it is refused, and so is it by a runner that
    /// cannot (its health's `guest_cache_keep` false).
    #[serde(default)]
    pub guest_cache_keep_mib: Option<u32>,
    /// The guest is the first its host's OOM killer takes: its Firecracker at `oom_score_adj`
    /// 1000, where every other guest and every side process is at 0. False (or absent): the
    /// guest boots as ever. A runner that cannot (its health's `killed_first` false) refuses
    /// `true`.
    #[serde(default)]
    pub killed_first: bool,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum DiskBody {
    // The two-key shape first: it is a grown copy, never a plain copy that drops `new_mib`.
    GrownCopy { copy_of: String, new_mib: u32 },
    New { new_mib: u32 },
    Copy { copy_of: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartBody {
    pub vcpus: u32,
    pub mem_mib: u32,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub any_name: bool,
    /// Required: milliseconds since the Unix epoch, or `"none"` for a session with no end
    /// ([`Deadline`]), which a host whose `max_lifetime_secs` is a number refuses (`too_long`).
    pub deadline_ms: Deadline,
    #[serde(default)]
    pub daemon_entrypoint: Option<String>,
    #[serde(default)]
    pub bundle: Option<String>,
    #[serde(default)]
    pub cap_enabled: bool,
    #[serde(default)]
    pub principal: Option<Principal>,
    #[serde(default)]
    pub grants: serde_json::Value,
    /// HS-206: the names of the own part granted, `[]` when none. Required with `cap_enabled`
    /// (an older broker's body, which sends a client's names as keys of `grants`, is refused,
    /// never read as the menu's), refused without it.
    #[serde(default)]
    pub own_grants: Option<Vec<String>>,
    /// As `CreateBody::audit_connections`.
    #[serde(default)]
    pub audit_connections: bool,
    /// As `CreateBody::own`, read the same way ([`given`]): absent is none, a `null` given is refused.
    #[serde(default, deserialize_with = "given")]
    pub own: Option<serde_json::Value>,
    /// The broker's key for the client (the SHA-256 of its name, 64 lower-case hex), when its
    /// guests share one read-only copy of the image as their root (`share_base_image`).
    /// Absent: the guest boots as ever. A runner that cannot (its health's
    /// `share_base_image` false) refuses it.
    #[serde(default)]
    pub share_base_image: Option<String>,
    /// The client's `guest_cache_keep_mib`: the balloon device with free page reporting in
    /// 4 KiB blocks, and the agent told to keep the guest's file cache near this many MiB.
    /// Absent: the guest boots as ever. Below 64 it is refused, and so is it by a runner that
    /// cannot (its health's `guest_cache_keep` false).
    #[serde(default)]
    pub guest_cache_keep_mib: Option<u32>,
    /// The guest is the first its host's OOM killer takes: its Firecracker at `oom_score_adj`
    /// 1000, where every other guest and every side process is at 0. False (or absent): the
    /// guest boots as ever. A runner that cannot (its health's `killed_first` false) refuses
    /// `true`.
    #[serde(default)]
    pub killed_first: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadlineBody {
    pub deadline_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskSizeBody {
    pub new_mib: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamesBody {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub any_name: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsBody {
    pub grants: serde_json::Value,
    /// HS-206: required: the names of the own part granted, `[]` when none (an older broker's
    /// body, which sends a client's names as keys of `grants`, is refused, never read as the
    /// menu's).
    #[serde(default)]
    pub own_grants: Option<Vec<String>>,
    /// A change of grants: `{"grants":{…}}`. A revoke (proposal 0013, `H-63`) is
    /// `"revoke": true` beside empty grants: the grants go empty, and the sandbox's own
    /// capabilities go with them. Only `true` is taken. Absent is no revoke; `false`, `null`
    /// and any other type are `bad_request` in a fixed sentence (a `Value` for the same
    /// reason as `CreateBody::own`).
    #[serde(default, deserialize_with = "given")]
    pub revoke: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnKeysBody {
    /// The part as the client sends it now (proposal 0016, `R-112`): its upstreams, its
    /// capabilities and fresh keys.
    pub own: serde_json::Value,
}

type R = Result<Response, ApiError>;
type JR<T> = Result<Json<T>, axum::extract::rejection::JsonRejection>;

/// A field that may be absent or given, read so that the two are apart: absent is `None`, and
/// a JSON `null` is `Some(Null)`, a value given and not an absent one. Serde's own `Option`
/// makes no difference between the two (`null` and a missing field both read `None`); the
/// API's rules do: `own` is an object or absent, `revoke` is `true` or absent.
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

/// The `own` of a create's or a start's body: an object, carried unread; absent, none;
/// anything else given (`null` included) `bad_request`, in a fixed sentence that quotes
/// nothing of the body.
fn own_part(v: Option<serde_json::Value>) -> Result<Option<OwnPart>, ApiError> {
    OwnPart::of_body(v).map_err(|_| ApiError::bad_request("own must be a JSON object"))
}

/// The `revoke` of a change of grants: `true`, or absent: not a revoke. `false`, `null` and
/// any other type are `bad_request`, in a fixed sentence.
fn revoke(v: Option<serde_json::Value>) -> Result<bool, ApiError> {
    match v {
        None => Ok(false),
        Some(serde_json::Value::Bool(true)) => Ok(true),
        Some(_) => Err(ApiError::bad_request("revoke must be true, or left out")),
    }
}

fn policy(names: Vec<String>, any_name: bool) -> Policy {
    Policy { names, any_name }
}

fn created(view: crate::meta::GuestView) -> R {
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

fn ok<T: serde::Serialize>(view: T) -> R {
    Ok(Json(view).into_response())
}

/// A call that changes something runs in a task of its own, to its end. The connection's
/// future, and this handler's inside it, is dropped the moment the caller hangs up (the
/// broker's call limit, a broker that restarts): a create, a start or an end dropped at one of
/// its waits would leave a record between two states with its slot and its budget taken, and
/// nothing to undo it. So what goes with the caller is the wait for the answer, never the work.
/// The task keeps the request's span (its `request_id`), and writes the call's `answered`
/// line itself when the caller has gone: the line [`call_log`] would write went with the
/// connection's future.
async fn to_its_end<F>(work: F) -> R
where
    F: std::future::Future<Output = R> + Send + 'static,
{
    let left = Arc::new(Left { call: CALL.try_with(Clone::clone).ok(), state: Mutex::new((false, None)) });
    let task = {
        let left = left.clone();
        async move {
            let answer = work.await;
            let status = match &answer {
                Ok(r) => r.status(),
                Err(e) => e.status,
            };
            let mut state = left.state.lock().unwrap();
            state.1 = Some(status);
            if let (true, Some(call)) = (state.0, &left.call) {
                call.answered(status);
            }
            drop(state);
            answer
        }
    };
    let mut waiter = Waiter { left, answered: false };
    let joined = tokio::spawn(task.in_current_span()).await;
    waiter.answered = true;
    match joined {
        Ok(answer) => answer,
        Err(e) => {
            tracing::error!(panicked = e.is_panic(), "a call's task ended without an answer");
            Err(ApiError::internal("the call ended without an answer"))
        }
    }
}

/// What a call's `answered` line says, but the status (see [`call_log`]).
#[derive(Clone)]
struct Call {
    method: axum::http::Method,
    route: Option<String>,
    id: Option<String>,
    began: std::time::Instant,
    span: tracing::Span,
}

impl Call {
    fn answered(&self, status: StatusCode) {
        let _in = self.span.enter();
        tracing::info!(
            method = %self.method,
            route = self.route.as_deref().unwrap_or("none"),
            id = self.id.as_deref().unwrap_or(""),
            status = status.as_u16(),
            ms = self.began.elapsed().as_millis() as u64,
            "answered"
        );
    }
}

tokio::task_local! {
    /// The call a request carrying the broker's request id is served for.
    static CALL: Call;
}

/// A call in a task of its own and the caller that waits for it: whether the caller has gone,
/// and the answer's status once the work is done. Under one lock, so exactly one of the two
/// writes the `answered` line of a call whose caller went: the task, if the caller had gone
/// when its work ended; the waiter as it is dropped, if the work had ended already.
struct Left {
    call: Option<Call>,
    state: Mutex<(bool, Option<StatusCode>)>,
}

/// The caller's wait. Dropped before it has the answer, the caller hung up.
struct Waiter {
    left: Arc<Left>,
    answered: bool,
}

impl Drop for Waiter {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let mut state = self.left.state.lock().unwrap();
        state.0 = true;
        if let (Some(status), Some(call)) = (state.1, &self.left.call) {
            call.answered(status);
        }
    }
}

async fn health(State(rt): State<Shared>) -> R {
    ok(rt.health().await)
}

async fn list(State(rt): State<Shared>) -> R {
    Ok(Json(serde_json::json!({ "vms": rt.list() })).into_response())
}

async fn get_vm(State(rt): State<Shared>, Path(id): Path<String>) -> R {
    ok(rt.get(&id)?.view())
}

async fn create(State(rt): State<Shared>, body: Result<Json<CreateBody>, axum::extract::rejection::JsonRejection>) -> R {
    let Json(b) = body.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    let disk = match b.disk {
        DiskBody::New { new_mib } => DiskSpec::New(new_mib),
        DiskBody::Copy { copy_of } => DiskSpec::CopyOf(copy_of),
        DiskBody::GrownCopy { copy_of, new_mib } => DiskSpec::GrownCopyOf(copy_of, new_mib),
    };
    let req = CreateReq {
        id: b.id,
        vcpus: b.vcpus,
        mem_mib: b.mem_mib,
        disk,
        policy: policy(b.names, b.any_name),
        deadline_ms: b.deadline_ms,
        daemon_entrypoint: b.daemon_entrypoint,
        bundle: b.bundle,
        cap_enabled: b.cap_enabled,
        principal: b.principal,
        grants: b.grants,
        own_grants: own_grants_of(b.cap_enabled, b.own_grants)?,
        audit_connections: b.audit_connections,
        own: own_part(b.own)?,
        share_base_image: b.share_base_image,
        guest_cache_keep_mib: b.guest_cache_keep_mib,
        killed_first: b.killed_first,
    };
    to_its_end(async move { created(rt.create(req).await?) }).await
}

async fn start(State(rt): State<Shared>, Path(id): Path<String>, body: JR<StartBody>) -> R {
    let Json(b) = body.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    let req = StartReq {
        vcpus: b.vcpus,
        mem_mib: b.mem_mib,
        policy: policy(b.names, b.any_name),
        deadline_ms: b.deadline_ms,
        daemon_entrypoint: b.daemon_entrypoint,
        bundle: b.bundle,
        cap_enabled: b.cap_enabled,
        principal: b.principal,
        grants: b.grants,
        own_grants: own_grants_of(b.cap_enabled, b.own_grants)?,
        audit_connections: b.audit_connections,
        own: own_part(b.own)?,
        share_base_image: b.share_base_image,
        guest_cache_keep_mib: b.guest_cache_keep_mib,
        killed_first: b.killed_first,
    };
    to_its_end(async move { ok(rt.start(&id, req).await?) }).await
}

async fn stop(State(rt): State<Shared>, Path(id): Path<String>) -> R {
    to_its_end(async move { ok(rt.stop(&id).await?) }).await
}

/// Step 3: `POST /v1/vms/{id}/disk {"new_mib"}`: a stopped guest's disk grows.
async fn disk(State(rt): State<Shared>, Path(id): Path<String>, body: JR<DiskSizeBody>) -> R {
    let Json(b) = body.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    to_its_end(async move { ok(rt.grow_disk(&id, b.new_mib).await?) }).await
}

/// `POST /v1/vms/{id}/seal`: no body, or `{}`; any field is `bad_request`, before the turn.
async fn seal(State(rt): State<Shared>, Path(id): Path<String>, body: Body) -> R {
    // As every body here: at most `BODY_MAX`, and an error is the API's own `bad_request`.
    let bytes = axum::body::to_bytes(body, BODY_MAX).await.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    let empty = bytes.is_empty() || matches!(serde_json::from_slice::<serde_json::Value>(&bytes), Ok(serde_json::Value::Object(o)) if o.is_empty());
    if !empty {
        return Err(ApiError::bad_request("the body: seal takes no body, or {}"));
    }
    to_its_end(async move { ok(rt.seal(&id).await?) }).await
}

async fn deadline(State(rt): State<Shared>, Path(id): Path<String>, body: JR<DeadlineBody>) -> R {
    let Json(b) = body.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    to_its_end(async move { ok(rt.set_deadline(&id, b.deadline_ms).await?) }).await
}

async fn names(State(rt): State<Shared>, Path(id): Path<String>, body: JR<NamesBody>) -> R {
    let Json(b) = body.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    to_its_end(async move { ok(rt.set_names(&id, policy(b.names, b.any_name)).await?) }).await
}

async fn grants(State(rt): State<Shared>, Path(id): Path<String>, body: JR<GrantsBody>) -> R {
    let Json(b) = body.map_err(|e| ApiError::bad_request(format!("the body: {e}")))?;
    let revoke = revoke(b.revoke)?;
    let own_grants = b.own_grants.ok_or_else(|| ApiError::bad_request(OWN_GRANTS_REQUIRED))?;
    to_its_end(async move { ok(rt.set_grants(&id, b.grants, own_grants, revoke).await?) }).await
}

/// HS-206: the refusal of a body that should state the names of the own part granted and does
/// not: a create or a start with `cap_enabled`, every change of grants.
pub const OWN_GRANTS_REQUIRED: &str = "own_grants is required: the names of the own part granted, [] when none";

/// A create's or a start's `own_grants`: required with `cap_enabled`, refused without it.
fn own_grants_of(cap_enabled: bool, own_grants: Option<Vec<String>>) -> Result<Vec<String>, ApiError> {
    match (cap_enabled, own_grants) {
        (true, Some(names)) => Ok(names),
        (true, None) => Err(ApiError::bad_request(OWN_GRANTS_REQUIRED)),
        (false, None) => Ok(Vec::new()),
        (false, Some(_)) => Err(ApiError::bad_request("own_grants requires cap_enabled")),
    }
}

async fn own_keys(State(rt): State<Shared>, Path(id): Path<String>, body: JR<OwnKeysBody>) -> R {
    let Json(b) = body.map_err(|_| ApiError::bad_request("the body must contain own, the part with its keys"))?;
    let part = match OwnPart::of_body(Some(b.own)) {
        Ok(Some(p)) => p,
        _ => return Err(ApiError::bad_request("the body must contain own, the part with its keys")),
    };
    to_its_end(async move { ok(rt.set_own_keys(&id, part).await?) }).await
}

/// A query of `name=value` pairs, every name one of `known` and given once, every value a
/// whole number: what the runner's two queries are (`keep_until_ms`, `tail_bytes`).
fn numbers(query: Option<&str>, known: &[&str]) -> Result<Vec<(String, i64)>, ApiError> {
    let mut out: Vec<(String, i64)> = Vec::new();
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(name) = known.iter().find(|n| **n == k) else {
            return Err(ApiError::bad_request(format!("the query takes {}", known.join(" and "))));
        };
        if out.iter().any(|(n, _)| n == name) {
            return Err(ApiError::bad_request(format!("{name} is given twice")));
        }
        let n: i64 = v.parse().map_err(|_| ApiError::bad_request(format!("{name} is a whole number")))?;
        out.push((name.to_string(), n));
    }
    Ok(out)
}

/// `DELETE /v1/vms/{id}`, and with `?keep_until_ms=<unix ms>` the console is kept until then.
async fn delete_vm(State(rt): State<Shared>, Path(id): Path<String>, RawQuery(query): RawQuery) -> R {
    let keep_until_ms = numbers(query.as_deref(), &["keep_until_ms"])?.first().map(|(_, n)| *n);
    to_its_end(async move {
        rt.delete_keeping(&id, keep_until_ms).await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

/// The header that says whether a console's start was dropped: `true` or `false`.
pub const CONSOLE_CUT_HEADER: &str = "console-cut";

/// `GET /v1/vms/{id}/network` (HS-59): the guest's network counts, a running session's live,
/// else its last session's.
async fn network(State(rt): State<Shared>, Path(id): Path<String>) -> R {
    ok(rt.network(&id).await?)
}

/// `GET /v1/vms/{id}/connections` (HS-111): a stopped guest's last session's connection
/// records, whole or saying they are lost (`docs/runner.md`, *Connection records*).
async fn connections(State(rt): State<Shared>, Path(id): Path<String>) -> R {
    ok(rt.connections(&id).await?)
}

/// `GET /v1/vms/{id}/console`, `?tail_bytes=N`: the console's bytes as they are (guest
/// content: passed, never read), and [`CONSOLE_CUT_HEADER`].
async fn console(State(rt): State<Shared>, Path(id): Path<String>, RawQuery(query): RawQuery) -> R {
    let tail = match numbers(query.as_deref(), &["tail_bytes"])?.first() {
        Some((_, n)) if *n < 0 => return Err(ApiError::bad_request("tail_bytes is a whole number")),
        Some((_, n)) => Some(*n as u64),
        None => None,
    };
    let read = rt.console(&id, tail)?;
    let mut response = Response::new(Body::from(read.bytes));
    response.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/octet-stream"));
    response
        .headers_mut()
        .insert(CONSOLE_CUT_HEADER, header::HeaderValue::from_static(if read.cut { "true" } else { "false" }));
    Ok(response)
}

/// `POST /v1/vms/{id}/open` with `Connection: upgrade` and `Upgrade: hostside-agent`: the agent's
/// connection (the CONNECT handshake done, its `ready` frame left unread), 101, then a relay
/// that reads nothing of what it carries.
async fn open(State(rt): State<Shared>, Path(id): Path<String>, mut req: Request<Body>) -> R {
    let headers = req.headers();
    let token = headers.get(header::UPGRADE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("hostside-agent"));
    let wants_upgrade = headers.get(header::CONNECTION).and_then(|v| v.to_str().ok()).map(|v| v.to_ascii_lowercase().split(',').any(|t| t.trim() == "upgrade")).unwrap_or(false);
    if !(wants_upgrade && token) {
        return Err(ApiError::bad_request("open needs `Connection: upgrade` and `Upgrade: hostside-agent`"));
    }
    let stream = rt.open(&id).await?;
    let on_upgrade = hyper::upgrade::on(&mut req);
    drop(req.into_parts().1); // an upgrade waits for the request's body to be done: dropped, hyper drains it
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut upgraded = TokioIo::new(upgraded);
                let mut agent = stream;
                let _ = copy_bidirectional(&mut upgraded, &mut agent).await;
                tracing::debug!("an open relay ended");
            }
            Err(e) => tracing::warn!(error = %e, "the upgrade failed"),
        }
    });
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    response.headers_mut().insert(header::CONNECTION, header::HeaderValue::from_static("upgrade"));
    response.headers_mut().insert(header::UPGRADE, header::HeaderValue::from_static("hostside-agent"));
    Ok(response)
}

async fn fallback() -> R {
    Err(ApiError::no_route())
}

/// Turns the router's own empty 404 and 405 into the API's error body.
async fn json_errors(req: Request<Body>, next: axum::middleware::Next) -> Response {
    let is_open = req.uri().path().ends_with("/open") && req.method() == axum::http::Method::POST;
    let r = next.run(req).await;
    if is_open || r.status() != StatusCode::NOT_FOUND && r.status() != StatusCode::METHOD_NOT_ALLOWED {
        return r;
    }
    let (parts, body) = r.into_parts();
    let bytes = http_body_util::BodyExt::collect(body).await.map(|c| c.to_bytes()).unwrap_or_default();
    if !bytes.is_empty() {
        return Response::from_parts(parts, Body::from(bytes));
    }
    ApiError::no_route().into_response()
}

/// The header in which the broker names the `/v1` call a request is made for.
pub const REQUEST_ID_HEADER: &str = "broker-request-id";

/// The broker's id for the call, if the request carries one of its shape: 1 to 64 lower-case
/// hex (the broker's are 16). Anything else is read as none, so nothing but hex is ever logged.
fn request_id(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(REQUEST_ID_HEADER)?.to_str().ok()?;
    (!v.is_empty() && v.len() <= 64 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(v)
}

/// The guest a path names (`/v1/vms/<id>…`), when it is an id's shape.
fn path_id(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/v1/vms/")?.split('/').next()?;
    crate::id::valid_id(id).then_some(id)
}

/// A request that carries the broker's request id is served inside a span that holds it, so
/// every line the handler logs says which `/v1` call it was for, and its answer is one line
/// more: the method, the route as the router has it (never the path), the guest's id, the
/// status and the time. A request without one (the broker's own sweep and watchers) is served
/// as before, with no line of its own. A call whose caller hangs up has the line all the same,
/// when its work ends ([`to_its_end`]): this future is gone by then.
async fn call_log(req: Request<Body>, next: axum::middleware::Next) -> Response {
    let Some(request_id) = request_id(req.headers()).map(str::to_owned) else {
        return next.run(req).await;
    };
    let method = req.method().clone();
    let route = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_owned());
    let id = path_id(req.uri().path()).map(str::to_owned);
    let span = tracing::info_span!("call", request_id = %request_id);
    let call = Call { method, route, id, began: std::time::Instant::now(), span: span.clone() };
    let r = CALL.scope(call.clone(), next.run(req).instrument(span)).await;
    call.answered(r.status());
    r
}

pub fn router(rt: Shared) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/vms", get(list).post(create))
        .route("/v1/vms/{id}", get(get_vm).delete(delete_vm))
        .route("/v1/vms/{id}/start", post(start))
        .route("/v1/vms/{id}/stop", post(stop))
        .route("/v1/vms/{id}/deadline", post(deadline))
        .route("/v1/vms/{id}/disk", post(disk))
        .route("/v1/vms/{id}/seal", post(seal))
        .route("/v1/vms/{id}/names", put(names))
        .route("/v1/vms/{id}/grants", put(grants))
        .route("/v1/vms/{id}/own/keys", put(own_keys))
        .route("/v1/vms/{id}/open", post(open))
        .route("/v1/vms/{id}/console", get(console))
        .route("/v1/vms/{id}/network", get(network))
        .route("/v1/vms/{id}/connections", get(connections))
        .fallback(fallback)
        .layer(axum::middleware::from_fn(json_errors))
        .layer(axum::middleware::from_fn(call_log))
        .layer(DefaultBodyLimit::max(BODY_MAX))
        .with_state(rt)
}

/// The listener with the wall: a connection whose peer uid is not the broker's is closed before
/// a byte is read (SO_PEERCRED, from the kernel, with the connection).
pub struct CheckedListener {
    inner: UnixListener,
    uid: u32,
    pub refused: Arc<AtomicU64>,
}

impl axum::serve::Listener for CheckedListener {
    type Io = UnixStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (UnixStream, SocketAddr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let peer = stream.peer_cred().map(|c| c.uid());
                    match peer {
                        Ok(uid) if uid == self.uid => return (stream, addr),
                        Ok(uid) => {
                            self.refused.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(peer_uid = uid, "a connection from another uid: closed unread");
                        }
                        Err(e) => {
                            self.refused.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(error = %e, "a connection whose peer is unknown: closed unread");
                        }
                    }
                    drop(stream);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

/// Binds the API socket: its parent directory made, a stale socket removed (unless a live
/// runner answers there), the file the broker's, mode 0600. The file is 0600 from the bind
/// (root's until the chown): no other uid can connect at any instant, before the listener's own
/// `SO_PEERCRED` check, as hostside-proxy binds its own.
pub async fn bind(cfg: &Config) -> std::io::Result<CheckedListener> {
    let path = cfg.listen.path.as_path();
    let uid = crate::os::resolve_uid(&cfg.listen.uid)?;
    let gid = crate::os::resolve_gid(&cfg.listen.uid, uid)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        crate::os::chmod(parent, 0o755)?;
    }
    if path.exists() {
        match UnixStream::connect(path).await {
            Ok(_) => {
                return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, format!("{}: another runner answers there", path.display())));
            }
            Err(_) => std::fs::remove_file(path)?,
        }
    }
    let listener = UnixListener::from_std(crate::os::bind_unix_private(path)?)?;
    // By the path: the socket's own inode is not the file's, and the path is what is checked.
    if crate::os::is_root() {
        crate::os::chown(path, uid, gid)?;
    }
    tracing::info!(path = %path.display(), uid, "listening for the broker alone");
    Ok(CheckedListener { inner: listener, uid, refused: Arc::new(AtomicU64::new(0)) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<DiskBody, serde_json::Error> {
        serde_json::from_str(text)
    }

    #[test]
    fn disk_body_shapes() {
        assert!(matches!(parse(r#"{"new_mib":64}"#), Ok(DiskBody::New { new_mib: 64 })));
        assert!(matches!(parse(r#"{"copy_of":"a"}"#), Ok(DiskBody::Copy { .. })));
        match parse(r#"{"copy_of":"a","new_mib":128}"#) {
            Ok(DiskBody::GrownCopy { copy_of, new_mib }) => assert_eq!((copy_of.as_str(), new_mib), ("a", 128)),
            _ => panic!("two keys are the grown copy, never a plain copy that drops new_mib"),
        }
        assert!(matches!(parse(r#"{"new_mib":128,"copy_of":"a"}"#), Ok(DiskBody::GrownCopy { .. })), "in either order");
        for bad in [r#"{"copy_of":"a","new_mib":128,"x":1}"#, r#"{"new_mib":64,"x":1}"#, r#"{"copy_of":"a","x":1}"#, "{}", r#"{"copy_of":"a","new_mib":"b"}"#] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}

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
    pub deadline_ms: Option<i64>,
    pub boot_ms: Option<i64>,
    /// `rw`, `ro` or `none`.
    pub work: Option<String>,
    pub last_end: Option<LastEnd>,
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
}

impl Guest {
    pub fn running(&self) -> bool {
        matches!(self.state.as_str(), "running" | "stopping")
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
    pub cpu_usec: i64,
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
    pub slots_free: u64,
    pub state_free_bytes: u64,
    pub disks_bytes: u64,
    pub mem_available_bytes: u64,
    /// What of its memory budget no guest has taken, in MiB; absent from a runner older than the budget.
    #[serde(default)]
    pub mem_budget_free_mib: Option<u64>,
    /// Whether the runner's `/dev/kvm` is a character device; absent from a runner older than this field.
    #[serde(default)]
    pub kvm: Option<bool>,
    /// The image a boot now would use (HS-88): the broker's reading of it, for an environment's
    /// `stale`. Absent from an older runner, null when it has none to report.
    #[serde(default)]
    pub image: Option<String>,
    /// The runner keeps connection records (HS-111): a create or a start may ask
    /// `audit_connections` of it. Absent from an older runner.
    #[serde(default)]
    pub connection_audit: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct GuestOpts<'a> {
    pub daemon_entrypoint: Option<&'a str>,
    pub bundle: Option<&'a str>,
    pub cap_enabled: bool,
    pub principal: Option<Value>,
    pub grants: Option<Value>,
    /// The session keeps its connection records (HS-111): sent only when the client's setting
    /// says so and the runner's health said it keeps them (never to one from before, which
    /// would refuse the field).
    pub audit_connections: bool,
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
}

/// What a runner call came to.
#[derive(Debug)]
pub enum RunnerError {
    /// The runner answered with its `{"error":{"code","message"}}`. A
    /// `grant_refused` answer adds `grant` and `word`, kept as `(grant, word)`
    /// when both are there as short plain words and `None` otherwise. Never
    /// passed on as they came: only `grant_refused` is looked at, and
    /// [`map_create_err`] checks the grant against the create's own grants
    /// and the word against the closed ones.
    Refused { status: u16, code: String, message: String, grant: Option<(String, String)> },
    /// Not reached, or an answer that broke off or would not read.
    Unreachable(String),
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
    /// whole (up to [`JSON_CAP`]), all of it within [`CALL_TIMEOUT`].
    pub async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Answer, RunnerError> {
        let mut req = Request::builder().method(method).uri(path).header("host", "runner");
        if let Some(id) = request_id() {
            req = req.header(REQUEST_ID_HEADER, id);
        }
        let full: Full<Bytes> = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Full::new(Bytes::from(v.to_string()))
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
        serde_json::from_slice(bytes).map_err(|e| RunnerError::Unreachable(format!("an answer that does not read: {e}")))
    }

    fn refusal(status: StatusCode, bytes: &[u8]) -> RunnerError {
        let v: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
        match (v.pointer("/error/code").and_then(Value::as_str), v.pointer("/error/message").and_then(Value::as_str)) {
            (Some(code), message) => RunnerError::Refused {
                status: status.as_u16(),
                code: code.to_string(),
                message: message.unwrap_or("").to_string(),
                grant: refused_grant(&v),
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
        deadline_ms: i64,
        opts: GuestOpts<'_>,
    ) -> Result<Guest, RunnerError> {
        let mut body = json!({
            "id": id, "vcpus": vcpus, "mem_mib": mem_mib, "disk": disk,
            "names": names, "any_name": any_name, "deadline_ms": deadline_ms,
        });
        put_guest_opts(&mut body, opts);
        self.json(Method::POST, "/v1/vms", Some(&body)).await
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
        deadline_ms: i64,
        opts: GuestOpts<'_>,
    ) -> Result<Guest, RunnerError> {
        let mut body = json!({"vcpus": vcpus, "mem_mib": mem_mib, "names": names, "any_name": any_name, "deadline_ms": deadline_ms});
        put_guest_opts(&mut body, opts);
        self.json(Method::POST, &format!("/v1/vms/{id}/start"), Some(&body)).await
    }

    /// `POST /v1/vms/{id}/stop`: the guest with `last_end`.
    pub async fn stop(&self, id: &str) -> Result<Guest, RunnerError> {
        self.json(Method::POST, &format!("/v1/vms/{id}/stop"), Some(&json!({}))).await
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
    pub async fn grants(&self, id: &str, grants: &Value) -> Result<Guest, RunnerError> {
        self.json(Method::PUT, &format!("/v1/vms/{id}/grants"), Some(&json!({"grants": grants})))
            .await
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
            // compat(HS-36): switch to "hostside-agent" when compat goes (a runner of the last release only knows the old name)
            .header("upgrade", "sb-agent");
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
/// are the broker's own fault and say so in the log; `limit` is the host's
/// room; `too_big` is a request over a host maximum; `too_long` is a deadline past the host's
/// `max_lifetime_secs` after the session's start, which the caller can only fix by asking for less;
/// `not_found` is the caller's (`App::runner_err`: the row is `gone`); the rest
/// is `broker_upstream`, always 502. A grant the runner or the gateway refused
/// is the client's to know only for a create that asked for it
/// ([`map_create_err`]): at any other call the answer is the one the runner
/// gave before HS-9, `boot_failed`.
pub fn map_err(e: RunnerError, what: &str) -> BrokerError {
    match e {
        RunnerError::Refused { status, code, message, grant } => match code.as_str() {
            "bad_request" | "exists" | "conflict" => {
                error!(runner_status = status, code = %code, message = %message, what, "the broker made a call the runner refused");
                BrokerError::internal()
            }
            "no_capabilities" => {
                // The runner has no cap_* keys, and this call asked for capabilities. Not the
                // broker's fault and not a client's: `broker_internal` as it was (the runner
                // said `bad_request`), and the cause is in the log rather than "the broker made
                // a call the runner refused". A create is answered otherwise (`map_create_err`).
                error!(runner_status = status, code = %code, message = %message, what, "the runner has no capability setup: its cap_* keys are missing");
                BrokerError::internal()
            }
            "limit" => {
                // The runner's own words stay in the broker's log.
                warn!(runner_status = status, code = %code, message = %message, what, "the runner has no room for a call");
                BrokerError::quota_cap(
                format!("the host has no room for {what} now (the runner's limit); wait for a sandbox to end"),
                cap::CAPACITY,
                None,
                )
            }
            "too_long" => {
                // The runner's own words stay in the broker's log; of them the limit alone is
                // kept for the client, when they are the runner's own shape.
                warn!(runner_status = status, code = %code, message = %message, what, "the runner refused a deadline past its max_lifetime_secs");
                BrokerError::bad(too_long_message(&message))
            }
            "too_big" => {
                warn!(runner_status = status, code = %code, message = %message, what, "the runner refused a guest over a host maximum");
                BrokerError::bad(too_big_message(&message))
            }
            "grant_refused" => {
                // Only a create's client learns of a refused grant (`map_create_err`). At any
                // other call the answer is the runner's of before HS-9, `boot_failed` (502), so
                // the client reads what it always did. The runner's own words stay in the
                // broker's log: the word, never the grant's name (G-9).
                let word = word_of(&grant);
                warn!(runner_status = status, code = %code, message = %message, word = ?word, answered = "502 boot_failed", what, "the runner failed a call");
                BrokerError::runner_failed(502, "boot_failed", what)
            }
            _ => failed_call(status, &code, &message, word_of(&grant), what),
        },
        RunnerError::Unreachable(why) => {
            warn!(error = %why, what, "the runner did not answer");
            BrokerError::upstream(format!("the runner did not answer {what}"))
        }
    }
}

/// The `max_lifetime_secs` in the runner's `too_long` message ("no deadline further than N s
/// after the session's start"), when the words are those: a number alone reaches a client,
/// and a runner of another wording changes the message, never the code.
fn lifetime_secs_in(message: &str) -> Option<u64> {
    let digits = message.strip_prefix("no deadline further than ")?.strip_suffix(" s after the session's start")?;
    digits.parse().ok()
}

fn too_big_message(message: &str) -> String {
    for (key, template) in [
        ("vcpus_max", "this host allows at most {max} vCPUs (the runner's vcpus_max)"),
        ("mem_mib_max", "this host allows at most {max} MiB of guest memory (the runner's mem_mib_max)"),
        ("disk_mib_max", "this host allows at most {max} MiB per disk (the runner's disk_mib_max)"),
        ("mem_budget_mib", "this host allows at most {max} MiB of memory including overheads (the runner's mem_budget_mib)"),
        ("disks_max_bytes", "this host allows at most {max} bytes of disk in total (the runner's disks_max_bytes)"),
    ] {
        let marker = format!("over {key} (");
        if let Some(max) = message.rsplit_once(&marker)
            .and_then(|(_, tail)| tail.strip_suffix(')'))
            .and_then(|n| n.parse::<u64>().ok()) {
            return template.replace("{max}", &max.to_string());
        }
    }
    "this host has a maximum lower than the request (the runner's limits)".into()
}

/// What a client can do about a `too_long`: ask for a shorter session. The host's most is said
/// in whole minutes when it has them, else in seconds.
fn too_long_message(runner_message: &str) -> String {
    let allowed = match lifetime_secs_in(runner_message) {
        Some(secs) if secs % 60 == 0 => format!("at most {} min per session", secs / 60),
        Some(secs) => format!("at most {secs} s per session"),
        None => "less per session than was asked for".to_string(),
    };
    format!("this host allows {allowed} (the runner's max_lifetime_secs); ask a shorter --timeout or extend less")
}

/// The `word` of a `grant_refused` answer, for the log: the gateway's word
/// without the grant's name (G-9: no capability name in the shared logs).
fn word_of(grant: &Option<(String, String)>) -> Option<&str> {
    grant.as_ref().map(|(_, w)| w.as_str())
}

/// A runner refusal the broker passes on as its own 502 with the runner's
/// status and code. The runner's words stay in the broker's log; its message
/// never reaches a client (it may name a path of the host's).
fn failed_call(status: u16, code: &str, message: &str, word: Option<&str>, what: &str) -> BrokerError {
    warn!(runner_status = status, code = %code, message = %message, word = ?word, what, "the runner failed a call");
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
///   runner's status and code: the runner's words stay in the broker's log.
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
    if let RunnerError::Refused { status, code, message, grant } = &e {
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
            // Not passed on: 502 with the runner's words as they came, here alone.
            return failed_call(*status, code, message, word_of(grant), what);
        }
        if what == "a create" && code == "no_capabilities" {
            if let Some(grant) = grants.first() {
                let (word, gloss) = grant_word::closed(grant_word::UNAVAILABLE).expect("a closed word");
                return refused(grant, word, gloss, "the runner has no capability setup (its cap_* keys are missing): a grant of a create cannot be registered");
            }
            error!(client = %client, sandbox = %sandbox, runner = %runner, runner_status = status, code = %code, message = %message, "the runner has no capability setup (its cap_* keys are missing), and this create asked for no grant");
            return BrokerError::runner_failed(*status, code, "a create");
        }
    }
    map_err(e, what)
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
            assert!(out.contains("WARN") && out.contains("the runner failed a call") && out.contains(&format!("word=Some(\"{word}\")")), "{word}:\n{out}");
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
    fn a_runner_limit_leaves_its_words_in_the_log() {
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        tracing::subscriber::with_default(log, || {
            let _ = map_err(
                RunnerError::Refused { status: 429, code: "limit".into(), message: "no slot free: 8 of 8 taken".into(), grant: None },
                "a create",
            );
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("WARN"), "{out}");
        assert!(out.contains("no slot free: 8 of 8 taken"), "{out}");
        // The fields by name: a bare "429" is also in a timestamp's microseconds now and then.
        assert!(out.contains("runner_status=429") && out.contains("code=limit") && out.contains("a create"), "{out}");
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
            let said = said.to_string();
            let e = map_err(RunnerError::Refused { status: 400, code: "too_big".into(), message: said.clone(), grant: None }, "a create");
            assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"), "{key}");
            assert_eq!(e.message, expected, "{key}");
            assert!(e.message.contains(expected.split_whitespace().nth(5).unwrap()), "the host maximum appears: {key}");
            assert!(!e.message.contains(&said), "runner words must not reach the client: {key}");
        }
    }

    #[test]
    fn an_unknown_runner_too_big_message_does_not_leak_a_host_path() {
        let said = "the host path /run/private is over a limit that this broker does not know";
        let e = map_err(RunnerError::Refused { status: 400, code: "too_big".into(), message: said.into(), grant: None }, "a create");
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.message, "this host has a maximum lower than the request (the runner's limits)");
        assert!(!e.message.contains("/run/private") && !e.message.contains("host path"));
    }

    #[test]
    fn a_deadline_past_the_host_s_max_lifetime_is_the_caller_s_to_shorten() {
        // The runner's words, whole: `a_session_past_max_lifetime_is_too_long`
        // (crates/runner/tests/api.rs) has the runner say this text for an hour's limit.
        let said = "no deadline further than 3600 s after the session's start";
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, || {
            map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: said.into(), grant: None }, "an extend")
        });
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.upstream, None, "nothing of the runner's travels as fields");
        assert_eq!(
            e.message,
            "this host allows at most 60 min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less"
        );
        // The runner's words are in the log, and the call that was refused.
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("WARN") && out.contains(said) && out.contains("runner_status=400") && out.contains("code=too_long") && out.contains("an extend"), "{out}");
        // The deploy's limit, said as the docs say it.
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "no deadline further than 691200 s after the session's start".into(), grant: None }, "an extend");
        assert_eq!(
            e.message,
            "this host allows at most 11520 min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less"
        );
    }

    #[test]
    fn a_max_lifetime_without_whole_minutes_is_said_in_seconds() {
        assert_eq!(lifetime_secs_in("no deadline further than 90 s after the session's start"), Some(90));
        assert_eq!(lifetime_secs_in("no deadline further than 691200 s after the session's start"), Some(691200));
        for other in ["", "no deadline further than s after the session's start", "no deadline further than 12x s after the session's start", "no deadline further than -5 s after the session's start", "no deadline further than 99999999999999999999 s after the session's start", "no deadline further than 12 s after the session's starts", "no deadline further than 12", "a disk's path, private"] {
            assert_eq!(lifetime_secs_in(other), None, "{other:?}");
        }
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "no deadline further than 90 s after the session's start".into(), grant: None }, "a resume");
        assert_eq!(e.code, "broker_bad_request");
        assert_eq!(e.message, "this host allows at most 90 s per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less");
    }

    /// A runner whose words are not the shape: the code is mapped all the same, and nothing of
    /// its text reaches the client.
    #[test]
    fn a_too_long_of_other_words_is_still_bad_request_and_names_no_number() {
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "a disk's path, private".into(), grant: None }, "a create");
        assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"));
        assert_eq!(e.message, "this host allows less per session than was asked for (the runner's max_lifetime_secs); ask a shorter --timeout or extend less");
        assert!(!e.message.contains("private"));
    }

    #[test]
    fn a_past_deadline_is_still_the_broker_s_own_fault() {
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, || {
            map_err(RunnerError::Refused { status: 400, code: "bad_request".into(), message: "the deadline is in the past".into(), grant: None }, "a resume")
        });
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("the broker made a call the runner refused"), "{out}");
    }
}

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

use crate::error::{cap, BrokerError};

/// The most runner answer the broker buffers: a list of guests whose every
/// `last_end.usage.names` holds a proxy's 257 names (about 203 KiB each at
/// the very most) fits many times over.
const JSON_CAP: usize = 16 << 20;
/// Any one call's limit. A create boots and a stop halts and waits for the
/// grace: the runner's own limits for those are each under a minute. One call
/// may take the runner longer than this: a create whose disk is a copy, which
/// has 600 s there for the copy alone. The broker gives up on it here, fails
/// the row and answers `broker_upstream`; a guest the runner goes on to make
/// has no live row and is deleted by the sweep's orphan rule.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(180);
/// `open` connects and upgrades immediately once the guest is up; fail fast on
/// a stalled upgrade rather than holding a slot for three minutes.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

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

#[derive(Deserialize, Debug, Clone)]
pub struct Usage {
    pub cpu_usec: i64,
    pub duration_ms: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    /// The hostnames the guest's proxy granted and refused (ADR-0009), as
    /// the runner gives them: read as a value, never trusted for its shape
    /// (`audit::names` keeps what is name-shaped), so no answer fails to
    /// read for it. For the audit alone: never logged, never over `/v1`.
    #[serde(default)]
    pub names: Value,
    /// Per-capability `{granted, refused}` counters from the capability service (`R-11`).
    /// For the private audit and metrics alone: never logged, never over `/v1`.
    #[serde(default)]
    pub caps: Value,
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
}

#[derive(Debug, Clone, Default)]
pub struct GuestOpts<'a> {
    pub daemon_entrypoint: Option<&'a str>,
    pub bundle: Option<&'a str>,
    pub cap_enabled: bool,
    pub principal: Option<Value>,
    pub grants: Option<Value>,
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
}

/// What a runner call came to.
#[derive(Debug)]
pub enum RunnerError {
    /// The runner answered with its `{"error":{"code","message"}}`.
    Refused { status: u16, code: String, message: String },
    /// Not reached, or an answer that broke off or would not read.
    Unreachable(String),
}

pub type Answer = (StatusCode, HeaderMap, Bytes);

impl Runner {
    pub fn new(name: &str, socket: &Path) -> Runner {
        Runner {
            name: name.to_string(),
            socket: socket.to_path_buf(),
        }
    }

    /// One call, one connection: the request is built here, the answer read
    /// whole (up to [`JSON_CAP`]).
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
        let (_sender, resp) = self.roundtrip_timeout(req, CALL_TIMEOUT).await?;
        let (status, headers, bytes) = read(resp).await?;
        Ok((status, headers, bytes))
    }

    /// One connection: the request sent and its answer's head read. The
    /// sender comes back with it and must outlive an upgrade (a dropped
    /// sender ends the connection).
    async fn roundtrip_timeout(
        &self,
        req: Request<Full<Bytes>>,
        timeout: Duration,
    ) -> Result<(http1::SendRequest<Full<Bytes>>, hyper::Response<Incoming>), RunnerError> {
        let io = tokio::time::timeout(timeout, async {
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
        })
        .await;
        match io {
            Ok(r) => r,
            Err(_) => Err(RunnerError::Unreachable("the runner did not answer in time".into())),
        }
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

    /// `DELETE /v1/vms/{id}`: 204 (a 404 is as good).
    pub async fn delete(&self, id: &str) -> Result<(), RunnerError> {
        let (status, _, bytes) = self.call(Method::DELETE, &format!("/v1/vms/{id}"), None).await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(Self::refusal(status, &bytes))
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
        let (_sender, resp) = self.roundtrip_timeout(req, OPEN_TIMEOUT).await?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let status = resp.status();
            let bytes = read_body(resp.into_body()).await?;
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
/// room; `too_long` is a deadline past the host's `max_lifetime_secs` after the
/// session's start, which the caller can only fix by asking for less;
/// `not_found` is the caller's (`App::runner_err`: the row is `gone`); the rest
/// is `broker_upstream`, always 502.
pub fn map_err(e: RunnerError, what: &str) -> BrokerError {
    match e {
        RunnerError::Refused { status, code, message } => match code.as_str() {
            "bad_request" | "exists" | "conflict" => {
                error!(runner_status = status, code = %code, message = %message, what, "the broker made a call the runner refused");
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
            _ => {
                // The runner's own words stay in the broker's log.
                warn!(runner_status = status, code = %code, message = %message, what, "the runner failed a call");
                BrokerError::runner_failed(status, &code, what)
            }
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

    #[test]
    fn a_runner_limit_leaves_its_words_in_the_log() {
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        tracing::subscriber::with_default(log, || {
            let _ = map_err(
                RunnerError::Refused { status: 429, code: "limit".into(), message: "no slot free: 8 of 8 taken".into() },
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
    fn a_deadline_past_the_host_s_max_lifetime_is_the_caller_s_to_shorten() {
        // The runner's words, whole: `a_session_past_max_lifetime_is_too_long`
        // (crates/runner/tests/api.rs) has the runner say this text for an hour's limit.
        let said = "no deadline further than 3600 s after the session's start";
        let sink = Sink::default();
        let w = sink.clone();
        let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let e = tracing::subscriber::with_default(log, || {
            map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: said.into() }, "an extend")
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
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "no deadline further than 691200 s after the session's start".into() }, "an extend");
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
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "no deadline further than 90 s after the session's start".into() }, "a resume");
        assert_eq!(e.code, "broker_bad_request");
        assert_eq!(e.message, "this host allows at most 90 s per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less");
    }

    /// A runner whose words are not the shape: the code is mapped all the same, and nothing of
    /// its text reaches the client.
    #[test]
    fn a_too_long_of_other_words_is_still_bad_request_and_names_no_number() {
        let e = map_err(RunnerError::Refused { status: 400, code: "too_long".into(), message: "a disk's path, private".into() }, "a create");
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
            map_err(RunnerError::Refused { status: 400, code: "bad_request".into(), message: "the deadline is in the past".into() }, "a resume")
        });
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("the broker made a call the runner refused"), "{out}");
    }
}

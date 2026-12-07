//! The broker's refusals: `{"error": {"code": "broker_...", "message": "..."}}`,
//! with `cap` and `scope` for `broker_quota`, `reason` for a few, and
//! `upstream_status` and `upstream_code` for `broker_upstream`. The runner's
//! and the agent's own errors never reach a client: they become the codes of
//! the table in SPEC.md, *Refusals*.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

/// The closed words of `broker_quota`'s `cap`.
pub mod cap {
    pub const RUNNING: &str = "running";
    pub const PERSISTENT: &str = "persistent";
    pub const WORKSPACES: &str = "workspaces";
    pub const DISK: &str = "disk";
    pub const MEM: &str = "mem";
    pub const CPU_DAY: &str = "cpu_day";
    pub const CPU_MONTH: &str = "cpu_month";
    pub const LIFETIME: &str = "lifetime";
    pub const LONG_CALLS: &str = "long_calls";
    pub const DETACHED: &str = "detached";
    pub const CAPACITY: &str = "capacity";

    /// Every word, as `/v1/status` lists them.
    pub const ALL: &[&str] = &[
        RUNNING,
        PERSISTENT,
        WORKSPACES,
        DISK,
        MEM,
        CPU_DAY,
        CPU_MONTH,
        LIFETIME,
        LONG_CALLS,
        DETACHED,
        CAPACITY,
    ];
}

/// The scope a cap has: the agent's own, or its cap group's.
pub mod scope {
    pub const AGENT: &str = "agent";
    pub const GROUP: &str = "group";
}

/// A refusal. Its body is boxed, so a `Result<_, BrokerError>` is a pointer
/// wide on its way up through every call; the fields read through it as
/// they would on the body itself (`e.code`, `e.message`).
#[derive(Debug)]
pub struct BrokerError(Box<Refusal>);

/// What a refusal says: its status, its closed code, the broker's own
/// message, and the additions some codes carry.
#[derive(Debug)]
pub struct Refusal {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// `upstream_status` and `upstream_code`, for `broker_upstream`.
    pub upstream: Option<(Option<u16>, Option<String>)>,
    /// `cap` and `scope`, for `broker_quota`.
    pub cap: Option<(&'static str, Option<&'static str>)>,
    /// `reason`, for `broker_refused` of an upload and `broker_not_a_file`.
    pub reason: Option<String>,
    /// `exit_code` and `stderr_tail`, for `broker_clone_failed`.
    pub clone: Option<(Option<i64>, String)>,
}

impl std::ops::Deref for BrokerError {
    type Target = Refusal;
    fn deref(&self) -> &Refusal {
        &self.0
    }
}

impl std::ops::DerefMut for BrokerError {
    fn deref_mut(&mut self) -> &mut Refusal {
        &mut self.0
    }
}

/// Every code a refused call carries, wherever it is made (here, `rules`,
/// `api`, `control`), for `sandbox_broker_refusals_total`: each is there at
/// 0 for every agent from the start, so a rule's `increase()` sees a code's
/// first refusal. `new` holds a new code to this list. `broker_stream_cap`
/// is not one: it is a stream's last line, never a call's refusal, and
/// `sandbox_broker_stream_truncated_total` counts it.
pub const CODES: &[&str] = &[
    "broker_bad_request",
    "broker_client_gone",
    "broker_clone_failed",
    "broker_conflict",
    "broker_disk_full",
    "broker_held",
    "broker_internal",
    "broker_logs_gone",
    "broker_no_such_file",
    "broker_not_a_file",
    "broker_not_allowed",
    "broker_not_found",
    "broker_not_owner",
    "broker_not_running",
    "broker_quota",
    "broker_refused",
    "broker_secret",
    "broker_too_large",
    "broker_unknown_profile",
    "broker_upstream",
    "broker_widen",
    "broker_workspace_unavailable",
];

impl BrokerError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(CODES.contains(&code), "{code} is not in error::CODES");
        BrokerError(Box::new(Refusal {
            status,
            code,
            message: message.into(),
            upstream: None,
            cap: None,
            reason: None,
            clone: None,
        }))
    }
    /// An operator's stop holds the sandbox: the agent may neither resume nor
    /// delete it until the operator releases it.
    pub fn held() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "broker_held",
            "an operator stopped this sandbox and holds it; it can be resumed once the operator releases it",
        )
    }
    /// A create's `source.from` is a sandbox an operator holds.
    pub fn source_held() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "broker_held",
            "the source sandbox was stopped by an operator, who holds it; it can be copied once the operator releases it",
        )
    }
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "broker_bad_request", msg)
    }
    /// The client hung up while a call that only reads (a wait, logs, a file
    /// read) waited on the runner or the agent, and the call was dropped
    /// (2026-11-14). Nobody receives it: the status (nginx's 499) and the
    /// code are for the log and the refusal counter.
    pub fn client_gone() -> Self {
        Self::new(
            StatusCode::from_u16(499).expect("a valid status"),
            "broker_client_gone",
            "the client hung up before its answer, so the read was dropped",
        )
    }
    pub fn refused(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "broker_refused", msg)
    }
    /// An upload the agent refused (`escape`, `unsupported_entry`): the
    /// agent's word is the `reason`.
    pub fn refused_because(reason: &str, msg: impl Into<String>) -> Self {
        let mut e = Self::refused(msg);
        e.reason = Some(reason.to_string());
        e
    }
    pub fn not_allowed() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "broker_not_allowed",
            "not an endpoint the broker serves",
        )
    }
    pub fn not_found(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "broker_not_found",
            format!("no such {what} for this agent"),
        )
    }
    pub fn no_such_file() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "broker_no_such_file",
            "no such file in the sandbox",
        )
    }
    pub fn not_running(name: &str, status: &str) -> Self {
        let msg = format!("{name} is {status}; resume it first");
        Self::new(StatusCode::CONFLICT, "broker_not_running", msg)
    }
    pub fn not_owner(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "broker_not_owner", msg)
    }
    pub fn quota(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "broker_quota", msg)
    }
    /// A cap is reached: `cap` is one of the closed words, and `scope` says
    /// whose cap it is when the word has a scope.
    pub fn quota_cap(msg: impl Into<String>, cap: &'static str, scope: Option<&'static str>) -> Self {
        let mut e = Self::quota(msg);
        e.cap = Some((cap, scope));
        e
    }
    pub fn too_large(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "broker_too_large", msg)
    }
    /// The runner unreachable, or an answer the broker couldn't use.
    pub fn upstream(msg: impl Into<String>) -> Self {
        let mut e = Self::new(StatusCode::BAD_GATEWAY, "broker_upstream", msg);
        e.upstream = Some((None, None));
        e
    }
    /// The runner refused or failed: always 502, nothing mirrored (its 429
    /// is `broker_quota`; its other answers are mapped before they get here).
    /// The runner's status and closed code travel; its message never does
    /// (it may name a path of the host's): the text is the broker's own.
    pub fn runner_failed(status: u16, code: &str, what: &str) -> Self {
        let code = clean_code(code);
        let msg = format!(
            "the runner failed {what} ({status}{})",
            code.as_deref().map(|c| format!(", {c}")).unwrap_or_default(),
        );
        let mut e = Self::new(StatusCode::BAD_GATEWAY, "broker_upstream", msg);
        e.upstream = Some((Some(status), code));
        e
    }
    pub fn disk_full(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INSUFFICIENT_STORAGE, "broker_disk_full", msg)
    }
    /// The path is a directory, a device, or a symlink: `reason` says which.
    pub fn not_a_file(reason: &str, msg: impl Into<String>) -> Self {
        let mut e = Self::new(StatusCode::CONFLICT, "broker_not_a_file", msg);
        e.reason = Some(reason.to_string());
        e
    }
    pub fn logs_gone(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::GONE, "broker_logs_gone", msg)
    }
    pub fn workspace_unavailable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "broker_workspace_unavailable", msg)
    }
    /// A git clone that failed: git's own exit and the tail of its stderr,
    /// the caller's content, back to the caller and never logged.
    pub fn clone_failed(exit_code: Option<i64>, stderr_tail: String) -> Self {
        let mut e = Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "broker_clone_failed",
            "git clone failed in the sandbox",
        );
        e.clone = Some((exit_code, stderr_tail));
        e
    }
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "broker_internal",
            "internal error; see the broker's log",
        )
    }

    /// The `{"error": …}` value, also used as an ND-JSON line.
    pub fn body(&self) -> Value {
        let mut e = json!({"code": self.code, "message": self.message});
        if let Some((status, code)) = &self.upstream {
            e["upstream_status"] = json!(status);
            e["upstream_code"] = json!(code);
        }
        if let Some((cap, scope)) = &self.cap {
            e["cap"] = json!(cap);
            if let Some(s) = scope {
                e["scope"] = json!(s);
            }
        }
        if let Some(r) = &self.reason {
            e["reason"] = json!(r);
        }
        if let Some((code, tail)) = &self.clone {
            e["exit_code"] = json!(code);
            e["stderr_tail"] = json!(tail);
        }
        json!({"error": e})
    }
}

/// A code the runner or the agent gave, kept only if short and plain (never
/// content).
fn clean_code(code: &str) -> Option<String> {
    (code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)))
        .then(|| code.to_string())
}

/// An agent operation's failure, by the table (the words a caller says
/// itself, `no_such_command` and `spawn`, it handles before this).
impl From<crate::agent::AgentError> for BrokerError {
    fn from(e: crate::agent::AgentError) -> Self {
        crate::agent::map_refusal(e, "an agent call")
    }
}

impl From<rusqlite::Error> for BrokerError {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!(error = %e, "sqlite");
        Self::internal()
    }
}

impl IntoResponse for BrokerError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body())).into_response()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_refusal_is_a_pointer_wide() {
        assert_eq!(std::mem::size_of::<super::BrokerError>(), std::mem::size_of::<usize>());
        assert!(std::mem::size_of::<Result<(), super::BrokerError>>() <= 2 * std::mem::size_of::<usize>());
    }
}

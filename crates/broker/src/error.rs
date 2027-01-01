//! The broker's refusals: `{"error": {"code": "broker_...", "message": "..."}}`,
//! with `cap` and `scope` for `broker_quota`, `reason` for a few,
//! `upstream_status` and `upstream_code` for `broker_upstream`, and `grant`
//! and `word` for `broker_grant_refused`, and `where` and `word` for
//! `broker_own_refused`. The runner's and the agent's own errors never reach
//! a client: they become the codes of the table in SPEC.md, *Refusals*.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

/// The closed words of `broker_quota`'s `cap`.
pub mod cap {
    pub const RUNNING: &str = "running";
    pub const PERSISTENT: &str = "persistent";
    pub const PROTECTED: &str = "protected";
    pub const WORKSPACES: &str = "workspaces";
    pub const DISK: &str = "disk";
    pub const MEM: &str = "mem";
    pub const CPU_DAY: &str = "cpu_day";
    pub const CPU_MONTH: &str = "cpu_month";
    pub const LIFETIME: &str = "lifetime";
    pub const LONG_CALLS: &str = "long_calls";
    pub const DETACHED: &str = "detached";
    pub const CAPACITY: &str = "capacity";
    /// The operator's drain switch is on: nothing new boots until it ends (`crate::drain`).
    pub const DRAINING: &str = "draining";
    /// The client holds `environments_max` environments, and a `PUT` names a new one (HS-88).
    pub const ENVIRONMENTS: &str = "environments";

    /// Every word, as `/v1/status` lists them.
    pub const ALL: &[&str] = &[
        RUNNING,
        PERSISTENT,
        PROTECTED,
        WORKSPACES,
        DISK,
        MEM,
        CPU_DAY,
        CPU_MONTH,
        LIFETIME,
        LONG_CALLS,
        DETACHED,
        CAPACITY,
        DRAINING,
        ENVIRONMENTS,
    ];
}

/// The scope a cap has: the client's own, or its cap group's.
pub mod scope {
    pub const CLIENT: &str = "client";
    pub const GROUP: &str = "group";
}

/// The closed `word`s of `broker_grant_refused`: the gateway's own words for
/// a grant it refused (`GrantError`, crates/cap-gateway/src/config.rs; the
/// broker reads neither the gateway nor its menu, so this is a copy, pointed
/// at its source), and `unavailable`, for a runner that offers no
/// capabilities at all. Each has a gloss for a person ([`grant_word::closed`]).
pub mod grant_word {
    pub const UNKNOWN_CAPABILITY: &str = "unknown_capability";
    pub const BAD_GRANT: &str = "bad_grant";
    pub const BAD_SCOPE: &str = "bad_scope";
    pub const SCOPE_TOO_LARGE: &str = "scope_too_large";
    pub const BAD_LIMITS: &str = "bad_limits";
    pub const OVER_CEILING: &str = "over_ceiling";
    pub const UNAVAILABLE: &str = "unavailable";

    /// Every word, with its gloss: what a person can do about it.
    pub const ALL: &[(&str, &str)] = &[
        (UNKNOWN_CAPABILITY, "not on this host's menu"),
        (BAD_GRANT, "not a {scope, limits} object as the gateway takes one"),
        (BAD_SCOPE, "its scope is not a table"),
        (SCOPE_TOO_LARGE, "its scope is larger than the gateway takes"),
        (BAD_LIMITS, "a limit of its is not a positive number the gateway knows"),
        (OVER_CEILING, "a limit of its is over the menu's ceiling for it"),
        (UNAVAILABLE, "this host's runner offers no capabilities; an operator's fix"),
    ];

    /// A closed word with its gloss, or `None` for any other: a word the
    /// runner gives that is not one of these is not passed on.
    pub fn closed(word: &str) -> Option<(&'static str, &'static str)> {
        ALL.iter().find(|(w, _)| *w == word).map(|(w, gloss)| (*w, *gloss))
    }
}

/// The closed `word`s of `broker_own_refused`: the gateway's own words for
/// an own part it refused (`own::WORDS`, crates/cap-gateway/src/own.rs), as
/// the runner passes them on with the place (`OWN_WORDS`,
/// crates/runner/src/cap.rs) and docs/cap.md lists them. The broker reads
/// neither the gateway nor the runner at run time: a copy, pointed at its
/// source, which a test of this crate reads (`rules`' tests, as the runner's
/// own does). A word the runner gives that is not one of these is not passed
/// on.
pub mod own_word {
    pub const ADDRESS: &str = "address";
    pub const BAD_DEFINITION: &str = "bad_definition";
    pub const CHANGED: &str = "changed";
    pub const KEY: &str = "key";
    pub const KIND: &str = "kind";
    pub const NO_KEY: &str = "no_key";
    pub const NO_UPSTREAM: &str = "no_upstream";
    pub const NOT_A_PART: &str = "not_a_part";
    pub const NOT_ALLOWED: &str = "not_allowed";
    pub const PER_DAY: &str = "per_day";
    pub const OVER_PER_MINUTE: &str = "over_per_minute";
    pub const OVER_CONCURRENT: &str = "over_concurrent";
    pub const OVER_BODY_MAX_BYTES: &str = "over_body_max_bytes";
    pub const OVER_RESPONSE_MAX_BYTES: &str = "over_response_max_bytes";
    pub const OVER_MAX_SECS: &str = "over_max_secs";

    pub const SOCKET: &str = "socket";
    pub const TOO_MANY: &str = "too_many";
    pub const UNTRUSTED: &str = "untrusted";
    pub const UPSTREAM: &str = "upstream";

    /// Every word, as docs/cap.md lists them.
    pub const ALL: &[&str] = &[
        ADDRESS,
        BAD_DEFINITION,
        CHANGED,
        KEY,
        KIND,
        NO_KEY,
        NO_UPSTREAM,
        NOT_A_PART,
        NOT_ALLOWED,
        PER_DAY,
        OVER_PER_MINUTE,
        OVER_CONCURRENT,
        OVER_BODY_MAX_BYTES,
        OVER_RESPONSE_MAX_BYTES,
        OVER_MAX_SECS,
        SOCKET,
        TOO_MANY,
        UNTRUSTED,
        UPSTREAM,
    ];

    /// The word itself when it is one of these: what a client may be told.
    pub fn closed(word: &str) -> Option<&'static str> {
        ALL.iter().copied().find(|w| *w == word)
    }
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
    /// `grant` and `word`, for `broker_grant_refused`.
    pub grant: Option<(String, &'static str)>,
    /// `where` and `word`, for `broker_own_refused`.
    pub own: Option<(String, &'static str)>,
    /// Not in the body: the room this `broker_quota` gates is the host's total disk (HS-232),
    /// which only deleting a sandbox or an environment frees. The create's and resume's wait
    /// loops read it to set the disk label on the waiting entry (`Entry::waits_disk`), so
    /// `/v1/status`'s waiting row says `disk` where a capacity wait says `capacity`. The
    /// refusal's code and cap are the general ones either way.
    pub waits_disk: bool,
    /// For `cap: "draining"`: when the drain ends (Unix seconds, the body's `until`) and the
    /// operator's reason, which the message carries and the body has no key for. A call that
    /// waits reads it for its timer, and for the refusal it gives when its time is up.
    pub drain: Option<(i64, Option<String>)>,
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
/// `api`, `control`), for `hostside_refusals_total`: each is there at
/// 0 for every client from the start, so a rule's `increase()` sees a code's
/// first refusal. `new` holds a new code to this list. `broker_stream_cap`
/// is not one: it is a stream's last line, never a call's refusal, and
/// `hostside_stream_truncated_total` counts it.
pub const CODES: &[&str] = &[
    "broker_bad_request",
    "broker_client_gone",
    "broker_clone_failed",
    "broker_conflict",
    "broker_disk_full",
    "broker_grant_refused",
    "broker_held",
    "broker_internal",
    "broker_logs_gone",
    "broker_no_such_file",
    "broker_not_a_file",
    "broker_not_allowed",
    "broker_not_found",
    "broker_not_owner",
    "broker_not_running",
    "broker_own_refused",
    "broker_protected",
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
            grant: None,
            own: None,
            waits_disk: false,
            drain: None,
        }))
    }
    /// An operator's stop holds the sandbox: the client may neither resume nor
    /// delete it until the operator releases it.
    pub fn held() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "broker_held",
            "an operator stopped this sandbox and holds it; it can be resumed once the operator releases it",
        )
    }
    /// The client protected this sandbox: it may neither resume nor delete it until it
    /// unprotects it.
    pub fn protected(name: &str) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "broker_protected",
            format!(
                "{name} is protected; unprotect it first (PUT /v1/sandboxes/{name}/protected with {{\"protected\": false}}, or `hostside unprotect {name}`)"
            ),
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
            format!("no such {what} for this client"),
        )
    }
    /// `GET …/commands/daemon/logs` of a sandbox with no daemon log to read: none is
    /// configured, none has started, or its guest is from before the log. A command's
    /// unknown id answers as this does: `broker_not_found`.
    pub fn no_daemon() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "broker_not_found",
            "this sandbox has no daemon log: its client has no daemon_entrypoint, or its guest's agent is from before the daemon's log",
        )
    }
    pub fn no_such_file() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "broker_no_such_file",
            "no such file in the sandbox",
        )
    }
    /// A call that needs the guest, on a sandbox that is not running, worded by the row's own
    /// status. A row the broker has recorded `stopped` is told to resume if it is kept, and
    /// that it cannot if it is not. A row that is `gone` or `starting` is named so. Any other
    /// row (`running`: the caller knows from the guest, or the expiry, that the session is over,
    /// and the sweep has not recorded it) is told only that the session has ended.
    pub fn not_running(row: &crate::db::Row) -> Self {
        let name = &row.name;
        // A row with no guest id, or no runner, has no guest to reach, whatever its status says.
        if row.vm_id.is_none() || row.runner.is_none() {
            return Self::no_guest(row);
        }
        let msg = match row.status.as_str() {
            "stopped" if row.persistent => format!("{name} is stopped; resume it first"),
            "stopped" => format!("{name} is stopped and was not kept: it cannot be resumed"),
            "gone" => format!("{name} is gone"),
            "starting" => format!("{name} is starting"),
            _ => format!("{name}'s session has ended"),
        };
        Self::new(StatusCode::CONFLICT, "broker_not_running", msg)
    }
    /// A sandbox with no guest to reach (no runner, or no guest id on its row).
    pub fn no_guest(row: &crate::db::Row) -> Self {
        Self::new(StatusCode::CONFLICT, "broker_not_running", format!("{} is gone", row.name))
    }
    /// A resume that asks for a bigger disk on a sandbox that is not stopped: the disk grows only
    /// at a resume from stopped. It says nothing of the guest's state, which the row may not
    /// have caught up with; a row that says `running` is told to stop it first (a stop of
    /// such a row records the end, whether or not the guest has already ended).
    pub fn disk_needs_stopped(row: &crate::db::Row) -> Self {
        let name = &row.name;
        let msg = if row.status == "running" {
            format!("{name}: a disk can grow only at a resume from stopped; stop it first")
        } else {
            format!("{name}: a disk can grow only at a resume from stopped")
        };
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
    /// The operator's drain is on (SPEC.md, *Draining a host*): `broker_quota` as a full host's,
    /// `cap: "draining"` in its place, and `until`, when it ends. The operator's reason is in the
    /// message, for the client to read.
    pub fn draining(until: i64, reason: Option<&str>) -> Self {
        Self::draining_text(format!("this host starts no new sandboxes until {} (draining)", crate::rfc3339(until)), until, reason)
    }
    /// A draining refusal of a call whose `wait_ms` ran out, with the last one's `until` and reason.
    pub fn draining_waited(secs: u64, until: i64, reason: Option<&str>) -> Self {
        Self::draining_text(format!("waited {secs} s and this host is still draining, until {}", crate::rfc3339(until)), until, reason)
    }
    fn draining_text(mut msg: String, until: i64, reason: Option<&str>) -> Self {
        if let Some(r) = reason {
            msg += &format!("; the operator says: {r}");
        }
        let mut e = Self::quota_cap(msg, cap::DRAINING, None);
        e.drain = Some((until, reason.map(str::to_string)));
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
    /// This host's runner refused a call that carried a client's own capabilities at the
    /// field itself: it is from before them (proposal 0013), and nothing was booted. The
    /// runner's status and code travel, as `broker_upstream`'s do; the sentence is the
    /// broker's own, and says what the host lacks.
    pub fn runner_old(what: &str) -> Self {
        let mut e = Self::new(
            StatusCode::BAD_GATEWAY,
            "broker_upstream",
            format!(
                "this host's runner is from before a client's own capabilities: it refused {what} at the body's own field. An operator's fix: the runner's version"
            ),
        );
        e.upstream = Some((Some(400), Some("bad_request".into())));
        e
    }
    /// The client's `share_base_image` is on, and this host's runner cannot boot a guest from a
    /// shared image (its health does not say it can: a runner from before the setting, or a
    /// Mac's). Nothing was booted: never without the setting.
    pub fn runner_cannot_share() -> Self {
        Self::new(
            StatusCode::BAD_GATEWAY,
            "broker_upstream",
            "this client's sandboxes boot from a shared base image (share_base_image), and this host's runner cannot do that, so the sandbox was not started. An operator's fix: a newer runner on Linux, or the setting off",
        )
    }
    /// The client's `guest_cache_keep_mib` is set, and this host's runner cannot boot a guest
    /// with it (its health does not say it can: a runner from before the setting, or a Mac's).
    /// Nothing was booted: never without the setting.
    pub fn runner_cannot_keep_cache() -> Self {
        Self::new(
            StatusCode::BAD_GATEWAY,
            "broker_upstream",
            "this client's sandboxes boot with a kept file cache (guest_cache_keep_mib), and this host's runner cannot do that, so the sandbox was not started. An operator's fix: a newer runner on Linux, or the setting off",
        )
    }
    /// The sandbox is to be the first its host's OOM killer takes (`killed_first`), and this
    /// host's runner cannot boot a guest so (its health does not say it can: a runner from
    /// before the setting, or a Mac's). Nothing was booted, and never at the default level
    /// instead. `by_create`: the client's setting is off, and the sandbox's create asked.
    pub fn runner_cannot_kill_first(by_create: bool) -> Self {
        let message = if by_create {
            "this sandbox's create asked that it be the first to go when the host runs out of memory (killed_first), and this host's runner cannot do that, so the sandbox was not started. A create without killed_first is not refused for it; an operator's fix: a newer runner on Linux"
        } else {
            "this client's sandboxes are the first to go when the host runs out of memory (killed_first), and this host's runner cannot do that, so the sandbox was not started. An operator's fix: a newer runner on Linux, or the setting off"
        };
        Self::new(StatusCode::BAD_GATEWAY, "broker_upstream", message)
    }
    /// This host's runner answered a key renewal with its router's 404 (`not_found`, "no such
    /// call"): it is from before key renewals and has no such call (HS-200). The runner's 404
    /// and `not_found` travel, as `broker_upstream`'s do; the sentence is the broker's own.
    pub fn runner_old_renewal() -> Self {
        let mut e = Self::new(
            StatusCode::BAD_GATEWAY,
            "broker_upstream",
            "this host's runner is from before key renewals and has no such call. An operator's fix: the runner's version",
        );
        e.upstream = Some((Some(404), Some("not_found".into())));
        e
    }
    pub fn disk_full(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INSUFFICIENT_STORAGE, "broker_disk_full", msg)
    }
    /// A grant of a create was refused: `grant` is one the create itself
    /// asked for (never a name the runner or the gateway gave that is not
    /// among the create's grants), and `word` one of the closed ones
    /// ([`grant_word`]). The message says both, with the word's gloss.
    pub fn grant_refused(grant: &str, word: &'static str, gloss: &str) -> Self {
        let msg = format!("the grant {grant:?} was refused: {word} ({gloss})");
        let mut e = Self::new(StatusCode::CONFLICT, "broker_grant_refused", msg);
        e.grant = Some((grant.to_string(), word));
        e
    }
    /// The gateway refused the sandbox's own capabilities (proposal 0013;
    /// SPEC.md, *A client's own capabilities*): `where` is where the gateway
    /// says it was refused (`part`, `upstream <name>`, `capability <name>`,
    /// `key <name>` or the literal `(name)`), as [`crate::rules::own_place_ok`]
    /// takes it, and `word` one of the closed ones ([`own_word`]). Both are
    /// the client's own to read: they go to its answer and nowhere else.
    pub fn own_refused(r#where: &str, word: &'static str) -> Self {
        let gloss = match word {
            own_word::OVER_PER_MINUTE => Some("more calls a minute"),
            own_word::OVER_CONCURRENT => Some("more calls at once"),
            own_word::OVER_BODY_MAX_BYTES => Some("a larger request body"),
            own_word::OVER_RESPONSE_MAX_BYTES => Some("a larger response"),
            own_word::OVER_MAX_SECS => Some("a longer call"),
            _ => None,
        };
        let msg = match gloss {
            Some(what) => format!("a capability of this sandbox's own asks for {what} than this host allows a client's own capabilities; the host's limits are its operator's ([own] ceiling in the gateway's config)"),
            None => format!("the sandbox's own capabilities were refused at {where}: {word}"),
        };
        let mut e = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "broker_own_refused", msg);
        e.own = Some((r#where.to_string(), word));
        e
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
        if let Some((until, _)) = &self.drain {
            e["until"] = json!(crate::rfc3339(*until));
        }
        if let Some(r) = &self.reason {
            e["reason"] = json!(r);
        }
        if let Some((code, tail)) = &self.clone {
            e["exit_code"] = json!(code);
            e["stderr_tail"] = json!(tail);
        }
        if let Some((grant, word)) = &self.grant {
            e["grant"] = json!(grant);
            e["word"] = json!(word);
        }
        if let Some((r#where, word)) = &self.own {
            e["where"] = json!(r#where);
            e["word"] = json!(word);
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

    #[test]
    fn a_refused_grant_carries_its_name_and_word() {
        let e = super::BrokerError::grant_refused("git.push", super::grant_word::UNKNOWN_CAPABILITY, "not on this host's menu");
        assert_eq!((e.status, e.code), (axum::http::StatusCode::CONFLICT, "broker_grant_refused"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_grant_refused",
                "message": "the grant \"git.push\" was refused: unknown_capability (not on this host's menu)",
                "grant": "git.push",
                "word": "unknown_capability",
            }})
        );
        // The other codes' bodies are as before: no empty fields.
        let e = super::BrokerError::upstream("the runner did not answer a create");
        assert_eq!(e.body(), serde_json::json!({"error": {
            "code": "broker_upstream", "message": "the runner did not answer a create",
            "upstream_status": null, "upstream_code": null,
        }}));
        assert!(super::CODES.contains(&"broker_grant_refused"));
    }

    #[test]
    fn a_refused_own_part_carries_where_and_its_word() {
        let e = super::BrokerError::own_refused("capability own.x", super::own_word::PER_DAY);
        assert_eq!((e.status, e.code), (axum::http::StatusCode::UNPROCESSABLE_ENTITY, "broker_own_refused"));
        assert_eq!(
            e.body(),
            serde_json::json!({"error": {
                "code": "broker_own_refused",
                "message": "the sandbox's own capabilities were refused at capability own.x: per_day",
                "where": "capability own.x",
                "word": "per_day",
            }})
        );
        // The other codes' bodies are as before: no empty fields.
        let e = super::BrokerError::upstream("the runner did not answer a create");
        assert!(e.body()["error"].get("where").is_none() && e.body()["error"].get("word").is_none());
        assert!(super::CODES.contains(&"broker_own_refused"));
    }

    #[test]
    fn over_own_ceiling_words_have_fixed_explanations() {
        for (word, what) in [("over_per_minute", "more calls a minute"), ("over_concurrent", "more calls at once"), ("over_body_max_bytes", "a larger request body"), ("over_response_max_bytes", "a larger response"), ("over_max_secs", "a longer call")] {
            let word = super::own_word::closed(word).unwrap();
            let e = super::BrokerError::own_refused("capability notes", word);
            assert_eq!(e.message, format!("a capability of this sandbox's own asks for {what} than this host allows a client's own capabilities; the host's limits are its operator's ([own] ceiling in the gateway's config)"));
        }
    }

    #[test]
    fn every_own_word_is_closed() {
        // The gateway's nineteen (`own::WORDS`, crates/cap-gateway/src/own.rs): `rules`' tests read it.
        for w in ["address", "bad_definition", "changed", "key", "kind", "no_key", "no_upstream", "not_a_part", "not_allowed", "per_day", "over_per_minute", "over_concurrent", "over_body_max_bytes", "over_response_max_bytes", "over_max_secs", "socket", "too_many", "untrusted", "upstream"] {
            assert_eq!(super::own_word::closed(w), Some(w));
        }
        assert_eq!(super::own_word::ALL.len(), 19);
        for odd in ["refused", "grant_refused", "per day", "", "PER_DAY", "unknown_capability", "prefix"] {
            assert_eq!(super::own_word::closed(odd), None, "{odd:?}");
        }
    }

    #[test]
    fn every_grant_word_is_closed_with_a_gloss() {
        // The gateway's six (`GrantError::word`, crates/cap-gateway/src/config.rs), and the runner's own.
        for w in ["unknown_capability", "bad_grant", "bad_scope", "scope_too_large", "bad_limits", "over_ceiling", "unavailable"] {
            let (word, gloss) = super::grant_word::closed(w).unwrap_or_else(|| panic!("{w}"));
            assert_eq!((word, gloss.is_empty()), (w, false));
        }
        assert_eq!(super::grant_word::ALL.len(), 7);
        for odd in ["refused", "principal", "unknown capability", "", "UNKNOWN_CAPABILITY"] {
            assert_eq!(super::grant_word::closed(odd), None, "{odd:?}");
        }
    }
}

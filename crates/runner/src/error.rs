//! The API's errors: `{"error":{"code","message"}}` with a closed `code`
//! (docs/runner.md, *The API*). A message says the cause in the host's
//! words: never a name a guest asked for, never a byte of a body. Some
//! codes add fields: `grant_refused`, with `grant` and `word`; `own_refused`,
//! with `where` and `word`; and `too_big`, `too_long` and `disk_too_big`, with
//! `limit` and `max` ([`Refused`], one of these and never two); and
//! one `limit` refusal adds a word of its own: the aggregate-disk case
//! carries `reason: "disks_full"` ([`ApiError::limit_disks_full`]); an expired
//! boot deadline carries `reason: "deadline_in_the_past"`; and every `conflict`
//! carries the word that says why ([`Conflict`]).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::meta::State;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// What the code adds to the body: a refused registration's grant, with its
    /// word, or own part, with where and its word; or the limit a call is over.
    pub refused: Option<Refused>,
    /// A closed reason word a refusal adds to the body, beside `code` and
    /// `message`: every `conflict`'s ([`Conflict`]), the aggregate-disk limit or an
    /// expired boot deadline. `None` adds nothing.
    pub reason: Option<&'static str>,
}

/// A grant the gateway refused at a registration: its name, as the call's
/// `grants` had it, and one of the gateway's closed words
/// ([`crate::cap::GRANT_WORDS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedGrant {
    pub grant: String,
    pub word: &'static str,
}

/// An own part the gateway refused at a registration (proposal 0013): where,
/// as the gateway says it (`part`, or `upstream <name>`, `capability <name>`
/// or `key <name>`, the literal `(name)` where the name is off the menu's
/// rule: a name, never a definition's text), and one of its closed words
/// ([`crate::cap::OWN_WORDS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedOwn {
    pub r#where: String,
    pub word: &'static str,
}

/// The fields a refusal's code adds to the body: one of the three, never two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    Grant(RefusedGrant),
    Own(RefusedOwn),
    Over(OverLimit),
}

/// The host limit a `too_big`, a `too_long` or a `disk_too_big` is over (HS-272): its key in
/// runner.toml's `[limits]`, what it is set to in the key's own unit, and, for a disk as it lies,
/// what the disk has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverLimit {
    pub limit: Limit,
    pub max: u64,
    pub actual: Option<u64>,
}

/// A closed enum of words: each variant with its word, and `ALL` of them, so that none is left out.
macro_rules! closed_words {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $word:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($(#[$vdoc])* $variant,)+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            pub fn word(self) -> &'static str {
                match self { $($name::$variant => $word,)+ }
            }
        }
    };
}

closed_words! {
    /// The limits a call can be over: a refusal's `limit`, which the broker matches (`HostLimit`,
    /// crates/broker/src/runner.rs). A new one is a line here, its rows in tests/refusals.json and
    /// the broker's sentence for it (a test on each side fails without them), and docs/runner.md.
    Limit {
        VcpusMax => "vcpus_max",
        MemMibMax => "mem_mib_max",
        DiskMibMax => "disk_mib_max",
        MemBudgetMib => "mem_budget_mib",
        DisksMaxBytes => "disks_max_bytes",
        MaxLifetimeSecs => "max_lifetime_secs",
    }
}

closed_words! {
    /// Why a call is a `conflict` (HS-272): the `reason` of its body, a closed list of words that the
    /// broker matches (`RefusalReason`, crates/broker/src/runner.rs; a word it does not know it reads
    /// as none, and asks for the guest). A new word is a line here, its row in tests/refusals.json and
    /// its line in the broker's list (a test on each side fails without them), and docs/runner.md.
    Conflict {
        /// The guest's state, which is not one the call takes.
        Starting => "starting",
        Running => "running",
        Stopping => "stopping",
        Stopped => "stopped",
        /// The guest is sealed: it never starts again and its disk does not grow.
        Sealed => "sealed",
        /// A process of a start that never finished is still there.
        UnfinishedStart => "unfinished_start",
        /// The guest a create copies the disk of is not stopped.
        SourceNotStopped => "source_not_stopped",
        /// The session was booted without capabilities. (The *code* `no_capabilities` is a runner
        /// without a capability setup.)
        NoCapabilities => "no_capabilities",
    }
}

impl From<State> for Conflict {
    fn from(state: State) -> Conflict {
        match state {
            State::Starting => Conflict::Starting,
            State::Running => Conflict::Running,
            State::Stopping => Conflict::Stopping,
            State::Stopped => Conflict::Stopped,
        }
    }
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError { status, code, message: message.into(), refused: None, reason: None }
    }
    pub fn bad_request(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }
    /// A deadline further than `max_lifetime_secs` after the session's start: the call asks for
    /// a longer session than the host gives one.
    pub fn too_long(max_lifetime_secs: u64) -> ApiError {
        Self::too_long_in_words(max_lifetime_secs, format!("no deadline further than {max_lifetime_secs} s after the session's start"))
    }
    /// A session with no deadline (`"deadline_ms": "none"`) on a host whose `max_lifetime_secs`
    /// is a number: `too_long` too, with the same limit.
    pub fn no_deadline_too_long(max_lifetime_secs: u64) -> ApiError {
        Self::too_long_in_words(max_lifetime_secs, format!("no session without a deadline: this host's max_lifetime_secs is {max_lifetime_secs} s, not \"none\""))
    }
    fn too_long_in_words(max_lifetime_secs: u64, message: String) -> ApiError {
        let mut e = Self::new(StatusCode::BAD_REQUEST, "too_long", message);
        e.refused = Some(Refused::Over(OverLimit { limit: Limit::MaxLifetimeSecs, max: max_lifetime_secs, actual: None }));
        e
    }
    /// A request over a host maximum: which one, and what it is set to.
    pub fn too_big(limit: Limit, max: impl Into<u64>, message: impl Into<String>) -> ApiError {
        let mut e = Self::new(StatusCode::BAD_REQUEST, "too_big", message);
        e.refused = Some(Refused::Over(OverLimit { limit, max: max.into(), actual: None }));
        e
    }
    pub fn not_found(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    pub fn exists(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::CONFLICT, "exists", message)
    }
    /// The guest's state refuses the call, or what it is: `why`, one closed word, is the body's
    /// `reason` (HS-272).
    pub fn conflict(why: impl Into<Conflict>, message: impl Into<String>) -> ApiError {
        let mut e = Self::new(StatusCode::CONFLICT, "conflict", message);
        e.reason = Some(why.into().word());
        e
    }
    /// A call for a running guest that found no live session (`Guest::session`): why is the
    /// reason, and the message says the same.
    pub fn no_session(why: Conflict) -> ApiError {
        Self::conflict(why, format!("the guest is {}", why.word()))
    }
    /// A slot is kept for a process of the guest's (or of a copy's source's) last session that
    /// survived SIGKILL: the runner refuses the call until it restarts, and only the operator's
    /// restart lifts the hold. Not the guest's state (`conflict`) and not the broker's call: the
    /// host's own hold, which the broker answers as its own refusal, in its own words.
    pub fn slot_kept(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::CONFLICT, "slot_kept", message)
    }
    /// The guest's disk as it lies is over the host's `disk_mib_max` (grown outside the runner,
    /// or under a higher limit before): the guest cannot boot on this host. Not a request over a
    /// maximum (`too_big` judges the request): a `start` of what is already there. Both
    /// numbers are fields, the disk's MiB and the maximum, for the broker's sentence.
    pub fn disk_too_big(disk_mib: u64, disk_mib_max: u32) -> ApiError {
        let mut e = Self::new(StatusCode::CONFLICT, "disk_too_big", format!("the disk is {disk_mib} MiB, over disk_mib_max ({disk_mib_max})"));
        e.refused = Some(Refused::Over(OverLimit { limit: Limit::DiskMibMax, max: disk_mib_max.into(), actual: Some(disk_mib) }));
        e
    }
    /// The call's deadline passed while its work was under way (today: a create's, while its
    /// disk was being made), so the call failed and made nothing. The time was the caller's to
    /// give: it asks again with a longer one. The broker answers as it does for a create it
    /// gives up on, `broker_upstream`, telling the client to ask a longer `--timeout`.
    pub fn deadline_passed(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::BAD_REQUEST, "deadline_passed", message)
    }
    /// A boot deadline has already expired.
    pub fn deadline_in_the_past() -> ApiError {
        let mut e = Self::bad_request("the deadline is in the past");
        e.reason = Some("deadline_in_the_past");
        e
    }
    pub fn no_own() -> ApiError {
        Self::new(StatusCode::CONFLICT, "no_own", "the guest has no own capabilities")
    }
    pub fn limit(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "limit", message)
    }
    /// The host's total-disk cap is what has no room (`check_space`'s sum over the disks held,
    /// stopped and kept guests and environments included): the call fits no empty-host rule of
    /// its own, but not beside the disks already there, and only deleting a guest frees room.
    /// The code is `limit` as ever; the body adds `reason: "disks_full"`, a closed word the
    /// broker matches to answer the client in the disks' words (HS-232), where its general
    /// `limit` sentence would tell the client to wait for a sandbox to end, which frees no
    /// disk. The message keeps its numbers: they are the operator's, in no client's answer
    /// (the broker's own words replace them).
    pub fn limit_disks_full(message: impl Into<String>) -> ApiError {
        let mut e = Self::new(StatusCode::TOO_MANY_REQUESTS, "limit", message);
        e.reason = Some("disks_full");
        e
    }
    pub fn boot_failed(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::BAD_GATEWAY, "boot_failed", message)
    }
    /// The gateway refused a grant of the call's `grants`: the grant and its
    /// closed word travel as fields, for the broker to hand back to a client
    /// that asked for that grant by name. Any other registration failure is
    /// `boot_failed`, as before.
    pub fn grant_refused(grant: String, word: &'static str) -> ApiError {
        let mut e = Self::new(StatusCode::BAD_REQUEST, "grant_refused", "capability registration failed: the gateway refused a grant");
        e.refused = Some(Refused::Grant(RefusedGrant { grant, word }));
        e
    }
    /// The gateway refused the own part the call sent (proposal 0013): where and its closed
    /// word travel as fields, as a refused grant's name and word do. Only where the runner
    /// sent a part, and both are the gateway's closed forms (`cap.rs`, `SetError::Own`).
    pub fn own_refused(r#where: String, word: &'static str) -> ApiError {
        let mut e = Self::new(StatusCode::BAD_REQUEST, "own_refused", "capability registration failed: the gateway refused the sandbox's own capabilities");
        e.refused = Some(Refused::Own(RefusedOwn { r#where, word }));
        e
    }
    /// `cap_enabled` was asked of a runner that has no capability setup: its
    /// `cap_*` keys are not set (docs/config-map.md). Not the caller's fault
    /// and not a bad request: the broker names the runner in its log.
    pub fn no_capabilities() -> ApiError {
        Self::new(StatusCode::BAD_REQUEST, "no_capabilities", "capabilities are not configured on this runner")
    }
    pub fn internal(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", message)
    }
    /// Not a code of the API: a 405 or a 404 of the router itself.
    pub fn no_route() -> ApiError {
        Self::new(StatusCode::NOT_FOUND, "not_found", "no such call")
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut error = serde_json::json!({"code": self.code, "message": self.message});
        if let Some(reason) = self.reason {
            error["reason"] = serde_json::json!(reason);
        }
        match self.refused {
            Some(Refused::Grant(RefusedGrant { grant, word })) => {
                error["grant"] = serde_json::json!(grant);
                error["word"] = serde_json::json!(word);
            }
            Some(Refused::Own(RefusedOwn { r#where, word })) => {
                error["where"] = serde_json::json!(r#where);
                error["word"] = serde_json::json!(word);
            }
            Some(Refused::Over(OverLimit { limit, max, actual })) => {
                error["limit"] = serde_json::json!(limit.word());
                error["max"] = serde_json::json!(max);
                if let Some(actual) = actual {
                    error["actual"] = serde_json::json!(actual);
                }
            }
            None => {}
        }
        let body = serde_json::json!({"error": error});
        (self.status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_body_is_code_and_message() {
        let r = ApiError::limit("no slot free").into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), serde_json::json!({"error": {"code": "limit", "message": "no slot free"}}));
    }

    #[tokio::test]
    async fn too_big_is_a_bad_request_with_its_code() {
        let r = ApiError::too_big(Limit::VcpusMax, 2u32, "vcpus over vcpus_max (2)").into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), serde_json::json!({"error": {"code": "too_big", "message": "vcpus over vcpus_max (2)", "limit": "vcpus_max", "max": 2}}));
    }

    #[tokio::test]
    async fn a_refused_grant_carries_its_name_and_word_as_fields() {
        let r = ApiError::grant_refused("git.push".into(), "unknown_capability").into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"error": {
                "code": "grant_refused",
                "message": "capability registration failed: the gateway refused a grant",
                "grant": "git.push",
                "word": "unknown_capability",
            }})
        );
        // A refused own part: `where` and `word`, and the two codes never mix.
        let r = ApiError::own_refused("capability own.x".into(), "per_day").into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"error": {
                "code": "own_refused",
                "message": "capability registration failed: the gateway refused the sandbox's own capabilities",
                "where": "capability own.x",
                "word": "per_day",
            }})
        );
        assert_eq!(ApiError::grant_refused("g".into(), "kind").refused, Some(Refused::Grant(RefusedGrant { grant: "g".into(), word: "kind" })));
        // The other codes' bodies are as before: no empty fields.
        let r = ApiError::no_capabilities().into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"error": {"code": "no_capabilities", "message": "capabilities are not configured on this runner"}})
        );
        let r = ApiError::boot_failed("capability registration failed").into_response();
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"error": {"code": "boot_failed", "message": "capability registration failed"}})
        );
        // Small enough that no caller's `Result` grows a clippy lint for it.
        assert_eq!(std::mem::size_of::<ApiError>(), 112, "one refusal and a reason word beside the rest, and no clippy lint for a large Err");
    }

    /// Every reason word and every limit has its row in tests/refusals.json, which the broker's own list is held to.
    #[test]
    fn every_reason_and_limit_is_listed() {
        let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!("../tests/refusals.json")).unwrap();
        for why in Conflict::ALL {
            assert!(rows.iter().any(|r| r["code"] == "conflict" && r["reason"] == why.word()), "{why:?} has no row");
        }
        for limit in Limit::ALL {
            assert!(rows.iter().any(|r| r["limit"] == limit.word()), "{limit:?} has no row");
        }
    }

    #[tokio::test]
    async fn expired_boot_deadline_has_reason() {
        let response = ApiError::deadline_in_the_past().into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"]["reason"], "deadline_in_the_past");
        assert_eq!(value["error"]["code"], "bad_request");
    }

    #[tokio::test]
    async fn the_disks_full_limit_adds_its_reason_word() {
        let r = ApiError::limit_disks_full("the disks would hold 100 bytes, over disks_max_bytes").into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"error": {"code": "limit", "message": "the disks would hold 100 bytes, over disks_max_bytes", "reason": "disks_full"}})
        );
    }

    #[tokio::test]
    async fn the_other_limits_add_no_reason() {
        for e in [ApiError::limit("no slot free"), ApiError::limit("the state filesystem has 1 bytes free, under its reserve"), ApiError::bad_request("no")] {
            let r = e.into_response();
            let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
            let v = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
            assert!(v["error"].get("reason").is_none(), "{v}");
        }
    }
}

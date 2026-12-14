//! The API's errors: `{"error":{"code","message"}}` with a closed `code`
//! (docs/runner.md, *The API*). A message says the cause in the host's
//! words: never a name a guest asked for, never a byte of a body. One code
//! adds fields: `grant_refused`, with `grant` and `word`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// `grant` and `word`, for `grant_refused`: a grant of the call's own
    /// `grants`, and the gateway's closed word for why it refused it.
    pub grant: Option<RefusedGrant>,
}

/// A grant the gateway refused at a registration: its name, as the call's
/// `grants` had it, and one of the gateway's closed words
/// ([`crate::cap::GRANT_WORDS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedGrant {
    pub grant: String,
    pub word: &'static str,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError { status, code, message: message.into(), grant: None }
    }
    pub fn bad_request(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }
    /// A deadline further than `max_lifetime_secs` after the session's start: the call asks for
    /// a longer session than the host gives one. The message is "no deadline further than N s
    /// after the session's start", and the broker answers from its N (`lifetime_secs_in`,
    /// crates/broker/src/runner.rs): the words keep that shape.
    pub fn too_long(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::BAD_REQUEST, code: "too_long", message: message.into(), grant: None }
    }
    pub fn too_big(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::BAD_REQUEST, code: "too_big", message: message.into(), grant: None }
    }
    pub fn not_found(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    pub fn exists(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::CONFLICT, "exists", message)
    }
    pub fn conflict(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }
    pub fn limit(message: impl Into<String>) -> ApiError {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "limit", message)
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
        e.grant = Some(RefusedGrant { grant, word });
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
        if let Some(RefusedGrant { grant, word }) = self.grant {
            error["grant"] = serde_json::json!(grant);
            error["word"] = serde_json::json!(word);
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
        let r = ApiError::too_big("vcpus over vcpus_max (2)").into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), serde_json::json!({"error": {"code": "too_big", "message": "vcpus over vcpus_max (2)"}}));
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
    }
}

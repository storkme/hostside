//! The API's errors: `{"error":{"code","message"}}` with a closed `code`
//! (docs/runner.md, *The API*). A message says the cause in the host's
//! words: never a name a guest asked for, never a byte of a body.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::BAD_REQUEST, code: "bad_request", message: message.into() }
    }
    /// A deadline further than `max_lifetime_secs` after the session's start: the call asks for
    /// a longer session than the host gives one. The message is "no deadline further than N s
    /// after the session's start", and the broker answers from its N (`lifetime_secs_in`,
    /// crates/broker/src/runner.rs): the words keep that shape.
    pub fn too_long(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::BAD_REQUEST, code: "too_long", message: message.into() }
    }
    pub fn not_found(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::NOT_FOUND, code: "not_found", message: message.into() }
    }
    pub fn exists(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::CONFLICT, code: "exists", message: message.into() }
    }
    pub fn conflict(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::CONFLICT, code: "conflict", message: message.into() }
    }
    pub fn limit(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::TOO_MANY_REQUESTS, code: "limit", message: message.into() }
    }
    pub fn boot_failed(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::BAD_GATEWAY, code: "boot_failed", message: message.into() }
    }
    pub fn internal(message: impl Into<String>) -> ApiError {
        ApiError { status: StatusCode::INTERNAL_SERVER_ERROR, code: "internal", message: message.into() }
    }
    /// Not a code of the API: a 405 or a 404 of the router itself.
    pub fn no_route() -> ApiError {
        ApiError { status: StatusCode::NOT_FOUND, code: "not_found", message: "no such call".into() }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({"error": {"code": self.code, "message": self.message}});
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
}

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use tracing::warn;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(&'static str, String),
    Conflict(&'static str, String),
    /// Storage failed. The detail is logged, never returned.
    Storage(String),
    /// Something else failed. The detail is logged, never returned.
    Internal(String),
    /// A feature that this deployment has not configured, or an upstream service that failed.
    Unavailable(&'static str, String),
    Forbidden(&'static str, String),
    /// Something that exists but can no longer be used, such as a request from an older version.
    Gone(&'static str, String),
    NotFound,
    Unauthorized,
    TooManyRequests,
}

impl ApiError {
    pub fn storage(err: impl std::fmt::Display) -> Self {
        ApiError::Storage(err.to_string())
    }

    pub fn internal(err: impl std::fmt::Display) -> Self {
        ApiError::Internal(err.to_string())
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(err: serde_json::Error) -> Self {
        ApiError::Internal(format!("JSON: {err}"))
    }
}

impl From<quantum_share_core::Error> for ApiError {
    fn from(err: quantum_share_core::Error) -> Self {
        ApiError::Internal(format!("core: {err}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            ApiError::Storage(detail) => {
                warn!(%detail, "storage error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage_error",
                    "storage is unavailable".to_string(),
                )
            }
            ApiError::Internal(detail) => {
                warn!(%detail, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal error".to_string(),
                )
            }
            ApiError::BadRequest(code, msg) => (StatusCode::BAD_REQUEST, code, msg),
            ApiError::Conflict(code, msg) => (StatusCode::CONFLICT, code, msg),
            ApiError::Unavailable(code, msg) => (StatusCode::SERVICE_UNAVAILABLE, code, msg),
            ApiError::Forbidden(code, msg) => (StatusCode::FORBIDDEN, code, msg),
            ApiError::Gone(code, msg) => (StatusCode::GONE, code, msg),
            ApiError::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "not found, already opened, or expired".to_string(),
            ),
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing or wrong request token".to_string(),
            ),
            ApiError::TooManyRequests => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many requests, try again in a minute".to_string(),
            ),
        };
        (
            status,
            Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response()
    }
}

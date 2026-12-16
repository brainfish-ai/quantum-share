//! Streamable HTTP transport for the hosted MCP server (JSON responses, no SSE required).

use crate::{backend::Backend, error::ApiError};
use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    oauth::{
        authorization_server_metadata, authorize_get, protected_resource_metadata, register_client,
        require_access_token, token_post, unauthorized_www_authenticate, McpBackend,
    },
    tools, McpState,
};

const PROTOCOL_VERSION: &str = "2025-11-25";
const SERVER_NAME: &str = "quantum-share";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn mcp_router<B>(state: McpState<B>) -> Router
where
    B: Backend + McpBackend,
{
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata::<B>),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata::<B>),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata::<B>),
        )
        .route("/oauth/register", post(register_client::<B>))
        .route("/oauth/authorize", get(authorize_get::<B>))
        .route("/oauth/token", post(token_post::<B>))
        .route("/mcp", get(mcp_get).post(mcp_post::<B>))
        .with_state(state)
}

async fn mcp_get() -> StatusCode {
    // Stateless server: no standalone SSE stream.
    StatusCode::METHOD_NOT_ALLOWED
}

#[derive(Debug, Deserialize)]
struct JsonRpc {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

async fn mcp_post<B: Backend + McpBackend>(
    State(state): State<McpState<B>>,
    headers: HeaderMap,
    method: Method,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let _ = method;
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !origin_allowed(&state, origin) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "invalid Origin" },
                    "id": null
                })),
            )
                .into_response();
        }
    }

    let auth = match require_access_token(&state, &headers).await {
        Ok(t) => t,
        Err(ApiError::Unauthorized) => {
            let mut res = (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "unauthorized",
                    "message": "Bearer access token required"
                })),
            )
                .into_response();
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                unauthorized_www_authenticate(&state.public_url),
            );
            return res;
        }
        Err(e) => return e.into_response(),
    };

    let Json(value) = match body {
        Ok(j) => j,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32700, "message": "parse error" },
                    "id": null
                })),
            )
                .into_response();
        }
    };

    let msg: JsonRpc = match serde_json::from_value(value) {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32600, "message": "invalid request" },
                    "id": null
                })),
            )
                .into_response();
        }
    };

    if msg.jsonrpc.as_deref() != Some("2.0") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32600, "message": "jsonrpc must be 2.0" },
                "id": msg.id
            })),
        )
            .into_response();
    }

    let Some(method_name) = msg.method.as_deref() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32600, "message": "method required" },
                "id": msg.id
            })),
        )
            .into_response();
    };

    // Notifications (no id): accept and return 202.
    if msg.id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }

    let id = msg.id.clone();
    let result = match method_name {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
            "instructions": "Quantum Share remote MCP. Secrets go through browser forms, never chat. \
        Share forms are zero-knowledge. Remote collect is NOT zero-knowledge — see tool descriptions. \
        Local `qshare mcp` keeps keys on the user's machine."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools::tool_list() })),
        "tools/call" => {
            let name = msg
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = msg.params.get("arguments").cloned().unwrap_or(json!({}));
            match tools::call_tool(&state, &auth, name, &args).await {
                Ok(structured) => Ok(json!({
                    "content": [{ "type": "text", "text": structured.to_string() }],
                    "structuredContent": structured,
                    "isError": false
                })),
                Err(err) => Ok(json!({
                    "content": [{ "type": "text", "text": err }],
                    "isError": true
                })),
            }
        }
        _ => Err((-32601, format!("method not found: {method_name}"))),
    };

    match result {
        Ok(result) => {
            let mut res = (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                })),
            )
                .into_response();
            if method_name == "initialize" {
                if let Ok(v) = HeaderValue::from_str(&format!("qs-{}", auth.user_id)) {
                    res.headers_mut()
                        .insert(HeaderName::from_static("mcp-session-id"), v);
                }
            }
            res
        }
        Err((code, message)) => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": message }
            })),
        )
            .into_response(),
    }
}

use axum::http::HeaderName;

fn origin_allowed<B>(state: &McpState<B>, origin: &str) -> bool {
    // DNS-rebinding protection for local/dev; remote clients authenticate with Bearer tokens.
    if origin == "null" {
        return true;
    }
    if origin == state.public_url
        || origin.trim_end_matches('/') == state.public_url.trim_end_matches('/')
    {
        return true;
    }
    if origin.starts_with("https://") {
        return true;
    }
    origin.starts_with("http://127.0.0.1")
        || origin.starts_with("http://localhost")
        || origin.starts_with("http://[::1]")
}

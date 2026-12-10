//! Worker-specific POST /slack/post handler

use axum::{
    body::Body,
    http::{Response, StatusCode},
    response::IntoResponse,
};
use http_body_util::BodyExt;
use quantum_share_server::{
    error::ApiError,
    slack_routes::{
        post_to_slack_shared, response_url_body, response_url_result, slack_error_code,
        PostToSlackRequest, SlackState,
    },
};
use worker::{console_warn, Fetch, HttpRequest};

use crate::backend::WorkerBackend;

/// Handle POST /slack/post directly (bypasses axum routing for Worker wasm32 compatibility)
///
/// Errors are JSON `{"error": code, "message": ...}` like the rest of the API, so the page can
/// say what went wrong: `workspace_not_installed`, `workspace_reinstall_needed`, `token_used`,
/// `token_expired`, or `slack_error` with Slack's own code (`channel_not_found`, ...) as the message.
///
/// SECURITY: This handler never logs the request body, link, or any part of the URL including
/// the fragment. Errors log only codes.
pub async fn handle_post_to_slack(
    req: HttpRequest,
    state: SlackState<WorkerBackend>,
) -> worker::Result<Response<Body>> {
    let (_parts, mut body) = req.into_parts();
    let collected = BodyExt::collect(&mut body)
        .await
        .map_err(|e| worker::Error::RustError(format!("body read error: {e}")))?;
    let payload: PostToSlackRequest = match serde_json::from_slice(&collected.to_bytes()) {
        Ok(p) => p,
        Err(_) => {
            return Ok(
                ApiError::BadRequest("invalid_payload", "expected token and link".into())
                    .into_response(),
            )
        }
    };

    Ok(match post(state, payload).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => {
            log_code(&e);
            e.into_response()
        }
    })
}

async fn post(
    state: SlackState<WorkerBackend>,
    payload: PostToSlackRequest,
) -> Result<(), ApiError> {
    let api_base_url = state.config.api_base_url.clone();
    let ctx = post_to_slack_shared(state, payload).await?;
    // Back into the conversation the command came from: works without the bot being in it.
    if let Some(url) = &ctx.response_url {
        return post_response_url_worker(url, &ctx.link).await;
    }
    let channel = match ctx.channel {
        Some(ch) => ch,
        None => open_dm_worker(&ctx.bot_token, &ctx.user_id, &api_base_url).await?,
    };
    post_message_worker(&ctx.bot_token, &channel, &ctx.link, &api_base_url).await
}

/// Logs the error's code only (never the link, token or user).
fn log_code(e: &ApiError) {
    let code = match e {
        ApiError::BadRequest(c, _)
        | ApiError::Conflict(c, _)
        | ApiError::Forbidden(c, _)
        | ApiError::Gone(c, _) => c.to_string(),
        ApiError::Unavailable(c, detail) => format!("{c}: {detail}"),
        ApiError::NotFound => "not_found".into(),
        ApiError::Storage(_) => "storage_error".into(),
        ApiError::Internal(_) => "internal_error".into(),
        ApiError::Unauthorized => "unauthorized".into(),
        ApiError::TooManyRequests => "rate_limited".into(),
    };
    console_warn!("slack post failed: {code}");
}

fn json_request(
    url: &str,
    bot_token: Option<&str>,
    body: &serde_json::Value,
) -> Result<worker::Request, ApiError> {
    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);
    let headers = worker::Headers::new();
    if let Some(token) = bot_token {
        headers
            .set("authorization", &format!("Bearer {}", token))
            .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    }
    headers
        .set("content-type", "application/json; charset=utf-8")
        .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    init.with_headers(headers);
    let bytes = worker::js_sys::Uint8Array::from(body.to_string().as_bytes());
    init.with_body(Some(bytes.into()));
    worker::Request::new_with_init(url, &init)
        .map_err(|e| ApiError::internal(format!("request create: {e}")))
}

/// Calls a Slack Web API method and returns its JSON, or `slack_error` with Slack's code.
async fn slack_call(
    api_base_url: &str,
    method: &str,
    bot_token: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    let req = json_request(&format!("{api_base_url}/{method}"), Some(bot_token), &body)?;
    let mut response = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| ApiError::Unavailable("slack_error", "unreachable".into()))?;
    let text = response
        .text()
        .await
        .map_err(|_| ApiError::Unavailable("slack_error", "invalid_response".into()))?;
    let data: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| ApiError::Unavailable("slack_error", "invalid_response".into()))?;
    if !data.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(ApiError::Unavailable(
            "slack_error",
            slack_error_code(&text),
        ));
    }
    Ok(data)
}

async fn post_response_url_worker(url: &str, link: &str) -> Result<(), ApiError> {
    let req = json_request(url, None, &response_url_body(link))?;
    let mut response = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| ApiError::Unavailable("slack_error", "unreachable".into()))?;
    let body = response.text().await.unwrap_or_default();
    response_url_result(response.status_code(), &body)
}

async fn open_dm_worker(
    bot_token: &str,
    user_id: &str,
    api_base_url: &str,
) -> Result<String, ApiError> {
    let data = slack_call(
        api_base_url,
        "conversations.open",
        bot_token,
        serde_json::json!({ "users": user_id }),
    )
    .await?;
    data.get("channel")
        .and_then(|c| c.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| ApiError::Unavailable("slack_error", "invalid_response".into()))
}

async fn post_message_worker(
    bot_token: &str,
    channel: &str,
    text: &str,
    api_base_url: &str,
) -> Result<(), ApiError> {
    slack_call(
        api_base_url,
        "chat.postMessage",
        bot_token,
        serde_json::json!({
            "channel": channel,
            "text": text,
            "unfurl_links": false,
            "unfurl_media": false,
        }),
    )
    .await
    .map(|_| ())
}

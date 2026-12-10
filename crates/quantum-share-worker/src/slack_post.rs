//! Worker-specific POST /slack/post handler

use http_body_util::BodyExt;
use quantum_share_server::{
    error::ApiError,
    slack_routes::{post_to_slack_shared, PostToSlackRequest, SlackState},
};
use tracing::warn;
use worker::{Fetch, HttpRequest, Response};

use crate::backend::WorkerBackend;

/// Handle POST /slack/post directly (bypasses axum routing for Worker wasm32 compatibility)
///
/// SECURITY: This handler never logs the request body, link, or any part of the URL including
/// the fragment. Errors log only generic codes without exposing user data.
pub async fn handle_post_to_slack(
    req: HttpRequest,
    state: SlackState<WorkerBackend>,
) -> worker::Result<Response> {
    // Read body bytes using http_body_util::BodyExt
    let (_parts, mut body) = req.into_parts();

    let collected = BodyExt::collect(&mut body)
        .await
        .map_err(|e| worker::Error::RustError(format!("body read error: {e}")))?;

    let body_bytes = collected.to_bytes();
    let body_text = String::from_utf8(body_bytes.to_vec())
        .map_err(|e| worker::Error::RustError(format!("utf8 decode: {e}")))?;

    let payload: PostToSlackRequest = serde_json::from_str(&body_text)
        .map_err(|e| worker::Error::RustError(format!("json parse: {e}")))?;

    let api_base_url = state.config.api_base_url.clone();
    match post_to_slack_shared(state, payload).await {
        Ok(ctx) => {
            let channel = if let Some(ch) = ctx.channel {
                ch
            } else {
                match open_dm_worker(&ctx.bot_token, &ctx.user_id, &api_base_url).await {
                    Ok(ch) => ch,
                    Err(e) => {
                        // Log error type only, never the link or user data
                        warn!("open DM failed: error code");
                        let status = match e {
                            ApiError::Forbidden(_, _) => 403,
                            ApiError::NotFound => 404,
                            _ => 500,
                        };
                        return Response::error("Failed to open DM", status);
                    }
                }
            };

            match post_message_worker(&ctx.bot_token, &channel, &ctx.link, &api_base_url).await {
                Ok(()) => Response::ok(""),
                Err(e) => {
                    // Log error type only, never the link
                    warn!("post message failed: error code");
                    let status = match e {
                        ApiError::Forbidden(_, _) => 403,
                        ApiError::NotFound => 404,
                        _ => 500,
                    };
                    Response::error("Failed to post to Slack", status)
                }
            }
        }
        Err(e) => {
            // Log error type only, never the token or link
            warn!("post to slack failed: error code");
            let status = match e {
                ApiError::Forbidden(_, _) => 403,
                ApiError::NotFound => 404,
                _ => 500,
            };
            Response::error("Failed to post to Slack", status)
        }
    }
}

async fn open_dm_worker(
    bot_token: &str,
    user_id: &str,
    api_base_url: &str,
) -> Result<String, ApiError> {
    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);

    let headers = worker::Headers::new();
    headers
        .set("authorization", &format!("Bearer {}", bot_token))
        .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    headers
        .set("content-type", "application/json; charset=utf-8")
        .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    init.with_headers(headers);

    let body_json = serde_json::json!({
        "users": user_id,
    });
    let body = worker::js_sys::Uint8Array::from(body_json.to_string().as_bytes());
    init.with_body(Some(body.into()));

    let url = format!("{}/conversations.open", api_base_url);
    let req = worker::Request::new_with_init(&url, &init)
        .map_err(|e| ApiError::internal(format!("request create: {e}")))?;

    let mut response = Fetch::Request(req).send().await.map_err(|_e| {
        // Generic error only, never log user_id
        warn!("Slack API error: conversations.open");
        ApiError::Unavailable("slack_error", "failed to contact Slack".into())
    })?;

    let body_bytes = response.bytes().await.map_err(|_e| {
        warn!("failed to read Slack response: conversations.open");
        ApiError::Unavailable("slack_error", "invalid response from Slack".into())
    })?;

    let data: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|_e| {
        warn!("failed to parse Slack response: conversations.open");
        ApiError::Unavailable("slack_error", "invalid response from Slack".into())
    })?;

    if !data.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        // Log generic error only
        warn!("Slack API error: conversations.open failed");
        return Err(ApiError::Unavailable(
            "slack_error",
            "conversations.open failed".to_string(),
        ));
    }

    let channel_id = data
        .get("channel")
        .and_then(|c| c.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::internal("no channel in response"))?
        .to_string();

    Ok(channel_id)
}

async fn post_message_worker(
    bot_token: &str,
    channel: &str,
    text: &str,
    api_base_url: &str,
) -> Result<(), ApiError> {
    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);

    let headers = worker::Headers::new();
    headers
        .set("authorization", &format!("Bearer {}", bot_token))
        .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    headers
        .set("content-type", "application/json; charset=utf-8")
        .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    init.with_headers(headers);

    let body_json = serde_json::json!({
        "channel": channel,
        "text": text,
        "unfurl_links": false,
        "unfurl_media": false,
    });
    let body = worker::js_sys::Uint8Array::from(body_json.to_string().as_bytes());
    init.with_body(Some(body.into()));

    let url = format!("{}/chat.postMessage", api_base_url);
    let req = worker::Request::new_with_init(&url, &init)
        .map_err(|e| ApiError::internal(format!("request create: {e}")))?;

    let mut response = Fetch::Request(req).send().await.map_err(|_e| {
        // Generic error only, never log the message text (link)
        warn!("Slack API error: chat.postMessage");
        ApiError::Unavailable("slack_error", "failed to contact Slack".into())
    })?;

    let body_bytes = response.bytes().await.map_err(|_e| {
        warn!("failed to read Slack response: chat.postMessage");
        ApiError::Unavailable("slack_error", "invalid response from Slack".into())
    })?;

    let data: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|_e| {
        warn!("failed to parse Slack response: chat.postMessage");
        ApiError::Unavailable("slack_error", "invalid response from Slack".into())
    })?;

    if !data.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        // Log generic error only, never the channel or message
        warn!("Slack API error: chat.postMessage failed");
        return Err(ApiError::Unavailable(
            "slack_error",
            "chat.postMessage failed".to_string(),
        ));
    }

    Ok(())
}

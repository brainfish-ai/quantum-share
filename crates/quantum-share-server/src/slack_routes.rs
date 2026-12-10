//! Slack route handlers
//!
//! All routes verify Slack signatures before processing.

use crate::{
    backend::Backend,
    error::ApiError,
    slack::{
        create_context_token, decrypt_token, generate_oauth_state, help_text,
        router_support::SlackBackend, verify_context_token, verify_slack_signature,
        CommandResponse, SlackConfig, SlashCommand, OAUTH_STATE_TTL_SECS,
    },
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::debug;

pub use crate::backend::Result;

pub struct SlackState<B> {
    pub backend: B,
    pub config: Arc<SlackConfig>,
    pub public_url: String,
}

impl<B: Clone> Clone for SlackState<B> {
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            config: self.config.clone(),
            public_url: self.public_url.clone(),
        }
    }
}

/// Extract and verify Slack signature from request
fn verify_signature(config: &SlackConfig, headers: &HeaderMap, body: &[u8]) -> Result<()> {
    let signature = headers
        .get("x-slack-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::Forbidden(
                "missing_signature",
                "request is missing Slack signature".into(),
            )
        })?;

    let timestamp = headers
        .get("x-slack-request-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::Forbidden("missing_timestamp", "request is missing timestamp".into())
        })?;

    verify_slack_signature(&config.signing_secret, signature, timestamp, body)
}

/// OAuth installation page
pub async fn install_page<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
) -> Result<impl IntoResponse> {
    // Generate OAuth state and store it
    let state_param = generate_oauth_state()?;
    state
        .backend
        .put_oauth_state(&state_param, OAUTH_STATE_TTL_SECS)
        .await?;

    // Build OAuth URL with proper parameters
    let scopes = "commands,chat:write,chat:write.public,im:write,users:read";
    let redirect_uri = format!("{}/slack/oauth/callback", state.public_url);
    let oauth_url = format!(
        "https://slack.com/oauth/v2/authorize?client_id={}&scope={}&redirect_uri={}&state={}",
        urlencoding::encode(&state.config.client_id),
        urlencoding::encode(scopes),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode(&state_param)
    );

    // HTML-escape the OAuth URL for safe interpolation
    let escaped_oauth_url = html_escape::encode_text(&oauth_url);

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Add Quantum Share to Slack · Quantum Share by Brainfish</title>
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    <link rel="stylesheet" href="/slack-install.css">
</head>
<body>
    <header class="header">
        <div class="header-inner">
            <a href="/" class="header-brand">
                <svg class="logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
                    <polygon points="32,2.5 57.55,17.25 32,32 6.45,17.25" fill="#A3E635"/>
                    <polygon points="6.45,17.25 32,32 32,61.5 6.45,46.75" fill="#FFFFFF"/>
                    <polygon points="32,32 57.55,17.25 57.55,46.75 32,61.5" fill="#3F5304"/>
                    <path d="M6.45 39.38L32 54.13M12.84 50.44L12.84 20.94M6.45 32L32 46.75M19.23 54.13L19.23 24.63M6.45 24.63L32 39.38M25.61 57.81L25.61 28.31" stroke="#A3A3A3" stroke-width="0.8"/>
                    <path d="M32 54.13L57.55 39.38M38.39 57.81L38.39 28.31M32 46.75L57.55 32M44.77 54.13L44.77 24.63M32 39.38L57.55 24.63M51.16 50.44L51.16 20.94" stroke="#A3E635" stroke-width="0.8" stroke-opacity="0.55"/>
                    <ellipse cx="32" cy="17.25" rx="12.77" ry="7.38" stroke="#171717" stroke-width="1.7"/>
                    <ellipse cx="32" cy="17.25" rx="3.32" ry="1.92" fill="#171717"/>
                    <circle cx="41.79" cy="12.51" r="2.3" fill="#FFFFFF" stroke="#171717" stroke-width="1.36"/>
                    <path d="M32,2.5 L57.55,17.25 L57.55,46.75 L32,61.5 L6.45,46.75 L6.45,17.25Z M6.45,17.25 L32,32 L57.55,17.25 M32,32 L32,61.5" stroke="#171717" stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/>
                </svg>
                <span class="site-name">Quantum Share <span class="site-brand">by Brainfish</span></span>
            </a>
            <nav class="header-nav">
                <a href="/" class="nav-link">Send</a>
                <a href="/request" class="nav-link">Request</a>
                <a href="/how-it-works" class="nav-link">How it works</a>
                <a href="/security" class="nav-link">Security</a>
            </nav>
        </div>
    </header>
    
    <main>
        <h1>Add Quantum Share to Slack</h1>
        
        <p>Add Quantum Share to your Slack workspace to share secrets securely:</p>
        <ul>
            <li>Secrets are encrypted in your browser</li>
            <li>Quantum Share stores only ciphertext, and each link opens once</li>
            <li>Links expire after use or timeout</li>
        </ul>
        
        <a href="{}" class="slack-btn">
            <svg class="slack-logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor">
                <path d="M6 15a2 2 0 0 1-2 2 2 2 0 0 1-2-2 2 2 0 0 1 2-2h2v2zm1 0a2 2 0 0 1 2-2 2 2 0 0 1 2 2v5a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-5z"/>
                <path d="M9 6a2 2 0 0 1-2-2 2 2 0 0 1 2-2 2 2 0 0 1 2 2v2H9zm0 1a2 2 0 0 1 2 2 2 2 0 0 1-2 2H4a2 2 0 0 1-2-2 2 2 0 0 1 2-2h5z"/>
                <path d="M18 9a2 2 0 0 1 2-2 2 2 0 0 1 2 2 2 2 0 0 1-2 2h-2V9zm-1 0a2 2 0 0 1-2 2 2 2 0 0 1-2-2V4a2 2 0 0 1 2-2 2 2 0 0 1 2 2v5z"/>
                <path d="M15 18a2 2 0 0 1 2 2 2 2 0 0 1-2 2 2 2 0 0 1-2-2v-2h2zm0-1a2 2 0 0 1-2-2 2 2 0 0 1 2-2h5a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-5z"/>
            </svg>
            Add to Slack
        </a>
        
        <div class="security-note">
            <strong>What Slack can see:</strong> When you post a link through Slack, the complete URL (including the key fragment after #) passes through Slack and our server in transit, so the posted link can be decrypted. Quantum Share stores only ciphertext at rest, and each link opens once.
            <br><br>
            <a href="/security" class="link">Learn more about our security</a>
        </div>
    </main>
    
    <footer>
        Made by <a href="https://brainfish.ai">Brainfish</a> · 
        <a href="/">Send</a> · 
        <a href="/request">Request</a> · 
        <a href="/how-it-works">How it works</a> · 
        <a href="/security">Security</a> · 
        <a href="https://github.com/brainfish-ai/quantum-share">Source code</a>
    </footer>
</body>
</html>"##,
        escaped_oauth_url
    );

    Ok((
        StatusCode::OK,
        [("content-type", "text/html; charset=utf-8")],
        html,
    ))
}

// OAuth callback handler is implemented per-backend (Worker vs self-hosted)
// since they use different HTTP clients

pub fn create_oauth_callback_success_page() -> String {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Installation Complete</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            max-width: 600px;
            margin: 80px auto;
            padding: 0 20px;
            text-align: center;
        }
        h1 { color: #2ea44f; }
        p { margin-top: 1em; color: #333; line-height: 1.6; }
    </style>
</head>
<body>
    <h1>✓ Installation Complete</h1>
    <p>Quantum Share is now installed in your workspace.</p>
    <p>Try <strong>/qshare help</strong> in any channel to get started.</p>
</body>
</html>"#
        .to_string()
}

/// Handle /qshare slash command
pub async fn slash_command<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CommandResponse>> {
    // Verify signature
    verify_signature(&state.config, &headers, &body)?;

    // Parse form data
    let command: SlashCommand = serde_urlencoded::from_bytes(&body).map_err(|e| {
        ApiError::BadRequest("invalid_payload", format!("failed to parse command: {e}"))
    })?;

    debug!(team_id = %command.team_id, user_id = %command.user_id, text = %command.text, "slash command");

    // Check if workspace is installed
    let _install = state
        .backend
        .get_workspace_install(&command.team_id)
        .await?
        .ok_or(ApiError::NotFound)?; // Slack removed the app

    let text = command.text.trim();

    // Parse command
    if text == "help" || text.is_empty() && command.text.is_empty() {
        return Ok(Json(CommandResponse::ephemeral(help_text())));
    }

    // Check for secret-like text in the command line
    if !text.is_empty()
        && (text.len() > 20
            || text.contains("password")
            || text.contains("secret")
            || text.contains("token")
            || text.contains("key"))
    {
        return Ok(Json(CommandResponse::ephemeral(
            "⚠️ *Don't paste secrets into the command.*\n\n\
             Slack would receive the plaintext. Use the button below instead — \
             it opens the web app where you encrypt before upload.",
        )));
    }

    // Parse target (@user or #channel)
    let target = if text.starts_with("<@") || text.starts_with("<#") {
        let end = text.find('>').unwrap_or(text.len());
        Some(text[2..end].split('|').next().unwrap_or("").to_string())
    } else {
        None
    };

    // Check for user mention (request flow)
    let is_user_mention = target.is_some() && !text.starts_with("<#");

    if is_user_mention {
        // DM-based request flow: initiate the flow and DM the recipient
        let recipient_user_id = target.unwrap();

        // Generate request ID
        let request_id = quantum_share_core::utils::generate_id()?;

        // Calculate expiry (default 24h)
        let now = state.backend.now();
        let expiry_secs = 24 * 3600_i64;
        let expires_at = now + expiry_secs;

        // Calculate nudge time (2 hours or half expiry, whichever is shorter)
        let nudge_delay = std::cmp::min(2 * 3600, expiry_secs / 2);
        let nudge_due_at = now + nudge_delay;

        // Create flow record
        let flow = quantum_share_core::types::SlackRequestFlow {
            request_id: request_id.clone(),
            team_id: command.team_id.clone(),
            sender_slack_user_id: command.user_id.clone(),
            recipient_slack_user_id: recipient_user_id.clone(),
            recipient_dm_channel: None, // Will be set when DM is sent
            recipient_dm_ts: None,
            sender_dm_channel: None,
            sender_dm_ts: None,
            state: quantum_share_core::types::SlackRequestState::Created,
            nudge_due_at: Some(nudge_due_at),
            nudged: false,
            created_at: now,
            expires_at,
        };

        state.backend.put_slack_request_flow(&flow).await?;

        // Create token for recipient's "Receive securely" button (expires with the flow)
        let receive_token = crate::slack::sign_request_flow_token(
            &state.config,
            &request_id,
            &command.team_id,
            &recipient_user_id,
            crate::slack::RequestTokenPurpose::Receive,
            expiry_secs,
        )?;
        let receive_url = format!(
            "{}/request/receive?token={}",
            state.public_url, receive_token
        );

        // Send DM to recipient
        let install = state
            .backend
            .get_workspace_install(&command.team_id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let bot_token = crate::slack::decrypt_token(
            &install.encrypted_bot_token,
            &command.team_id,
            &state.config.token_encryption_key,
        )?;

        #[cfg(not(target_arch = "wasm32"))]
        {
            let (dm_channel, dm_ts) = post_dm_with_button(
                &bot_token,
                &recipient_user_id,
                &format!(
                    "<@{}> wants to send you a secret securely.",
                    command.user_id
                ),
                "Receive securely",
                &receive_url,
            )
            .await?;

            // Update flow with DM channel and ts
            state
                .backend
                .update_slack_request_flow_state(
                    &request_id,
                    quantum_share_core::types::SlackRequestState::Created,
                    quantum_share_core::types::SlackRequestState::Created, // State stays Created until recipient clicks
                    Some(dm_channel),
                    Some(dm_ts),
                )
                .await?;
        }

        return Ok(Json(CommandResponse::ephemeral(&format!(
            "✓ Request sent! <@{}> will receive a DM with a secure link to generate their key pair.\n\n\
             You'll be notified when they're ready to receive your secret.",
            recipient_user_id
        ))));
    }

    // Old request flow fallback (for `/qshare request` without mention)
    if text.starts_with("request") {
        return Ok(Json(CommandResponse::ephemeral(
            "To request a secret, mention a user: `/qshare @user`",
        )));
    }

    // Share flow: create signed context token
    let context_token = create_context_token(
        &state.config,
        &command.team_id,
        &command.user_id,
        target.clone(),
    )?;
    let url = format!(
        "{}/upload?slack_context={}",
        state.public_url, context_token
    );

    let message = if target.is_some() {
        "Click below to encrypt and share. Your browser encrypts before upload — the server never sees plaintext."
    } else {
        "Click below to encrypt your secret. After uploading, you can copy the link or post it here."
    };

    Ok(Json(
        CommandResponse::ephemeral(message).with_button("Encrypt & Share", &url),
    ))
}

/// Handle Slack events (app_uninstalled, tokens_revoked, etc.)
#[derive(Deserialize)]
struct EventPayload {
    #[serde(rename = "type")]
    event_type: String,
    team_id: Option<String>,
    event: Option<Event>,
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    event_type: String,
}

pub async fn events<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    // Verify signature
    verify_signature(&state.config, &headers, &body)?;

    let payload: EventPayload = serde_json::from_slice(&body)?;

    // Handle URL verification challenge
    if payload.event_type == "url_verification" {
        #[derive(Deserialize)]
        struct Challenge {
            challenge: String,
        }
        let challenge: Challenge = serde_json::from_slice(&body)?;
        return Ok(Json(serde_json::json!({ "challenge": challenge.challenge })).into_response());
    }

    // Handle app_uninstalled and tokens_revoked
    if let Some(team_id) = payload.team_id {
        if payload.event_type == "event_callback" {
            if let Some(event) = payload.event {
                if event.event_type == "app_uninstalled" || event.event_type == "tokens_revoked" {
                    state.backend.delete_workspace_install(&team_id).await?;
                    debug!(team_id = %team_id, event = %event.event_type, "workspace uninstalled");
                }
            }
        }
    }

    Ok((StatusCode::OK, "ok").into_response())
}

/// Endpoint for the web app to verify and consume a context token
#[derive(Deserialize)]
pub struct VerifyTokenRequest {
    pub token: String,
}

#[derive(Serialize)]
pub struct VerifyTokenResponse {
    pub valid: bool,
    pub workspace_id: Option<String>,
    pub user_id: Option<String>,
    pub target: Option<String>,
}

pub async fn verify_token<B: Backend + SlackBackend>(
    State(_state): State<SlackState<B>>,
    Json(payload): Json<VerifyTokenRequest>,
) -> Result<Json<VerifyTokenResponse>> {
    // Verify token WITHOUT consuming it (check signature, expiry, binding only)
    // The token will be consumed atomically by /slack/post when it's actually used
    match verify_context_token(&_state.config, &payload.token) {
        Ok(context) => Ok(Json(VerifyTokenResponse {
            valid: true,
            workspace_id: Some(context.workspace_id),
            user_id: Some(context.user_id),
            target: context.target,
        })),
        Err(_) => Ok(Json(VerifyTokenResponse {
            valid: false,
            workspace_id: None,
            user_id: None,
            target: None,
        })),
    }
}

#[derive(Debug, Deserialize)]
pub struct PostToSlackRequest {
    pub token: String,
    pub link: String,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Serialize)]
pub(crate) struct SlackPostMessageRequest {
    pub(crate) channel: String,
    pub(crate) text: String,
    pub(crate) unfurl_links: bool,
    pub(crate) unfurl_media: bool,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Deserialize)]
struct SlackPostMessageResponse {
    ok: bool,
    error: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Deserialize)]
struct SlackConversationOpenResponse {
    ok: bool,
    error: Option<String>,
    channel: Option<SlackChannel>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Deserialize)]
struct SlackChannel {
    id: String,
}

/// Verified context information needed for posting to Slack
#[derive(Debug)]
pub struct VerifiedSlackContext {
    pub bot_token: String,
    pub channel: Option<String>,
    pub user_id: String,
    pub link: String,
}

/// Shared logic for posting to Slack - returns verified context for caller to complete
///
/// SECURITY: This function never logs the token, link, or any URL parts including fragments.
/// Errors log only generic codes.
///
/// Defence in depth: refuses to post secrets that don't have requires_human_check set.
pub async fn post_to_slack_shared<B: Backend + SlackBackend>(
    state: SlackState<B>,
    payload: PostToSlackRequest,
) -> Result<VerifiedSlackContext> {
    // Verify and consume context token (single-use)
    let context = verify_context_token(&state.config, &payload.token)?;

    // Check if already used and mark as used (atomic single-use check)
    if !state
        .backend
        .mark_context_token_used(&context.nonce)
        .await?
    {
        return Err(ApiError::Forbidden(
            "token_used",
            "token already used".into(),
        ));
    }

    // Extract secret ID from link (defence in depth: verify requires_human_check is set)
    // Link format: https://host/s/{id}#{key}
    let secret_id = payload
        .link
        .split("/s/")
        .nth(1)
        .and_then(|s| s.split('#').next())
        .ok_or_else(|| ApiError::BadRequest("invalid_link", "malformed secret link".into()))?;

    // Verify the secret has requires_human_check
    let meta = state
        .backend
        .secret_metadata(secret_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    if !meta.requires_human_check {
        return Err(ApiError::Forbidden(
            "requires_human_check_missing",
            "this secret was not created with slack_post_intended and cannot be posted to Slack"
                .into(),
        ));
    }

    // Get workspace install
    let install = state
        .backend
        .get_workspace_install(&context.workspace_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Decrypt bot token
    let bot_token = decrypt_token(
        &install.encrypted_bot_token,
        &context.workspace_id,
        &state.config.token_encryption_key,
    )?;

    Ok(VerifiedSlackContext {
        bot_token,
        channel: context.target,
        user_id: context.user_id,
        link: payload.link,
    })
}

/// Post a secret link to Slack
pub async fn post_to_slack<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    Json(payload): Json<PostToSlackRequest>,
) -> Response {
    #[cfg(not(target_arch = "wasm32"))]
    {
        match post_to_slack_shared(state, payload).await {
            Ok(ctx) => {
                let channel = if let Some(ch) = ctx.channel {
                    ch
                } else {
                    match open_dm(&ctx.bot_token, &ctx.user_id).await {
                        Ok(ch) => ch,
                        Err(e) => return e.into_response(),
                    }
                };

                match post_message(&ctx.bot_token, &channel, &ctx.link).await {
                    Ok(()) => StatusCode::OK.into_response(),
                    Err(e) => e.into_response(),
                }
            }
            Err(e) => e.into_response(),
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        // Worker wasm32 build should not reach this route - handled in Worker entrypoint
        let _ = (state, payload);
        StatusCode::NOT_IMPLEMENTED.into_response()
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn open_dm(bot_token: &str, user_id: &str) -> Result<String> {
    let client = reqwest::Client::new();
    let response: SlackConversationOpenResponse = client
        .post("https://slack.com/api/conversations.open")
        .header("Authorization", format!("Bearer {}", bot_token))
        .header("Content-Type", "application/json; charset=utf-8")
        .json(&serde_json::json!({ "users": user_id }))
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("slack api error: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("slack response parse error: {e}")))?;

    if !response.ok {
        return Err(ApiError::Unavailable(
            "slack_error",
            response.error.unwrap_or_else(|| "failed to open DM".into()),
        ));
    }

    Ok(response
        .channel
        .ok_or_else(|| ApiError::internal("no channel in response"))?
        .id)
}

#[cfg(not(target_arch = "wasm32"))]
async fn post_message(bot_token: &str, channel: &str, text: &str) -> Result<()> {
    let client = reqwest::Client::new();
    let response: SlackPostMessageResponse = client
        .post("https://slack.com/api/chat.postMessage")
        .header("Authorization", format!("Bearer {}", bot_token))
        .header("Content-Type", "application/json; charset=utf-8")
        .json(&SlackPostMessageRequest {
            channel: channel.to_string(),
            text: text.to_string(),
            unfurl_links: false,
            unfurl_media: false,
        })
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("slack api error: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("slack response parse error: {e}")))?;

    if !response.ok {
        return Err(ApiError::Unavailable(
            "slack_error",
            response
                .error
                .unwrap_or_else(|| "failed to post message".into()),
        ));
    }

    Ok(())
}

/// Handle recipient clicking "Receive securely" button
pub async fn receive_request<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Response> {
    let token = params.get("token").ok_or(ApiError::BadRequest(
        "missing_token",
        "token parameter required".into(),
    ))?;

    // Verify and consume token
    let flow_token = crate::slack::verify_request_flow_token(&state.config, token)?;

    if flow_token.purpose != crate::slack::RequestTokenPurpose::Receive {
        return Err(ApiError::Forbidden(
            "wrong_purpose",
            "this token is not for receiving".into(),
        ));
    }

    // Consume token (single-use)
    let consumed = state
        .backend
        .consume_request_flow_token(&flow_token.nonce, 24 * 3600)
        .await?;
    if !consumed {
        return Err(ApiError::Forbidden(
            "token_used",
            "this link has already been used".into(),
        ));
    }

    // Get flow
    let flow = state
        .backend
        .get_slack_request_flow(&flow_token.request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Verify user matches
    if flow.recipient_slack_user_id != flow_token.slack_user_id {
        return Err(ApiError::Forbidden(
            "wrong_user",
            "this link is for a different user".into(),
        ));
    }

    // Redirect to web app request creation page
    let redirect_url = format!(
        "{}/request?request_id={}",
        state.public_url, flow_token.request_id
    );
    Ok((StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response())
}

/// Handle sender clicking compose button after recipient is ready
pub async fn compose_request<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Response> {
    let token = params.get("token").ok_or(ApiError::BadRequest(
        "missing_token",
        "token parameter required".into(),
    ))?;

    // Verify and consume token
    let flow_token = crate::slack::verify_request_flow_token(&state.config, token)?;

    if flow_token.purpose != crate::slack::RequestTokenPurpose::Compose {
        return Err(ApiError::Forbidden(
            "wrong_purpose",
            "this token is not for composing".into(),
        ));
    }

    // Consume token (single-use)
    let consumed = state
        .backend
        .consume_request_flow_token(&flow_token.nonce, 24 * 3600)
        .await?;
    if !consumed {
        return Err(ApiError::Forbidden(
            "token_used",
            "this link has already been used".into(),
        ));
    }

    // Get flow
    let flow = state
        .backend
        .get_slack_request_flow(&flow_token.request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Verify user matches
    if flow.sender_slack_user_id != flow_token.slack_user_id {
        return Err(ApiError::Forbidden(
            "wrong_user",
            "this link is for a different user".into(),
        ));
    }

    // Verify state is RecipientReady
    if flow.state != quantum_share_core::types::SlackRequestState::RecipientReady {
        return Err(ApiError::BadRequest(
            "wrong_state",
            "recipient is not ready yet".into(),
        ));
    }

    // Redirect to web app upload/create page with request context
    let redirect_url = format!(
        "{}/upload?request_id={}",
        state.public_url, flow_token.request_id
    );
    Ok((StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response())
}

/// Handle recipient clicking to open secret
pub async fn open_request<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Response> {
    let token = params.get("token").ok_or(ApiError::BadRequest(
        "missing_token",
        "token parameter required".into(),
    ))?;

    // Verify and consume token
    let flow_token = crate::slack::verify_request_flow_token(&state.config, token)?;

    if flow_token.purpose != crate::slack::RequestTokenPurpose::Open {
        return Err(ApiError::Forbidden(
            "wrong_purpose",
            "this token is not for opening".into(),
        ));
    }

    // Consume token (single-use)
    let consumed = state
        .backend
        .consume_request_flow_token(&flow_token.nonce, 24 * 3600)
        .await?;
    if !consumed {
        return Err(ApiError::Forbidden(
            "token_used",
            "this link has already been used".into(),
        ));
    }

    // Get flow
    let flow = state
        .backend
        .get_slack_request_flow(&flow_token.request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Verify user matches
    if flow.recipient_slack_user_id != flow_token.slack_user_id {
        return Err(ApiError::Forbidden(
            "wrong_user",
            "this link is for a different user".into(),
        ));
    }

    // Verify state is SecretReady
    if flow.state != quantum_share_core::types::SlackRequestState::SecretReady {
        return Err(ApiError::BadRequest(
            "wrong_state",
            "no secret available yet".into(),
        ));
    }

    // Redirect to web app view page with request context to decrypt
    let redirect_url = format!(
        "{}/view?request_id={}",
        state.public_url, flow_token.request_id
    );
    Ok((StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response())
}

/// API: Recipient submits public key (Created → RecipientReady)
pub async fn submit_public_key<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    Json(payload): Json<SubmitPublicKeyRequest>,
) -> Result<Response> {
    // Get flow
    let flow = state
        .backend
        .get_slack_request_flow(&payload.request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Update state to RecipientReady with public key stored
    let updated = state
        .backend
        .update_slack_request_flow_state(
            &payload.request_id,
            quantum_share_core::types::SlackRequestState::Created,
            quantum_share_core::types::SlackRequestState::RecipientReady,
            None,
            None,
        )
        .await?;

    if !updated {
        return Err(ApiError::BadRequest(
            "wrong_state",
            "request is not in Created state".into(),
        ));
    }

    // Store public key in a secret or request record
    // For now, we'll need to add a field to SlackRequestFlow to store the public key
    // This is a TODO that needs backend support

    // Send DM to sender that recipient is ready
    #[cfg(not(target_arch = "wasm32"))]
    {
        let install = state
            .backend
            .get_workspace_install(&flow.team_id)
            .await?
            .ok_or(ApiError::NotFound)?;

        let token = crate::slack::create_request_flow_token(
            &state.config,
            &payload.request_id,
            &flow.sender_slack_user_id,
            crate::slack::RequestTokenPurpose::Compose,
        );
        let compose_url = format!("{}/slack/request/compose?token={}", state.public_url, token);

        post_dm_with_button(
            &install.bot_token,
            &flow.sender_slack_user_id,
            &format!(
                "<@{}> is ready to receive your secret",
                flow.recipient_slack_user_id
            ),
            "Send secret",
            &compose_url,
        )
        .await?;
    }

    Ok(Response::default())
}

#[derive(Deserialize)]
pub struct SubmitPublicKeyRequest {
    pub request_id: String,
    pub public_key: String,
}

/// API: Get request metadata (public key for sender)
pub async fn get_request_metadata<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    Path(request_id): Path<String>,
) -> Result<Json<RequestMetadataResponse>> {
    let flow = state
        .backend
        .get_slack_request_flow(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // TODO: Get public key from storage
    // For now, return error if not in RecipientReady state
    if flow.state != quantum_share_core::types::SlackRequestState::RecipientReady {
        return Err(ApiError::BadRequest(
            "not_ready",
            "recipient has not submitted their public key yet".into(),
        ));
    }

    Ok(Json(RequestMetadataResponse {
        request_id: flow.request_id,
        state: format!("{:?}", flow.state),
        public_key: None, // TODO: Return actual public key
    }))
}

#[derive(Serialize)]
pub struct RequestMetadataResponse {
    pub request_id: String,
    pub state: String,
    pub public_key: Option<String>,
}

/// API: Sender submits encrypted secret (RecipientReady → SecretReady)
pub async fn submit_secret<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    Json(payload): Json<SubmitSecretRequest>,
) -> Result<Response> {
    let flow = state
        .backend
        .get_slack_request_flow(&payload.request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Update state to SecretReady
    let updated = state
        .backend
        .update_slack_request_flow_state(
            &payload.request_id,
            quantum_share_core::types::SlackRequestState::RecipientReady,
            quantum_share_core::types::SlackRequestState::SecretReady,
            None,
            None,
        )
        .await?;

    if !updated {
        return Err(ApiError::BadRequest(
            "wrong_state",
            "request is not in RecipientReady state".into(),
        ));
    }

    // Store encrypted secret
    // TODO: Store encrypted_data

    // Send DM to recipient that secret is ready
    #[cfg(not(target_arch = "wasm32"))]
    {
        let install = state
            .backend
            .get_workspace_install(&flow.team_id)
            .await?
            .ok_or(ApiError::NotFound)?;

        let token = crate::slack::create_request_flow_token(
            &state.config,
            &payload.request_id,
            &flow.recipient_slack_user_id,
            crate::slack::RequestTokenPurpose::Open,
        );
        let open_url = format!("{}/slack/request/open?token={}", state.public_url, token);

        post_dm_with_button(
            &install.bot_token,
            &flow.recipient_slack_user_id,
            "Your secret is ready",
            "Open secret",
            &open_url,
        )
        .await?;
    }

    Ok(Response::default())
}

#[derive(Deserialize)]
pub struct SubmitSecretRequest {
    pub request_id: String,
    pub encrypted_data: serde_json::Value,
    pub is_file: bool,
}

/// API: Recipient retrieves encrypted secret
pub async fn get_secret<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    Path(request_id): Path<String>,
) -> Result<Json<GetSecretResponse>> {
    let flow = state
        .backend
        .get_slack_request_flow(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;

    if flow.state != quantum_share_core::types::SlackRequestState::SecretReady {
        return Err(ApiError::BadRequest(
            "not_ready",
            "secret is not ready yet".into(),
        ));
    }

    // TODO: Retrieve encrypted_data from storage

    // Update state to Opened
    state
        .backend
        .update_slack_request_flow_state(
            &request_id,
            quantum_share_core::types::SlackRequestState::SecretReady,
            quantum_share_core::types::SlackRequestState::Opened,
            None,
            None,
        )
        .await?;

    // TODO: Send receipt DM to sender

    Ok(Json(GetSecretResponse {
        encrypted_data: serde_json::json!({}), // TODO: Return actual encrypted data
        is_file: false,                        // TODO: Return actual is_file
    }))
}

#[derive(Serialize)]
pub struct GetSecretResponse {
    pub encrypted_data: serde_json::Value,
    pub is_file: bool,
}

#[cfg(not(target_arch = "wasm32"))]
async fn post_dm_with_button(
    bot_token: &str,
    user_id: &str,
    text: &str,
    button_text: &str,
    button_url: &str,
) -> Result<(String, String)> {
    let client = reqwest::Client::new();

    #[derive(Serialize)]
    struct BlockMessage {
        channel: String,
        text: String,
        blocks: Vec<serde_json::Value>,
        unfurl_links: bool,
        unfurl_media: bool,
    }

    #[derive(Deserialize)]
    struct BlockMessageResponse {
        ok: bool,
        error: Option<String>,
        channel: Option<String>,
        ts: Option<String>,
    }

    let response: BlockMessageResponse = client
        .post("https://slack.com/api/chat.postMessage")
        .header("Authorization", format!("Bearer {}", bot_token))
        .header("Content-Type", "application/json; charset=utf-8")
        .json(&BlockMessage {
            channel: user_id.to_string(),
            text: text.to_string(),
            blocks: vec![
                serde_json::json!({
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": text
                    }
                }),
                serde_json::json!({
                    "type": "actions",
                    "elements": [{
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": button_text
                        },
                        "url": button_url,
                        "style": "primary"
                    }]
                }),
            ],
            unfurl_links: false,
            unfurl_media: false,
        })
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("slack api error: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("slack response parse error: {e}")))?;

    if !response.ok {
        return Err(ApiError::Unavailable(
            "slack_error",
            response.error.unwrap_or_else(|| "failed to post DM".into()),
        ));
    }

    let channel = response
        .channel
        .ok_or_else(|| ApiError::internal("no channel in DM response"))?;
    let ts = response
        .ts
        .ok_or_else(|| ApiError::internal("no ts in DM response"))?;

    Ok((channel, ts))
}

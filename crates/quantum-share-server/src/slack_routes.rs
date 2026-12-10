//! Slack route handlers
//!
//! All routes verify Slack signatures before processing.

use crate::{
    backend::Backend,
    error::ApiError,
    slack::{
        context_reply_url, create_context_token_with_reply, decrypt_token, generate_oauth_state,
        help_text, router_support::SlackBackend, verify_context_token, verify_slack_signature,
        CommandResponse, SlackConfig, SlashCommand, OAUTH_STATE_TTL_SECS,
    },
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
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

/// OAuth callback handler (for API server - Worker uses its own implementation)
#[cfg(not(target_family = "wasm"))]
pub async fn oauth_callback<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<impl IntoResponse> {
    use crate::slack::{encrypt_token, WorkspaceInstall};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct OAuthAccessResponse {
        ok: bool,
        access_token: Option<String>,
        team: Option<OAuthTeam>,
        bot_user_id: Option<String>,
        error: Option<String>,
    }

    #[derive(Deserialize)]
    struct OAuthTeam {
        id: String,
        name: String,
    }

    let code = params.get("code").ok_or_else(|| {
        ApiError::BadRequest("missing_code", "OAuth code parameter is required".into())
    })?;

    let state_param = params.get("state").ok_or_else(|| {
        ApiError::BadRequest("missing_state", "OAuth state parameter is required".into())
    })?;

    // Verify and consume OAuth state (CSRF protection)
    if !state.backend.verify_oauth_state(state_param).await? {
        return Err(ApiError::BadRequest(
            "invalid_state",
            "OAuth state parameter is missing, invalid, or already used".into(),
        ));
    }

    // Exchange code for access token
    let client = reqwest::Client::new();
    let form_data = [
        ("client_id", state.config.client_id.as_str()),
        ("client_secret", state.config.client_secret.as_str()),
        ("code", code.as_str()),
    ];

    let url = format!("{}/oauth.v2.access", state.config.api_base_url);
    let response = client
        .post(&url)
        .form(&form_data)
        .send()
        .await
        .map_err(|e| {
            debug!(error = ?e, "OAuth token exchange failed");
            ApiError::Unavailable("oauth_failed", "failed to contact Slack".into())
        })?;

    let data: OAuthAccessResponse = response.json().await.map_err(|e| {
        debug!(error = ?e, "failed to parse OAuth response");
        ApiError::Unavailable("oauth_failed", "invalid response from Slack".into())
    })?;

    if !data.ok {
        debug!(error = ?data.error, "OAuth access denied");
        return Err(ApiError::BadRequest(
            "oauth_failed",
            data.error
                .unwrap_or_else(|| "OAuth authorization failed".into()),
        ));
    }

    let team = data
        .team
        .ok_or_else(|| ApiError::Unavailable("oauth_failed", "missing team data".into()))?;
    let token = data
        .access_token
        .ok_or_else(|| ApiError::Unavailable("oauth_failed", "missing access token".into()))?;
    let bot_user_id = data
        .bot_user_id
        .ok_or_else(|| ApiError::Unavailable("oauth_failed", "missing bot user ID".into()))?;

    let encrypted_token = encrypt_token(&token, &team.id, &state.config.token_encryption_key)?;

    let install = WorkspaceInstall {
        team_id: team.id,
        team_name: team.name,
        encrypted_bot_token: encrypted_token,
        bot_user_id,
        installed_at: state.backend.now(),
    };

    state.backend.put_workspace_install(&install).await?;

    debug!(team_id = %install.team_id, "Slack workspace installed");

    Ok(axum::response::Html(create_oauth_callback_success_page()))
}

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

    let text = command.text.trim();

    // A workspace that added the app without our OAuth (for example from the app's settings
    // page) has no stored bot token, so nothing could be posted. Say how to fix it.
    if state
        .backend
        .get_workspace_install(&command.team_id)
        .await?
        .is_none()
    {
        return Ok(Json(CommandResponse::ephemeral(not_installed_text(
            &state.public_url,
        ))));
    }

    // Parse command
    if text == "help" {
        return Ok(Json(CommandResponse::ephemeral(help_text())));
    }

    // No arguments: one button that opens the share page (/), bound to the conversation the
    // command came from, so the finished link can be posted back there (docs/slack.md).
    if text.is_empty() {
        let here = (!command.channel_id.is_empty()).then(|| command.channel_id.clone());
        return Ok(Json(CommandResponse::share(&share_url(
            &state, &command, here,
        )?)));
    }

    // Parse target (@user or #channel) first
    let target = if text.starts_with("<@") || text.starts_with("<#") {
        let end = text.find('>').unwrap_or(text.len());
        Some(text[2..end].split('|').next().unwrap_or("").to_string())
    } else {
        None
    };

    // Check for user mention (request flow)
    let is_user_mention = target.is_some() && !text.starts_with("<#");

    // Check for secret-like text in the command line (but NOT user mentions)
    if !text.is_empty()
        && target.is_none() // a @user or #channel mention is not a secret
        && (text.len() > 20
            || text.contains("password")
            || text.contains("secret")
            || text.contains("token")
            || text.contains("key"))
    {
        let here = (!command.channel_id.is_empty()).then(|| command.channel_id.clone());
        return Ok(Json(
            CommandResponse::ephemeral(
                "*Don't paste secrets into the command.* Slack would see them. \
                 Open Quantum Share instead, where your browser encrypts the secret.",
            )
            .with_button("Open Quantum Share", &share_url(&state, &command, here)?),
        ));
    }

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

        // Send DM to recipient
        {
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
                "{}/slack/request/receive?token={}",
                state.public_url, receive_token
            );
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

            let (dm_channel, dm_ts) = send_slack_dm(
                &state.backend,
                &bot_token,
                &recipient_user_id,
                &format!(
                    "<@{}> wants to send you a secret securely.",
                    command.user_id
                ),
                "Receive securely",
                &receive_url,
                &state.config.api_base_url,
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

        return Ok(Json(CommandResponse::ephemeral(format!(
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

    // `/qshare #channel` or anything else: the same share page, for that channel if one was named.
    let here =
        target.or_else(|| (!command.channel_id.is_empty()).then(|| command.channel_id.clone()));
    Ok(Json(CommandResponse::share(&share_url(
        &state, &command, here,
    )?)))
}

/// The share page, with a context token for the conversation `target`. When that is where the
/// command was run, the token also carries the command's response_url, so the link can be posted
/// back there even where the bot isn't a member (DMs, private channels).
fn share_url<B>(
    state: &SlackState<B>,
    command: &SlashCommand,
    target: Option<String>,
) -> Result<String> {
    let reply = (target.as_deref() == Some(command.channel_id.as_str())
        && !command.response_url.is_empty())
    .then_some(command.response_url.as_str());
    let token = create_context_token_with_reply(
        &state.config,
        &command.team_id,
        &command.user_id,
        target,
        reply,
    )?;
    Ok(format!("{}/?slack_context={}", state.public_url, token))
}

/// What `/qshare` says in a workspace with no stored install.
pub fn not_installed_text(public_url: &str) -> String {
    format!(
        "Quantum Share isn't connected to this workspace yet. Ask an admin to add it from {public_url}/slack/install."
    )
}

/// Slack sends button clicks here when interactivity is on. Every button is a link, so there is
/// nothing to do but acknowledge it; without a request URL Slack shows a warning on the button.
pub async fn interactions<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    verify_signature(&state.config, &headers, &body)?;
    Ok(StatusCode::OK)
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
    /// Where to post instead of chat.postMessage: the command's response_url, which reaches the
    /// conversation it came from without the bot being a member.
    pub response_url: Option<String>,
}

/// What to send to a response_url: the link, visible to the conversation, without a preview.
pub fn response_url_body(link: &str) -> serde_json::Value {
    serde_json::json!({
        "response_type": "in_channel",
        "replace_original": false,
        "text": link,
        "unfurl_links": false,
        "unfurl_media": false,
    })
}

/// Turns a response_url reply into a result. Slack answers 200 "ok", or an error status with a
/// short code such as `expired_url` or `used_url`.
pub fn response_url_result(status: u16, body: &str) -> Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(ApiError::Unavailable("slack_error", slack_error_code(body)))
}

/// Slack's error string, kept only if it looks like one of its codes (`channel_not_found`), so
/// nothing else ever reaches the page.
pub fn slack_error_code(raw: &str) -> String {
    let code = raw.trim();
    let code = serde_json::from_str::<serde_json::Value>(code)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
        .unwrap_or_else(|| code.to_string());
    if !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        code
    } else {
        "unknown_error".to_string()
    }
}

/// What a link posted to Slack points at.
#[derive(Debug, PartialEq, Eq)]
pub enum PostLink {
    /// `{public_url}/s/{id}#{key}`
    Secret(String),
    /// `{public_url}/r/{id}#{fingerprint}`
    Request(String),
}

/// Accepts only `{public_url}/s/{id}` and `{public_url}/r/{id}`, with an optional `#fragment`.
/// Any other origin, path, query or id shape is rejected, so the server never relays arbitrary links.
/// The fragment is never read, logged or returned.
pub fn parse_post_link(link: &str, public_url: &str) -> Result<PostLink> {
    let bad = || ApiError::BadRequest("invalid_link", "not a Quantum Share link".into());
    let (base, fragment) = link.split_once('#').unwrap_or((link, ""));
    if fragment.len() > 512 || link.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    let rest = base
        .strip_prefix(public_url.trim_end_matches('/'))
        .ok_or_else(bad)?;
    let (kind, id) = rest
        .strip_prefix("/s/")
        .map(|id| (true, id))
        .or_else(|| rest.strip_prefix("/r/").map(|id| (false, id)))
        .ok_or_else(bad)?;
    let id_ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !id_ok {
        return Err(bad());
    }
    Ok(if kind {
        PostLink::Secret(id.to_string())
    } else {
        PostLink::Request(id.to_string())
    })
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
    let context = verify_context_token(&state.config, &payload.token)?;

    // Check the link's shape before spending the token, so a malformed link can be retried.
    let link = parse_post_link(&payload.link, &state.public_url)?;

    // Mark the token used (atomic single-use check)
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

    match link {
        // Defence in depth: only secrets made for Slack (requires_human_check) may be posted.
        PostLink::Secret(secret_id) => {
            let meta = state
                .backend
                .secret_metadata(&secret_id)
                .await?
                .ok_or(ApiError::NotFound)?;
            if !meta.requires_human_check {
                return Err(ApiError::Forbidden(
                    "requires_human_check_missing",
                    "this secret was not created with slack_post_intended and cannot be posted to Slack"
                        .into(),
                ));
            }
        }
        // A request link carries only a public fingerprint. It just has to point at a real request.
        PostLink::Request(request_id) => {
            state
                .backend
                .get_request(&request_id)
                .await?
                .ok_or(ApiError::NotFound)?;
        }
    }

    // Get workspace install. None means the app was added without our OAuth, or uninstalled.
    let install = state
        .backend
        .get_workspace_install(&context.workspace_id)
        .await?
        .ok_or(ApiError::Conflict(
            "workspace_not_installed",
            "Quantum Share isn't connected to this Slack workspace".into(),
        ))?;

    // Decrypt bot token. Failing means the token key changed since the install.
    let bot_token = decrypt_token(
        &install.encrypted_bot_token,
        &context.workspace_id,
        &state.config.token_encryption_key,
    )
    .map_err(|_| {
        ApiError::Conflict(
            "workspace_reinstall_needed",
            "the stored Slack install can't be read; add the app again".into(),
        )
    })?;

    let response_url = context_reply_url(&state.config, &context);
    Ok(VerifiedSlackContext {
        bot_token,
        channel: context.target,
        user_id: context.user_id,
        link: payload.link,
        response_url,
    })
}

/// Post a secret link to Slack
pub async fn post_to_slack<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    Json(payload): Json<PostToSlackRequest>,
) -> Response {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let api_base_url = state.config.api_base_url.clone();
        match post_to_slack_shared(state, payload).await {
            Ok(ctx) => {
                if let Some(url) = &ctx.response_url {
                    return match post_response_url(url, &ctx.link).await {
                        Ok(()) => StatusCode::OK.into_response(),
                        Err(e) => e.into_response(),
                    };
                }
                let channel = if let Some(ch) = ctx.channel {
                    ch
                } else {
                    match open_dm(&ctx.bot_token, &ctx.user_id, &api_base_url).await {
                        Ok(ch) => ch,
                        Err(e) => return e.into_response(),
                    }
                };

                match post_message(&ctx.bot_token, &channel, &ctx.link, &api_base_url).await {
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
async fn post_response_url(url: &str, link: &str) -> Result<()> {
    let response = reqwest::Client::new()
        .post(url)
        .json(&response_url_body(link))
        .send()
        .await
        .map_err(|_| ApiError::Unavailable("slack_error", "unreachable".into()))?;
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    response_url_result(status, &body)
}

#[cfg(not(target_arch = "wasm32"))]
async fn open_dm(bot_token: &str, user_id: &str, api_base_url: &str) -> Result<String> {
    let client = reqwest::Client::new();
    let response: SlackConversationOpenResponse = client
        .post(format!("{}/conversations.open", api_base_url))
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
async fn post_message(
    bot_token: &str,
    channel: &str,
    text: &str,
    api_base_url: &str,
) -> Result<()> {
    let client = reqwest::Client::new();
    let response: SlackPostMessageResponse = client
        .post(format!("{}/chat.postMessage", api_base_url))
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

/// Why a request-flow link no longer leads anywhere, given the flow's state and the state the
/// link is for (Created for receive, RecipientReady for compose, SecretReady for open): None while
/// the link is live, "used" once the flow has moved past it, and "expired" otherwise. Reopening a
/// used Slack button then says so straight away, instead of leading to a page that fails later.
pub(crate) fn request_flow_link_reason(
    current: quantum_share_core::types::SlackRequestState,
    live_in: quantum_share_core::types::SlackRequestState,
) -> Option<&'static str> {
    use quantum_share_core::types::SlackRequestState as S;
    let step = |s: S| match s {
        S::Created => Some(0),
        S::RecipientReady => Some(1),
        S::SecretReady => Some(2),
        S::Opened => Some(3),
        S::Expired => None,
    };
    if current == live_in {
        return None;
    }
    match (step(current), step(live_in)) {
        (Some(now), Some(link)) if now > link => Some("used"),
        _ => Some("expired"),
    }
}

/// Handle recipient clicking "Receive securely" button
pub async fn receive_request<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let token = match params.get("token") {
        Some(t) => t,
        None => {
            let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    // Verify token (but don't consume yet - web app will pass it back in create_request)
    let flow_token = match crate::slack::verify_request_flow_token(&state.config, token) {
        Ok(ft) => ft,
        Err(_) => {
            // Token is invalid or expired
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    if flow_token.purpose != crate::slack::RequestTokenPurpose::Receive {
        let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    // Verify flow exists and user matches
    let flow = match state
        .backend
        .get_slack_request_flow(&flow_token.request_id)
        .await
    {
        Ok(Some(f)) => f,
        _ => {
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    if flow.recipient_slack_user_id != flow_token.slack_user_id {
        let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    if let Some(reason) = request_flow_link_reason(
        flow.state,
        quantum_share_core::types::SlackRequestState::Created,
    ) {
        let redirect_url = format!("{}/expired?reason={}", state.public_url, reason);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    // Pass token and sender info to web app - it will include token in create_request, where we'll consume it atomically
    let redirect_url = format!(
        "{}/request?slack_token={}&slack_sender={}",
        state.public_url,
        urlencoding::encode(token),
        urlencoding::encode(&flow.sender_slack_user_id)
    );
    (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response()
}

/// Handle sender clicking compose button after recipient is ready
pub async fn compose_request<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let token = match params.get("token") {
        Some(t) => t,
        None => {
            let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    // Verify token (but don't consume yet - web app will pass it back in reply_to_request)
    let flow_token = match crate::slack::verify_request_flow_token(&state.config, token) {
        Ok(ft) => ft,
        Err(_) => {
            // Token is invalid or expired
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    if flow_token.purpose != crate::slack::RequestTokenPurpose::Compose {
        let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    // Verify flow exists, user matches, and state is correct
    let flow = match state
        .backend
        .get_slack_request_flow(&flow_token.request_id)
        .await
    {
        Ok(Some(f)) => f,
        _ => {
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    if flow.sender_slack_user_id != flow_token.slack_user_id {
        let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    if let Some(reason) = request_flow_link_reason(
        flow.state,
        quantum_share_core::types::SlackRequestState::RecipientReady,
    ) {
        let redirect_url = format!("{}/expired?reason={}", state.public_url, reason);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    // Get the request to retrieve its public key for fingerprinting
    let record = match state.backend.get_request(&flow_token.request_id).await {
        Ok(Some(r)) => r,
        _ => {
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    // Calculate fingerprint from the recipient's public key
    let fingerprint =
        match quantum_share_core::utils::base64_to_bytes(&record.stored.request.public_key) {
            Ok(bytes) => quantum_share_core::fingerprint(&bytes),
            Err(_) => {
                let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
                return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())])
                    .into_response();
            }
        };

    // Token and recipient in the query, where the page reads them; the fingerprint in the
    // fragment, which must come last or the browser treats the query as part of it.
    let redirect_url = format!(
        "{}/r/{}?slack_token={}&slack_recipient={}#{}",
        state.public_url,
        flow_token.request_id,
        urlencoding::encode(token),
        urlencoding::encode(&flow.recipient_slack_user_id),
        fingerprint
    );
    (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response()
}

/// Handle recipient clicking to open secret
pub async fn open_request<B: Backend + SlackBackend>(
    State(state): State<SlackState<B>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let token = match params.get("token") {
        Some(t) => t,
        None => {
            let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    // Verify token (but don't consume yet - web app will pass it back in collect_reply)
    let flow_token = match crate::slack::verify_request_flow_token(&state.config, token) {
        Ok(ft) => ft,
        Err(_) => {
            // Token is invalid or expired
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    if flow_token.purpose != crate::slack::RequestTokenPurpose::Open {
        let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    // Verify flow exists, user matches, and state is correct
    let flow = match state
        .backend
        .get_slack_request_flow(&flow_token.request_id)
        .await
    {
        Ok(Some(f)) => f,
        _ => {
            let redirect_url = format!("{}/expired?reason=expired", state.public_url);
            return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
        }
    };

    if flow.recipient_slack_user_id != flow_token.slack_user_id {
        let redirect_url = format!("{}/expired?reason=invalid", state.public_url);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    if let Some(reason) = request_flow_link_reason(
        flow.state,
        quantum_share_core::types::SlackRequestState::SecretReady,
    ) {
        let redirect_url = format!("{}/expired?reason={}", state.public_url, reason);
        return (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response();
    }

    // Pass token and sender info to web app with request_id - it will include token in collect_reply
    let redirect_url = format!(
        "{}/requests/{}?slack_token={}&slack_sender={}",
        state.public_url,
        flow_token.request_id,
        urlencoding::encode(token),
        urlencoding::encode(&flow.sender_slack_user_id)
    );
    (StatusCode::SEE_OTHER, [("Location", redirect_url.as_str())]).into_response()
}

/// POSTs a JSON body to a Slack Web API method with the bot token, through the backend's
/// outbound HTTP (reqwest when self-hosted, Fetch in the Worker), and returns Slack's JSON reply.
pub async fn slack_api_post<B: Backend>(
    backend: &B,
    api_base_url: &str,
    method: &str,
    bot_token: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value> {
    let response = backend
        .http_post(crate::backend::OutboundRequest {
            url: format!("{}/{}", api_base_url, method),
            headers: vec![
                ("Authorization", format!("Bearer {}", bot_token)),
                (
                    "Content-Type",
                    "application/json; charset=utf-8".to_string(),
                ),
            ],
            body: serde_json::to_vec(body)?,
        })
        .await?;
    serde_json::from_slice(&response.body)
        .map_err(|e| ApiError::internal(format!("slack response parse error: {e}")))
}

/// DMs a Slack user a message with one link button, returning the DM's channel and ts (for
/// threading a later nudge). Goes through the backend, so it works on the Worker too.
pub async fn send_slack_dm<B: Backend>(
    backend: &B,
    bot_token: &str,
    user_id: &str,
    text: &str,
    button_text: &str,
    button_url: &str,
    api_base_url: &str,
) -> Result<(String, String)> {
    #[derive(Deserialize)]
    struct BlockMessageResponse {
        ok: bool,
        error: Option<String>,
        channel: Option<String>,
        ts: Option<String>,
    }

    let body = serde_json::json!({
        "channel": user_id,
        "text": text,
        "blocks": [
            {
                "type": "section",
                "text": { "type": "mrkdwn", "text": text }
            },
            {
                "type": "actions",
                "elements": [{
                    "type": "button",
                    "text": { "type": "plain_text", "text": button_text },
                    "url": button_url,
                    "style": "primary"
                }]
            }
        ],
        "unfurl_links": false,
        "unfurl_media": false
    });
    let reply = slack_api_post(backend, api_base_url, "chat.postMessage", bot_token, &body).await?;
    let response: BlockMessageResponse = serde_json::from_value(reply)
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

/// Create Slack subrouter with all /slack/* routes
pub fn slack_router<B: Backend + SlackBackend>(state: SlackState<B>) -> Router {
    #[allow(unused_mut)]
    let mut router = Router::new()
        .route("/slack", get(install_page))
        .route("/slack/install", get(install_page))
        .route("/slack/commands", post(slash_command))
        // The old manifest pointed the slash command at /slack/command.
        .route("/slack/command", post(slash_command))
        .route("/slack/events", post(events))
        .route("/slack/interactions", post(interactions))
        .route("/slack/verify", post(verify_token))
        .route("/slack/post", post(post_to_slack))
        .route("/slack/request/receive", get(receive_request))
        .route("/slack/request/compose", get(compose_request))
        .route("/slack/request/open", get(open_request));

    // OAuth callback is only available for non-WASM targets (API server)
    // Worker has its own OAuth implementation
    #[cfg(not(target_family = "wasm"))]
    {
        router = router.route("/slack/oauth/callback", get(oauth_callback));
    }

    router.with_state(state)
}

#[cfg(test)]
mod link_reason_tests {
    use super::request_flow_link_reason as reason;
    use quantum_share_core::types::SlackRequestState as S;

    #[test]
    fn live_only_in_its_own_state() {
        assert_eq!(reason(S::Created, S::Created), None);
        assert_eq!(reason(S::RecipientReady, S::RecipientReady), None);
        assert_eq!(reason(S::SecretReady, S::SecretReady), None);
    }

    #[test]
    fn used_once_the_flow_moves_past_the_link() {
        assert_eq!(reason(S::RecipientReady, S::Created), Some("used"));
        assert_eq!(reason(S::Opened, S::Created), Some("used"));
        assert_eq!(reason(S::SecretReady, S::RecipientReady), Some("used"));
        assert_eq!(reason(S::Opened, S::SecretReady), Some("used"));
    }

    #[test]
    fn expired_flows_and_early_links_say_expired() {
        assert_eq!(reason(S::Expired, S::Created), Some("expired"));
        assert_eq!(reason(S::Expired, S::SecretReady), Some("expired"));
        assert_eq!(reason(S::Created, S::SecretReady), Some("expired"));
    }
}

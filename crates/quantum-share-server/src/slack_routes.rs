//! Slack route handlers
//!
//! All routes verify Slack signatures before processing.

use crate::{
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
pub async fn install_page<B: SlackBackend>(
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
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Fraunces:ital,opsz,wght@0,9..144,100..900;1,9..144,100..900&display=swap');
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
            line-height: 1.6;
            color: #171717;
            background: #fcfff7;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .header {{
            border-bottom: 1px solid #e5e5e5;
            background: #fcfff7;
            padding: 12px 16px;
        }}
        .header-inner {{
            max-width: 1280px;
            margin: 0 auto;
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        .logo {{
            width: 28px;
            height: 28px;
        }}
        .site-name {{
            font-family: 'Fraunces', serif;
            font-size: 18px;
            font-weight: 700;
            line-height: 1;
            color: #171717;
        }}
        .site-brand {{
            font-size: 14px;
            color: #737373;
            font-weight: 400;
        }}
        main {{
            flex: 1;
            max-width: 640px;
            margin: 0 auto;
            padding: 48px 24px;
            width: 100%;
        }}
        h1 {{
            font-family: 'Fraunces', serif;
            font-size: 2em;
            margin-bottom: 24px;
            font-weight: 700;
            color: #171717;
        }}
        @media (max-width: 640px) {{
            h1 {{ font-size: 1.5em; }}
        }}
        p {{
            margin-bottom: 1em;
            color: #525252;
        }}
        ul {{
            margin: 0 0 1.5em 1.5em;
            color: #525252;
        }}
        li {{
            margin-bottom: 0.5em;
        }}
        .slack-btn {{
            display: inline-flex;
            align-items: center;
            gap: 8px;
            background: #4A154B;
            color: white;
            padding: 12px 24px;
            text-decoration: none;
            border-radius: 6px;
            font-weight: 600;
            margin: 24px 0;
            transition: background 0.2s;
            border: 1px solid #4A154B;
        }}
        .slack-btn:hover {{
            background: #611f69;
            border-color: #611f69;
        }}
        .slack-btn:focus {{
            outline: 2px solid #4A154B;
            outline-offset: 2px;
        }}
        .slack-logo {{
            width: 20px;
            height: 20px;
        }}
        .security-note {{
            margin-top: 40px;
            padding: 20px;
            background: #f5f5f4;
            border-left: 4px solid #65a30d;
            font-size: 0.95em;
            border-radius: 4px;
        }}
        .security-note strong {{
            color: #171717;
            font-weight: 600;
        }}
        a.link {{
            color: #65a30d;
            text-decoration: none;
            font-weight: 500;
        }}
        a.link:hover {{
            text-decoration: underline;
        }}
        footer {{
            border-top: 1px solid #e5e5e5;
            background: #fcfff7;
            padding: 24px 16px;
            text-align: center;
            font-size: 14px;
            color: #737373;
        }}
        footer a {{
            color: #65a30d;
            text-decoration: none;
            font-weight: 500;
        }}
        footer a:hover {{
            text-decoration: underline;
        }}
    </style>
</head>
<body>
    <header class="header">
        <div class="header-inner">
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
pub async fn slash_command<B: SlackBackend>(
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

    // Check for request flow
    if text.starts_with("request") {
        let target = target.or_else(|| {
            // Extract @user after "request"
            let after_request = text.strip_prefix("request")?.trim();
            if after_request.starts_with("<@") {
                let end = after_request.find('>')?;
                Some(after_request[2..end].split('|').next()?.to_string())
            } else {
                None
            }
        });

        if target.is_none() {
            return Ok(Json(CommandResponse::ephemeral(
                "To request a secret, mention a user: `/qshare request @user`",
            )));
        }

        // Create signed context token for request flow
        let context_token = create_context_token(
            &state.config,
            &command.team_id,
            &command.user_id,
            target.clone(),
        )?;
        let url = format!(
            "{}/request?slack_context={}",
            state.public_url, context_token
        );

        return Ok(Json(
            CommandResponse::ephemeral("Click below to create your request. Your browser generates a post-quantum key pair and keeps the private key.")
                .with_button("Create Request", &url)
        ));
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

pub async fn events<B: SlackBackend>(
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

pub async fn verify_token<B: SlackBackend>(
    State(state): State<SlackState<B>>,
    Json(payload): Json<VerifyTokenRequest>,
) -> Result<Json<VerifyTokenResponse>> {
    match verify_context_token(&state.config, &payload.token) {
        Ok(context) => {
            // Check if token was already used (single-use)
            if !state
                .backend
                .mark_context_token_used(&context.nonce)
                .await?
            {
                return Ok(Json(VerifyTokenResponse {
                    valid: false,
                    workspace_id: None,
                    user_id: None,
                    target: None,
                }));
            }

            Ok(Json(VerifyTokenResponse {
                valid: true,
                workspace_id: Some(context.workspace_id),
                user_id: Some(context.user_id),
                target: context.target,
            }))
        }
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
struct SlackPostMessageRequest {
    channel: String,
    text: String,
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
pub struct VerifiedSlackContext {
    pub bot_token: String,
    pub channel: Option<String>,
    pub user_id: String,
    pub link: String,
}

/// Shared logic for posting to Slack - returns verified context for caller to complete
pub async fn post_to_slack_shared<B: SlackBackend>(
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
pub async fn post_to_slack<B: SlackBackend>(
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

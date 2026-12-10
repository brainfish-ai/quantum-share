//! Worker-specific OAuth handler for Slack

use axum::{
    body::Body,
    http::{Response, StatusCode},
};
use quantum_share_server::{
    backend::Result,
    error::ApiError,
    slack::{encrypt_token, router_support::SlackBackend, OAuthCallback, WorkspaceInstall},
    slack_routes::{create_oauth_callback_success_page, SlackState},
};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};
use worker::{Fetch, HttpRequest};

use crate::backend::WorkerBackend;

const SLACK_API_BASE: &str = "https://slack.com/api";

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

/// Handle OAuth callback directly without going through axum routing
/// This bypasses axum's Handler trait requirements which don't work with our signature
pub async fn handle_oauth_callback(
    req: HttpRequest,
    state: SlackState<WorkerBackend>,
) -> worker::Result<Response<Body>> {
    // Parse query parameters manually
    let query = req.uri().query().unwrap_or("");
    let params: OAuthCallback = match serde_urlencoded::from_str(query) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = ?e, query = %query, "Failed to parse OAuth callback params");
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Body::from("Invalid OAuth callback parameters"))
                .unwrap());
        }
    };

    match oauth_callback_inner(state, params).await {
        Ok(html) => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .body(Body::from(html))
            .unwrap()),
        Err(e) => {
            warn!(error = ?e, "OAuth callback failed");
            Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("OAuth installation failed"))
                .unwrap())
        }
    }
}

async fn oauth_callback_inner<B>(state: SlackState<B>, params: OAuthCallback) -> Result<String>
where
    B: SlackBackend,
{
    // Verify and consume OAuth state (CSRF protection)
    if !state.backend.verify_oauth_state(&params.state).await? {
        return Err(ApiError::BadRequest(
            "invalid_state",
            "OAuth state parameter is missing, invalid, or already used".into(),
        ));
    }

    // Exchange code for access token using Worker's Fetch API
    let form_data = format!(
        "client_id={}&client_secret={}&code={}",
        urlencoding::encode(&state.config.client_id),
        urlencoding::encode(&state.config.client_secret),
        urlencoding::encode(&params.code)
    );

    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);

    let headers = worker::Headers::new();
    headers
        .set("content-type", "application/x-www-form-urlencoded")
        .map_err(|e| ApiError::internal(format!("header error: {e}")))?;
    init.with_headers(headers);

    let body = worker::js_sys::Uint8Array::from(form_data.as_bytes());
    init.with_body(Some(body.into()));

    let url = format!("{}/oauth.v2.access", SLACK_API_BASE);
    let req = worker::Request::new_with_init(&url, &init)
        .map_err(|e| ApiError::internal(format!("request create: {e}")))?;

    let mut response = Fetch::Request(req).send().await.map_err(|e| {
        warn!(error = ?e, "OAuth token exchange failed");
        ApiError::Unavailable("oauth_failed", "failed to contact Slack".into())
    })?;

    let body_bytes = response.bytes().await.map_err(|e| {
        warn!(error = ?e, "failed to read OAuth response");
        ApiError::Unavailable("oauth_failed", "invalid response from Slack".into())
    })?;

    let data: OAuthAccessResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
        warn!(error = ?e, "failed to parse OAuth response");
        ApiError::Unavailable("oauth_failed", "invalid response from Slack".into())
    })?;

    if !data.ok {
        warn!(error = ?data.error, "OAuth access denied");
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
        installed_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    };

    state.backend.put_workspace_install(&install).await?;

    debug!(team_id = %install.team_id, "Slack workspace installed");

    Ok(create_oauth_callback_success_page())
}

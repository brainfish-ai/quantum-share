//! Worker-specific OAuth handler for Slack

use quantum_share_server::{
    error::ApiError,
    slack::{encrypt_token, router_support::SlackBackend, WorkspaceInstall, OAuthCallback},
    slack_routes::{create_oauth_callback_success_page, SlackState},
};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};
use worker::Fetch;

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

pub async fn oauth_callback(
    State(state): State<SlackState<WorkerBackend>>,
    Query(params): Query<OAuthCallback>,
) -> impl IntoResponse {
    match oauth_callback_inner(state, params).await {
        Ok(html) => html.into_response(),
        Err(e) => {
            warn!(error = ?e, "OAuth callback failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "OAuth installation failed").into_response()
        }
    }
}

async fn oauth_callback_inner(
    state: SlackState<WorkerBackend>,
    params: OAuthCallback,
) -> Result<String, ApiError> {
    // Exchange code for access token using Worker's Fetch API
    let form_data = format!(
        "client_id={}&client_secret={}&code={}",
        urlencoding::encode(&state.config.client_id),
        urlencoding::encode(&state.config.client_secret),
        urlencoding::encode(&params.code)
    );

    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);

    let mut headers = worker::Headers::new();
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
            data.error.unwrap_or_else(|| "OAuth authorization failed".into()),
        ));
    }

    let team = data.team.ok_or_else(|| {
        ApiError::Unavailable("oauth_failed", "missing team data".into())
    })?;
    let token = data.access_token.ok_or_else(|| {
        ApiError::Unavailable("oauth_failed", "missing access token".into())
    })?;
    let bot_user_id = data.bot_user_id.ok_or_else(|| {
        ApiError::Unavailable("oauth_failed", "missing bot user ID".into())
    })?;

    let encrypted_token = encrypt_token(&token, &state.config.token_encryption_key)?;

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

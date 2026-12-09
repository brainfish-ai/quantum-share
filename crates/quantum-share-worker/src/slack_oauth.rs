//! Worker-specific OAuth handler for Slack

use quantum_share_server::{
    backend::Result,
    error::ApiError,
    slack::{encrypt_token, WorkspaceInstall},
    slack_routes::{create_oauth_callback_success_page, OAuthCallback, SlackState},
};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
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
) -> Result<Response> {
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

    let token = data.access_token.ok_or_else(|| {
        ApiError::BadRequest("oauth_failed", "no access token returned".into())
    })?;
    let team = data.team.ok_or_else(|| {
        ApiError::BadRequest("oauth_failed", "no team info returned".into())
    })?;
    let bot_user_id = data.bot_user_id.ok_or_else(|| {
        ApiError::BadRequest("oauth_failed", "no bot user ID returned".into())
    })?;

    // Encrypt and store workspace install
    let encrypted_token = encrypt_token(&token, &state.config.token_encryption_key)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ApiError::internal(format!("time error: {e}")))?
        .as_secs() as i64;

    let install = WorkspaceInstall {
        team_id: team.id.clone(),
        team_name: team.name,
        encrypted_bot_token: encrypted_token,
        installed_at: now,
        bot_user_id,
    };

    state.backend.put_workspace_install(&install).await?;
    debug!(team_id = %team.id, "workspace installed");

    Ok(([("content-type", "text/html; charset=utf-8")], create_oauth_callback_success_page()).into_response())
}

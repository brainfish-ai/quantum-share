//! The Quantum Share HTTP API, independent of where it runs.
//!
//! [`router`] serves the same routes, status codes and JSON on every [`Backend`]: Redis for the
//! self-hosted server, Durable Objects and R2 for the Cloudflare Worker.

pub mod backend;
pub mod email;
pub mod error;
pub mod model;
pub mod slack;
pub mod slack_nudges;
pub mod slack_routes;

#[cfg(test)]
mod slack_request_flow_tests;
#[cfg(test)]
mod slack_tests;
#[cfg(test)]
mod tests;

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use backend::{Backend, OutboundRequest, PutReply, RateBucket, TakeReply};
use bytes::Bytes;
use error::ApiError;
use model::*;
use quantum_share_core::{
    reply_token_for_public_key, token_hash, token_matches,
    types::{EncryptedData, EncryptionMode, RecipientRequest, SecretMetadata, FORMAT_V2},
    utils::{base64_to_bytes, generate_id},
    validate_id, validate_request_public_key,
};
use std::sync::Arc;
use tracing::{debug, warn};

pub use backend::Result;

/// Lifetimes the API accepts, in seconds: 1 hour, 1 day, 1 week.
pub const ALLOWED_EXPIRATIONS: [i64; 3] = [3600, 86_400, 604_800];

/// Largest request body. Fits a 10 MiB file after encryption and base64 encoding.
pub const MAX_BODY_BYTES: usize = 15 * 1024 * 1024;

/// Emails one secret can trigger, so a link can't be used to spam an inbox.
pub const EMAILS_PER_SECRET: u32 = 3;

const RESEND_API_URL: &str = "https://api.resend.com/emails";
const TURNSTILE_VERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TURNSTILE_HEADER: &str = "cf-turnstile-response";

#[derive(Debug, Clone)]
pub struct EmailConfig {
    pub api_key: String,
    pub api_url: String,
    pub from: String,
}

#[derive(Debug, Clone)]
pub struct TurnstileConfig {
    pub secret_key: String,
    pub site_key: String,
    pub verify_url: String,
}

/// Deployment settings. Read once at startup from environment variables or Worker bindings.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Public origin of the web app, such as `https://share.brainfish.ai`. Email links use it
    /// instead of the request's Host header, which a client controls.
    pub public_url: Option<String>,
    pub email: Option<EmailConfig>,
    pub turnstile: Option<TurnstileConfig>,
    /// Header that carries the client address, set by a trusted proxy.
    pub client_ip_header: Option<HeaderName>,
    pub service: &'static str,
    /// Settings that turn a feature off because something it needs is missing.
    pub warnings: Vec<&'static str>,
}

/// Lookup for deployment settings, so both targets read the same names.
pub trait Settings {
    fn get(&self, name: &str) -> Option<String>;
}

impl Config {
    /// Reads `PUBLIC_URL`, `RESEND_API_KEY`, `RESEND_API_URL`, `EMAIL_FROM`,
    /// `TURNSTILE_SECRET_KEY`, `TURNSTILE_SITE_KEY` and `CLIENT_IP_HEADER`.
    /// Email needs `PUBLIC_URL` and `RESEND_API_KEY`; Turnstile needs both of its keys.
    pub fn from_settings(service: &'static str, s: &impl Settings) -> Self {
        let get = |name: &str| {
            s.get(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let public_url = get("PUBLIC_URL").map(|u| u.trim_end_matches('/').to_string());
        let mut warnings = Vec::new();
        if get("RESEND_API_KEY").is_some() && public_url.is_none() {
            warnings.push("RESEND_API_KEY is set but PUBLIC_URL is empty, so email is off");
        }
        if get("TURNSTILE_SECRET_KEY").is_some() != get("TURNSTILE_SITE_KEY").is_some() {
            warnings.push("only one of TURNSTILE_SECRET_KEY and TURNSTILE_SITE_KEY is set, so Turnstile is off");
        }
        let email = match (get("RESEND_API_KEY"), &public_url) {
            (Some(api_key), Some(_)) => Some(EmailConfig {
                api_key,
                api_url: get("RESEND_API_URL").unwrap_or_else(|| RESEND_API_URL.into()),
                from: get("EMAIL_FROM")
                    .unwrap_or_else(|| "Quantum Share <noreply@share.brainfish.ai>".into()),
            }),
            _ => None,
        };
        let turnstile = match (get("TURNSTILE_SECRET_KEY"), get("TURNSTILE_SITE_KEY")) {
            (Some(secret_key), Some(site_key)) => Some(TurnstileConfig {
                secret_key,
                site_key,
                verify_url: get("TURNSTILE_VERIFY_URL")
                    .unwrap_or_else(|| TURNSTILE_VERIFY_URL.into()),
            }),
            _ => None,
        };
        let client_ip_header = get("CLIENT_IP_HEADER").and_then(|h| h.parse().ok());
        Config {
            public_url,
            email,
            turnstile,
            client_ip_header,
            service,
            warnings,
        }
    }
}

/// Client address set by the server itself, for example from the TCP connection.
#[derive(Debug, Clone)]
pub struct ClientAddr(pub String);

struct AppState<B> {
    backend: B,
    config: Arc<Config>,
    slack_config: Option<Arc<slack::SlackConfig>>,
}

impl<B: Clone> Clone for AppState<B> {
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            config: self.config.clone(),
            slack_config: self.slack_config.clone(),
        }
    }
}

pub fn router<B: Backend + slack::router_support::SlackBackend>(
    backend: B,
    config: Config,
    slack_config: Option<slack::SlackConfig>,
) -> Router {
    let state = AppState {
        backend,
        config: Arc::new(config),
        slack_config: slack_config.map(Arc::new),
    };
    Router::new()
        .route("/health", get(health::<B>))
        .route("/api/config", get(app_config::<B>))
        .route("/api/secrets", post(create_secret::<B>))
        .route("/api/secrets/{id}", get(secret_status::<B>))
        .route("/api/secrets/{id}/open", post(open_secret::<B>))
        .route("/api/secrets/{id}/email", post(email_secret::<B>))
        .route("/api/requests", post(create_request::<B>))
        .route(
            "/api/requests/{id}",
            get(get_request::<B>).delete(revoke_request::<B>),
        )
        .route("/api/requests/{id}/reply", post(reply_to_request::<B>))
        .route("/api/requests/{id}/collect", post(collect_reply::<B>))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(axum::middleware::map_response(private))
        .with_state(state)
}

/// API responses are never cached and never indexed.
async fn private(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
    res
}

pub fn validate_expiration(seconds: i64) -> Result<i64> {
    if ALLOWED_EXPIRATIONS.contains(&seconds) {
        Ok(seconds)
    } else {
        Err(ApiError::BadRequest(
            "invalid_expiration",
            "expiration must be 3600, 86400 or 604800 seconds".into(),
        ))
    }
}

/// A client from before format v2. The server no longer stores v1 envelopes, so their links
/// can't outlive the clients that made them; v1 secrets stored earlier still open until expiry.
fn outdated_client() -> ApiError {
    ApiError::BadRequest(
        "outdated_client",
        "this app or qshare uses an encryption format the server no longer accepts; reload the page or update qshare".into(),
    )
}

/// Another secret already uses the id the client chose.
pub fn id_taken() -> ApiError {
    ApiError::Conflict("id_taken", "a secret with this id already exists".into())
}

/// A token hash as clients send it: SHA3-256, base64url.
fn check_token_hash(hash: Option<&str>) -> Result<String> {
    let hash = hash.ok_or_else(outdated_client)?;
    match base64_to_bytes(hash) {
        Ok(b) if b.len() == 32 && hash.len() == 43 => Ok(hash.to_string()),
        _ => Err(ApiError::BadRequest(
            "invalid_token_hash",
            "token hash must be 32 bytes, base64url".into(),
        )),
    }
}

/// Compares in time independent of where the inputs first differ.
pub fn tokens_match(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn client_ip(config: &Config, headers: &HeaderMap, addr: Option<&ClientAddr>) -> String {
    config
        .client_ip_header
        .as_ref()
        .and_then(|h| headers.get(h))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_string())
        .or_else(|| addr.map(|a| a.0.clone()))
        .unwrap_or_else(|| "unknown".into())
}

async fn limit<B: Backend>(backend: &B, bucket: RateBucket, ip: &str) -> Result<()> {
    if backend.rate_limit(bucket, ip).await? {
        Ok(())
    } else {
        debug!(bucket = bucket.name(), "rate limited");
        Err(ApiError::TooManyRequests)
    }
}

async fn verify_turnstile<B: Backend>(
    backend: &B,
    config: &Config,
    headers: &HeaderMap,
    ip: &str,
) -> Result<()> {
    let Some(t) = &config.turnstile else {
        return Ok(());
    };
    let failed = || {
        ApiError::Forbidden(
            "turnstile_failed",
            "the anti-abuse check failed, reload the page and try again".into(),
        )
    };
    let token = headers
        .get(TURNSTILE_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 2048)
        .ok_or_else(failed)?;
    let body = serde_json::to_vec(&serde_json::json!({
        "secret": t.secret_key,
        "response": token,
        "remoteip": ip,
    }))?;
    let res = backend
        .http_post(OutboundRequest {
            url: t.verify_url.clone(),
            headers: vec![("content-type", "application/json".into())],
            body,
        })
        .await?;
    let ok = res.status == 200
        && serde_json::from_slice::<serde_json::Value>(&res.body)
            .ok()
            .and_then(|v| v.get("success")?.as_bool())
            .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(failed())
    }
}

/// Sends through Resend's HTTP API. Logs neither the address nor the content.
async fn send_email<B: Backend>(
    backend: &B,
    config: &EmailConfig,
    to: &str,
    message: email::Message,
) -> Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({
        "from": config.from,
        "to": [to],
        "subject": message.subject,
        "html": message.html,
        "text": message.text,
    }))?;
    let res = backend
        .http_post(OutboundRequest {
            url: config.api_url.clone(),
            headers: vec![
                ("authorization", format!("Bearer {}", config.api_key)),
                ("content-type", "application/json".into()),
            ],
            body,
        })
        .await?;
    if (200..300).contains(&res.status) {
        Ok(())
    } else {
        warn!(status = res.status, "email provider refused the message");
        Err(ApiError::Unavailable(
            "email_failed",
            "the email couldn't be sent, try again later".into(),
        ))
    }
}

fn json_body(body: Bytes) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

async fn health<B: Backend>(State(st): State<AppState<B>>) -> impl IntoResponse {
    let ok = st.backend.healthy().await;
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "status": if ok { "healthy" } else { "degraded" },
            "storage": ok,
            "service": st.config.service,
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn app_config<B: Backend>(State(st): State<AppState<B>>) -> Json<ConfigResponse> {
    Json(ConfigResponse {
        email: st.config.email.is_some(),
        turnstile_site_key: st.config.turnstile.as_ref().map(|t| t.site_key.clone()),
        max_body_bytes: MAX_BODY_BYTES,
        public_url: st.config.public_url.clone(),
    })
}

async fn create_secret<B: Backend>(
    State(st): State<AppState<B>>,
    headers: HeaderMap,
    addr: Option<Extension<ClientAddr>>,
    Json(payload): Json<CreateSecretRequest>,
) -> Result<(StatusCode, Json<CreateSecretResponse>)> {
    let ip = client_ip(&st.config, &headers, addr.as_deref());
    limit(&st.backend, RateBucket::Create, &ip).await?;
    let ttl = validate_expiration(payload.expiration)?;
    let EncryptedData::Classic(classic) = &payload.encrypted_data else {
        return Err(ApiError::BadRequest(
            "invalid_payload",
            "secrets must be encrypted with a link key".into(),
        ));
    };
    if classic.v != FORMAT_V2 {
        return Err(outdated_client());
    }
    let id = payload.id.ok_or_else(outdated_client)?;
    validate_id(&id).map_err(|_| {
        ApiError::BadRequest("invalid_id", "id must be 16 random bytes, base64url".into())
    })?;
    let retrieval_token_hash = check_token_hash(payload.retrieval_token_hash.as_deref())?;
    let has_passphrase = classic.salt.is_some();
    verify_turnstile(&st.backend, &st.config, &headers, &ip).await?;
    if st.backend.secret_metadata(&id).await?.is_some() {
        return Err(id_taken());
    }

    // Recipients bind `expires_at - created_at` into the associated data, so both come from one
    // clock reading and equal the client's chosen lifetime.
    let created_at = st.backend.now();
    let metadata = SecretMetadata {
        id: id.clone(),
        mode: EncryptionMode::Classic,
        has_passphrase,
        expires_at: created_at + ttl,
        one_time: payload.one_time,
        is_file: payload.is_file,
        // File names and sizes stay inside the ciphertext.
        file_name: None,
        file_size: None,
        created_at,
        // Only in the indexed metadata, never in the body handed to recipients.
        retrieval_token_hash: None,
        // Set for Slack-posted secrets to require Turnstile verification
        requires_human_check: payload.slack_post_intended,
    };
    let stored = StoredSecret {
        encrypted_data: payload.encrypted_data,
        metadata,
    };
    let body = Bytes::from(serde_json::to_vec(&stored)?);
    let indexed = SecretMetadata {
        retrieval_token_hash: Some(retrieval_token_hash),
        ..stored.metadata.clone()
    };
    st.backend.put_secret(&indexed, body).await?;
    debug!(ttl, one_time = stored.metadata.one_time, "created secret");

    Ok((
        StatusCode::CREATED,
        Json(CreateSecretResponse {
            id,
            expires_at: stored.metadata.expires_at,
            one_time: stored.metadata.one_time,
        }),
    ))
}

/// The secret's metadata, if it is live and the request carries its retrieval token. A wrong
/// or missing token looks the same as a missing secret.
async fn live_secret<B: Backend>(
    backend: &B,
    id: &str,
    headers: &HeaderMap,
) -> Result<SecretMetadata> {
    let meta = match backend.secret_metadata(id).await? {
        Some(m) if m.expires_at > backend.now() => m,
        _ => return Err(ApiError::NotFound),
    };
    match &meta.retrieval_token_hash {
        // Stored before retrieval tokens; gone within a week of the upgrade.
        None => Ok(meta),
        Some(hash) => match bearer_token(headers) {
            Some(token) if token_matches(token, hash) => Ok(meta),
            _ => Err(ApiError::NotFound),
        },
    }
}

/// Reads metadata only, so link previews and the recipient's first page load never burn a secret.
async fn secret_status<B: Backend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<SecretStatus>> {
    let m = live_secret(&st.backend, &id, &headers).await?;
    Ok(Json(SecretStatus::from(&m)))
}

async fn open_secret<B: Backend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    addr: Option<Extension<ClientAddr>>,
) -> Result<Response> {
    let meta = live_secret(&st.backend, &id, &headers).await?;

    // Secrets created via Slack require Turnstile verification to prevent automated unfurling.
    // Fail closed: if Turnstile isn't configured, the secret can't be opened (not bypassed).
    if meta.requires_human_check {
        if st.config.turnstile.is_none() {
            return Err(ApiError::Forbidden(
                "turnstile_required",
                "this secret requires human verification, but Turnstile is not configured".into(),
            ));
        }
        let ip = client_ip(&st.config, &headers, addr.as_deref());
        verify_turnstile(&st.backend, &st.config, &headers, &ip).await?;
    }

    let body = st
        .backend
        .open_secret(&id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(json_body(body))
}

/// Emails a link to a secret. Without `key`, the link can't open the secret on its own.
async fn email_secret<B: Backend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    addr: Option<Extension<ClientAddr>>,
    Json(payload): Json<EmailSecretRequest>,
) -> Result<StatusCode> {
    let (Some(email_config), Some(public_url)) = (&st.config.email, &st.config.public_url) else {
        return Err(ApiError::Unavailable(
            "email_unavailable",
            "this server doesn't send email".into(),
        ));
    };
    let to = payload.to.trim();
    if !email::valid_address(to) {
        return Err(ApiError::BadRequest(
            "invalid_email",
            "enter one email address".into(),
        ));
    }
    if payload.key.as_deref().is_some_and(|k| !email::valid_key(k)) {
        return Err(ApiError::BadRequest(
            "invalid_key",
            "the key isn't a Quantum Share key".into(),
        ));
    }
    let ip = client_ip(&st.config, &headers, addr.as_deref());
    limit(&st.backend, RateBucket::Email, &ip).await?;
    verify_turnstile(&st.backend, &st.config, &headers, &ip).await?;

    let meta = live_secret(&st.backend, &id, &headers).await?;
    if !st
        .backend
        .count_secret_email(&id, EMAILS_PER_SECRET)
        .await?
    {
        return Err(ApiError::TooManyRequests);
    }

    let mut link = format!("{public_url}/s/{id}");
    if let Some(key) = &payload.key {
        link.push('#');
        link.push_str(key);
    }
    let message = email::secret_message(&email::SecretEmail {
        link: &link,
        includes_key: payload.key.is_some(),
        has_passphrase: meta.has_passphrase,
        one_time: meta.one_time,
        expires_at: meta.expires_at,
    });
    send_email(&st.backend, email_config, to, message).await?;
    debug!(with_key = payload.key.is_some(), "emailed secret link");
    Ok(StatusCode::ACCEPTED)
}

async fn create_request<B: Backend + slack::router_support::SlackBackend>(
    State(st): State<AppState<B>>,
    headers: HeaderMap,
    addr: Option<Extension<ClientAddr>>,
    Json(payload): Json<CreateRequestRequest>,
) -> Result<(StatusCode, Json<CreateRequestResponse>)> {
    let ip = client_ip(&st.config, &headers, addr.as_deref());
    limit(&st.backend, RateBucket::Create, &ip).await?;
    let ttl = validate_expiration(payload.expiration)?;
    if payload.v != Some(FORMAT_V2) {
        return Err(outdated_client());
    }
    let collect_token_hash = check_token_hash(payload.collect_token_hash.as_deref())?;
    let key_bytes = base64_to_bytes(&payload.public_key).map_err(|_| {
        ApiError::BadRequest("invalid_public_key", "public key is not base64url".into())
    })?;
    validate_request_public_key(&key_bytes).map_err(|_| {
        ApiError::BadRequest(
            "invalid_public_key",
            "public key is not an X-Wing (ML-KEM-768 + X25519) key".into(),
        )
    })?;
    let reply_token_hash = token_hash(&reply_token_for_public_key(&key_bytes))?;
    let notify_email = match payload.notify_email.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(_) if st.config.email.is_none() => {
            return Err(ApiError::Unavailable(
                "email_unavailable",
                "this server doesn't send email".into(),
            ))
        }
        Some(addr) if !email::valid_address(addr) => {
            return Err(ApiError::BadRequest(
                "invalid_email",
                "enter one email address".into(),
            ))
        }
        Some(addr) => Some(addr.to_string()),
    };
    verify_turnstile(&st.backend, &st.config, &headers, &ip).await?;

    let id = generate_id()?;
    let created_at = st.backend.now();
    let stored = StoredRequest {
        request: RecipientRequest {
            request_id: id.clone(),
            public_key: payload.public_key,
            created_at,
            expires_at: created_at + ttl,
        },
        v: FORMAT_V2,
        token: None,
        collect_token_hash: Some(collect_token_hash),
        reply_token_hash: Some(reply_token_hash),
    };
    st.backend.put_request(&stored, notify_email).await?;
    debug!(ttl, "created request");

    // Slack hook: if x-slack-token header is present, verify and consume it
    if let (Some(slack_cfg), Some(token_str)) = (
        &st.slack_config,
        headers.get("x-slack-token").and_then(|v| v.to_str().ok()),
    ) {
        match slack::verify_request_flow_token(slack_cfg, token_str) {
            Ok(flow_token) if flow_token.purpose == slack::RequestTokenPurpose::Receive => {
                // Consume token atomically (24 hour TTL)
                if st
                    .backend
                    .consume_request_flow_token(&flow_token.nonce, 86_400)
                    .await?
                {
                    // Verify request_id matches
                    if flow_token.request_id == id {
                        // Update flow state: Created -> RecipientReady
                        let updated = st
                            .backend
                            .update_slack_request_flow_state(
                                &id,
                                quantum_share_core::types::SlackRequestState::Created,
                                quantum_share_core::types::SlackRequestState::RecipientReady,
                                None,
                                None,
                            )
                            .await?;

                        if updated {
                            // Send DM to sender (non-wasm only)
                            #[cfg(not(target_arch = "wasm32"))]
                            if let (Ok(Some(flow)), Ok(Some(install))) = (
                                st.backend.get_slack_request_flow(&id).await,
                                st.backend.get_workspace_install(&flow_token.team_id).await,
                            ) {
                                let compose_token = slack::sign_request_flow_token(
                                    slack_cfg,
                                    &id,
                                    &flow_token.team_id,
                                    &flow.sender_slack_user_id,
                                    slack::RequestTokenPurpose::Compose,
                                    300,
                                )?;
                                let compose_url = format!(
                                    "{}/slack/request/compose?token={}",
                                    st.config.public_url.as_deref().unwrap_or(""),
                                    compose_token
                                );
                                let bot_token = slack::decrypt_token(
                                    &install.encrypted_bot_token,
                                    &flow.team_id,
                                    &slack_cfg.token_encryption_key,
                                )?;
                                if let Ok((ch, ts)) = slack_routes::send_slack_dm(
                                    &bot_token,
                                    &flow.sender_slack_user_id,
                                    &format!(
                                        "<@{}> is ready to receive your secret",
                                        flow.recipient_slack_user_id
                                    ),
                                    "Send secret",
                                    &compose_url,
                                )
                                .await
                                {
                                    // Update flow with sender DM info
                                    let _ = st
                                        .backend
                                        .update_slack_request_flow_state(
                                            &id,
                                            quantum_share_core::types::SlackRequestState::RecipientReady,
                                            quantum_share_core::types::SlackRequestState::RecipientReady,
                                            Some(ch),
                                            Some(ts),
                                        )
                                        .await;
                                }
                            }
                        }
                    } else {
                        // request_id mismatch is a security violation
                        return Err(ApiError::Forbidden(
                            "token_mismatch",
                            "token does not match request".into(),
                        ));
                    }
                } else {
                    // Token already consumed
                    return Err(ApiError::Forbidden(
                        "token_used",
                        "this Slack token has already been used".into(),
                    ));
                }
            }
            Ok(_) => {
                // Wrong purpose
                return Err(ApiError::Forbidden(
                    "wrong_token_purpose",
                    "this token cannot be used for creating a request".into(),
                ));
            }
            Err(e) => return Err(e),
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(CreateRequestResponse {
            id,
            expires_at: stored.request.expires_at,
        }),
    ))
}

async fn live_request<B: Backend>(backend: &B, id: &str) -> Result<backend::RequestRecord> {
    match backend.get_request(id).await? {
        Some(r) if r.stored.request.expires_at > backend.now() => Ok(r),
        _ => Err(ApiError::NotFound),
    }
}

async fn get_request<B: Backend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<GetRequestResponse>> {
    let record = live_request(&st.backend, &id).await?;
    authorize(&record, &headers, Role::View)?;
    Ok(Json(GetRequestResponse {
        public_key: record.stored.request.public_key,
        expires_at: record.stored.request.expires_at,
        fulfilled: record.reply.is_some(),
        has_passphrase: record.reply.is_some_and(|r| r.has_passphrase),
    }))
}

async fn reply_to_request<B: Backend + slack::router_support::SlackBackend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    addr: Option<Extension<ClientAddr>>,
    Json(payload): Json<ReplyRequest>,
) -> Result<StatusCode> {
    let ip = client_ip(&st.config, &headers, addr.as_deref());
    limit(&st.backend, RateBucket::Create, &ip).await?;
    let record = live_request(&st.backend, &id).await?;
    if record.stored.v != FORMAT_V2 {
        return Err(ApiError::Gone(
            "outdated_request",
            "this request link is from an older version and can't take new replies; ask for a new link".into(),
        ));
    }
    authorize(&record, &headers, Role::Reply)?;
    let EncryptedData::Pqc(pqc) = &payload.encrypted_data else {
        return Err(ApiError::BadRequest(
            "invalid_payload",
            "replies must be encrypted to the request's public key".into(),
        ));
    };
    if pqc.v != FORMAT_V2 || pqc.kem_ciphertext.is_none() {
        return Err(outdated_client());
    }
    let info = ReplyInfo {
        has_passphrase: pqc.salt.is_some(),
    };
    let reply = StoredReply {
        is_file: payload.is_file,
        has_passphrase: info.has_passphrase,
        encrypted_data: payload.encrypted_data,
        created_at: st.backend.now(),
    };
    let body = Bytes::from(serde_json::to_vec(&reply)?);
    match st.backend.put_reply(&id, info, body).await? {
        PutReply::Stored { notify_email } => {
            debug!("request fulfilled");
            if let (Some(to), Some(cfg), Some(url)) =
                (notify_email, &st.config.email, &st.config.public_url)
            {
                let message = email::reply_message(
                    &format!("{url}/request"),
                    record.stored.request.expires_at,
                );
                // The reply is stored either way; a failed notice must not fail the sender.
                if let Err(e) = send_email(&st.backend, cfg, &to, message).await {
                    warn!(error = ?e, "reply notice not sent");
                }
            }

            // Slack hook: if x-slack-token header is present, verify and consume it
            if let (Some(slack_cfg), Some(token_str)) = (
                &st.slack_config,
                headers.get("x-slack-token").and_then(|v| v.to_str().ok()),
            ) {
                match slack::verify_request_flow_token(slack_cfg, token_str) {
                    Ok(flow_token) if flow_token.purpose == slack::RequestTokenPurpose::Compose => {
                        // Consume token atomically
                        if st
                            .backend
                            .consume_request_flow_token(&flow_token.nonce, 86_400)
                            .await?
                        {
                            // Verify request_id matches
                            if flow_token.request_id == id {
                                // Update flow state: RecipientReady -> SecretReady
                                let updated = st
                                    .backend
                                    .update_slack_request_flow_state(
                                        &id,
                                        quantum_share_core::types::SlackRequestState::RecipientReady,
                                        quantum_share_core::types::SlackRequestState::SecretReady,
                                        None,
                                        None,
                                    )
                                    .await?;

                                if updated {
                                    // Send DM to recipient (non-wasm only)
                                    #[cfg(not(target_arch = "wasm32"))]
                                    if let (Ok(Some(flow)), Ok(Some(install))) = (
                                        st.backend.get_slack_request_flow(&id).await,
                                        st.backend.get_workspace_install(&flow_token.team_id).await,
                                    ) {
                                        let open_token = slack::sign_request_flow_token(
                                            slack_cfg,
                                            &id,
                                            &flow_token.team_id,
                                            &flow.recipient_slack_user_id,
                                            slack::RequestTokenPurpose::Open,
                                            300,
                                        )?;
                                        let open_url = format!(
                                            "{}/slack/request/open?token={}",
                                            st.config.public_url.as_deref().unwrap_or(""),
                                            open_token
                                        );
                                        let bot_token = slack::decrypt_token(
                                            &install.encrypted_bot_token,
                                            &flow.team_id,
                                            &slack_cfg.token_encryption_key,
                                        )?;
                                        let _ = slack_routes::send_slack_dm(
                                            &bot_token,
                                            &flow.recipient_slack_user_id,
                                            &format!(
                                                "<@{}> sent you a secret",
                                                flow.sender_slack_user_id
                                            ),
                                            "Open secret",
                                            &open_url,
                                        )
                                        .await;
                                    }
                                }
                            } else {
                                // request_id mismatch is a security violation
                                return Err(ApiError::Forbidden(
                                    "token_mismatch",
                                    "token does not match request".into(),
                                ));
                            }
                        } else {
                            // Token already consumed
                            return Err(ApiError::Forbidden(
                                "token_used",
                                "this Slack token has already been used".into(),
                            ));
                        }
                    }
                    Ok(_) => {
                        // Wrong purpose
                        return Err(ApiError::Forbidden(
                            "wrong_token_purpose",
                            "this token cannot be used for replying to a request".into(),
                        ));
                    }
                    Err(e) => return Err(e),
                }
            }

            Ok(StatusCode::CREATED)
        }
        PutReply::AlreadyFulfilled => Err(ApiError::Conflict(
            "already_fulfilled",
            "this request already has a reply".into(),
        )),
        PutReply::NotFound => Err(ApiError::NotFound),
    }
}

/// Who a request route is for.
#[derive(Clone, Copy)]
enum Role {
    /// Seeing the public key and whether it has a reply: the sender or the requester.
    View,
    /// Answering it: the sender, with the token derived from the link's fingerprint.
    Reply,
    /// Collecting or revoking it: the requester, with the token derived from its private key.
    Owner,
}

fn authorize(record: &backend::RequestRecord, headers: &HeaderMap, role: Role) -> Result<()> {
    let stored = &record.stored;
    let token = bearer_token(headers);
    let holds = |hash: &Option<String>| match (token, hash) {
        (Some(t), Some(h)) => token_matches(t, h),
        _ => false,
    };
    if stored.v != FORMAT_V2 {
        // Requests made before format v2: open to view, owner token in plaintext.
        return match role {
            Role::View | Role::Reply => Ok(()),
            Role::Owner => match (token, &stored.token) {
                (Some(t), Some(expected)) if tokens_match(t, expected) => Ok(()),
                _ => Err(ApiError::Unauthorized),
            },
        };
    }
    let ok = match role {
        Role::View => holds(&stored.reply_token_hash) || holds(&stored.collect_token_hash),
        Role::Reply => holds(&stored.reply_token_hash),
        Role::Owner => holds(&stored.collect_token_hash),
    };
    if ok {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

/// Hands the reply to the requester once, then deletes the request and its reply.
async fn collect_reply<B: Backend + slack::router_support::SlackBackend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let record = live_request(&st.backend, &id).await?;
    authorize(&record, &headers, Role::Owner)?;
    match st.backend.take_reply(&id).await? {
        TakeReply::Reply(body) => {
            debug!("request collected");

            // Slack hook: if x-slack-token header is present, verify and consume it
            if let (Some(slack_cfg), Some(token_str)) = (
                &st.slack_config,
                headers.get("x-slack-token").and_then(|v| v.to_str().ok()),
            ) {
                match slack::verify_request_flow_token(slack_cfg, token_str) {
                    Ok(flow_token) if flow_token.purpose == slack::RequestTokenPurpose::Open => {
                        // Consume token atomically
                        if st
                            .backend
                            .consume_request_flow_token(&flow_token.nonce, 86_400)
                            .await?
                        {
                            // Verify request_id matches
                            if flow_token.request_id == id {
                                // Update flow state: SecretReady -> Opened
                                let updated = st
                                    .backend
                                    .update_slack_request_flow_state(
                                        &id,
                                        quantum_share_core::types::SlackRequestState::SecretReady,
                                        quantum_share_core::types::SlackRequestState::Opened,
                                        None,
                                        None,
                                    )
                                    .await?;

                                if updated {
                                    // Send receipt DM to sender (non-wasm only)
                                    #[cfg(not(target_arch = "wasm32"))]
                                    if let (Ok(Some(flow)), Ok(Some(install))) = (
                                        st.backend.get_slack_request_flow(&id).await,
                                        st.backend.get_workspace_install(&flow_token.team_id).await,
                                    ) {
                                        let bot_token = slack::decrypt_token(
                                            &install.encrypted_bot_token,
                                            &flow.team_id,
                                            &slack_cfg.token_encryption_key,
                                        )?;
                                        let _ = slack_routes::send_slack_dm(
                                            &bot_token,
                                            &flow.sender_slack_user_id,
                                            &format!(
                                                "<@{}> opened your secret",
                                                flow.recipient_slack_user_id
                                            ),
                                            "View conversation",
                                            &format!(
                                                "{}/requests",
                                                st.config.public_url.as_deref().unwrap_or("")
                                            ),
                                        )
                                        .await;
                                    }
                                }
                            } else {
                                // request_id mismatch is a security violation
                                return Err(ApiError::Forbidden(
                                    "token_mismatch",
                                    "token does not match request".into(),
                                ));
                            }
                        } else {
                            // Token already consumed
                            return Err(ApiError::Forbidden(
                                "token_used",
                                "this Slack token has already been used".into(),
                            ));
                        }
                    }
                    Ok(_) => {
                        // Wrong purpose
                        return Err(ApiError::Forbidden(
                            "wrong_token_purpose",
                            "this token cannot be used for collecting a reply".into(),
                        ));
                    }
                    Err(e) => return Err(e),
                }
            }

            Ok(json_body(body))
        }
        TakeReply::Pending => Err(ApiError::Conflict(
            "pending",
            "nobody has replied to this request yet".into(),
        )),
        TakeReply::NotFound => Err(ApiError::NotFound),
    }
}

async fn revoke_request<B: Backend>(
    State(st): State<AppState<B>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let record = live_request(&st.backend, &id).await?;
    authorize(&record, &headers, Role::Owner)?;
    st.backend.delete_request(&id).await?;
    debug!("request revoked");
    Ok(StatusCode::NO_CONTENT)
}

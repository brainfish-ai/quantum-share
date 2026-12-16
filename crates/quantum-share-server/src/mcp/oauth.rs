//! OAuth 2.1 authorization server for the hosted MCP endpoint.
//!
//! Implements protected-resource metadata (RFC 9728), authorization-server
//! metadata (RFC 8414), dynamic client registration (RFC 7591), and the
//! authorization-code flow with PKCE S256. There is no password login: the
//! consent page creates (or reuses via cookie) a random user id that binds
//! remote-collect requests to the token holder.

use crate::{backend::Result, error::ApiError};
use axum::{
    extract::{Form, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::future::Future;
use zeroize::Zeroizing;

use super::{
    McpState, ACCESS_TOKEN_TTL_SECS, AUTH_CODE_TTL_SECS, CLIENT_TTL_SECS, MCP_SCOPE,
    REFRESH_TOKEN_TTL_SECS,
};

/// Cookie that keeps a stable MCP user id across consent screens.
pub const USER_COOKIE: &str = "qshare_mcp_uid";
const USER_COOKIE_MAX_AGE: i64 = 365 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpClient {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub client_secret: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuthCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub user_id: String,
    pub resource: String,
    pub scope: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAccessToken {
    pub token: String,
    pub user_id: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRefreshToken {
    pub token: String,
    pub user_id: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
    pub expires_at: i64,
}

/// Server-held seed for a remote-collect request. Explicitly not zero-knowledge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCollectRecord {
    pub request_id: String,
    pub owner_user_id: String,
    /// Base64url X-Wing seed. Deleted on collect. Never logged.
    pub seed: String,
    pub public_key: String,
    pub expires_at: i64,
    pub label: Option<String>,
    pub created_at: i64,
}

/// Storage for MCP OAuth and remote-collect metadata.
pub trait McpBackend: Clone + Send + Sync + 'static {
    fn put_mcp_client(
        &self,
        client: &McpClient,
        ttl_secs: i64,
    ) -> impl Future<Output = Result<()>> + Send;
    fn get_mcp_client(
        &self,
        client_id: &str,
    ) -> impl Future<Output = Result<Option<McpClient>>> + Send;

    fn put_mcp_auth_code(
        &self,
        code: &McpAuthCode,
        ttl_secs: i64,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Single-use consume.
    fn take_mcp_auth_code(
        &self,
        code: &str,
    ) -> impl Future<Output = Result<Option<McpAuthCode>>> + Send;

    fn put_mcp_access_token(
        &self,
        token: &McpAccessToken,
        ttl_secs: i64,
    ) -> impl Future<Output = Result<()>> + Send;
    fn get_mcp_access_token(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<McpAccessToken>>> + Send;

    fn put_mcp_refresh_token(
        &self,
        token: &McpRefreshToken,
        ttl_secs: i64,
    ) -> impl Future<Output = Result<()>> + Send;
    fn take_mcp_refresh_token(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<McpRefreshToken>>> + Send;

    fn put_mcp_collect(
        &self,
        record: &McpCollectRecord,
        ttl_secs: i64,
    ) -> impl Future<Output = Result<()>> + Send;
    fn get_mcp_collect(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<McpCollectRecord>>> + Send;
    /// Deletes the collect record (including the seed). Returns the record if it existed.
    fn take_mcp_collect(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<McpCollectRecord>>> + Send;
    fn list_mcp_collects(
        &self,
        owner_user_id: &str,
    ) -> impl Future<Output = Result<Vec<McpCollectRecord>>> + Send;
}

pub fn random_token(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(ApiError::internal)?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub fn pkce_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn verify_pkce(verifier: &str, challenge: &str, method: &str) -> bool {
    if method != "S256" {
        return false;
    }
    // Constant-time-ish compare of equal-length base64url strings.
    let expected = pkce_challenge_s256(verifier);
    expected.len() == challenge.len()
        && expected
            .as_bytes()
            .iter()
            .zip(challenge.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn parse_bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// Validates a Bearer access token for the MCP resource. Returns the token record.
pub async fn require_access_token<B: crate::backend::Backend + McpBackend>(
    state: &McpState<B>,
    headers: &HeaderMap,
) -> Result<McpAccessToken> {
    let Some(raw) = parse_bearer(headers) else {
        return Err(ApiError::Unauthorized);
    };
    let Some(token) = state.backend.get_mcp_access_token(&raw).await? else {
        return Err(ApiError::Unauthorized);
    };
    if token.expires_at <= state.backend.now() {
        return Err(ApiError::Unauthorized);
    }
    if token.resource != state.mcp_resource() && token.resource != state.public_url {
        return Err(ApiError::Unauthorized);
    }
    Ok(token)
}

#[derive(Serialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub scopes_supported: Vec<&'static str>,
    pub bearer_methods_supported: Vec<&'static str>,
    pub resource_documentation: String,
}

pub async fn protected_resource_metadata<B: crate::backend::Backend + McpBackend>(
    State(state): State<McpState<B>>,
) -> Json<ProtectedResourceMetadata> {
    Json(ProtectedResourceMetadata {
        resource: state.mcp_resource(),
        authorization_servers: vec![state.issuer().to_string()],
        scopes_supported: vec![MCP_SCOPE],
        bearer_methods_supported: vec!["header"],
        resource_documentation: format!("{}/how-it-works", state.public_url),
    })
}

#[derive(Serialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: String,
    pub scopes_supported: Vec<&'static str>,
    pub response_types_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub revocation_endpoint_auth_methods_supported: Vec<&'static str>,
}

pub async fn authorization_server_metadata<B: crate::backend::Backend + McpBackend>(
    State(state): State<McpState<B>>,
) -> Json<AuthorizationServerMetadata> {
    let issuer = state.issuer().to_string();
    Json(AuthorizationServerMetadata {
        issuer: issuer.clone(),
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        registration_endpoint: format!("{issuer}/oauth/register"),
        scopes_supported: vec![MCP_SCOPE],
        response_types_supported: vec!["code"],
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        code_challenge_methods_supported: vec!["S256"],
        token_endpoint_auth_methods_supported: vec!["none", "client_secret_post"],
        revocation_endpoint_auth_methods_supported: vec!["none"],
    })
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Accepted for DCR compatibility; we always advertise fixed grant/response types.
    #[serde(default)]
    #[allow(dead_code)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    pub response_types: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub client_id_issued_at: i64,
    pub client_secret_expires_at: i64,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<&'static str>,
    pub response_types: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

pub async fn register_client<B: crate::backend::Backend + McpBackend>(
    State(state): State<McpState<B>>,
    Json(body): Json<RegisterRequest>,
) -> Result<impl IntoResponse> {
    if body.redirect_uris.is_empty() {
        return Err(ApiError::BadRequest(
            "invalid_redirect_uri",
            "at least one redirect_uri is required".into(),
        ));
    }
    for uri in &body.redirect_uris {
        if !is_allowed_redirect(uri) {
            return Err(ApiError::BadRequest(
                "invalid_redirect_uri",
                "redirect_uri must be https, or http://127.0.0.1 / http://localhost for native clients"
                    .into(),
            ));
        }
    }
    let method = body
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        .to_string();
    if method != "none" && method != "client_secret_post" {
        return Err(ApiError::BadRequest(
            "invalid_client_metadata",
            "token_endpoint_auth_method must be none or client_secret_post".into(),
        ));
    }
    let now = state.backend.now();
    let client_id = random_token(16)?;
    let client_secret = if method == "client_secret_post" {
        Some(random_token(32)?)
    } else {
        None
    };
    let client = McpClient {
        client_id: client_id.clone(),
        client_name: body.client_name.clone(),
        redirect_uris: body.redirect_uris.clone(),
        token_endpoint_auth_method: method.clone(),
        client_secret: client_secret.clone(),
        created_at: now,
    };
    state
        .backend
        .put_mcp_client(&client, CLIENT_TTL_SECS)
        .await?;
    let res = RegisterResponse {
        client_id,
        client_secret,
        client_id_issued_at: now,
        client_secret_expires_at: 0,
        redirect_uris: body.redirect_uris,
        token_endpoint_auth_method: method,
        grant_types: vec!["authorization_code", "refresh_token"],
        response_types: vec!["code"],
        client_name: body.client_name,
    };
    Ok((StatusCode::CREATED, Json(res)))
}

fn is_allowed_redirect(uri: &str) -> bool {
    if uri.starts_with("https://") {
        return true;
    }
    if uri.starts_with("http://127.0.0.1")
        || uri.starts_with("http://localhost")
        || uri.starts_with("http://[::1]")
    {
        return true;
    }
    // Private-use URI schemes for native MCP clients (RFC 8252), e.g. cursor:// or claude://.
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '.' || c == '-')
    {
        return false;
    }
    // Reject ambiguous http(s) we didn't already accept, and require a non-empty path/ssp.
    scheme != "http" && scheme != "https" && !rest.is_empty()
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    /// Set when the user clicks Allow on the consent page.
    pub consent: Option<String>,
}

pub async fn authorize_get<B: crate::backend::Backend + McpBackend>(
    State(state): State<McpState<B>>,
    Query(q): Query<AuthorizeQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let client_id = q.client_id.as_deref().unwrap_or("");
    let redirect_uri = q.redirect_uri.as_deref().unwrap_or("");
    let code_challenge = q.code_challenge.as_deref().unwrap_or("");
    let method = q.code_challenge_method.as_deref().unwrap_or("");

    if q.response_type.as_deref() != Some("code") {
        return Ok(authorize_error_page(
            "unsupported_response_type",
            "response_type must be code",
        ));
    }
    if client_id.is_empty() || redirect_uri.is_empty() {
        return Ok(authorize_error_page(
            "invalid_request",
            "client_id and redirect_uri are required",
        ));
    }
    if method != "S256" || code_challenge.len() < 43 {
        return Ok(authorize_error_page(
            "invalid_request",
            "PKCE S256 code_challenge is required",
        ));
    }

    let Some(client) = state.backend.get_mcp_client(client_id).await? else {
        return Ok(authorize_error_page(
            "invalid_client",
            "unknown client_id; register via /oauth/register first",
        ));
    };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Ok(authorize_error_page(
            "invalid_request",
            "redirect_uri is not registered for this client",
        ));
    }

    let resource = q.resource.clone().unwrap_or_else(|| state.mcp_resource());
    if resource != state.mcp_resource() && resource.trim_end_matches('/') != state.public_url {
        return Ok(authorize_error_page(
            "invalid_target",
            "resource must be this server's MCP URL",
        ));
    }

    if q.consent.as_deref() == Some("1") {
        let (user_id, set_cookie) = user_id_from_headers(&headers)?;
        let code = random_token(32)?;
        let now = state.backend.now();
        let auth = McpAuthCode {
            code: code.clone(),
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            code_challenge_method: method.to_string(),
            user_id,
            resource,
            scope: q.scope.clone().unwrap_or_else(|| MCP_SCOPE.to_string()),
            expires_at: now + AUTH_CODE_TTL_SECS,
        };
        state
            .backend
            .put_mcp_auth_code(&auth, AUTH_CODE_TTL_SECS)
            .await?;

        let mut redirect = format!("{redirect_uri}?code={}", urlencoding::encode(&code));
        if let Some(s) = &q.state {
            redirect.push_str("&state=");
            redirect.push_str(&urlencoding::encode(s));
        }
        let mut res = Redirect::temporary(&redirect).into_response();
        if let Some(cookie) = set_cookie {
            res.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&cookie).map_err(ApiError::internal)?,
            );
        }
        return Ok(res);
    }

    Ok(consent_page(&state, &q, &client).into_response())
}

fn user_id_from_headers(headers: &HeaderMap) -> Result<(String, Option<String>)> {
    if let Some(existing) = cookie_value(headers, USER_COOKIE) {
        if existing.len() >= 16
            && existing
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Ok((existing, None));
        }
    }
    let id = random_token(18)?;
    let cookie = format!(
        "{USER_COOKIE}={id}; Path=/; Max-Age={USER_COOKIE_MAX_AGE}; HttpOnly; Secure; SameSite=Lax"
    );
    Ok((id, Some(cookie)))
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
            return Some(v.to_string());
        }
    }
    None
}

fn consent_page<B: Clone>(
    state: &McpState<B>,
    q: &AuthorizeQuery,
    client: &McpClient,
) -> Html<String> {
    let name = client.client_name.as_deref().unwrap_or("an MCP client");
    let name = html_escape::encode_text(name);
    let mut allow = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&consent=1",
        urlencoding::encode(q.client_id.as_deref().unwrap_or("")),
        urlencoding::encode(q.redirect_uri.as_deref().unwrap_or("")),
        urlencoding::encode(q.code_challenge.as_deref().unwrap_or("")),
    );
    if let Some(s) = &q.state {
        allow.push_str("&state=");
        allow.push_str(&urlencoding::encode(s));
    }
    if let Some(r) = &q.resource {
        allow.push_str("&resource=");
        allow.push_str(&urlencoding::encode(r));
    } else {
        allow.push_str("&resource=");
        allow.push_str(&urlencoding::encode(&state.mcp_resource()));
    }
    if let Some(scope) = &q.scope {
        allow.push_str("&scope=");
        allow.push_str(&urlencoding::encode(scope));
    }
    let allow = html_escape::encode_text(&allow);
    let deny = html_escape::encode_text(q.redirect_uri.as_deref().unwrap_or("/"));
    Html(format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Authorize MCP · Quantum Share</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/mcp-oauth.css">
</head>
<body>
<main>
  <h1>Quantum Share</h1>
  <p><strong>{name}</strong> wants to use Quantum Share over MCP.</p>
  <ul>
    <li>Share secrets through a browser form (zero-knowledge; the server never sees plaintext).</li>
    <li>Collect secrets through a labelled remote form. That path is <strong>not zero-knowledge</strong>: the server holds a key and decrypts in memory once for your account.</li>
  </ul>
  <p class="note">Prefer keys only on your machine? Use local <code>qshare mcp</code> instead.</p>
  <div class="actions">
    <a class="allow" href="{allow}">Allow</a>
    <a class="deny" href="{deny}">Deny</a>
  </div>
</main>
</body>
</html>"##
    ))
}

fn authorize_error_page(code: &str, message: &str) -> Response {
    let code = html_escape::encode_text(code);
    let message = html_escape::encode_text(message);
    Html(format!(
        r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Authorization error</title>
<link rel="stylesheet" href="/mcp-oauth.css"></head>
<body><main><h1>Authorization error</h1><p><code>{code}</code>: {message}</p></main></body></html>"##
    ))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub resource: Option<String>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub refresh_token: String,
    pub scope: String,
}

pub async fn token_post<B: crate::backend::Backend + McpBackend>(
    State(state): State<McpState<B>>,
    Form(form): Form<TokenForm>,
) -> Result<Response> {
    match form.grant_type.as_deref() {
        Some("authorization_code") => exchange_code(&state, form).await,
        Some("refresh_token") => refresh_access_token(&state, form).await,
        _ => Err(ApiError::BadRequest(
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token".into(),
        )),
    }
}

async fn exchange_code<B: crate::backend::Backend + McpBackend>(
    state: &McpState<B>,
    form: TokenForm,
) -> Result<Response> {
    let code = form.code.as_deref().unwrap_or("");
    let verifier = form.code_verifier.as_deref().unwrap_or("");
    let client_id = form.client_id.as_deref().unwrap_or("");
    let redirect_uri = form.redirect_uri.as_deref().unwrap_or("");
    if code.is_empty() || verifier.is_empty() || client_id.is_empty() {
        return Err(ApiError::BadRequest(
            "invalid_request",
            "code, client_id and code_verifier are required".into(),
        ));
    }

    let Some(client) = state.backend.get_mcp_client(client_id).await? else {
        return Err(ApiError::Unauthorized);
    };
    if client.token_endpoint_auth_method == "client_secret_post" {
        match (&client.client_secret, &form.client_secret) {
            (Some(expected), Some(got)) if expected == got => {}
            _ => return Err(ApiError::Unauthorized),
        }
    }

    let Some(auth) = state.backend.take_mcp_auth_code(code).await? else {
        return Err(ApiError::BadRequest(
            "invalid_grant",
            "authorization code is invalid or already used".into(),
        ));
    };
    if auth.expires_at <= state.backend.now() {
        return Err(ApiError::BadRequest(
            "invalid_grant",
            "authorization code expired".into(),
        ));
    }
    if auth.client_id != client_id || auth.redirect_uri != redirect_uri {
        return Err(ApiError::BadRequest(
            "invalid_grant",
            "code was issued to a different client or redirect_uri".into(),
        ));
    }
    if !verify_pkce(verifier, &auth.code_challenge, &auth.code_challenge_method) {
        return Err(ApiError::BadRequest(
            "invalid_grant",
            "PKCE verification failed".into(),
        ));
    }
    if let Some(resource) = &form.resource {
        if resource != &auth.resource {
            return Err(ApiError::BadRequest(
                "invalid_target",
                "resource does not match the authorization request".into(),
            ));
        }
    }

    issue_tokens(
        state,
        &auth.user_id,
        &auth.client_id,
        &auth.resource,
        &auth.scope,
    )
    .await
}

async fn refresh_access_token<B: crate::backend::Backend + McpBackend>(
    state: &McpState<B>,
    form: TokenForm,
) -> Result<Response> {
    let refresh = form.refresh_token.as_deref().unwrap_or("");
    if refresh.is_empty() {
        return Err(ApiError::BadRequest(
            "invalid_request",
            "refresh_token is required".into(),
        ));
    }
    let Some(old) = state.backend.take_mcp_refresh_token(refresh).await? else {
        return Err(ApiError::BadRequest(
            "invalid_grant",
            "refresh token is invalid or already used".into(),
        ));
    };
    if old.expires_at <= state.backend.now() {
        return Err(ApiError::BadRequest(
            "invalid_grant",
            "refresh token expired".into(),
        ));
    }
    if let Some(client_id) = &form.client_id {
        if client_id != &old.client_id {
            return Err(ApiError::Unauthorized);
        }
    }
    issue_tokens(
        state,
        &old.user_id,
        &old.client_id,
        &old.resource,
        &old.scope,
    )
    .await
}

async fn issue_tokens<B: crate::backend::Backend + McpBackend>(
    state: &McpState<B>,
    user_id: &str,
    client_id: &str,
    resource: &str,
    scope: &str,
) -> Result<Response> {
    let now = state.backend.now();
    let access = random_token(32)?;
    let refresh = random_token(32)?;
    state
        .backend
        .put_mcp_access_token(
            &McpAccessToken {
                token: access.clone(),
                user_id: user_id.to_string(),
                client_id: client_id.to_string(),
                resource: resource.to_string(),
                scope: scope.to_string(),
                expires_at: now + ACCESS_TOKEN_TTL_SECS,
            },
            ACCESS_TOKEN_TTL_SECS,
        )
        .await?;
    state
        .backend
        .put_mcp_refresh_token(
            &McpRefreshToken {
                token: refresh.clone(),
                user_id: user_id.to_string(),
                client_id: client_id.to_string(),
                resource: resource.to_string(),
                scope: scope.to_string(),
                expires_at: now + REFRESH_TOKEN_TTL_SECS,
            },
            REFRESH_TOKEN_TTL_SECS,
        )
        .await?;
    // Wipe verifier-adjacent stack copies if any were Zeroizing (none here); tokens are opaque.
    let _ = Zeroizing::new(String::new());
    Ok((
        StatusCode::OK,
        Json(TokenResponse {
            access_token: access,
            token_type: "Bearer",
            expires_in: ACCESS_TOKEN_TTL_SECS,
            refresh_token: refresh,
            scope: scope.to_string(),
        }),
    )
        .into_response())
}

/// WWW-Authenticate challenge pointing at protected-resource metadata.
pub fn unauthorized_www_authenticate(state_public_url: &str) -> HeaderValue {
    let meta = format!("{state_public_url}/.well-known/oauth-protected-resource");
    HeaderValue::from_str(&format!(
        "Bearer resource_metadata=\"{meta}\", scope=\"{MCP_SCOPE}\""
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("Bearer"))
}

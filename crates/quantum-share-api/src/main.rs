use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use fred::prelude::*;
use quantum_share_core::{pqc::HybridPublicKey, types::*, utils::*};
use serde::{Deserialize, Serialize};
use tower_http::cors::{Any, CorsLayer};
use tracing::{debug, info, warn};

/// Lifetimes the API accepts, in seconds: 1 hour, 1 day, 1 week.
const ALLOWED_EXPIRATIONS: [i64; 3] = [3600, 86_400, 604_800];

/// Largest request body. Fits a 10 MiB file after encryption and base64 encoding.
const MAX_BODY_BYTES: usize = 15 * 1024 * 1024;

#[derive(Clone)]
struct AppState {
    redis: Pool,
}

#[derive(Debug, Deserialize)]
struct CreateSecretRequest {
    encrypted_data: EncryptedData,
    expiration: i64,
    #[serde(default = "default_true")]
    one_time: bool,
    #[serde(default)]
    is_file: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateSecretResponse {
    id: String,
    expires_at: i64,
    one_time: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredSecret {
    encrypted_data: EncryptedData,
    metadata: SecretMetadata,
}

/// What a recipient can learn about a secret before opening it.
#[derive(Debug, Serialize, Deserialize)]
struct SecretStatus {
    mode: EncryptionMode,
    has_passphrase: bool,
    one_time: bool,
    is_file: bool,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct CreateRequestRequest {
    /// Base64url hybrid public key (X25519 || ML-KEM-768)
    public_key: String,
    expiration: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateRequestResponse {
    id: String,
    /// Needed to collect or revoke the request. Kept by the recipient only.
    token: String,
    expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredRequest {
    request: RecipientRequest,
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct GetRequestResponse {
    public_key: String,
    expires_at: i64,
    fulfilled: bool,
    /// Whether the reply needs a passphrase. False until fulfilled.
    has_passphrase: bool,
}

#[derive(Debug, Deserialize)]
struct ReplyRequest {
    encrypted_data: EncryptedData,
    #[serde(default)]
    is_file: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredReply {
    encrypted_data: EncryptedData,
    is_file: bool,
    has_passphrase: bool,
    created_at: i64,
}

fn default_true() -> bool {
    true
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_secs() as i64
}

fn validate_expiration(seconds: i64) -> Result<i64, AppError> {
    if ALLOWED_EXPIRATIONS.contains(&seconds) {
        Ok(seconds)
    } else {
        Err(AppError::BadRequest(
            "invalid_expiration",
            "expiration must be 3600, 86400 or 604800 seconds".into(),
        ))
    }
}

/// Compares in time independent of where the inputs first differ.
fn tokens_match(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn secret_key(id: &str) -> String {
    format!("secret:{id}")
}

fn request_key(id: &str) -> String {
    format!("request:{id}")
}

fn reply_key(id: &str) -> String {
    format!("request:{id}:reply")
}

fn build_router(state: AppState) -> Router {
    let mut app = Router::new()
        .route("/health", get(health))
        .route("/api/secrets", post(create_secret))
        .route("/api/secrets/{id}", get(secret_status))
        .route("/api/secrets/{id}/open", post(open_secret))
        .route("/api/requests", post(create_request))
        .route(
            "/api/requests/{id}",
            get(get_request).delete(revoke_request),
        )
        .route("/api/requests/{id}/reply", post(reply_to_request))
        .route("/api/requests/{id}/collect", post(collect_reply))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state);

    // Same-origin by default. Set CORS_ALLOW_ORIGIN only when the web app is served elsewhere.
    if let Ok(origin) = std::env::var("CORS_ALLOW_ORIGIN") {
        match origin.parse::<HeaderValue>() {
            Ok(origin) => {
                app = app.layer(
                    CorsLayer::new()
                        .allow_origin(origin)
                        .allow_methods(Any)
                        .allow_headers(Any),
                );
            }
            Err(_) => warn!("Ignoring invalid CORS_ALLOW_ORIGIN"),
        }
    }
    app
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("quantum-share-api {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let redis_url =
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
    info!("Connecting to Redis at {}", redis_url);

    let config = Config::from_url(&redis_url)?;
    let redis = Pool::new(config, None, None, None, 6)?;
    redis.init().await?;
    info!("Connected to Redis");

    let app = build_router(AppState { redis });

    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr = format!("0.0.0.0:{}", port);
    info!("Server listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let redis_ok = state.redis.ping::<String>(None).await.is_ok();
    let status = if redis_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "status": if redis_ok { "healthy" } else { "degraded" },
            "redis": redis_ok,
            "service": "quantum-share-api",
            "version": env!("CARGO_PKG_VERSION")
        })),
    )
}

async fn create_secret(
    State(state): State<AppState>,
    Json(payload): Json<CreateSecretRequest>,
) -> Result<(StatusCode, Json<CreateSecretResponse>), AppError> {
    let ttl = validate_expiration(payload.expiration)?;
    let id = generate_id()?;
    let created_at = now();

    let (mode, has_passphrase) = match &payload.encrypted_data {
        EncryptedData::Classic(c) => (EncryptionMode::Classic, c.salt.is_some()),
        EncryptedData::Pqc(p) => (EncryptionMode::Pqc, p.salt.is_some()),
    };

    let metadata = SecretMetadata {
        id: id.clone(),
        mode,
        has_passphrase,
        expires_at: created_at + ttl,
        one_time: payload.one_time,
        is_file: payload.is_file,
        // File names and sizes stay inside the ciphertext.
        file_name: None,
        file_size: None,
        created_at,
    };
    let stored = StoredSecret {
        encrypted_data: payload.encrypted_data,
        metadata,
    };

    let set: Option<String> = state
        .redis
        .set(
            secret_key(&id),
            serde_json::to_string(&stored)?,
            Some(Expiration::EX(ttl)),
            Some(SetOptions::NX),
            false,
        )
        .await?;
    if set.is_none() {
        return Err(AppError::Internal("id collision".into()));
    }

    debug!(%id, ttl, one_time = payload.one_time, "created secret");

    Ok((
        StatusCode::CREATED,
        Json(CreateSecretResponse {
            id,
            expires_at: stored.metadata.expires_at,
            one_time: stored.metadata.one_time,
        }),
    ))
}

async fn load_secret(state: &AppState, id: &str) -> Result<StoredSecret, AppError> {
    let json: Option<String> = state.redis.get(secret_key(id)).await?;
    let json = json.ok_or(AppError::NotFound)?;
    Ok(serde_json::from_str(&json)?)
}

/// Reads metadata only, so link previews and the recipient's first page load never burn a secret.
async fn secret_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<SecretStatus>, AppError> {
    let m = load_secret(&state, &id).await?.metadata;
    Ok(Json(SecretStatus {
        mode: m.mode,
        has_passphrase: m.has_passphrase,
        one_time: m.one_time,
        is_file: m.is_file,
        expires_at: m.expires_at,
    }))
}

/// Returns the ciphertext. One-time secrets are removed in the same Redis command (GETDEL),
/// so two concurrent opens cannot both succeed.
async fn open_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<StoredSecret>, AppError> {
    let peek = load_secret(&state, &id).await?;
    if !peek.metadata.one_time {
        return Ok(Json(peek));
    }

    let json: Option<String> = state.redis.getdel(secret_key(&id)).await?;
    let stored: StoredSecret = serde_json::from_str(&json.ok_or(AppError::NotFound)?)?;
    debug!(%id, "burned one-time secret");
    Ok(Json(stored))
}

async fn create_request(
    State(state): State<AppState>,
    Json(payload): Json<CreateRequestRequest>,
) -> Result<(StatusCode, Json<CreateRequestResponse>), AppError> {
    let ttl = validate_expiration(payload.expiration)?;
    let key_bytes = base64_to_bytes(&payload.public_key).map_err(|_| {
        AppError::BadRequest("invalid_public_key", "public key is not base64url".into())
    })?;
    HybridPublicKey::from_bytes(&key_bytes).map_err(|_| {
        AppError::BadRequest(
            "invalid_public_key",
            "public key is not an X25519 + ML-KEM-768 key".into(),
        )
    })?;

    let id = generate_id()?;
    let token = generate_id()?;
    let created_at = now();
    let stored = StoredRequest {
        request: RecipientRequest {
            request_id: id.clone(),
            public_key: payload.public_key,
            created_at,
            expires_at: created_at + ttl,
        },
        token: token.clone(),
    };

    let set: Option<String> = state
        .redis
        .set(
            request_key(&id),
            serde_json::to_string(&stored)?,
            Some(Expiration::EX(ttl)),
            Some(SetOptions::NX),
            false,
        )
        .await?;
    if set.is_none() {
        return Err(AppError::Internal("id collision".into()));
    }

    debug!(%id, ttl, "created request");

    Ok((
        StatusCode::CREATED,
        Json(CreateRequestResponse {
            id,
            token,
            expires_at: stored.request.expires_at,
        }),
    ))
}

async fn load_request(state: &AppState, id: &str) -> Result<StoredRequest, AppError> {
    let json: Option<String> = state.redis.get(request_key(id)).await?;
    Ok(serde_json::from_str(&json.ok_or(AppError::NotFound)?)?)
}

async fn get_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<GetRequestResponse>, AppError> {
    let stored = load_request(&state, &id).await?;
    let reply: Option<String> = state.redis.get(reply_key(&id)).await?;
    let reply: Option<StoredReply> = reply.map(|r| serde_json::from_str(&r)).transpose()?;
    Ok(Json(GetRequestResponse {
        public_key: stored.request.public_key,
        expires_at: stored.request.expires_at,
        fulfilled: reply.is_some(),
        has_passphrase: reply.is_some_and(|r| r.has_passphrase),
    }))
}

async fn reply_to_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<ReplyRequest>,
) -> Result<StatusCode, AppError> {
    let stored = load_request(&state, &id).await?;
    let EncryptedData::Pqc(pqc) = &payload.encrypted_data else {
        return Err(AppError::BadRequest(
            "invalid_payload",
            "replies must be encrypted to the request's public key".into(),
        ));
    };
    let has_passphrase = pqc.salt.is_some();

    let ttl = stored.request.expires_at - now();
    if ttl <= 0 {
        return Err(AppError::NotFound);
    }

    let reply = StoredReply {
        encrypted_data: payload.encrypted_data,
        is_file: payload.is_file,
        has_passphrase,
        created_at: now(),
    };
    let set: Option<String> = state
        .redis
        .set(
            reply_key(&id),
            serde_json::to_string(&reply)?,
            Some(Expiration::EX(ttl)),
            Some(SetOptions::NX),
            false,
        )
        .await?;
    if set.is_none() {
        return Err(AppError::Conflict(
            "already_fulfilled",
            "this request already has a reply".into(),
        ));
    }

    debug!(%id, "request fulfilled");
    Ok(StatusCode::CREATED)
}

fn authorize(stored: &StoredRequest, headers: &HeaderMap) -> Result<(), AppError> {
    match bearer_token(headers) {
        Some(token) if tokens_match(token, &stored.token) => Ok(()),
        _ => Err(AppError::Unauthorized),
    }
}

/// Hands the reply to the recipient once, then deletes the request and its reply.
async fn collect_reply(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<StoredReply>, AppError> {
    let stored = load_request(&state, &id).await?;
    authorize(&stored, &headers)?;

    let json: Option<String> = state.redis.getdel(reply_key(&id)).await?;
    let Some(json) = json else {
        return Err(AppError::Conflict(
            "pending",
            "nobody has replied to this request yet".into(),
        ));
    };
    let _: i64 = state.redis.del(request_key(&id)).await?;
    debug!(%id, "request collected");
    Ok(Json(serde_json::from_str(&json)?))
}

async fn revoke_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let stored = load_request(&state, &id).await?;
    authorize(&stored, &headers)?;
    let _: i64 = state
        .redis
        .del(vec![request_key(&id), reply_key(&id)])
        .await?;
    debug!(%id, "request revoked");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug)]
enum AppError {
    Redis(fred::error::Error),
    Json(serde_json::Error),
    Core(quantum_share_core::Error),
    BadRequest(&'static str, String),
    Conflict(&'static str, String),
    Internal(String),
    NotFound,
    Unauthorized,
}

impl From<fred::error::Error> for AppError {
    fn from(err: fred::error::Error) -> Self {
        AppError::Redis(err)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        AppError::Json(err)
    }
}

impl From<quantum_share_core::Error> for AppError {
    fn from(err: quantum_share_core::Error) -> Self {
        AppError::Core(err)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let (status, code, message) = match self {
            AppError::Redis(e) => {
                warn!("Redis error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage_error",
                    "storage is unavailable".to_string(),
                )
            }
            AppError::Json(e) => {
                warn!("JSON error: {}", e);
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_payload",
                    "invalid JSON".to_string(),
                )
            }
            AppError::Core(e) => {
                warn!("Core error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal error".to_string(),
                )
            }
            AppError::Internal(e) => {
                warn!("Internal error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal error".to_string(),
                )
            }
            AppError::BadRequest(code, msg) => (StatusCode::BAD_REQUEST, code, msg),
            AppError::Conflict(code, msg) => (StatusCode::CONFLICT, code, msg),
            AppError::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "not found, already opened, or expired".to_string(),
            ),
            AppError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing or wrong request token".to_string(),
            ),
        };

        (
            status,
            Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_preset_expirations() {
        for ok in ALLOWED_EXPIRATIONS {
            assert!(validate_expiration(ok).is_ok());
        }
        for bad in [0, -1, 60, 3599, 3601, 2_592_000] {
            assert!(validate_expiration(bad).is_err());
        }
    }

    #[test]
    fn token_comparison() {
        assert!(tokens_match("abc", "abc"));
        assert!(!tokens_match("abc", "abd"));
        assert!(!tokens_match("abc", "abcd"));
        assert!(!tokens_match("", "a"));
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer_token(&h), None);
        h.insert("authorization", HeaderValue::from_static("Bearer t0k"));
        assert_eq!(bearer_token(&h), Some("t0k"));
        h.insert("authorization", HeaderValue::from_static("Basic t0k"));
        assert_eq!(bearer_token(&h), None);
    }

    #[test]
    fn create_payload_defaults_to_one_time() {
        let json = r#"{"encrypted_data":{"mode":"classic","ciphertext":"a","nonce":"b","algorithm":"x"},"expiration":3600}"#;
        let req: CreateSecretRequest = serde_json::from_str(json).unwrap();
        assert!(req.one_time);
        assert!(!req.is_file);
    }
}

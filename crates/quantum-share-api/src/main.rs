use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use fred::prelude::*;
use quantum_share_core::{types::*, utils::*};
use serde::{Deserialize, Serialize};
use tower_http::cors::{Any, CorsLayer};
use tracing::{info, warn};

const DEFAULT_TTL_SECONDS: i64 = 3600; // 1 hour
const MAX_FILE_SIZE: usize = 10 * 1024 * 1024; // 10 MB

#[derive(Clone)]
struct AppState {
    redis: RedisPool,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateSecretRequest {
    encrypted_data: EncryptedData,
    metadata: SecretMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateSecretResponse {
    secret_id: String,
    url: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct GetSecretResponse {
    encrypted_data: EncryptedData,
    metadata: SecretMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateRequestRequest {
    public_key: String, // base64 encoded hybrid public key
    expires_in: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateRequestResponse {
    request_id: String,
    url: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct GetRequestResponse {
    public_key: String,
    created_at: i64,
    expires_at: i64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    // Connect to Redis
    let redis_url =
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
    info!("Connecting to Redis at {}", redis_url);

    let config = RedisConfig::from_url(&redis_url)?;
    let redis = RedisPool::new(config, None, None, None, 6)?;
    redis.connect();
    redis.wait_for_connect().await?;
    info!("Connected to Redis");

    let state = AppState { redis };

    // Build router
    let app = Router::new()
        .route("/health", get(health))
        .route("/api/secrets", post(create_secret))
        .route("/api/secrets/:id", get(get_secret))
        .route("/api/secrets/:id/decrypt", post(decrypt_secret))
        .route("/api/requests", post(create_request))
        .route("/api/requests/:id", get(get_request))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(state);

    // Start server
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

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "service": "quantum-share-api",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn create_secret(
    State(state): State<AppState>,
    Json(payload): Json<CreateSecretRequest>,
) -> Result<Json<CreateSecretResponse>, AppError> {
    let secret_id = &payload.metadata.id;

    // Validate file size if it's a file
    if payload.metadata.is_file {
        if let Some(size) = payload.metadata.file_size {
            if size > MAX_FILE_SIZE {
                return Err(AppError::BadRequest("File size exceeds 10MB limit".into()));
            }
        }
    }

    // Store encrypted data
    let data_key = format!("secret:{}:data", secret_id);
    let data_json = serde_json::to_string(&payload.encrypted_data)?;

    // Calculate TTL
    let ttl = payload.metadata.expires_at
        - std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
    if ttl > 0 {
        let _: () = state
            .redis
            .set(&data_key, data_json, Some(Expiration::EX(ttl)), None, false)
            .await?;
    } else {
        let _: () = state
            .redis
            .set(&data_key, data_json, None, None, false)
            .await?;
    }

    // Store metadata
    let meta_key = format!("secret:{}:meta", secret_id);
    let meta_json = serde_json::to_string(&payload.metadata)?;
    if ttl > 0 {
        let _: () = state
            .redis
            .set(&meta_key, meta_json, Some(Expiration::EX(ttl)), None, false)
            .await?;
    } else {
        let _: () = state
            .redis
            .set(&meta_key, meta_json, None, None, false)
            .await?;
    }

    info!("Created secret: {}", secret_id);

    Ok(Json(CreateSecretResponse {
        secret_id: secret_id.clone(),
        url: format!("/s/{}", secret_id),
    }))
}

async fn get_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<GetSecretResponse>, AppError> {
    let data_key = format!("secret:{}:data", id);
    let meta_key = format!("secret:{}:meta", id);

    let data_json: Option<String> = state.redis.get(&data_key).await?;
    let meta_json: Option<String> = state.redis.get(&meta_key).await?;

    let data_json = data_json.ok_or_else(|| AppError::BadRequest("Secret not found".into()))?;
    let meta_json =
        meta_json.ok_or_else(|| AppError::BadRequest("Secret metadata not found".into()))?;

    let encrypted_data: EncryptedData = serde_json::from_str(&data_json)?;
    let metadata: SecretMetadata = serde_json::from_str(&meta_json)?;

    Ok(Json(GetSecretResponse {
        encrypted_data,
        metadata,
    }))
}

async fn decrypt_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let meta_key = format!("secret:{}:meta", id);
    let meta_json: Option<String> = state.redis.get(&meta_key).await?;
    let meta_json = meta_json.ok_or_else(|| AppError::BadRequest("Secret not found".into()))?;
    let metadata: SecretMetadata = serde_json::from_str(&meta_json)?;

    // If one-time secret, delete it after first access
    if metadata.one_time {
        let data_key = format!("secret:{}:data", id);
        let _: () = state.redis.del(&data_key).await?;
        let _: () = state.redis.del(&meta_key).await?;
        info!("Burned one-time secret: {}", id);
    }

    Ok(StatusCode::OK)
}

async fn create_request(
    State(state): State<AppState>,
    Json(payload): Json<CreateRequestRequest>,
) -> Result<Json<CreateRequestResponse>, AppError> {
    let request_id = generate_id()?;
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let expires_in = payload.expires_in.unwrap_or(DEFAULT_TTL_SECONDS);
    let expires_at = created_at + expires_in;

    let request = RecipientRequest {
        request_id: request_id.clone(),
        public_key: payload.public_key,
        created_at,
        expires_at,
    };

    let key = format!("request:{}", request_id);
    let json = serde_json::to_string(&request)?;
    let _: () = state
        .redis
        .set(&key, json, Some(Expiration::EX(expires_in)), None, false)
        .await?;

    info!("Created recipient request: {}", request_id);

    Ok(Json(CreateRequestResponse {
        request_id: request_id.clone(),
        url: format!("/r/{}", request_id),
    }))
}

async fn get_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<GetRequestResponse>, AppError> {
    let key = format!("request:{}", id);
    let json: Option<String> = state.redis.get(&key).await?;
    let json = json.ok_or_else(|| AppError::BadRequest("Request not found".into()))?;
    let request: RecipientRequest = serde_json::from_str(&json)?;

    Ok(Json(GetRequestResponse {
        public_key: request.public_key,
        created_at: request.created_at,
        expires_at: request.expires_at,
    }))
}

#[derive(Debug)]
enum AppError {
    Redis(fred::error::RedisError),
    Json(serde_json::Error),
    Core(quantum_share_core::Error),
    BadRequest(String),
}

impl From<fred::error::RedisError> for AppError {
    fn from(err: fred::error::RedisError) -> Self {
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
        let (status, message) = match self {
            AppError::Redis(e) => {
                if e.to_string().contains("not found") || e.to_string().contains("nil") {
                    (StatusCode::NOT_FOUND, "Resource not found".to_string())
                } else {
                    warn!("Redis error: {}", e);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Database error".to_string(),
                    )
                }
            }
            AppError::Json(e) => {
                warn!("JSON error: {}", e);
                (StatusCode::BAD_REQUEST, "Invalid JSON".to_string())
            }
            AppError::Core(e) => {
                warn!("Core error: {}", e);
                (StatusCode::BAD_REQUEST, format!("Crypto error: {}", e))
            }
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
        };

        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

//! Self-hosted Quantum Share API: the shared router on Redis.

use axum::{
    extract::{ConnectInfo, Request},
    http::HeaderValue,
    middleware::Next,
    response::Response,
};
use bytes::Bytes;
use fred::prelude::*;
use quantum_share_core::types::SecretMetadata;
use quantum_share_server::{
    backend::{
        Backend, OutboundRequest, OutboundResponse, PutReply, RateBucket, RequestRecord, Result,
        TakeReply,
    },
    error::ApiError,
    model::{ReplyInfo, StoredRequest},
    router, ClientAddr, Settings,
};
use std::net::SocketAddr;
use tower_http::cors::{Any, CorsLayer};
use tracing::{info, warn};

#[derive(Clone)]
struct RedisBackend {
    redis: Pool,
    http: reqwest::Client,
    /// Requests per client address per minute. Zero turns the limit off.
    create_per_minute: u32,
    email_per_minute: u32,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_secs() as i64
}

fn secret_key(id: &str) -> String {
    format!("secret:{id}")
}
fn secret_meta_key(id: &str) -> String {
    format!("secret:{id}:meta")
}
fn secret_emails_key(id: &str) -> String {
    format!("secret:{id}:emails")
}
fn request_key(id: &str) -> String {
    format!("request:{id}")
}
fn notify_key(id: &str) -> String {
    format!("request:{id}:notify")
}
fn reply_key(id: &str) -> String {
    format!("request:{id}:reply")
}
fn reply_info_key(id: &str) -> String {
    format!("request:{id}:reply_info")
}

fn storage(e: fred::error::Error) -> ApiError {
    ApiError::storage(e)
}

impl RedisBackend {
    /// SET with expiry, only if the key is new. Returns whether it was set.
    async fn set_new(&self, key: String, value: impl Into<Value> + Send, ttl: i64) -> Result<bool> {
        if ttl <= 0 {
            return Err(ApiError::NotFound);
        }
        let set: Option<String> = self
            .redis
            .set(
                key,
                value,
                Some(Expiration::EX(ttl)),
                Some(SetOptions::NX),
                false,
            )
            .await
            .map_err(storage)?;
        Ok(set.is_some())
    }

    async fn ttl_of(&self, key: &str) -> Result<i64> {
        self.redis.ttl(key).await.map_err(storage)
    }
}

impl Backend for RedisBackend {
    fn now(&self) -> i64 {
        now()
    }

    async fn healthy(&self) -> bool {
        self.redis.ping::<String>(None).await.is_ok()
    }

    async fn put_secret(&self, meta: &SecretMetadata, body: Bytes) -> Result<()> {
        let ttl = meta.expires_at - now();
        if !self.set_new(secret_key(&meta.id), body, ttl).await? {
            return Err(ApiError::internal("id collision"));
        }
        let meta_json = serde_json::to_string(meta)?;
        self.set_new(secret_meta_key(&meta.id), meta_json, ttl)
            .await?;
        Ok(())
    }

    async fn secret_metadata(&self, id: &str) -> Result<Option<SecretMetadata>> {
        let json: Option<String> = self.redis.get(secret_meta_key(id)).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    /// One-time secrets are read and removed by a single GETDEL, so two opens can't both win.
    async fn open_secret(&self, id: &str) -> Result<Option<Bytes>> {
        let Some(meta) = self.secret_metadata(id).await? else {
            return Ok(None);
        };
        if !meta.one_time {
            return self.redis.get(secret_key(id)).await.map_err(storage);
        }
        let body: Option<Bytes> = self.redis.getdel(secret_key(id)).await.map_err(storage)?;
        if body.is_some() {
            let _: i64 = self
                .redis
                .del(vec![secret_meta_key(id), secret_emails_key(id)])
                .await
                .map_err(storage)?;
        }
        Ok(body)
    }

    async fn count_secret_email(&self, id: &str, limit: u32) -> Result<bool> {
        let key = secret_emails_key(id);
        let n: i64 = self.redis.incr(&key).await.map_err(storage)?;
        if n == 1 {
            let ttl = self.ttl_of(&secret_meta_key(id)).await?.max(1);
            let _: bool = self.redis.expire(&key, ttl, None).await.map_err(storage)?;
        }
        Ok(n <= i64::from(limit))
    }

    async fn put_request(
        &self,
        stored: &StoredRequest,
        notify_email: Option<String>,
    ) -> Result<()> {
        let id = &stored.request.request_id;
        let ttl = stored.request.expires_at - now();
        if !self
            .set_new(request_key(id), serde_json::to_string(stored)?, ttl)
            .await?
        {
            return Err(ApiError::internal("id collision"));
        }
        if let Some(addr) = notify_email {
            self.set_new(notify_key(id), addr, ttl).await?;
        }
        Ok(())
    }

    async fn get_request(&self, id: &str) -> Result<Option<RequestRecord>> {
        let (stored, info): (Option<String>, Option<String>) = self
            .redis
            .mget(vec![request_key(id), reply_info_key(id)])
            .await
            .map_err(storage)?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        Ok(Some(RequestRecord {
            stored: serde_json::from_str(&stored)?,
            reply: info.map(|i| serde_json::from_str(&i)).transpose()?,
        }))
    }

    async fn put_reply(&self, id: &str, info: ReplyInfo, body: Bytes) -> Result<PutReply> {
        let ttl = self.ttl_of(&request_key(id)).await?;
        if ttl <= 0 {
            return Ok(PutReply::NotFound);
        }
        if !self.set_new(reply_key(id), body, ttl).await? {
            return Ok(PutReply::AlreadyFulfilled);
        }
        self.set_new(reply_info_key(id), serde_json::to_string(&info)?, ttl)
            .await?;
        let notify_email = self.redis.getdel(notify_key(id)).await.map_err(storage)?;
        Ok(PutReply::Stored { notify_email })
    }

    async fn take_reply(&self, id: &str) -> Result<TakeReply> {
        let body: Option<Bytes> = self.redis.getdel(reply_key(id)).await.map_err(storage)?;
        let Some(body) = body else {
            let exists: i64 = self.redis.exists(request_key(id)).await.map_err(storage)?;
            return Ok(if exists > 0 {
                TakeReply::Pending
            } else {
                TakeReply::NotFound
            });
        };
        self.delete_request(id).await?;
        Ok(TakeReply::Reply(body))
    }

    async fn delete_request(&self, id: &str) -> Result<()> {
        let _: i64 = self
            .redis
            .del(vec![
                request_key(id),
                notify_key(id),
                reply_key(id),
                reply_info_key(id),
            ])
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn rate_limit(&self, bucket: RateBucket, key: &str) -> Result<bool> {
        let per_minute = match bucket {
            RateBucket::Create => self.create_per_minute,
            RateBucket::Email => self.email_per_minute,
        };
        if per_minute == 0 {
            return Ok(true);
        }
        let window = format!("ratelimit:{}:{key}:{}", bucket.name(), now() / 60);
        let n: i64 = self.redis.incr(&window).await.map_err(storage)?;
        if n == 1 {
            let _: bool = self
                .redis
                .expire(&window, 120, None)
                .await
                .map_err(storage)?;
        }
        Ok(n <= i64::from(per_minute))
    }

    async fn http_post(&self, request: OutboundRequest) -> Result<OutboundResponse> {
        let mut req = self.http.post(&request.url).body(request.body);
        for (name, value) in request.headers {
            req = req.header(name, value);
        }
        let res = req.send().await.map_err(|e| {
            warn!(error = %e.without_url(), "outbound request failed");
            ApiError::Unavailable(
                "upstream_unavailable",
                "an upstream service is unavailable".into(),
            )
        })?;
        let status = res.status().as_u16();
        let body = res.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        Ok(OutboundResponse { status, body })
    }
}

struct EnvSettings;

impl Settings for EnvSettings {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn client_addr(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    req.extensions_mut()
        .insert(ClientAddr(addr.ip().to_string()));
    next.run(req).await
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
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
    let redis = Pool::new(Config::from_url(&redis_url)?, None, None, None, 6)?;
    redis.init().await?;
    info!("Connected to Redis");

    let backend = RedisBackend {
        redis,
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?,
        create_per_minute: env_u32("RATE_LIMIT_CREATE_PER_MINUTE", 60),
        email_per_minute: env_u32("RATE_LIMIT_EMAIL_PER_MINUTE", 10),
    };
    let config = quantum_share_server::Config::from_settings("quantum-share-api", &EnvSettings);
    info!(
        email = config.email.is_some(),
        turnstile = config.turnstile.is_some(),
        "features"
    );
    for warning in &config.warnings {
        warn!("{warning}");
    }

    let mut app = router(backend, config).layer(axum::middleware::from_fn(client_addr));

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

    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr = format!("0.0.0.0:{}", port);
    info!("Server listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

//! Self-hosted Quantum Share API: the shared router on Redis.

use axum::{
    extract::{ConnectInfo, Request},
    http::HeaderValue,
    middleware::Next,
    response::Response,
};
use fred::prelude::*;
use quantum_share_server::{router, ClientAddr, Settings};
use std::net::SocketAddr;
use tower_http::cors::{Any, CorsLayer};
use tracing::{info, warn};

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

    let backend = quantum_share_api::create_redis_backend(
        redis.clone(),
        env_u32("RATE_LIMIT_CREATE_PER_MINUTE", 60),
        env_u32("RATE_LIMIT_EMAIL_PER_MINUTE", 10),
    );
    let config = quantum_share_server::Config::from_settings("quantum-share-api", &EnvSettings);
    info!(
        email = config.email.is_some(),
        turnstile = config.turnstile.is_some(),
        "features"
    );
    for warning in &config.warnings {
        warn!("{warning}");
    }

    // Load Slack configuration if env vars are set
    let slack_config = match (
        std::env::var("SLACK_CLIENT_ID").ok(),
        std::env::var("SLACK_CLIENT_SECRET").ok(),
        std::env::var("SLACK_SIGNING_SECRET").ok(),
        std::env::var("SLACK_TOKEN_ENCRYPTION_KEY").ok(),
    ) {
        (
            Some(client_id),
            Some(client_secret),
            Some(signing_secret),
            Some(token_encryption_key),
        ) => {
            info!("Slack integration enabled");
            let api_base_url = std::env::var("SLACK_API_BASE_URL")
                .unwrap_or_else(|_| "https://slack.com/api".to_string());
            Some(quantum_share_server::slack::SlackConfig {
                client_id,
                client_secret,
                signing_secret,
                token_encryption_key,
                api_base_url,
            })
        }
        _ => {
            info!("Slack integration disabled (missing env vars)");
            None
        }
    };

    let mcp = quantum_share_server::mcp::router(backend.clone(), config.clone());
    let mut app = router(backend.clone(), config, slack_config.clone())
        .merge(mcp)
        .layer(axum::middleware::from_fn(client_addr));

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

    // Spawn nudge and expiry sweep task if Slack is configured
    if let Some(slack_cfg) = slack_config {
        let backend_clone = backend.clone();
        let public_url =
            std::env::var("PUBLIC_URL").unwrap_or_else(|_| format!("http://127.0.0.1:{}", port));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300)); // 5 minutes
            loop {
                interval.tick().await;
                match quantum_share_server::slack_nudges::process_nudges(
                    &backend_clone,
                    &slack_cfg,
                    &public_url,
                )
                .await
                {
                    Ok(count) => {
                        if count > 0 {
                            info!("Processed {} Slack nudges", count);
                        }
                    }
                    Err(e) => {
                        warn!("Failed to process Slack nudges: {:?}", e);
                    }
                }
            }
        });
        info!("Slack nudge task started (5 minute interval)");
    }

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

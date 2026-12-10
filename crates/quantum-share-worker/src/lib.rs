//! Quantum Share on Cloudflare Workers.
//!
//! `/api/*` and `/health` go to the same axum router as the self-hosted server, backed by
//! Durable Objects and R2. Everything else is the web app, served from Workers static assets
//! with the same security headers nginx sends.

mod backend;
mod objects;
mod slack_backend;
mod slack_oauth;
mod slack_post;

pub use objects::{RequestObject, SecretObject, SlackFlowsObject};

use axum::{
    http::{header, HeaderName, HeaderValue, Response, StatusCode},
    routing::{get, post},
    Router,
};
use backend::{EnvSettings, WorkerBackend};
use quantum_share_server::{router, slack::SlackConfig, slack_routes, Config};
use std::sync::Arc;
use tower_service::Service;
use worker::{
    console_error, console_log, console_warn, event, Context, Env, HttpRequest, ScheduleContext,
    ScheduledEvent,
};

const TURNSTILE_ORIGIN: &str = "https://challenges.cloudflare.com";

/// Keep in step with nginx.conf and web/vite.config.ts. Turnstile's origin is added only
/// when Turnstile is configured.
fn content_security_policy(turnstile: bool) -> String {
    let (script, frame) = if turnstile {
        (
            format!("'self' 'wasm-unsafe-eval' {TURNSTILE_ORIGIN}"),
            format!("frame-src {TURNSTILE_ORIGIN}; "),
        )
    } else {
        ("'self' 'wasm-unsafe-eval'".to_string(), String::new())
    };
    format!(
        "default-src 'none'; script-src {script}; worker-src 'self'; connect-src 'self'; \
         style-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; \
         {frame}base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

fn secure<B>(mut res: Response<B>, config: &Config, path: &str) -> Response<B> {
    let status = res.status();
    let h = res.headers_mut();
    let mut set = |name: HeaderName, value: &str| {
        if let Ok(v) = HeaderValue::from_str(value) {
            h.insert(name, v);
        }
    };
    set(
        header::CONTENT_SECURITY_POLICY,
        &content_security_policy(config.turnstile.is_some()),
    );
    set(header::REFERRER_POLICY, "no-referrer");
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(
        HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=()",
    );
    // Two years, covering subdomains of this host. Never `preload`: the preload list works on
    // whole registrable domains, so it would bind brainfish.ai, which other projects own.
    set(
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=63072000; includeSubDomains",
    );
    if is_private(path) {
        set(HeaderName::from_static("x-robots-tag"), "noindex, nofollow");
    }
    if !is_api(path) {
        // Hashed build files never change; everything else must be revalidated.
        let cache = if is_hashed_asset(path) && status.is_success() {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        set(header::CACHE_CONTROL, cache);
    }
    res
}

fn is_hashed_asset(path: &str) -> bool {
    path.starts_with("/assets/")
}

fn is_html<B>(res: &Response<B>) -> bool {
    res.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"))
}

fn is_api(path: &str) -> bool {
    path == "/health" || path == "/api" || path.starts_with("/api/")
}

fn is_slack(path: &str) -> bool {
    path == "/slack" || path.starts_with("/slack/")
}

fn slack_config_from_env(env: &Env) -> worker::Result<SlackConfig> {
    let get = |name: &str| {
        env.secret(name)
            .or_else(|_| env.var(name))
            .map(|v| v.to_string())
    };

    Ok(SlackConfig {
        client_id: get("SLACK_CLIENT_ID")?,
        client_secret: get("SLACK_CLIENT_SECRET")?,
        signing_secret: get("SLACK_SIGNING_SECRET")?,
        token_encryption_key: get("SLACK_TOKEN_ENCRYPTION_KEY")?,
    })
}

/// Pages that show a secret, a request or a reply, plus the API and Slack endpoints. Search engines must not index
/// them. Keep in step with nginx.conf, web/vite.config.ts and web/public/robots.txt.
fn is_private(path: &str) -> bool {
    is_api(path)
        || is_slack(path)
        || ["/s/", "/r/", "/requests/"]
            .iter()
            .any(|p| path.starts_with(p))
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) -> worker::Result<()> {
    // Process Slack request flow nudges every 5 minutes
    let backend = WorkerBackend::new(env.clone());

    let slack_config = match slack_config_from_env(&env) {
        Ok(c) => c,
        Err(e) => {
            console_error!("Failed to load Slack config: {:?}", e);
            return Ok(());
        }
    };

    let public_url = env
        .var("PUBLIC_URL")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "https://share.brainfish.ai".to_string());

    match quantum_share_server::slack_nudges::process_nudges(&backend, &slack_config, &public_url)
        .await
    {
        Ok(count) => {
            if count > 0 {
                console_log!("Sent {} nudges", count);
            }
        }
        Err(e) => {
            console_error!("Failed to process nudges: {:?}", e);
        }
    }

    Ok(())
}

#[event(fetch)]
async fn fetch(
    req: HttpRequest,
    env: Env,
    _ctx: Context,
) -> worker::Result<Response<axum::body::Body>> {
    let path = req.uri().path().to_string();
    let mut config = Config::from_settings("quantum-share-worker", &EnvSettings(&env));
    config
        .client_ip_header
        .get_or_insert(HeaderName::from_static("cf-connecting-ip"));

    if path == "/api/config" {
        for warning in &config.warnings {
            console_warn!("{warning}");
        }
    }

    if is_api(&path) || is_slack(&path) {
        let backend = WorkerBackend::new(env.clone());

        // Handle OAuth callback and post specially since axum's Handler trait is problematic
        if path == "/slack/oauth/callback" {
            let slack_config = slack_config_from_env(&env)?;
            let public_url = config
                .public_url
                .clone()
                .unwrap_or_else(|| "https://share.brainfish.ai".to_string());

            let state = slack_routes::SlackState {
                backend: backend.clone(),
                config: Arc::new(slack_config),
                public_url,
            };

            let res = slack_oauth::handle_oauth_callback(req, state).await?;
            return Ok(secure(res, &config, &path));
        }

        if path == "/slack/post" && req.method() == "POST" {
            let slack_config = slack_config_from_env(&env)?;
            let public_url = config
                .public_url
                .clone()
                .unwrap_or_else(|| "https://share.brainfish.ai".to_string());

            let state = slack_routes::SlackState {
                backend: backend.clone(),
                config: Arc::new(slack_config),
                public_url,
            };

            let res = slack_post::handle_post_to_slack(req, state).await?;
            return Ok(secure(res.into(), &config, &path));
        }

        let mut app = if is_slack(&path) {
            // Build Slack-specific router
            let slack_config = slack_config_from_env(&env)?;
            let public_url = config
                .public_url
                .clone()
                .unwrap_or_else(|| "https://share.brainfish.ai".to_string());

            let state = slack_routes::SlackState {
                backend: backend.clone(),
                config: Arc::new(slack_config),
                public_url,
            };

            Router::new()
                .route("/slack", get(slack_routes::install_page))
                .route("/slack/command", post(slack_routes::slash_command))
                .route("/slack/events", post(slack_routes::events))
                .route("/slack/verify", post(slack_routes::verify_token))
                .route("/slack/post", post(slack_routes::post_to_slack))
                .route("/slack/request/receive", get(slack_routes::receive_request))
                .route("/slack/request/compose", get(slack_routes::compose_request))
                .route("/slack/request/open", get(slack_routes::open_request))
                .route(
                    "/api/slack/request/submit_key",
                    post(slack_routes::submit_public_key),
                )
                .route(
                    "/api/slack/request/:id",
                    get(slack_routes::get_request_metadata),
                )
                .route(
                    "/api/slack/request/submit_secret",
                    post(slack_routes::submit_secret),
                )
                .route(
                    "/api/slack/request/:id/secret",
                    get(slack_routes::get_secret),
                )
                .with_state(state)
        } else {
            router(backend, config.clone())
        };
        let res = app.call(req).await?;
        return Ok(secure(res, &config, &path));
    }

    let res = env.assets("ASSETS")?.fetch_request(req).await?;
    // A missing build file would otherwise get the app's index.html from the SPA fallback.
    if is_hashed_asset(&path) && is_html(&res) {
        let res = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(axum::body::Body::from("not found"))
            .map_err(|e| worker::Error::RustError(e.to_string()))?;
        return Ok(secure(res, &config, &path));
    }
    let (parts, body) = res.into_parts();
    let res = Response::from_parts(parts, axum::body::Body::new(body));
    Ok(secure(res, &config, &path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_pages_and_the_api_are_private() {
        for path in [
            "/s/abc",
            "/r/abc",
            "/requests/abc",
            "/api/config",
            "/health",
        ] {
            assert!(is_private(path), "{path}");
        }
        for path in [
            "/",
            "/upload",
            "/request",
            "/how-it-works",
            "/robots.txt",
            "/assets/x.js",
            "/sample",
        ] {
            assert!(!is_private(path), "{path}");
        }
    }

    #[test]
    fn csp_matches_nginx_without_turnstile() {
        let nginx = include_str!("../../../nginx.conf");
        assert!(nginx.contains(&content_security_policy(false)));
    }

    #[test]
    fn csp_allows_turnstile_only_when_enabled() {
        assert!(!content_security_policy(false).contains("challenges.cloudflare.com"));
        let csp = content_security_policy(true);
        assert!(
            csp.contains("script-src 'self' 'wasm-unsafe-eval' https://challenges.cloudflare.com;")
        );
        assert!(csp.contains("frame-src https://challenges.cloudflare.com;"));
    }
}

//! Quantum Share on Cloudflare Workers.
//!
//! `/api/*` and `/health` go to the same axum router as the self-hosted server, backed by
//! Durable Objects and R2. Everything else is the web app, served from Workers static assets
//! with the same security headers nginx sends.

mod backend;
mod objects;

pub use objects::{RequestObject, SecretObject};

use axum::http::{header, HeaderName, HeaderValue, Response, StatusCode};
use backend::{EnvSettings, WorkerBackend};
use quantum_share_server::{router, Config};
use tower_service::Service;
use worker::{console_warn, event, Context, Env, HttpRequest};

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

/// Pages that show a secret, a request or a reply, plus the API. Search engines must not index
/// them. Keep in step with nginx.conf, web/vite.config.ts and web/public/robots.txt.
fn is_private(path: &str) -> bool {
    is_api(path)
        || ["/s/", "/r/", "/requests/"]
            .iter()
            .any(|p| path.starts_with(p))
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

    if is_api(&path) {
        let mut app = router(WorkerBackend::new(env), config.clone());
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

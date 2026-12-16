//! Hosted remote MCP server (Streamable HTTP) with OAuth 2.1 + PKCE.
//!
//! Tools never take secrets as chat arguments. Share uses a browser form with
//! client-side encryption (zero-knowledge). Collect uses a labelled remote path
//! where the server holds the request seed and decrypts in memory once.

mod oauth;
mod protocol;
mod tools;

#[cfg(test)]
mod tests;

pub use oauth::{
    McpAccessToken, McpAuthCode, McpBackend, McpClient, McpCollectRecord, McpRefreshToken,
};
pub use protocol::mcp_router;

use crate::{backend::Backend, Config};
use axum::Router;
use std::sync::Arc;

/// Shared state for MCP and OAuth routes.
#[derive(Clone)]
pub struct McpState<B> {
    pub backend: B,
    pub config: Arc<Config>,
    pub public_url: String,
}

impl<B: Clone> McpState<B> {
    pub fn new(backend: B, config: Config) -> Self {
        let public_url = config
            .public_url
            .clone()
            .unwrap_or_else(|| "http://127.0.0.1:3000".to_string())
            .trim_end_matches('/')
            .to_string();
        Self {
            backend,
            config: Arc::new(config),
            public_url,
        }
    }

    pub fn mcp_resource(&self) -> String {
        format!("{}/mcp", self.public_url)
    }

    pub fn issuer(&self) -> &str {
        &self.public_url
    }
}

/// Mounts well-known metadata, OAuth and the `/mcp` endpoint.
pub fn router<B>(backend: B, config: Config) -> Router
where
    B: Backend + McpBackend,
{
    let state = McpState::new(backend, config);
    mcp_router(state)
}

/// Default lifetime for remote-collect requests (1 hour). Short on purpose.
pub const REMOTE_COLLECT_TTL_SECS: i64 = 3600;

/// Access token lifetime.
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;

/// Authorization code lifetime.
pub const AUTH_CODE_TTL_SECS: i64 = 600;

/// Refresh token lifetime.
pub const REFRESH_TOKEN_TTL_SECS: i64 = 86_400;

/// OAuth client registration lifetime (90 days).
pub const CLIENT_TTL_SECS: i64 = 90 * 86_400;

/// Scope granted to MCP clients.
pub const MCP_SCOPE: &str = "mcp";

//! Slack backend implementation for Cloudflare Workers
//!
//! Uses KV for workspace installs and context token nonces

use quantum_share_server::{
    backend::Result,
    error::ApiError,
    slack::{router_support::SlackBackend, WorkspaceInstall},
};
use worker::kv::KvStore;

use crate::backend::WorkerBackend;

const WORKSPACE_KV: &str = "SLACK_WORKSPACES";
const TOKEN_NONCE_KV: &str = "SLACK_NONCES";
/// Context tokens expire after 5 minutes
const NONCE_TTL_SECS: u64 = 300;

// Helper to get KV namespaces for Slack
fn get_kv(env: &worker::Env, binding: &str) -> Result<KvStore> {
    env.kv(binding)
        .map_err(|e| ApiError::storage(format!("KV binding {binding}: {e}")))
}

impl SlackBackend for WorkerBackend {
    fn put_workspace_install(
        &self,
        install: &WorkspaceInstall,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let install = install.clone();
        worker::send::SendFuture::new(async move {
            let kv = get_kv(&env, WORKSPACE_KV)?;
            let key = format!("team:{}", install.team_id);
            let value = serde_json::to_string(&install)?;

            kv.put(&key, value)
                .map_err(|e| ApiError::storage(format!("KV put: {e}")))?
                .execute()
                .await
                .map_err(|e| ApiError::storage(format!("KV put execute: {e}")))?;

            Ok(())
        })
    }

    fn get_workspace_install(
        &self,
        team_id: &str,
    ) -> impl std::future::Future<Output = Result<Option<WorkspaceInstall>>> + Send {
        let env = self.env.clone();
        let team_id = team_id.to_string();
        worker::send::SendFuture::new(async move {
            let kv = get_kv(&env, WORKSPACE_KV)?;
            let key = format!("team:{}", team_id);

            match kv
                .get(&key)
                .text()
                .await
                .map_err(|e| ApiError::storage(format!("KV get: {e}")))?
            {
                Some(value) => {
                    let install: WorkspaceInstall = serde_json::from_str(&value)?;
                    Ok(Some(install))
                }
                None => Ok(None),
            }
        })
    }

    fn delete_workspace_install(
        &self,
        team_id: &str,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let team_id = team_id.to_string();
        worker::send::SendFuture::new(async move {
            let kv = get_kv(&env, WORKSPACE_KV)?;
            let key = format!("team:{}", team_id);

            kv.delete(&key)
                .await
                .map_err(|e| ApiError::storage(format!("KV delete: {e}")))?;

            Ok(())
        })
    }

    fn mark_context_token_used(
        &self,
        nonce: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let nonce = nonce.to_string();
        worker::send::SendFuture::new(async move {
            let kv = get_kv(&env, TOKEN_NONCE_KV)?;
            let key = format!("nonce:{}", nonce);

            // Check if already used
            let exists = kv
                .get(&key)
                .text()
                .await
                .map_err(|e| ApiError::storage(format!("KV get nonce: {e}")))?
                .is_some();

            if exists {
                return Ok(false); // Already used
            }

            // Mark as used with TTL matching token expiry
            kv.put(&key, "used")
                .map_err(|e| ApiError::storage(format!("KV put nonce: {e}")))?
                .expiration_ttl(NONCE_TTL_SECS)
                .execute()
                .await
                .map_err(|e| ApiError::storage(format!("KV put nonce execute: {e}")))?;

            Ok(true)
        })
    }

    fn put_oauth_state(
        &self,
        state: &str,
        ttl_secs: i64,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let state = state.to_string();
        worker::send::SendFuture::new(async move {
            let kv = get_kv(&env, TOKEN_NONCE_KV)?;
            let key = format!("oauth:{}", state);

            kv.put(&key, "pending")
                .map_err(|e| ApiError::storage(format!("KV put oauth: {e}")))?
                .expiration_ttl(ttl_secs as u64)
                .execute()
                .await
                .map_err(|e| ApiError::storage(format!("KV put oauth execute: {e}")))?;

            Ok(())
        })
    }

    fn verify_oauth_state(
        &self,
        state: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let state = state.to_string();
        worker::send::SendFuture::new(async move {
            let kv = get_kv(&env, TOKEN_NONCE_KV)?;
            let key = format!("oauth:{}", state);

            // Check if exists
            let exists = kv
                .get(&key)
                .text()
                .await
                .map_err(|e| ApiError::storage(format!("KV get oauth: {e}")))?
                .is_some();

            if !exists {
                return Ok(false);
            }

            // Delete it (single-use)
            kv.delete(&key)
                .await
                .map_err(|e| ApiError::storage(format!("KV delete oauth: {e}")))?;

            Ok(true)
        })
    }

    fn secret_metadata(
        &self,
        id: &str,
    ) -> impl std::future::Future<Output = Result<Option<quantum_share_core::types::SecretMetadata>>>
           + Send {
        // Delegate to the backend's secret_metadata implementation
        quantum_share_server::backend::Backend::secret_metadata(self, id)
    }
}

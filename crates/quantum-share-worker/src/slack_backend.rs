//! Slack backend implementation for Cloudflare Workers
//!
//! Uses KV for workspace installs and context token nonces

use bytes::Bytes;
use quantum_share_server::{
    backend::Result,
    error::ApiError,
    slack::{router_support::SlackBackend, WorkspaceInstall},
};
use serde::{de::DeserializeOwned, Serialize};
use worker::{kv::KvStore, send::SendWrapper, Env};

use crate::backend::WorkerBackend;

const WORKSPACE_KV: &str = "SLACK_WORKSPACES";
const TOKEN_NONCE_KV: &str = "SLACK_NONCES";
/// Context tokens expire after 5 minutes
const NONCE_TTL_SECS: u64 = 300;

impl WorkerBackend {
    fn kv(&self, binding: &str) -> Result<KvStore> {
        self.env
            .kv(binding)
            .map_err(|e| ApiError::storage(format!("KV binding {binding}: {e}")))
    }
}

impl SlackBackend for WorkerBackend {
    async fn put_workspace_install(&self, install: &WorkspaceInstall) -> Result<()> {
        let kv = self.kv(WORKSPACE_KV)?;
        let key = format!("team:{}", install.team_id);
        let value = serde_json::to_string(install)?;

        kv.put(&key, value)
            .map_err(|e| ApiError::storage(format!("KV put: {e}")))?
            .execute()
            .await
            .map_err(|e| ApiError::storage(format!("KV put execute: {e}")))?;

        Ok(())
    }

    async fn get_workspace_install(&self, team_id: &str) -> Result<Option<WorkspaceInstall>> {
        let kv = self.kv(WORKSPACE_KV)?;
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
    }

    async fn delete_workspace_install(&self, team_id: &str) -> Result<()> {
        let kv = self.kv(WORKSPACE_KV)?;
        let key = format!("team:{}", team_id);

        kv.delete(&key)
            .await
            .map_err(|e| ApiError::storage(format!("KV delete: {e}")))?;

        Ok(())
    }

    async fn mark_context_token_used(&self, nonce: &str) -> Result<bool> {
        let kv = self.kv(TOKEN_NONCE_KV)?;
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
    }
}

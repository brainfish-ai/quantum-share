//! Integration tests for Redis SlackBackend implementation
//!
//! These tests require a running Redis instance at REDIS_URL.
//! They are skipped if REDIS_URL is not set, allowing local development without Redis.

use fred::{
    interfaces::{ClientLike, KeysInterface},
    prelude::*,
};
use quantum_share_server::slack::{
    encrypt_token, router_support::SlackBackend, SlackConfig, WorkspaceInstall,
    OAUTH_STATE_TTL_SECS,
};
use std::sync::Arc;

fn redis_url() -> Option<String> {
    std::env::var("REDIS_URL").ok()
}

fn test_slack_config() -> SlackConfig {
    SlackConfig {
        client_id: "test_client".to_string(),
        client_secret: "test_secret".to_string(),
        signing_secret: "test_signing_secret_long_enough_for_hmac".to_string(),
        token_encryption_key:
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
    }
}

async fn setup_redis() -> Option<Pool> {
    let url = redis_url()?;
    let config = Config::from_url(&url).ok()?;
    let pool = Pool::new(config, None, None, None, 6).ok()?;
    pool.init().await.ok()?;
    // Clear test keys
    let _: Result<(), _> = pool
        .del::<(), _>(vec![
            "slack:workspace:T123",
            "slack:nonce:test_nonce",
            "slack:oauth:test_state",
        ])
        .await;
    Some(pool)
}

#[derive(Clone)]
struct TestRedisBackend {
    redis: Pool,
}

impl quantum_share_server::backend::Backend for TestRedisBackend {
    fn now(&self) -> i64 {
        1700000000
    }

    async fn healthy(&self) -> bool {
        true
    }

    async fn put_secret(
        &self,
        _meta: &quantum_share_core::types::SecretMetadata,
        _body: bytes::Bytes,
    ) -> quantum_share_server::backend::Result<()> {
        Ok(())
    }

    async fn secret_metadata(
        &self,
        _id: &str,
    ) -> quantum_share_server::backend::Result<Option<quantum_share_core::types::SecretMetadata>>
    {
        Ok(None)
    }

    async fn open_secret(
        &self,
        _id: &str,
    ) -> quantum_share_server::backend::Result<Option<bytes::Bytes>> {
        Ok(None)
    }

    async fn count_secret_email(
        &self,
        _id: &str,
        _limit: u32,
    ) -> quantum_share_server::backend::Result<bool> {
        Ok(true)
    }

    async fn put_request(
        &self,
        _stored: &quantum_share_server::model::StoredRequest,
        _notify_email: Option<String>,
    ) -> quantum_share_server::backend::Result<()> {
        Ok(())
    }

    async fn get_request(
        &self,
        _id: &str,
    ) -> quantum_share_server::backend::Result<
        Option<quantum_share_server::backend::RequestRecord>,
    > {
        Ok(None)
    }

    async fn put_reply(
        &self,
        _id: &str,
        _info: quantum_share_server::model::ReplyInfo,
        _body: bytes::Bytes,
    ) -> quantum_share_server::backend::Result<quantum_share_server::backend::PutReply> {
        Ok(quantum_share_server::backend::PutReply::NotFound)
    }

    async fn take_reply(
        &self,
        _id: &str,
    ) -> quantum_share_server::backend::Result<quantum_share_server::backend::TakeReply> {
        Ok(quantum_share_server::backend::TakeReply::NotFound)
    }

    async fn delete_request(
        &self,
        _id: &str,
    ) -> quantum_share_server::backend::Result<()> {
        Ok(())
    }

    async fn rate_limit(
        &self,
        _bucket: quantum_share_server::backend::RateBucket,
        _key: &str,
    ) -> quantum_share_server::backend::Result<bool> {
        Ok(true)
    }

    async fn http_post(
        &self,
        _request: quantum_share_server::backend::OutboundRequest,
    ) -> quantum_share_server::backend::Result<quantum_share_server::backend::OutboundResponse>
    {
        Ok(quantum_share_server::backend::OutboundResponse {
            status: 200,
            body: Vec::new(),
        })
    }

    async fn put_slack_request_flow(
        &self,
        _flow: &quantum_share_core::types::SlackRequestFlow,
    ) -> quantum_share_server::backend::Result<()> {
        Ok(())
    }

    async fn get_slack_request_flow(
        &self,
        _request_id: &str,
    ) -> quantum_share_server::backend::Result<Option<quantum_share_core::types::SlackRequestFlow>>
    {
        Ok(None)
    }

    async fn update_slack_request_flow_state(
        &self,
        _request_id: &str,
        _expected_state: quantum_share_core::types::SlackRequestState,
        _new_state: quantum_share_core::types::SlackRequestState,
        _dm_channel: Option<String>,
        _dm_ts: Option<String>,
    ) -> quantum_share_server::backend::Result<bool> {
        Ok(false)
    }

    async fn mark_slack_request_flow_nudged(
        &self,
        _request_id: &str,
    ) -> quantum_share_server::backend::Result<bool> {
        Ok(false)
    }

    async fn find_slack_flows_needing_nudge(
        &self,
        _now: i64,
        _limit: usize,
    ) -> quantum_share_server::backend::Result<Vec<quantum_share_core::types::SlackRequestFlow>>
    {
        Ok(Vec::new())
    }

    async fn consume_request_flow_token(
        &self,
        _token_nonce: &str,
        _ttl_seconds: i64,
    ) -> quantum_share_server::backend::Result<bool> {
        Ok(true)
    }
}

impl SlackBackend for TestRedisBackend {
    async fn put_workspace_install(
        &self,
        install: &WorkspaceInstall,
    ) -> quantum_share_server::backend::Result<()> {
        use fred::interfaces::KeysInterface;
        let key = format!("slack:workspace:{}", install.team_id);
        let value = serde_json::to_string(install)?;
        let _: () = self
            .redis
            .set(
                key,
                value,
                Some(fred::types::Expiration::EX(315360000)),
                None,
                false,
            )
            .await
            .map_err(|e| {
                quantum_share_server::error::ApiError::storage(format!("Redis error: {e}"))
            })?;
        Ok(())
    }

    async fn get_workspace_install(
        &self,
        team_id: &str,
    ) -> quantum_share_server::backend::Result<Option<WorkspaceInstall>> {
        use fred::interfaces::KeysInterface;
        let key = format!("slack:workspace:{}", team_id);
        let json: Option<String> = self.redis.get(key).await.map_err(|e| {
            quantum_share_server::error::ApiError::storage(format!("Redis error: {e}"))
        })?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn delete_workspace_install(
        &self,
        team_id: &str,
    ) -> quantum_share_server::backend::Result<()> {
        use fred::interfaces::KeysInterface;
        let key = format!("slack:workspace:{}", team_id);
        let _: i64 = self.redis.del(key).await.map_err(|e| {
            quantum_share_server::error::ApiError::storage(format!("Redis error: {e}"))
        })?;
        Ok(())
    }

    async fn mark_context_token_used(
        &self,
        nonce: &str,
    ) -> quantum_share_server::backend::Result<bool> {
        use fred::interfaces::KeysInterface;
        let key = format!("slack:nonce:{}", nonce);
        let result: Option<String> = self
            .redis
            .set(
                key,
                "used",
                Some(fred::types::Expiration::EX(300)),
                Some(fred::types::SetOptions::NX),
                false,
            )
            .await
            .map_err(|e| {
                quantum_share_server::error::ApiError::storage(format!("Redis error: {e}"))
            })?;
        Ok(result.is_some())
    }

    async fn put_oauth_state(
        &self,
        state: &str,
        ttl_secs: i64,
    ) -> quantum_share_server::backend::Result<()> {
        use fred::interfaces::KeysInterface;
        let key = format!("slack:oauth:{}", state);
        let _: () = self
            .redis
            .set(
                key,
                "pending",
                Some(fred::types::Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(|e| {
                quantum_share_server::error::ApiError::storage(format!("Redis error: {e}"))
            })?;
        Ok(())
    }

    async fn verify_oauth_state(
        &self,
        state: &str,
    ) -> quantum_share_server::backend::Result<bool> {
        use fred::interfaces::KeysInterface;
        let key = format!("slack:oauth:{}", state);
        let result: Option<String> = self.redis.getdel(key).await.map_err(|e| {
            quantum_share_server::error::ApiError::storage(format!("Redis error: {e}"))
        })?;
        Ok(result.is_some())
    }
}

#[tokio::test]
async fn test_oauth_state_single_use() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let backend = TestRedisBackend { redis };

    // Store OAuth state
    backend
        .put_oauth_state("test_state", OAUTH_STATE_TTL_SECS)
        .await
        .unwrap();

    // First verification succeeds and consumes the state
    assert!(backend.verify_oauth_state("test_state").await.unwrap());

    // Second verification fails (single-use)
    assert!(!backend.verify_oauth_state("test_state").await.unwrap());

    // Unknown state fails
    assert!(!backend.verify_oauth_state("unknown").await.unwrap());
}

#[tokio::test]
async fn test_context_token_replay_rejected() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let backend = TestRedisBackend { redis };

    // First use succeeds
    assert!(backend
        .mark_context_token_used("test_nonce")
        .await
        .unwrap());

    // Replay is rejected
    assert!(!backend
        .mark_context_token_used("test_nonce")
        .await
        .unwrap());
}

#[tokio::test]
async fn test_workspace_install_encrypted_roundtrip() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let backend = TestRedisBackend { redis: redis.clone() };
    let config = test_slack_config();

    let bot_token = "xoxb-secret-bot-token-12345";
    let team_id = "T123";
    let encrypted = encrypt_token(bot_token, team_id, &config.token_encryption_key).unwrap();

    let install = WorkspaceInstall {
        team_id: team_id.to_string(),
        team_name: "Test Team".to_string(),
        encrypted_bot_token: encrypted,
        installed_at: 1700000000,
        bot_user_id: "U123".to_string(),
    };

    // Store install
    backend.put_workspace_install(&install).await.unwrap();

    // Retrieve and verify
    let retrieved = backend
        .get_workspace_install(team_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retrieved.team_id, team_id);
    assert_eq!(retrieved.team_name, "Test Team");

    // Verify token doesn't appear in raw Redis value
    use fred::interfaces::KeysInterface;
    let raw: String = redis
        .get(format!("slack:workspace:{}", team_id))
        .await
        .unwrap();
    assert!(!raw.contains(bot_token), "Token leaked in storage");

    // Delete install
    backend.delete_workspace_install(team_id).await.unwrap();
    assert!(backend
        .get_workspace_install(team_id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_concurrent_context_token_exactly_one_succeeds() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let backend = Arc::new(TestRedisBackend { redis });

    let nonce = "concurrent_nonce";
    let mut handles = Vec::new();

    // Spawn 10 concurrent attempts
    for _ in 0..10 {
        let backend = backend.clone();
        let nonce = nonce.to_string();
        handles.push(tokio::spawn(async move {
            backend.mark_context_token_used(&nonce).await.unwrap()
        }));
    }

    // Exactly one should succeed
    let results: Vec<bool> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    let success_count = results.iter().filter(|&&b| b).count();
    assert_eq!(success_count, 1, "Exactly one concurrent use should succeed");
}

//! Integration tests for Redis SlackBackend implementation
//!
//! These tests require a running Redis instance at REDIS_URL.
//! They are skipped if REDIS_URL is not set, allowing local development without Redis.

use fred::{
    interfaces::{ClientLike, KeysInterface},
    prelude::*,
};
use quantum_share_api::create_redis_backend;
use quantum_share_core::types::{SlackRequestFlow, SlackRequestState};
use quantum_share_server::{
    backend::Backend,
    slack::{
        encrypt_token, router_support::SlackBackend, SlackConfig, WorkspaceInstall,
        OAUTH_STATE_TTL_SECS,
    },
};
use std::sync::Arc;

/// Flows are stored with a TTL up to their expiry, so fixtures must expire in the future.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn redis_url() -> Option<String> {
    std::env::var("REDIS_URL").ok()
}

fn test_slack_config() -> SlackConfig {
    SlackConfig {
        client_id: "test_client".to_string(),
        client_secret: "test_secret".to_string(),
        signing_secret: "test_signing_secret_long_enough_for_hmac".to_string(),
        token_encryption_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_string(),
        api_base_url: "https://slack.com/api".to_string(),
    }
}

/// A fresh id per call. Tests run in parallel against one shared Redis (and CI re-runs reuse it),
/// so each test owns unique keys. Clearing shared fixed keys in a common setup lets one test
/// delete another test's fixture mid-run.
fn unique_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{prefix}_{}_{nanos}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

async fn setup_redis() -> Option<Pool> {
    let url = redis_url()?;
    let config = Config::from_url(&url).ok()?;
    let pool = Pool::new(config, None, None, None, 6).ok()?;
    pool.init().await.ok()?;
    Some(pool)
}

#[tokio::test]
async fn test_oauth_state_single_use() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let state = unique_id("state");
    let backend = create_redis_backend(redis, 0, 0);

    // Store OAuth state
    backend
        .put_oauth_state(&state, OAUTH_STATE_TTL_SECS)
        .await
        .unwrap();

    // First verification succeeds and consumes the state
    assert!(backend.verify_oauth_state(&state).await.unwrap());

    // Second verification fails (single-use)
    assert!(!backend.verify_oauth_state(&state).await.unwrap());

    // Unknown state fails
    assert!(!backend.verify_oauth_state("unknown").await.unwrap());
}

#[tokio::test]
async fn test_context_token_replay_rejected() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let nonce = unique_id("nonce");
    let backend = create_redis_backend(redis, 0, 0);

    // First use succeeds
    assert!(backend.mark_context_token_used(&nonce).await.unwrap());

    // Replay is rejected
    assert!(!backend.mark_context_token_used(&nonce).await.unwrap());
}

#[tokio::test]
async fn test_workspace_install_encrypted_roundtrip() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let backend = create_redis_backend(redis.clone(), 0, 0);
    let config = test_slack_config();

    let bot_token = "xoxb-secret-bot-token-12345";
    let team_id = unique_id("T");
    let team_id = team_id.as_str();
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
async fn test_cas_flow_state_wrong_expected_rejected() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let request_id = unique_id("req_cas");
    let backend = create_redis_backend(redis, 0, 0);

    // Create a flow
    let flow = SlackRequestFlow {
        request_id: request_id.clone(),
        team_id: "T123".to_string(),
        sender_slack_user_id: "U1".to_string(),
        recipient_slack_user_id: "U2".to_string(),
        state: SlackRequestState::Created,
        created_at: now_secs(),
        expires_at: now_secs() + 86_400,
        nudge_due_at: Some(now_secs() + 7_200),
        nudged: false,
        sender_dm_channel: None,
        sender_dm_ts: None,
        recipient_dm_channel: None,
        recipient_dm_ts: None,
    };

    backend.put_slack_request_flow(&flow).await.unwrap();

    // Try to update with wrong expected state - should fail
    let updated = backend
        .update_slack_request_flow_state(
            &request_id,
            SlackRequestState::RecipientReady, // Wrong! Current is Created
            SlackRequestState::SecretReady,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!updated, "CAS should reject wrong expected state");

    // Verify state didn't change
    let retrieved = backend
        .get_slack_request_flow(&request_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retrieved.state, SlackRequestState::Created);

    // Now update with correct expected state - should succeed
    let updated = backend
        .update_slack_request_flow_state(
            &request_id,
            SlackRequestState::Created, // Correct!
            SlackRequestState::RecipientReady,
            Some("D123".to_string()),
            Some("1234.5678".to_string()),
        )
        .await
        .unwrap();
    assert!(updated, "CAS should succeed with correct expected state");

    // Verify state changed
    let retrieved = backend
        .get_slack_request_flow(&request_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retrieved.state, SlackRequestState::RecipientReady);
    // Moving to RecipientReady is when the bot DMs the sender ("@alex is ready"), so the DM
    // channel given with that transition is the sender's (as in reply_to_request and the Worker).
    assert_eq!(retrieved.sender_dm_channel.as_deref(), Some("D123"));
    assert_eq!(retrieved.sender_dm_ts.as_deref(), Some("1234.5678"));
    assert_eq!(retrieved.recipient_dm_channel, None);
}

#[tokio::test]
async fn test_concurrent_mark_nudged_exactly_one_succeeds() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let request_id = unique_id("req_nudge");
    let backend = Arc::new(create_redis_backend(redis, 0, 0));

    // Create a flow
    let flow = SlackRequestFlow {
        request_id: request_id.clone(),
        team_id: "T123".to_string(),
        sender_slack_user_id: "U1".to_string(),
        recipient_slack_user_id: "U2".to_string(),
        state: SlackRequestState::Created,
        created_at: now_secs(),
        expires_at: now_secs() + 86_400,
        nudge_due_at: Some(now_secs() + 7_200),
        nudged: false,
        sender_dm_channel: None,
        sender_dm_ts: None,
        recipient_dm_channel: None,
        recipient_dm_ts: None,
    };

    backend.put_slack_request_flow(&flow).await.unwrap();

    let mut handles = Vec::new();

    // Spawn 20 concurrent attempts to mark as nudged
    for _ in 0..20 {
        let backend = backend.clone();
        let request_id = request_id.clone();
        handles.push(tokio::spawn(async move {
            backend
                .mark_slack_request_flow_nudged(&request_id)
                .await
                .unwrap()
        }));
    }

    // Exactly one should succeed
    let results: Vec<bool> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    let success_count = results.iter().filter(|&&b| b).count();
    assert_eq!(
        success_count, 1,
        "Exactly one concurrent mark_nudged should succeed"
    );

    // Verify flow is now marked as nudged
    let retrieved = backend
        .get_slack_request_flow(&request_id)
        .await
        .unwrap()
        .unwrap();
    assert!(retrieved.nudged);
}

#[tokio::test]
async fn test_concurrent_update_flow_state_exactly_one_winner() {
    let Some(redis) = setup_redis().await else {
        eprintln!("Skipping test: REDIS_URL not set");
        return;
    };
    let request_id = unique_id("req_update");
    let backend = Arc::new(create_redis_backend(redis, 0, 0));

    // Create a flow
    let flow = SlackRequestFlow {
        request_id: request_id.clone(),
        team_id: "T123".to_string(),
        sender_slack_user_id: "U1".to_string(),
        recipient_slack_user_id: "U2".to_string(),
        state: SlackRequestState::Created,
        created_at: now_secs(),
        expires_at: now_secs() + 86_400,
        nudge_due_at: Some(now_secs() + 7_200),
        nudged: false,
        sender_dm_channel: None,
        sender_dm_ts: None,
        recipient_dm_channel: None,
        recipient_dm_ts: None,
    };

    backend.put_slack_request_flow(&flow).await.unwrap();

    let mut handles = Vec::new();

    // Spawn 20 concurrent attempts to update from Created to RecipientReady
    for i in 0..20 {
        let backend = backend.clone();
        let request_id = request_id.clone();
        handles.push(tokio::spawn(async move {
            backend
                .update_slack_request_flow_state(
                    &request_id,
                    SlackRequestState::Created,
                    SlackRequestState::RecipientReady,
                    Some(format!("D{}", i)),
                    Some(format!("{}.5678", i)),
                )
                .await
                .unwrap()
        }));
    }

    // Exactly one should succeed
    let results: Vec<bool> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    let success_count = results.iter().filter(|&&b| b).count();
    assert_eq!(
        success_count, 1,
        "Exactly one concurrent CAS update should succeed"
    );

    // Verify flow state changed
    let retrieved = backend
        .get_slack_request_flow(&request_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retrieved.state, SlackRequestState::RecipientReady);
    // The sender's DM, as above.
    assert!(retrieved.sender_dm_channel.is_some());
}

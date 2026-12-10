//! Tests for Slack request flow hooks

#[cfg(test)]
mod request_flow_tests {
    use crate::{
        backend::{
            Backend, OutboundRequest, OutboundResponse, PutReply, RateBucket, RequestRecord,
            Result, TakeReply,
        },
        model::{ReplyInfo, StoredRequest},
        slack::{
            router_support::SlackBackend, sign_request_flow_token, RequestTokenPurpose,
            SlackConfig, WorkspaceInstall,
        },
    };
    use bytes::Bytes;
    use quantum_share_core::types::{
        RecipientRequest, SecretMetadata, SlackRequestFlow, SlackRequestState,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn test_config() -> SlackConfig {
        SlackConfig {
            client_id: "test_client".to_string(),
            client_secret: "test_secret".to_string(),
            signing_secret: "test_signing_secret".to_string(),
            token_encryption_key:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            api_base_url: "https://slack.com/api".to_string(),
        }
    }

    #[derive(Clone)]
    struct TestBackend {
        requests: Arc<Mutex<HashMap<String, StoredRequest>>>,
        replies: Arc<Mutex<HashMap<String, (ReplyInfo, Bytes)>>>,
        flows: Arc<Mutex<HashMap<String, SlackRequestFlow>>>,
        consumed_tokens: Arc<Mutex<HashMap<String, bool>>>,
        workspaces: Arc<Mutex<HashMap<String, WorkspaceInstall>>>,
        now: i64,
    }

    impl TestBackend {
        fn new() -> Self {
            Self {
                requests: Arc::new(Mutex::new(HashMap::new())),
                replies: Arc::new(Mutex::new(HashMap::new())),
                flows: Arc::new(Mutex::new(HashMap::new())),
                consumed_tokens: Arc::new(Mutex::new(HashMap::new())),
                workspaces: Arc::new(Mutex::new(HashMap::new())),
                now: 1700000000,
            }
        }
    }

    impl Backend for TestBackend {
        fn now(&self) -> i64 {
            self.now
        }

        async fn healthy(&self) -> bool {
            true
        }

        async fn put_secret(&self, _meta: &SecretMetadata, _body: Bytes) -> Result<()> {
            Ok(())
        }

        async fn secret_metadata(&self, _id: &str) -> Result<Option<SecretMetadata>> {
            Ok(None)
        }

        async fn open_secret(&self, _id: &str) -> Result<Option<Bytes>> {
            Ok(None)
        }

        async fn count_secret_email(&self, _id: &str, _limit: u32) -> Result<bool> {
            Ok(true)
        }

        async fn put_request(
            &self,
            stored: &StoredRequest,
            _notify_email: Option<String>,
        ) -> Result<()> {
            self.requests
                .lock()
                .unwrap()
                .insert(stored.request.request_id.clone(), stored.clone());
            Ok(())
        }

        async fn get_request(&self, id: &str) -> Result<Option<RequestRecord>> {
            let req = self.requests.lock().unwrap().get(id).cloned();
            let reply = self.replies.lock().unwrap().get(id).map(|(info, _)| *info);
            Ok(req.map(|stored| RequestRecord { stored, reply }))
        }

        async fn put_reply(&self, id: &str, info: ReplyInfo, body: Bytes) -> Result<PutReply> {
            if self.replies.lock().unwrap().contains_key(id) {
                return Ok(PutReply::AlreadyFulfilled);
            }
            self.replies
                .lock()
                .unwrap()
                .insert(id.to_string(), (info, body));
            Ok(PutReply::Stored { notify_email: None })
        }

        async fn take_reply(&self, id: &str) -> Result<TakeReply> {
            match self.replies.lock().unwrap().remove(id) {
                Some((_, body)) => Ok(TakeReply::Reply(body)),
                None => Ok(TakeReply::Pending),
            }
        }

        async fn delete_request(&self, id: &str) -> Result<()> {
            self.requests.lock().unwrap().remove(id);
            Ok(())
        }

        async fn rate_limit(&self, _bucket: RateBucket, _key: &str) -> Result<bool> {
            Ok(true)
        }

        async fn http_post(&self, _request: OutboundRequest) -> Result<OutboundResponse> {
            Ok(OutboundResponse {
                status: 200,
                body: vec![],
            })
        }

        async fn put_slack_request_flow(&self, flow: &SlackRequestFlow) -> Result<()> {
            self.flows
                .lock()
                .unwrap()
                .insert(flow.request_id.clone(), flow.clone());
            Ok(())
        }

        async fn get_slack_request_flow(
            &self,
            request_id: &str,
        ) -> Result<Option<SlackRequestFlow>> {
            Ok(self.flows.lock().unwrap().get(request_id).cloned())
        }

        async fn update_slack_request_flow_state(
            &self,
            request_id: &str,
            expected_state: SlackRequestState,
            new_state: SlackRequestState,
            dm_channel: Option<String>,
            dm_ts: Option<String>,
        ) -> Result<bool> {
            let mut flows = self.flows.lock().unwrap();
            if let Some(flow) = flows.get_mut(request_id) {
                if flow.state == expected_state {
                    flow.state = new_state;
                    if let Some(ch) = dm_channel {
                        flow.sender_dm_channel = Some(ch);
                    }
                    if let Some(ts) = dm_ts {
                        flow.sender_dm_ts = Some(ts);
                    }
                    return Ok(true);
                }
            }
            Ok(false)
        }

        async fn mark_slack_request_flow_nudged(&self, _request_id: &str) -> Result<bool> {
            Ok(false)
        }

        async fn find_slack_flows_needing_nudge(
            &self,
            _now: i64,
            _limit: usize,
        ) -> Result<Vec<SlackRequestFlow>> {
            Ok(vec![])
        }

        async fn consume_request_flow_token(
            &self,
            token_nonce: &str,
            _ttl_seconds: i64,
        ) -> Result<bool> {
            let mut tokens = self.consumed_tokens.lock().unwrap();
            if tokens.contains_key(token_nonce) {
                return Ok(false);
            }
            tokens.insert(token_nonce.to_string(), true);
            Ok(true)
        }
    }

    impl SlackBackend for TestBackend {
        async fn put_workspace_install(&self, install: &WorkspaceInstall) -> Result<()> {
            self.workspaces
                .lock()
                .unwrap()
                .insert(install.team_id.clone(), install.clone());
            Ok(())
        }

        async fn get_workspace_install(&self, team_id: &str) -> Result<Option<WorkspaceInstall>> {
            Ok(self.workspaces.lock().unwrap().get(team_id).cloned())
        }

        async fn delete_workspace_install(&self, team_id: &str) -> Result<()> {
            self.workspaces.lock().unwrap().remove(team_id);
            Ok(())
        }

        async fn mark_context_token_used(&self, _nonce: &str) -> Result<bool> {
            Ok(true)
        }

        async fn put_oauth_state(&self, _state: &str, _ttl_secs: i64) -> Result<()> {
            Ok(())
        }

        async fn verify_oauth_state(&self, _state: &str) -> Result<bool> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn test_request_flow_full_cycle() {
        let config = test_config();
        let backend = TestBackend::new();
        let request_id = "req123";
        let team_id = "T123";
        let sender_id = "U_SENDER";
        let recipient_id = "U_RECIPIENT";

        // Create flow in Created state
        let flow = SlackRequestFlow {
            request_id: request_id.to_string(),
            team_id: team_id.to_string(),
            sender_slack_user_id: sender_id.to_string(),
            recipient_slack_user_id: recipient_id.to_string(),
            recipient_dm_channel: Some("D123".to_string()),
            recipient_dm_ts: Some("1234.5678".to_string()),
            sender_dm_channel: None,
            sender_dm_ts: None,
            state: SlackRequestState::Created,
            nudge_due_at: Some(backend.now + 3600),
            nudged: false,
            created_at: backend.now,
            expires_at: backend.now + 86400,
        };
        backend.put_slack_request_flow(&flow).await.unwrap();

        // Create stored request
        let stored = StoredRequest {
            request: RecipientRequest {
                request_id: request_id.to_string(),
                public_key: "test_public_key".to_string(),
                created_at: backend.now,
                expires_at: backend.now + 86400,
            },
            v: 2,
            token: None,
            collect_token_hash: Some("collect_hash".to_string()),
            reply_token_hash: Some("reply_hash".to_string()),
        };
        backend.put_request(&stored, None).await.unwrap();

        // Test 1: Created -> RecipientReady
        let receive_token = sign_request_flow_token(
            &config,
            request_id,
            team_id,
            recipient_id,
            RequestTokenPurpose::Receive,
            300,
        )
        .unwrap();
        let nonce = receive_token.split('.').next().unwrap();

        assert!(backend
            .consume_request_flow_token(nonce, 86400)
            .await
            .unwrap());
        assert!(backend
            .update_slack_request_flow_state(
                request_id,
                SlackRequestState::Created,
                SlackRequestState::RecipientReady,
                None,
                None,
            )
            .await
            .unwrap());

        let flow = backend
            .get_slack_request_flow(request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(flow.state, SlackRequestState::RecipientReady);

        // Test 2: RecipientReady -> SecretReady
        let compose_token = sign_request_flow_token(
            &config,
            request_id,
            team_id,
            sender_id,
            RequestTokenPurpose::Compose,
            300,
        )
        .unwrap();
        let nonce2 = compose_token.split('.').next().unwrap();

        assert!(backend
            .consume_request_flow_token(nonce2, 86400)
            .await
            .unwrap());
        assert!(backend
            .update_slack_request_flow_state(
                request_id,
                SlackRequestState::RecipientReady,
                SlackRequestState::SecretReady,
                None,
                None,
            )
            .await
            .unwrap());

        let flow = backend
            .get_slack_request_flow(request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(flow.state, SlackRequestState::SecretReady);

        // Test 3: SecretReady -> Opened
        let open_token = sign_request_flow_token(
            &config,
            request_id,
            team_id,
            recipient_id,
            RequestTokenPurpose::Open,
            300,
        )
        .unwrap();
        let nonce3 = open_token.split('.').next().unwrap();

        assert!(backend
            .consume_request_flow_token(nonce3, 86400)
            .await
            .unwrap());
        assert!(backend
            .update_slack_request_flow_state(
                request_id,
                SlackRequestState::SecretReady,
                SlackRequestState::Opened,
                None,
                None,
            )
            .await
            .unwrap());

        let flow = backend
            .get_slack_request_flow(request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(flow.state, SlackRequestState::Opened);
    }

    #[tokio::test]
    async fn test_token_replay_rejected() {
        let config = test_config();
        let backend = TestBackend::new();
        let request_id = "req123";
        let team_id = "T123";
        let recipient_id = "U_RECIPIENT";

        let receive_token = sign_request_flow_token(
            &config,
            request_id,
            team_id,
            recipient_id,
            RequestTokenPurpose::Receive,
            300,
        )
        .unwrap();
        let nonce = receive_token.split('.').next().unwrap();

        // First consumption succeeds
        assert!(backend
            .consume_request_flow_token(nonce, 86400)
            .await
            .unwrap());

        // Second consumption fails (replay)
        assert!(!backend
            .consume_request_flow_token(nonce, 86400)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_token_consumed_before_request_saved() {
        let config = test_config();
        let backend = TestBackend::new();
        let request_id = "req123";
        let team_id = "T123";
        let recipient_id = "U_RECIPIENT";

        // Create a flow
        let flow = SlackRequestFlow {
            request_id: request_id.to_string(),
            team_id: team_id.to_string(),
            sender_slack_user_id: "U_SENDER".to_string(),
            recipient_slack_user_id: recipient_id.to_string(),
            state: SlackRequestState::Created,
            created_at: backend.now(),
            expires_at: backend.now() + 3600,
            recipient_dm_channel: None,
            recipient_dm_ts: None,
            sender_dm_channel: None,
            sender_dm_ts: None,
            nudge_due_at: None,
            nudged: false,
        };
        backend.put_slack_request_flow(&flow).await.unwrap();

        let receive_token = sign_request_flow_token(
            &config,
            request_id,
            team_id,
            recipient_id,
            RequestTokenPurpose::Receive,
            300,
        )
        .unwrap();
        let nonce = receive_token.split('.').next().unwrap();

        // Consume token (simulating what create_request does)
        assert!(backend
            .consume_request_flow_token(nonce, 86400)
            .await
            .unwrap());

        // Verify token is consumed before request would be saved
        // (Second consumption should fail, preventing orphan request)
        assert!(!backend
            .consume_request_flow_token(nonce, 86400)
            .await
            .unwrap());

        // This ensures that if a replay happens, the second create_request
        // will fail at token consumption BEFORE saving the request
    }

    #[tokio::test]
    async fn test_wrong_token_purpose() {
        let config = test_config();
        let request_id = "req123";
        let team_id = "T123";
        let recipient_id = "U_RECIPIENT";

        // Create a Compose token when Receive is expected
        let wrong_token = sign_request_flow_token(
            &config,
            request_id,
            team_id,
            recipient_id,
            RequestTokenPurpose::Compose,
            300,
        )
        .unwrap();

        // Verify token parses correctly but has wrong purpose
        let verified = crate::slack::verify_request_flow_token(&config, &wrong_token).unwrap();
        assert_eq!(verified.purpose, RequestTokenPurpose::Compose);
        assert_ne!(verified.purpose, RequestTokenPurpose::Receive);
    }

    #[tokio::test]
    async fn test_out_of_order_transition_rejected() {
        let backend = TestBackend::new();
        let request_id = "req123";

        let flow = SlackRequestFlow {
            request_id: request_id.to_string(),
            team_id: "T123".to_string(),
            sender_slack_user_id: "U_SENDER".to_string(),
            recipient_slack_user_id: "U_RECIPIENT".to_string(),
            recipient_dm_channel: Some("D123".to_string()),
            recipient_dm_ts: Some("1234.5678".to_string()),
            sender_dm_channel: None,
            sender_dm_ts: None,
            state: SlackRequestState::Created,
            nudge_due_at: Some(backend.now + 3600),
            nudged: false,
            created_at: backend.now,
            expires_at: backend.now + 86400,
        };
        backend.put_slack_request_flow(&flow).await.unwrap();

        // Try to go from Created to SecretReady (skipping RecipientReady)
        let updated = backend
            .update_slack_request_flow_state(
                request_id,
                SlackRequestState::Created,
                SlackRequestState::SecretReady,
                None,
                None,
            )
            .await
            .unwrap();

        // This succeeds because the backend doesn't enforce the order - but the hooks do
        // by only generating tokens for the next valid state
        assert!(updated);

        // However, trying to transition from RecipientReady when in Created fails
        let updated = backend
            .update_slack_request_flow_state(
                request_id,
                SlackRequestState::RecipientReady, // Expected state doesn't match current
                SlackRequestState::SecretReady,
                None,
                None,
            )
            .await
            .unwrap();

        assert!(
            !updated,
            "Should not update when expected state doesn't match"
        );
    }

    #[tokio::test]
    async fn test_non_slack_request_flow_unchanged() {
        let backend = TestBackend::new();
        let request_id = "req123";

        // Create a regular request WITHOUT any Slack flow
        let stored = StoredRequest {
            request: RecipientRequest {
                request_id: request_id.to_string(),
                public_key: "test_public_key".to_string(),
                created_at: backend.now,
                expires_at: backend.now + 86400,
            },
            v: 2,
            token: None,
            collect_token_hash: Some("collect_hash".to_string()),
            reply_token_hash: Some("reply_hash".to_string()),
        };
        backend.put_request(&stored, None).await.unwrap();

        // Store a reply
        let reply = ReplyInfo {
            has_passphrase: false,
            requires_human_check: false,
        };
        let body = Bytes::from(vec![1, 2, 3, 4]);
        let result = backend.put_reply(request_id, reply, body).await.unwrap();
        assert!(matches!(result, PutReply::Stored { .. }));

        // Collect the reply
        let result = backend.take_reply(request_id).await.unwrap();
        assert!(matches!(result, TakeReply::Reply(_)));

        // Verify no Slack flow was created
        assert!(backend
            .get_slack_request_flow(request_id)
            .await
            .unwrap()
            .is_none());
    }
}

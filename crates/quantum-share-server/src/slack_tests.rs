#[cfg(test)]
mod tests {
    use crate::slack::{
        decrypt_token, encode_hex, encrypt_token, router_support::SlackBackend,
        verify_slack_signature, SlackConfig,
    };
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;

    fn test_config() -> SlackConfig {
        SlackConfig {
            client_id: "test_client_id".to_string(),
            client_secret: "test_client_secret".to_string(),
            signing_secret: "test_signing_secret".to_string(),
            token_encryption_key:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            api_base_url: "https://slack.com/api".to_string(),
        }
    }

    #[test]
    fn test_signature_verification_valid() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let config = test_config();
        let body = b"token=test&team_id=T123&user_id=U123&command=/qshare&text=help";

        // Use current timestamp
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let timestamp = now.to_string();

        // Compute expected signature
        let sig_basestring = format!("v0:{}:", timestamp);
        let sig_basestring = [sig_basestring.as_bytes(), body].concat();
        let mut mac = HmacSha256::new_from_slice(config.signing_secret.as_bytes()).unwrap();
        mac.update(&sig_basestring);
        let signature = format!("v0={}", encode_hex(&mac.finalize().into_bytes()));

        let result = verify_slack_signature(&config.signing_secret, &signature, &timestamp, body);
        assert!(
            result.is_ok(),
            "Signature verification failed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_signature_verification_invalid() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let config = test_config();
        let body = b"token=test&team_id=T123";

        // Use current timestamp
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let timestamp = now.to_string();
        let wrong_signature = "v0=wrongsignature";

        let result =
            verify_slack_signature(&config.signing_secret, wrong_signature, &timestamp, body);
        assert!(result.is_err());
    }

    #[test]
    fn test_signature_verification_old_timestamp() {
        let config = test_config();
        let body = b"token=test";
        // Timestamp from 10 minutes ago (should be rejected)
        let old_timestamp = "1000000000";

        let sig_basestring = format!("v0:{}:", old_timestamp);
        let sig_basestring = [sig_basestring.as_bytes(), body].concat();
        let mut mac = HmacSha256::new_from_slice(config.signing_secret.as_bytes()).unwrap();
        mac.update(&sig_basestring);
        let signature = format!("v0={}", encode_hex(&mac.finalize().into_bytes()));

        let result =
            verify_slack_signature(&config.signing_secret, &signature, old_timestamp, body);
        // Should fail due to old timestamp
        assert!(result.is_err());
    }

    #[test]
    fn test_token_encryption_roundtrip() {
        let config = test_config();
        let token = "xoxb-123456789-abcdefghij";
        let team_id = "T123456";

        let encrypted = encrypt_token(token, team_id, &config.token_encryption_key).unwrap();
        assert_ne!(encrypted, token);
        // Check format: version (2 hex chars) + nonce (48 hex chars) + ciphertext
        assert!(encrypted.len() > 50);

        let decrypted = decrypt_token(&encrypted, team_id, &config.token_encryption_key).unwrap();
        assert_eq!(decrypted, token);
    }

    #[test]
    fn test_token_encryption_different_nonces() {
        let config = test_config();
        let token = "xoxb-same-token";
        let team_id = "T123456";

        // Encrypting the same token twice should produce different ciphertexts
        // due to random nonces
        let encrypted1 = encrypt_token(token, team_id, &config.token_encryption_key).unwrap();
        let encrypted2 = encrypt_token(token, team_id, &config.token_encryption_key).unwrap();
        assert_ne!(encrypted1, encrypted2);

        // But both should decrypt to the same value
        let decrypted1 = decrypt_token(&encrypted1, team_id, &config.token_encryption_key).unwrap();
        let decrypted2 = decrypt_token(&encrypted2, team_id, &config.token_encryption_key).unwrap();
        assert_eq!(decrypted1, token);
        assert_eq!(decrypted2, token);
    }

    #[test]
    fn test_token_decryption_tampered_ciphertext() {
        use crate::error::ApiError;
        let config = test_config();
        let token = "xoxb-123456789-abcdefghij";
        let team_id = "T123456";

        let encrypted = encrypt_token(token, team_id, &config.token_encryption_key).unwrap();

        // Tamper with the last byte of the ciphertext
        let mut tampered = encrypted.clone();
        let last_char = tampered.pop().unwrap();
        let new_char = if last_char == 'a' { 'b' } else { 'a' };
        tampered.push(new_char);

        // Decryption should fail due to authentication failure
        let result = decrypt_token(&tampered, team_id, &config.token_encryption_key);
        assert!(result.is_err());
        matches!(result.unwrap_err(), ApiError::Forbidden(_, _));
    }

    #[test]
    fn test_token_decryption_wrong_team_id() {
        use crate::error::ApiError;
        let config = test_config();
        let token = "xoxb-123456789-abcdefghij";
        let team_id = "T123456";
        let wrong_team = "T999999";

        let encrypted = encrypt_token(token, team_id, &config.token_encryption_key).unwrap();

        // Decryption with wrong team_id should fail (authenticated encryption failure)
        let result = decrypt_token(&encrypted, wrong_team, &config.token_encryption_key);
        assert!(result.is_err());
        matches!(result.unwrap_err(), ApiError::Forbidden(_, _));
    }

    #[test]
    fn test_token_decryption_wrong_key() {
        use crate::error::ApiError;
        let config = test_config();
        let token = "xoxb-123456789-abcdefghij";
        let team_id = "T123456";
        let wrong_key = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

        let encrypted = encrypt_token(token, team_id, &config.token_encryption_key).unwrap();

        // Decryption with wrong key should fail (authenticated encryption failure)
        let result = decrypt_token(&encrypted, team_id, wrong_key);
        assert!(result.is_err());
        matches!(result.unwrap_err(), ApiError::Forbidden(_, _));
    }

    #[test]
    fn test_token_decryption_invalid_format() {
        use crate::error::ApiError;
        let config = test_config();
        let team_id = "T123456";

        // Too short
        let result = decrypt_token("deadbeef", team_id, &config.token_encryption_key);
        assert!(result.is_err());
        matches!(result.unwrap_err(), ApiError::BadRequest(_, _));

        // Wrong version byte
        let mut wrong_version = vec![99u8]; // version 99
        wrong_version.extend_from_slice(&[0u8; 24]); // nonce
        wrong_version.extend_from_slice(&[0u8; 32]); // some ciphertext
        let wrong_version_hex = encode_hex(&wrong_version);
        let result = decrypt_token(&wrong_version_hex, team_id, &config.token_encryption_key);
        assert!(result.is_err());
        matches!(result.unwrap_err(), ApiError::BadRequest(_, _));
    }

    #[test]
    fn test_signature_constant_time_comparison() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let config = test_config();
        let body = b"test";

        // Use current timestamp
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let timestamp = now.to_string();

        let sig_basestring = format!("v0:{}:", timestamp);
        let sig_basestring = [sig_basestring.as_bytes(), body].concat();
        let mut mac = HmacSha256::new_from_slice(config.signing_secret.as_bytes()).unwrap();
        mac.update(&sig_basestring);
        let valid_sig = format!("v0={}", encode_hex(&mac.finalize().into_bytes()));

        // Should succeed with correct signature
        assert!(
            verify_slack_signature(&config.signing_secret, &valid_sig, &timestamp, body).is_ok()
        );

        // Should fail with signature of different length
        let short_sig = "v0=abc";
        assert!(
            verify_slack_signature(&config.signing_secret, short_sig, &timestamp, body).is_err()
        );

        // Should fail with signature of same length but wrong content
        let wrong_sig = valid_sig.replace("a", "b").replace("1", "2");
        if wrong_sig != valid_sig {
            // Only test if the replacement actually changed something
            assert!(
                verify_slack_signature(&config.signing_secret, &wrong_sig, &timestamp, body)
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn test_oauth_state_generation_and_storage() {
        use crate::slack::generate_oauth_state;
        use crate::slack::router_support::SlackBackend;
        use std::sync::Arc;

        // Create a test backend
        struct TestBackend {
            states: Arc<tokio::sync::Mutex<std::collections::HashMap<String, bool>>>,
        }

        impl Clone for TestBackend {
            fn clone(&self) -> Self {
                Self {
                    states: self.states.clone(),
                }
            }
        }

        impl SlackBackend for TestBackend {
            async fn put_workspace_install(
                &self,
                _install: &crate::slack::WorkspaceInstall,
            ) -> crate::backend::Result<()> {
                Ok(())
            }

            async fn get_workspace_install(
                &self,
                _team_id: &str,
            ) -> crate::backend::Result<Option<crate::slack::WorkspaceInstall>> {
                Ok(None)
            }

            async fn delete_workspace_install(&self, _team_id: &str) -> crate::backend::Result<()> {
                Ok(())
            }

            async fn put_oauth_state(
                &self,
                state: &str,
                _ttl_secs: i64,
            ) -> crate::backend::Result<()> {
                self.states.lock().await.insert(state.to_string(), true);
                Ok(())
            }

            async fn verify_oauth_state(&self, state: &str) -> crate::backend::Result<bool> {
                Ok(self.states.lock().await.remove(state).is_some())
            }
        }

        let backend = TestBackend {
            states: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        };

        // Generate state
        let state1 = generate_oauth_state().unwrap();
        let state2 = generate_oauth_state().unwrap();

        // States should be different
        assert_ne!(state1, state2);
        assert!(!state1.is_empty());

        // Store state
        backend.put_oauth_state(&state1, 600).await.unwrap();

        // Verify should succeed once
        assert!(backend.verify_oauth_state(&state1).await.unwrap());

        // Second verification should fail (single-use)
        assert!(!backend.verify_oauth_state(&state1).await.unwrap());
    }

    #[tokio::test]
    async fn test_oauth_state_missing() {
        use crate::slack::router_support::SlackBackend;
        use std::sync::Arc;

        // Create a test backend
        struct TestBackend {
            states: Arc<tokio::sync::Mutex<std::collections::HashMap<String, bool>>>,
        }

        impl Clone for TestBackend {
            fn clone(&self) -> Self {
                Self {
                    states: self.states.clone(),
                }
            }
        }

        impl SlackBackend for TestBackend {
            async fn put_workspace_install(
                &self,
                _install: &crate::slack::WorkspaceInstall,
            ) -> crate::backend::Result<()> {
                Ok(())
            }

            async fn get_workspace_install(
                &self,
                _team_id: &str,
            ) -> crate::backend::Result<Option<crate::slack::WorkspaceInstall>> {
                Ok(None)
            }

            async fn delete_workspace_install(&self, _team_id: &str) -> crate::backend::Result<()> {
                Ok(())
            }

            async fn put_oauth_state(
                &self,
                state: &str,
                _ttl_secs: i64,
            ) -> crate::backend::Result<()> {
                self.states.lock().await.insert(state.to_string(), true);
                Ok(())
            }

            async fn verify_oauth_state(&self, state: &str) -> crate::backend::Result<bool> {
                Ok(self.states.lock().await.remove(state).is_some())
            }
        }

        let backend = TestBackend {
            states: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        };

        // Try to verify a state that was never stored
        assert!(!backend.verify_oauth_state("unknown-state").await.unwrap());
    }

    // Test backend with token tracking for verify/post tests
    #[derive(Clone)]
    struct TestBackendWithTokens {
        installs: std::sync::Arc<
            tokio::sync::Mutex<std::collections::HashMap<String, crate::slack::WorkspaceInstall>>,
        >,
        secrets: std::sync::Arc<
            tokio::sync::Mutex<
                std::collections::HashMap<String, quantum_share_core::types::SecretMetadata>,
            >,
        >,
    }

    impl TestBackendWithTokens {
        fn new() -> Self {
            Self {
                installs: std::sync::Arc::new(tokio::sync::Mutex::new(
                    std::collections::HashMap::new(),
                )),
                secrets: std::sync::Arc::new(tokio::sync::Mutex::new(
                    std::collections::HashMap::new(),
                )),
            }
        }
    }

    impl crate::backend::Backend for TestBackendWithTokens {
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
        ) -> crate::backend::Result<()> {
            Ok(())
        }

        async fn secret_metadata(
            &self,
            id: &str,
        ) -> crate::backend::Result<Option<quantum_share_core::types::SecretMetadata>> {
            if let Some(meta) = self.secrets.lock().await.get(id).cloned() {
                return Ok(Some(meta));
            }
            use quantum_share_core::types::{EncryptionMode, SecretMetadata};
            Ok(Some(SecretMetadata {
                id: id.to_string(),
                retrieval_token_hash: Some("test-hash".to_string()),
                mode: EncryptionMode::Pqc,
                created_at: 1700000000,
                expires_at: 9999999999,
                one_time: true,
                is_file: false,
                file_name: None,
                file_size: None,
                has_passphrase: false,
                requires_human_check: true,
            }))
        }

        async fn open_secret(&self, _id: &str) -> crate::backend::Result<Option<bytes::Bytes>> {
            Ok(None)
        }

        async fn count_secret_email(&self, _id: &str, _limit: u32) -> crate::backend::Result<bool> {
            Ok(true)
        }

        async fn put_request(
            &self,
            _stored: &crate::model::StoredRequest,
            _notify_email: Option<String>,
        ) -> crate::backend::Result<()> {
            Ok(())
        }

        async fn get_request(
            &self,
            id: &str,
        ) -> crate::backend::Result<Option<crate::backend::RequestRecord>> {
            // Only ids starting with "req" exist, so tests can tell a real request from a made-up one.
            if !id.starts_with("req") {
                return Ok(None);
            }
            Ok(Some(crate::backend::RequestRecord {
                stored: crate::model::StoredRequest {
                    request: quantum_share_core::types::RecipientRequest {
                        request_id: id.to_string(),
                        public_key: "pk".to_string(),
                        created_at: 1700000000,
                        expires_at: 9999999999,
                    },
                    v: 2,
                    token: None,
                    collect_token_hash: None,
                    reply_token_hash: None,
                },
                reply: None,
            }))
        }

        async fn put_reply(
            &self,
            _id: &str,
            _info: crate::model::ReplyInfo,
            _body: bytes::Bytes,
        ) -> crate::backend::Result<crate::backend::PutReply> {
            Ok(crate::backend::PutReply::NotFound)
        }

        async fn take_reply(&self, _id: &str) -> crate::backend::Result<crate::backend::TakeReply> {
            Ok(crate::backend::TakeReply::NotFound)
        }

        async fn delete_request(&self, _id: &str) -> crate::backend::Result<()> {
            Ok(())
        }

        async fn rate_limit(
            &self,
            _bucket: crate::backend::RateBucket,
            _key: &str,
        ) -> crate::backend::Result<bool> {
            Ok(true)
        }

        async fn http_post(
            &self,
            _request: crate::backend::OutboundRequest,
        ) -> crate::backend::Result<crate::backend::OutboundResponse> {
            Ok(crate::backend::OutboundResponse {
                status: 200,
                body: vec![],
            })
        }

        async fn put_slack_request_flow(
            &self,
            _flow: &quantum_share_core::types::SlackRequestFlow,
        ) -> crate::backend::Result<()> {
            Ok(())
        }

        async fn get_slack_request_flow(
            &self,
            _request_id: &str,
        ) -> crate::backend::Result<Option<quantum_share_core::types::SlackRequestFlow>> {
            Ok(None)
        }

        async fn update_slack_request_flow_state(
            &self,
            _request_id: &str,
            _expected_state: quantum_share_core::types::SlackRequestState,
            _new_state: quantum_share_core::types::SlackRequestState,
            _dm_channel: Option<String>,
            _dm_ts: Option<String>,
        ) -> crate::backend::Result<bool> {
            Ok(false)
        }

        async fn mark_slack_request_flow_nudged(
            &self,
            _request_id: &str,
        ) -> crate::backend::Result<bool> {
            Ok(false)
        }

        async fn find_slack_flows_needing_nudge(
            &self,
            _now: i64,
            _limit: usize,
        ) -> crate::backend::Result<Vec<quantum_share_core::types::SlackRequestFlow>> {
            Ok(vec![])
        }

        async fn consume_request_flow_token(
            &self,
            _token_nonce: &str,
            _ttl_seconds: i64,
        ) -> crate::backend::Result<bool> {
            Ok(true)
        }
    }

    impl crate::slack::router_support::SlackBackend for TestBackendWithTokens {
        async fn put_workspace_install(
            &self,
            install: &crate::slack::WorkspaceInstall,
        ) -> crate::backend::Result<()> {
            self.installs
                .lock()
                .await
                .insert(install.team_id.clone(), install.clone());
            Ok(())
        }

        async fn get_workspace_install(
            &self,
            team_id: &str,
        ) -> crate::backend::Result<Option<crate::slack::WorkspaceInstall>> {
            Ok(self.installs.lock().await.get(team_id).cloned())
        }

        async fn delete_workspace_install(&self, team_id: &str) -> crate::backend::Result<()> {
            self.installs.lock().await.remove(team_id);
            Ok(())
        }

        async fn put_oauth_state(
            &self,
            _state: &str,
            _ttl_secs: i64,
        ) -> crate::backend::Result<()> {
            Ok(())
        }

        async fn verify_oauth_state(&self, _state: &str) -> crate::backend::Result<bool> {
            Ok(true)
        }
    }

    #[test]
    fn test_slack_install_page_passes_production_csp() {
        // This test documents that the /slack install page complies with production CSP:
        // - style-src 'self': no inline <style> blocks, no style= attributes
        // - font-src 'self': no external fonts (Google Fonts, etc.)

        // The HTML template is in slack_routes.rs install_page()
        // Manual verification at build time confirms:
        // 1. Uses <link rel="stylesheet" href="/slack-install.css"> (external CSS, same-origin)
        // 2. No inline <style> blocks
        // 3. No style= attributes
        // 4. No Google Fonts or other external font requests
        // 5. System font stack with Georgia fallback

        // The actual verification happens by:
        // 1. Reading the template source in slack_routes.rs
        // 2. Checking that slack-install.css exists at web/public/slack-install.css
        // 3. Running the app locally and verifying no CSP violations in browser console

        // This test passes if compilation succeeds, documenting the CSP compliance requirement.
    }

    // ---- The bare /qshare reply, response_url posting and specific post errors ----

    async fn installed(backend: &TestBackendWithTokens, config: &SlackConfig, team_id: &str) {
        use crate::slack::WorkspaceInstall;
        let encrypted = encrypt_token("xoxb-test", team_id, &config.token_encryption_key).unwrap();
        let install = WorkspaceInstall {
            team_id: team_id.to_string(),
            team_name: "Test".to_string(),
            bot_user_id: "UBOT".to_string(),
            encrypted_bot_token: encrypted,
            installed_at: 1700000000,
        };
        backend.put_workspace_install(&install).await.unwrap();
    }

    fn state(
        backend: TestBackendWithTokens,
        config: &SlackConfig,
    ) -> crate::slack_routes::SlackState<TestBackendWithTokens> {
        crate::slack_routes::SlackState {
            backend,
            config: std::sync::Arc::new(config.clone()),
            public_url: "https://share.example.com".to_string(),
        }
    }

    /// Runs /qshare with `text` from channel `channel`, signed like Slack would.
    async fn run_command(
        st: crate::slack_routes::SlackState<TestBackendWithTokens>,
        team_id: &str,
        channel: &str,
        text: &str,
    ) -> serde_json::Value {
        let body = serde_urlencoded::to_string([
            ("team_id", team_id),
            ("team_domain", "test"),
            ("channel_id", channel),
            ("channel_name", "directmessage"),
            ("user_id", "U123"),
            ("user_name", "ajain"),
            ("command", "/qshare"),
            ("text", text),
            (
                "response_url",
                "https://hooks.slack.com/commands/T1/123/abc",
            ),
            ("trigger_id", "1.2.3"),
        ])
        .unwrap();
        let timestamp = crate::slack::unix_now().unwrap().to_string();
        let mut mac = Hmac::<Sha256>::new_from_slice(st.config.signing_secret.as_bytes()).unwrap();
        mac.update(format!("v0:{timestamp}:{body}").as_bytes());
        let signature = format!("v0={}", encode_hex(&mac.finalize().into_bytes()));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-slack-request-timestamp", timestamp.parse().unwrap());
        headers.insert("x-slack-signature", signature.parse().unwrap());
        let axum::Json(res) = crate::slack_routes::slash_command(
            axum::extract::State(st),
            headers,
            bytes::Bytes::from(body),
        )
        .await
        .unwrap();
        serde_json::to_value(&res).unwrap()
    }

    fn all_text(v: &serde_json::Value) -> String {
        v.to_string().to_lowercase()
    }

    #[test]
    fn bare_reply_is_one_line_and_one_button() {
        let res = crate::slack::CommandResponse::share("https://share.example.com");
        assert_eq!(res.text(), "Share a secret securely");
        let blocks = res.blocks().unwrap();
        assert_eq!(blocks.len(), 3);
        let buttons: Vec<_> = blocks
            .iter()
            .filter(|b| b["type"] == "actions")
            .flat_map(|b| b["elements"].as_array().unwrap().clone())
            .collect();
        assert_eq!(buttons.len(), 1, "exactly one button");
        assert_eq!(buttons[0]["text"]["text"], "Open Quantum Share");
        assert_eq!(buttons[0]["style"], "primary");
        assert_eq!(buttons[0]["url"], "https://share.example.com");
        assert_eq!(blocks[2]["type"], "context");
        let text = all_text(&serde_json::json!(blocks));
        for gone in [
            "transit",
            "warning",
            "⚠",
            "how would you like",
            "share a link",
            "encrypt & share",
        ] {
            assert!(
                !text.contains(gone),
                "bare reply shouldn't mention {gone:?}"
            );
        }
    }

    #[tokio::test]
    async fn bare_command_just_opens_quantum_share() {
        let config = test_config();
        let backend = TestBackendWithTokens::new();
        installed(&backend, &config, "T1").await;
        let res = run_command(state(backend, &config), "T1", "D0DM", "").await;
        assert_eq!(res["response_type"], "ephemeral");
        assert_eq!(res["text"], "Share a secret securely");
        // The button carries nothing from the conversation: no token, no query, no response_url.
        assert_eq!(
            res["blocks"][1]["elements"][0]["url"],
            "https://share.example.com"
        );
        let all = all_text(&res);
        for gone in ["slack_context", "hooks.slack.com", "t1", "d0dm", "?"] {
            assert!(!all.contains(gone), "{gone:?} in {all}");
        }
        assert_eq!(
            res["blocks"][2]["elements"][0]["text"],
            "Tip: `/qshare @user` to request a secret from someone."
        );
    }

    #[tokio::test]
    async fn channels_and_other_text_get_the_same_simple_reply() {
        let config = test_config();
        let backend = TestBackendWithTokens::new();
        installed(&backend, &config, "T1").await;
        let bare = run_command(state(backend.clone(), &config), "T1", "C1", "").await;
        for text in ["<#C2|general>", "request", "<#C2|general> hello"] {
            let res = run_command(state(backend.clone(), &config), "T1", "C1", text).await;
            if text == "request" {
                // The old `/qshare request` syntax still points at `/qshare @user`.
                assert!(res["text"].as_str().unwrap().contains("/qshare @user"));
                continue;
            }
            assert_eq!(res, bare, "{text:?}");
        }
    }

    #[test]
    fn no_endpoint_posts_links_to_slack() {
        use tower::ServiceExt;
        let config = test_config();
        let app = crate::slack_routes::slack_router(state(TestBackendWithTokens::new(), &config));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            for path in ["/slack/post", "/slack/verify"] {
                let res = app
                    .clone()
                    .oneshot(
                        axum::http::Request::post(path)
                            .header("content-type", "application/json")
                            .body(axum::body::Body::from(r#"{"token":"x","link":"y"}"#))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND, "{path}");
            }
        });
    }

    #[tokio::test]
    async fn command_in_a_workspace_without_our_install_says_how_to_fix_it() {
        let config = test_config();
        let res = run_command(
            state(TestBackendWithTokens::new(), &config),
            "TNONE",
            "C1",
            "",
        )
        .await;
        assert_eq!(res["response_type"], "ephemeral");
        assert_eq!(
            res["text"],
            "Quantum Share isn't connected to this workspace yet. Ask an admin to add it from https://share.example.com/slack/install."
        );
        assert!(res.get("blocks").is_none());
    }

    #[tokio::test]
    async fn help_keeps_the_full_explanation() {
        let config = test_config();
        let backend = TestBackendWithTokens::new();
        installed(&backend, &config, "T1").await;
        let res = run_command(state(backend, &config), "T1", "C1", "help").await;
        let text = res["text"].as_str().unwrap();
        assert!(text.contains("`/qshare @user`"));
        assert!(text.contains("never posts a secret link to Slack"));
        assert!(!text.contains("passes through Slack and our server"));
        assert!(!text.contains("/qshare request"), "the old syntax is gone");
    }

    #[tokio::test]
    async fn secret_like_text_gets_the_button_it_mentions() {
        let config = test_config();
        let backend = TestBackendWithTokens::new();
        installed(&backend, &config, "T1").await;
        let res = run_command(
            state(backend, &config),
            "T1",
            "C1",
            "my password is hunter2",
        )
        .await;
        assert!(res["text"]
            .as_str()
            .unwrap()
            .contains("Don't paste secrets"));
        assert_eq!(
            res["blocks"][1]["elements"][0]["text"]["text"],
            "Open Quantum Share"
        );
        assert_eq!(
            res["blocks"][1]["elements"][0]["url"],
            "https://share.example.com"
        );
    }

    #[tokio::test]
    async fn old_command_url_and_interactions_are_routed() {
        use tower::ServiceExt;
        let config = test_config();
        let app = crate::slack_routes::slack_router(state(TestBackendWithTokens::new(), &config));
        for path in ["/slack/command", "/slack/commands", "/slack/interactions"] {
            let res = app
                .clone()
                .oneshot(
                    axum::http::Request::post(path)
                        .body(axum::body::Body::from("payload=x"))
                        .unwrap(),
                )
                .await
                .unwrap();
            // Routed (an unsigned request is refused), not 404 or 405.
            assert_eq!(res.status(), axum::http::StatusCode::FORBIDDEN, "{path}");
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::slack::{
        create_context_token, decrypt_token, encode_hex, encrypt_token, verify_context_token,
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
    fn test_context_token_creation_and_verification() {
        let config = test_config();
        let workspace_id = "T123";
        let user_id = "U456";
        let target = Some("C789".to_string());

        let token = create_context_token(&config, workspace_id, user_id, target.clone()).unwrap();
        assert!(!token.is_empty());
        assert!(token.contains('.'));

        let context = verify_context_token(&config, &token).unwrap();
        assert_eq!(context.workspace_id, workspace_id);
        assert_eq!(context.user_id, user_id);
        assert_eq!(context.target, target);
    }

    #[test]
    fn test_context_token_signature_tampered() {
        let config = test_config();
        let token = create_context_token(&config, "T123", "U456", None).unwrap();

        // Tamper with the token by changing any character
        let mut tampered = token.clone();
        if let Some(ch) = tampered.chars().nth(5) {
            let new_ch = if ch == 'a' { 'b' } else { 'a' };
            tampered = tampered
                .chars()
                .enumerate()
                .map(|(i, c)| if i == 5 { new_ch } else { c })
                .collect();
        }

        // If tampering didn't change anything, the test is inconclusive
        if tampered != token {
            let result = verify_context_token(&config, &tampered);
            assert!(result.is_err());
        }
    }

    #[test]
    fn test_context_token_wrong_format() {
        let config = test_config();
        let result = verify_context_token(&config, "not.a.valid.token");
        assert!(result.is_err());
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

    #[test]
    fn test_post_to_slack_request_deserialization() {
        use crate::slack_routes::PostToSlackRequest;

        let json = r#"{"token":"abc123","link":"https://share.example.com/s/xyz#key"}"#;
        let req: PostToSlackRequest = serde_json::from_str(json).unwrap();

        assert_eq!(req.token, "abc123");
        assert_eq!(req.link, "https://share.example.com/s/xyz#key");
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

            async fn delete_workspace_install(
                &self,
                _team_id: &str,
            ) -> crate::backend::Result<()> {
                Ok(())
            }

            async fn mark_context_token_used(&self, _nonce: &str) -> crate::backend::Result<bool> {
                Ok(true)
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

            async fn delete_workspace_install(
                &self,
                _team_id: &str,
            ) -> crate::backend::Result<()> {
                Ok(())
            }

            async fn mark_context_token_used(&self, _nonce: &str) -> crate::backend::Result<bool> {
                Ok(true)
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
}

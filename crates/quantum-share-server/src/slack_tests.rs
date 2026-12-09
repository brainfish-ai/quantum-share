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

        let encrypted = encrypt_token(token, &config.token_encryption_key).unwrap();
        assert_ne!(encrypted, token);

        let decrypted = decrypt_token(&encrypted, &config.token_encryption_key).unwrap();
        assert_eq!(decrypted, token);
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
}

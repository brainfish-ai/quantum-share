use super::*;
use crate::backend::{OutboundResponse, RequestRecord};
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type StoredReplyBody = (ReplyInfo, Bytes);

#[derive(Default)]
struct Memory {
    secrets: HashMap<String, (SecretMetadata, Bytes, u32)>,
    requests: HashMap<String, (StoredRequest, Option<String>, Option<StoredReplyBody>)>,
    limits: HashMap<String, u32>,
    outbound: Vec<OutboundRequest>,
    slack_flows: HashMap<String, quantum_share_core::types::SlackRequestFlow>,
    consumed_tokens: HashMap<String, i64>, // nonce -> expiry
}

#[derive(Clone, Default)]
struct MemoryBackend {
    inner: Arc<Mutex<Memory>>,
    rate_limit: Option<u32>,
    turnstile_ok: bool,
}

impl Backend for MemoryBackend {
    fn now(&self) -> i64 {
        1_800_000_000
    }

    async fn healthy(&self) -> bool {
        true
    }

    async fn put_secret(&self, meta: &SecretMetadata, body: Bytes) -> Result<()> {
        let mut m = self.inner.lock().unwrap();
        if m.secrets.contains_key(&meta.id) {
            return Err(id_taken());
        }
        m.secrets.insert(meta.id.clone(), (meta.clone(), body, 0));
        Ok(())
    }

    async fn secret_metadata(&self, id: &str) -> Result<Option<SecretMetadata>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .secrets
            .get(id)
            .map(|s| s.0.clone()))
    }

    async fn open_secret(&self, id: &str) -> Result<Option<Bytes>> {
        let mut m = self.inner.lock().unwrap();
        let one_time = match m.secrets.get(id) {
            None => return Ok(None),
            Some(s) => s.0.one_time,
        };
        if one_time {
            Ok(m.secrets.remove(id).map(|s| s.1))
        } else {
            Ok(m.secrets.get(id).map(|s| s.1.clone()))
        }
    }

    async fn count_secret_email(&self, id: &str, limit: u32) -> Result<bool> {
        let mut m = self.inner.lock().unwrap();
        let Some(s) = m.secrets.get_mut(id) else {
            return Ok(false);
        };
        if s.2 >= limit {
            return Ok(false);
        }
        s.2 += 1;
        Ok(true)
    }

    async fn put_request(&self, stored: &StoredRequest, notify: Option<String>) -> Result<()> {
        let mut m = self.inner.lock().unwrap();
        m.requests.insert(
            stored.request.request_id.clone(),
            (stored.clone(), notify, None),
        );
        Ok(())
    }

    async fn get_request(&self, id: &str) -> Result<Option<RequestRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .requests
            .get(id)
            .map(|r| RequestRecord {
                stored: r.0.clone(),
                reply: r.2.as_ref().map(|x| x.0),
            }))
    }

    async fn put_reply(&self, id: &str, info: ReplyInfo, body: Bytes) -> Result<PutReply> {
        let mut m = self.inner.lock().unwrap();
        let Some(r) = m.requests.get_mut(id) else {
            return Ok(PutReply::NotFound);
        };
        if r.2.is_some() {
            return Ok(PutReply::AlreadyFulfilled);
        }
        r.2 = Some((info, body));
        Ok(PutReply::Stored {
            notify_email: r.1.take(),
        })
    }

    async fn take_reply(&self, id: &str) -> Result<TakeReply> {
        let mut m = self.inner.lock().unwrap();
        match m.requests.get(id) {
            None => Ok(TakeReply::NotFound),
            Some((_, _, None)) => Ok(TakeReply::Pending),
            Some(_) => {
                let (_, _, reply) = m.requests.remove(id).unwrap();
                Ok(TakeReply::Reply(reply.unwrap().1))
            }
        }
    }

    async fn delete_request(&self, id: &str) -> Result<()> {
        self.inner.lock().unwrap().requests.remove(id);
        Ok(())
    }

    async fn rate_limit(&self, bucket: RateBucket, key: &str) -> Result<bool> {
        let Some(max) = self.rate_limit else {
            return Ok(true);
        };
        let mut m = self.inner.lock().unwrap();
        let n = m
            .limits
            .entry(format!("{}:{key}", bucket.name()))
            .or_default();
        *n += 1;
        Ok(*n <= max)
    }

    async fn http_post(&self, request: OutboundRequest) -> Result<OutboundResponse> {
        let turnstile = request.url.contains("siteverify");
        self.inner.lock().unwrap().outbound.push(request);
        let body = if turnstile {
            serde_json::json!({ "success": self.turnstile_ok })
        } else {
            serde_json::json!({ "id": "email-1" })
        };
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::to_vec(&body).unwrap(),
        })
    }

    async fn put_slack_request_flow(
        &self,
        flow: &quantum_share_core::types::SlackRequestFlow,
    ) -> Result<()> {
        let mut m = self.inner.lock().unwrap();
        if m.slack_flows.contains_key(&flow.request_id) {
            return Err(id_taken());
        }
        m.slack_flows.insert(flow.request_id.clone(), flow.clone());
        Ok(())
    }

    async fn get_slack_request_flow(
        &self,
        request_id: &str,
    ) -> Result<Option<quantum_share_core::types::SlackRequestFlow>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .slack_flows
            .get(request_id)
            .cloned())
    }

    async fn update_slack_request_flow_state(
        &self,
        request_id: &str,
        expected_state: quantum_share_core::types::SlackRequestState,
        new_state: quantum_share_core::types::SlackRequestState,
        dm_channel: Option<String>,
        dm_ts: Option<String>,
    ) -> Result<bool> {
        let mut m = self.inner.lock().unwrap();
        let Some(flow) = m.slack_flows.get_mut(request_id) else {
            return Ok(false);
        };
        if flow.state != expected_state {
            return Ok(false);
        }
        flow.state = new_state;
        if let Some(channel) = dm_channel {
            if flow.state == quantum_share_core::types::SlackRequestState::RecipientReady {
                flow.sender_dm_channel = Some(channel);
                flow.sender_dm_ts = dm_ts;
            } else {
                flow.recipient_dm_channel = Some(channel);
                flow.recipient_dm_ts = dm_ts;
            }
        }
        Ok(true)
    }

    async fn mark_slack_request_flow_nudged(&self, request_id: &str) -> Result<bool> {
        let mut m = self.inner.lock().unwrap();
        if let Some(flow) = m.slack_flows.get_mut(request_id) {
            if !flow.nudged {
                flow.nudged = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn find_slack_flows_needing_nudge(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<Vec<quantum_share_core::types::SlackRequestFlow>> {
        let m = self.inner.lock().unwrap();
        let flows: Vec<_> = m
            .slack_flows
            .values()
            .filter(|f| {
                !f.nudged
                    && f.nudge_due_at.is_some()
                    && f.nudge_due_at.unwrap() <= now
                    && (f.state == quantum_share_core::types::SlackRequestState::Created
                        || f.state == quantum_share_core::types::SlackRequestState::SecretReady)
            })
            .take(limit)
            .cloned()
            .collect();
        Ok(flows)
    }

    async fn consume_request_flow_token(
        &self,
        token_nonce: &str,
        ttl_seconds: i64,
    ) -> Result<bool> {
        let mut m = self.inner.lock().unwrap();
        let now = self.now();
        // Clean up expired tokens
        m.consumed_tokens.retain(|_, exp| *exp > now);
        // Try to consume
        if m.consumed_tokens.contains_key(token_nonce) {
            Ok(false)
        } else {
            m.consumed_tokens
                .insert(token_nonce.to_string(), now + ttl_seconds);
            Ok(true)
        }
    }
}

impl crate::slack::router_support::SlackBackend for MemoryBackend {
    async fn put_workspace_install(&self, _install: &crate::slack::WorkspaceInstall) -> Result<()> {
        Ok(())
    }

    async fn get_workspace_install(
        &self,
        _team_id: &str,
    ) -> Result<Option<crate::slack::WorkspaceInstall>> {
        Ok(None)
    }

    async fn delete_workspace_install(&self, _team_id: &str) -> Result<()> {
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

fn email_config() -> Config {
    Config {
        public_url: Some("https://share.example.com".into()),
        email: Some(EmailConfig {
            api_key: "re_test".into(),
            api_url: "https://resend.test/emails".into(),
            from: "Quantum Share <noreply@share.example.com>".into(),
        }),
        service: "test",
        ..Config::default()
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    call_with(app, method, uri, body, &[]).await
}

async fn call_with(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
    headers: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

use quantum_share_core::{
    bytes_to_base64, fingerprint, generate_id, reply_token, token_hash, RequestKey,
};

fn classic(salt: bool) -> serde_json::Value {
    let mut v = serde_json::json!({
        "mode": "classic", "v": 2, "ciphertext": "Y3Q", "nonce": "bm9uY2U", "algorithm": "xchacha20-poly1305"
    });
    if salt {
        v["salt"] = "c2FsdA".into();
    }
    v
}

/// A secret's id and retrieval token, and the create body that goes with them.
struct NewSecret {
    id: String,
    auth: String,
    body: serde_json::Value,
}

fn new_secret(extra: serde_json::Value) -> NewSecret {
    let id = generate_id().unwrap();
    let token = bytes_to_base64(&[7u8; 32]);
    let mut body = serde_json::json!({
        "id": id,
        "retrieval_token_hash": token_hash(&token).unwrap(),
        "encrypted_data": classic(false),
        "expiration": 3600,
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    NewSecret {
        id,
        auth: format!("Bearer {token}"),
        body,
    }
}

async fn create_secret(app: &Router, extra: serde_json::Value) -> NewSecret {
    let s = new_secret(extra);
    let (status, created) = call(app, "POST", "/api/secrets", Some(s.body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["id"], s.id.as_str());
    s
}

/// A request's id, its owner and sender tokens, and its X-Wing key.
struct NewRequest {
    id: String,
    owner: String,
    sender: String,
}

fn request_body(extra: serde_json::Value) -> (serde_json::Value, String, String) {
    let key = RequestKey::generate().unwrap();
    let pk = key.public_key();
    let mut body = serde_json::json!({
        "v": 2,
        "public_key": bytes_to_base64(&pk),
        "collect_token_hash": token_hash(&key.collect_token()).unwrap(),
        "expiration": 86400,
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let owner = format!("Bearer {}", key.collect_token());
    let sender = format!("Bearer {}", reply_token(&fingerprint(&pk)).unwrap());
    (body, owner, sender)
}

async fn create_request(app: &Router, extra: serde_json::Value) -> NewRequest {
    let (body, owner, sender) = request_body(extra);
    let (s, created) = call(app, "POST", "/api/requests", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert!(created.get("token").is_none());
    NewRequest {
        id: created["id"].as_str().unwrap().to_string(),
        owner,
        sender,
    }
}

fn pqc_reply() -> serde_json::Value {
    serde_json::json!({
        "mode": "pqc", "v": 2, "ciphertext": "Y3Q", "nonce": "bm9uY2U", "kem_ciphertext": "a2Vt",
        "algorithm": "x-wing-xchacha20-poly1305"
    })
}

#[test]
fn accepts_only_preset_expirations() {
    for ok in ALLOWED_EXPIRATIONS {
        assert!(validate_expiration(ok).is_ok());
    }
    for bad in [0, -1, 60, 3599, 3601, 2_592_000] {
        assert!(validate_expiration(bad).is_err());
    }
}

#[test]
fn token_comparison() {
    assert!(tokens_match("abc", "abc"));
    assert!(!tokens_match("abc", "abd"));
    assert!(!tokens_match("abc", "abcd"));
    assert!(!tokens_match("", "a"));
}

#[test]
fn bearer_parsing() {
    let mut h = HeaderMap::new();
    assert_eq!(bearer_token(&h), None);
    h.insert("authorization", HeaderValue::from_static("Bearer t0k"));
    assert_eq!(bearer_token(&h), Some("t0k"));
    h.insert("authorization", HeaderValue::from_static("Basic t0k"));
    assert_eq!(bearer_token(&h), None);
}

#[test]
fn config_needs_public_url_for_email() {
    struct S(HashMap<&'static str, &'static str>);
    impl Settings for S {
        fn get(&self, name: &str) -> Option<String> {
            self.0.get(name).map(|v| v.to_string())
        }
    }
    let c = Config::from_settings("t", &S(HashMap::from([("RESEND_API_KEY", "k")])));
    assert!(c.email.is_none());
    assert_eq!(c.warnings.len(), 1);
    assert!(c.warnings[0].contains("PUBLIC_URL"));
    let c = Config::from_settings(
        "t",
        &S(HashMap::from([
            ("RESEND_API_KEY", "k"),
            ("PUBLIC_URL", "https://x.example/"),
        ])),
    );
    assert_eq!(c.public_url.as_deref(), Some("https://x.example"));
    assert!(c.warnings.is_empty());
    assert_eq!(
        c.email.unwrap().from,
        "Quantum Share <noreply@share.brainfish.ai>"
    );
    let c = Config::from_settings("t", &S(HashMap::from([("TURNSTILE_SITE_KEY", "s")])));
    assert!(c.turnstile.is_none());
    assert!(c.warnings[0].contains("TURNSTILE"));
    assert!(Config::from_settings("t", &S(HashMap::new()))
        .warnings
        .is_empty());
}

#[tokio::test]
async fn one_time_secret_opens_once() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let secret = create_secret(&app, serde_json::json!({})).await;
    let id = &secret.id;
    let auth = [("authorization", secret.auth.as_str())];

    let (s, status) = call_with(&app, "GET", &format!("/api/secrets/{id}"), None, &auth).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status["has_passphrase"], false);

    let (s, opened) = call_with(
        &app,
        "POST",
        &format!("/api/secrets/{id}/open"),
        None,
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(opened["encrypted_data"]["ciphertext"], "Y3Q");
    assert_eq!(opened["metadata"]["id"], id.as_str());
    assert_eq!(
        opened["metadata"]["expires_at"].as_i64().unwrap()
            - opened["metadata"]["created_at"].as_i64().unwrap(),
        3600,
        "recipients bind this lifetime into the associated data"
    );
    assert!(
        opened["metadata"].get("retrieval_token_hash").is_none(),
        "the token hash must not reach recipients"
    );

    let (s, err) = call_with(
        &app,
        "POST",
        &format!("/api/secrets/{id}/open"),
        None,
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(err["error"], "not_found");
}

#[tokio::test]
async fn secrets_need_their_retrieval_token() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let secret = create_secret(&app, serde_json::json!({})).await;
    let id = &secret.id;
    let wrong = format!("Bearer {}", bytes_to_base64(&[8u8; 32]));
    for headers in [
        vec![],
        vec![("authorization", wrong.as_str())],
        vec![("authorization", "Bearer not-a-token")],
    ] {
        let (s, _) = call_with(&app, "GET", &format!("/api/secrets/{id}"), None, &headers).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call_with(
            &app,
            "POST",
            &format!("/api/secrets/{id}/open"),
            None,
            &headers,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "a wrong token must not burn it");
    }
    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/secrets/{id}/open"),
        None,
        &[("authorization", &secret.auth)],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn concurrent_opens_of_a_one_time_secret_succeed_once() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let secret = create_secret(&app, serde_json::json!({ "one_time": true })).await;
    let uri = format!("/api/secrets/{}/open", secret.id);
    let opens = (0..25).map(|_| {
        let app = app.clone();
        let uri = uri.clone();
        let auth = secret.auth.clone();
        tokio::spawn(async move {
            call_with(&app, "POST", &uri, None, &[("authorization", &auth)])
                .await
                .0
        })
    });
    let mut ok = 0;
    for h in opens {
        match h.await.unwrap() {
            StatusCode::OK => ok += 1,
            StatusCode::NOT_FOUND => {}
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(ok, 1);
}

#[tokio::test]
async fn multi_view_secret_and_validation() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let secret = create_secret(
        &app,
        serde_json::json!({
            "encrypted_data": classic(true), "expiration": 604800, "one_time": false, "is_file": true
        }),
    )
    .await;
    let id = &secret.id;
    let auth = [("authorization", secret.auth.as_str())];
    for _ in 0..2 {
        let (s, _) = call_with(
            &app,
            "POST",
            &format!("/api/secrets/{id}/open"),
            None,
            &auth,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    let (_, status) = call_with(&app, "GET", &format!("/api/secrets/{id}"), None, &auth).await;
    assert_eq!(status["has_passphrase"], true);
    assert_eq!(status["is_file"], true);

    let (s, err) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(new_secret(serde_json::json!({ "expiration": 60 })).body),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_expiration");
}

#[tokio::test]
async fn create_checks_ids_tokens_and_format() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let secret = create_secret(&app, serde_json::json!({})).await;

    // The same id again.
    let (s, err) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(new_secret(serde_json::json!({ "id": secret.id })).body),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(err["error"], "id_taken");

    let mut v1 = classic(false);
    v1.as_object_mut().unwrap().remove("v");
    let cases = [
        (serde_json::json!({ "id": "short" }), "invalid_id"),
        (serde_json::json!({ "id": null }), "outdated_client"),
        (
            serde_json::json!({ "retrieval_token_hash": null }),
            "outdated_client",
        ),
        (
            serde_json::json!({ "retrieval_token_hash": "abc" }),
            "invalid_token_hash",
        ),
        (
            serde_json::json!({ "encrypted_data": v1 }),
            "outdated_client",
        ),
        (
            serde_json::json!({ "encrypted_data": pqc_reply() }),
            "invalid_payload",
        ),
    ];
    for (extra, code) in cases {
        let (s, err) = call(&app, "POST", "/api/secrets", Some(new_secret(extra).body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{code}");
        assert_eq!(err["error"], code);
    }
}

#[tokio::test]
async fn secrets_stored_before_tokens_still_open() {
    let backend = MemoryBackend::default();
    let app = router(backend.clone(), Config::default(), None);
    let id = generate_id().unwrap();
    let meta = SecretMetadata {
        id: id.clone(),
        mode: EncryptionMode::Classic,
        has_passphrase: false,
        expires_at: backend.now() + 3600,
        one_time: true,
        is_file: false,
        file_name: None,
        file_size: None,
        created_at: backend.now(),
        retrieval_token_hash: None,
        requires_human_check: false,
    };
    let mut v1 = classic(false);
    v1.as_object_mut().unwrap().remove("v");
    let body = serde_json::json!({ "encrypted_data": v1, "metadata": meta });
    backend
        .put_secret(&meta, Bytes::from(body.to_string()))
        .await
        .unwrap();

    let (s, _) = call(&app, "GET", &format!("/api/secrets/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, opened) = call(&app, "POST", &format!("/api/secrets/{id}/open"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(opened["encrypted_data"].get("v").is_none());
}

#[tokio::test]
async fn request_reply_collect() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let r = create_request(&app, serde_json::json!({})).await;
    let id = &r.id;
    let owner = [("authorization", r.owner.as_str())];
    let sender = [("authorization", r.sender.as_str())];

    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &owner,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Without the token from the link's fingerprint, the request is invisible.
    let (s, _) = call(&app, "GET", &format!("/api/requests/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": pqc_reply() })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // The owner's token can see it but not answer it.
    let (s, _) = call_with(&app, "GET", &format!("/api/requests/{id}"), None, &owner).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": pqc_reply() })),
        &owner,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, view) = call_with(&app, "GET", &format!("/api/requests/{id}"), None, &sender).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(view["fulfilled"], false);

    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": classic(false) })),
        &sender,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut v1_reply = pqc_reply();
    v1_reply["v"] = 1.into();
    let (s, err) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": v1_reply })),
        &sender,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "outdated_client");

    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": pqc_reply(), "is_file": true })),
        &sender,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": pqc_reply() })),
        &sender,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (_, status) = call_with(&app, "GET", &format!("/api/requests/{id}"), None, &owner).await;
    assert_eq!(status["fulfilled"], true);

    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &sender,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "the sender can't collect");
    let (s, reply) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &owner,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(reply["is_file"], true);
    let (s, _) = call_with(&app, "GET", &format!("/api/requests/{id}"), None, &owner).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn slack_secrets_require_turnstile() {
    let app = router(MemoryBackend::default(), Config::default(), None);

    // Create a secret marked as slack_post_intended
    let s = new_secret(serde_json::json!({"slack_post_intended": true}));
    let (status, created_val) = call(&app, "POST", "/api/secrets", Some(s.body.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let created: CreateSecretResponse = serde_json::from_value(created_val).unwrap();

    // Verify metadata shows requires_human_check
    let headers = &[("authorization", s.auth.as_str())];
    let (status, status_val) = call_with(
        &app,
        "GET",
        &format!("/api/secrets/{}", created.id),
        None,
        headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let status: SecretStatus = serde_json::from_value(status_val).unwrap();
    assert!(
        status.requires_human_check,
        "Slack secrets should require human check"
    );

    // Try to open without Turnstile token - should fail
    let (status, body) = call_with(
        &app,
        "POST",
        &format!("/api/secrets/{}/open", created.id),
        None,
        headers,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "Open should fail without Turnstile"
    );
    let error_str = body.to_string();
    assert!(
        error_str.contains("turnstile") || error_str.contains("token"),
        "Error should mention Turnstile or token: {error_str}"
    );

    // Verify secret not consumed (since open failed)
    let (status, _) = call_with(
        &app,
        "GET",
        &format!("/api/secrets/{}", created.id),
        None,
        headers,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Secret should still exist after failed open"
    );
}

#[tokio::test]
async fn non_slack_secrets_dont_require_turnstile() {
    let app = router(MemoryBackend::default(), Config::default(), None);

    // Create a regular secret (slack_post_intended defaults to false)
    let s = new_secret(serde_json::json!({}));
    let (status, created_val) = call(&app, "POST", "/api/secrets", Some(s.body.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let created: CreateSecretResponse = serde_json::from_value(created_val).unwrap();

    // Verify status shows requires_human_check = false
    let headers = &[("authorization", s.auth.as_str())];
    let (status, status_val) = call_with(
        &app,
        "GET",
        &format!("/api/secrets/{}", created.id),
        None,
        headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let status: SecretStatus = serde_json::from_value(status_val).unwrap();
    assert!(
        !status.requires_human_check,
        "Non-Slack secrets should not require human check"
    );

    // Can open without Turnstile token
    let (status, _) = call_with(
        &app,
        "POST",
        &format!("/api/secrets/{}/open", created.id),
        None,
        headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Should open without Turnstile");
}

#[tokio::test]
async fn create_request_checks_key_and_format() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let (mut low_order, _, _) = request_body(serde_json::json!({}));
    let mut pk =
        quantum_share_core::base64_to_bytes(low_order["public_key"].as_str().unwrap()).unwrap();
    let n = pk.len();
    pk[n - 32..].fill(0);
    low_order["public_key"] = bytes_to_base64(&pk).into();

    // v1 keys are the same length as X-Wing keys; `v` is what tells them apart. These bytes fail
    // the ML-KEM-768 modulus check.
    let not_ml_kem = bytes_to_base64(&[0xffu8; 1216]);
    let cases = [
        (
            request_body(serde_json::json!({ "v": null })).0,
            "outdated_client",
        ),
        (
            request_body(serde_json::json!({ "collect_token_hash": null })).0,
            "outdated_client",
        ),
        (
            request_body(serde_json::json!({ "public_key": not_ml_kem })).0,
            "invalid_public_key",
        ),
        (low_order, "invalid_public_key"),
    ];
    for (body, code) in cases {
        let (s, err) = call(&app, "POST", "/api/requests", Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{code}");
        assert_eq!(err["error"], code);
    }
}

#[tokio::test]
async fn requests_from_before_v2_can_be_collected_but_not_answered() {
    let backend = MemoryBackend::default();
    let app = router(backend.clone(), Config::default(), None);
    let id = generate_id().unwrap();
    let legacy: StoredRequest = serde_json::from_value(serde_json::json!({
        "request": {
            "request_id": id, "public_key": "a2V5",
            "created_at": backend.now(), "expires_at": backend.now() + 3600
        },
        "token": "legacy-token"
    }))
    .unwrap();
    assert_eq!(legacy.v, 1);
    backend.put_request(&legacy, None).await.unwrap();

    let (s, view) = call(&app, "GET", &format!("/api/requests/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(view["public_key"], "a2V5");
    let (s, err) = call(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({ "encrypted_data": pqc_reply() })),
    )
    .await;
    assert_eq!(s, StatusCode::GONE);
    assert_eq!(err["error"], "outdated_request");
    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &[("authorization", "Bearer wrong")],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call_with(
        &app,
        "DELETE",
        &format!("/api/requests/{id}"),
        None,
        &[("authorization", "Bearer legacy-token")],
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn email_is_unavailable_without_config() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let (_, config) = call(&app, "GET", "/api/config", None).await;
    assert_eq!(config["email"], false);
    assert_eq!(config["public_url"], serde_json::Value::Null);
    let secret = create_secret(&app, serde_json::json!({})).await;
    let (s, err) = call_with(
        &app,
        "POST",
        &format!("/api/secrets/{}/email", secret.id),
        Some(serde_json::json!({ "to": "a@example.com" })),
        &[("authorization", &secret.auth)],
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err["error"], "email_unavailable");
    let (body, _, _) = request_body(serde_json::json!({ "notify_email": "a@example.com" }));
    let (s, _) = call(&app, "POST", "/api/requests", Some(body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn emailed_link_has_no_key_unless_asked() {
    let backend = MemoryBackend::default();
    let app = router(backend.clone(), email_config(), None);
    let (_, config) = call(&app, "GET", "/api/config", None).await;
    assert_eq!(config["email"], true);
    assert_eq!(
        config["public_url"],
        email_config().public_url.unwrap().as_str()
    );
    let secret = create_secret(&app, serde_json::json!({})).await;
    let id = &secret.id;
    let uri = format!("/api/secrets/{id}/email");
    let auth = [("authorization", secret.auth.as_str())];

    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "emailing needs the retrieval token"
    );
    let (s, _) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com, b@example.com" })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com", "key": "not a key!" })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, _) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (s, _) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com", "key": key })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);

    let sent: Vec<serde_json::Value> = backend
        .inner
        .lock()
        .unwrap()
        .outbound
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(sent.len(), 2);
    let link = format!("https://share.example.com/s/{id}");
    assert!(sent[0]["text"].as_str().unwrap().contains(&link));
    assert!(!sent[0]["text"].as_str().unwrap().contains('#'));
    assert!(sent[1]["text"]
        .as_str()
        .unwrap()
        .contains(&format!("{link}#{key}")));
    assert_eq!(sent[0]["to"][0], "a@example.com");

    // The third email uses up the per-secret budget.
    let (s, _) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, err) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err["error"], "rate_limited");

    // The opened secret can't be emailed.
    call_with(
        &app,
        "POST",
        &format!("/api/secrets/{id}/open"),
        None,
        &auth,
    )
    .await;
    let (s, _) = call_with(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reply_notifies_the_requester_once() {
    let backend = MemoryBackend::default();
    let app = router(backend.clone(), email_config(), None);
    let r = create_request(
        &app,
        serde_json::json!({ "notify_email": "me@example.com" }),
    )
    .await;
    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{}/reply", r.id),
        Some(serde_json::json!({ "encrypted_data": pqc_reply() })),
        &[("authorization", &r.sender)],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let m = backend.inner.lock().unwrap();
    assert_eq!(m.outbound.len(), 1);
    let sent: serde_json::Value = serde_json::from_slice(&m.outbound[0].body).unwrap();
    assert_eq!(sent["to"][0], "me@example.com");
    assert_eq!(sent["subject"], "Someone replied to your request");
    assert!(sent["text"]
        .as_str()
        .unwrap()
        .contains("https://share.example.com/request"));
    assert!(m.requests[&r.id].1.is_none(), "address kept after sending");
}

#[tokio::test]
async fn rate_limit_and_turnstile() {
    let backend = MemoryBackend {
        rate_limit: Some(1),
        ..Default::default()
    };
    let app = router(backend, Config::default(), None);
    let (s, _) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(new_secret(serde_json::json!({})).body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(new_secret(serde_json::json!({})).body),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    let config = Config {
        turnstile: Some(TurnstileConfig {
            secret_key: "s".into(),
            site_key: "site".into(),
            verify_url: "https://challenges.test/siteverify".into(),
        }),
        ..Config::default()
    };
    let refusing = router(MemoryBackend::default(), config.clone(), None);
    let (_, c) = call(&refusing, "GET", "/api/config", None).await;
    assert_eq!(c["turnstile_site_key"], "site");
    let body = new_secret(serde_json::json!({})).body;
    let (s, err) = call(&refusing, "POST", "/api/secrets", Some(body.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "turnstile_failed");
    let (s, _) = call_with(
        &refusing,
        "POST",
        "/api/secrets",
        Some(body.clone()),
        &[("cf-turnstile-response", "tok")],
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let passing = router(
        MemoryBackend {
            turnstile_ok: true,
            ..Default::default()
        },
        config,
        None,
    );
    let (s, _) = call_with(
        &passing,
        "POST",
        "/api/secrets",
        Some(body),
        &[("cf-turnstile-response", "tok")],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
}

#[tokio::test]
async fn api_responses_are_not_cached_or_indexed() {
    let app = router(MemoryBackend::default(), Config::default(), None);
    let res = app
        .oneshot(
            Request::get("/api/secrets/nope")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(res.headers()["cache-control"], "no-store");
    assert_eq!(res.headers()["x-robots-tag"], "noindex, nofollow");
}

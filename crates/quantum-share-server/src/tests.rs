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
            return Err(ApiError::internal("id collision"));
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

fn classic(salt: bool) -> serde_json::Value {
    let mut v = serde_json::json!({
        "mode": "classic", "ciphertext": "Y3Q", "nonce": "bm9uY2U", "algorithm": "XChaCha20-Poly1305"
    });
    if salt {
        v["salt"] = "c2FsdA".into();
    }
    v
}

fn public_key() -> String {
    let (pk, _) = quantum_share_core::pqc::generate_hybrid_keypair().unwrap();
    quantum_share_core::utils::bytes_to_base64(&pk.to_bytes())
}

fn pqc_reply() -> serde_json::Value {
    serde_json::json!({
        "mode": "pqc", "ciphertext": "Y3Q", "nonce": "bm9uY2U", "ml_kem_ciphertext": "a2Vt",
        "ephemeral_x25519_public": "eDI1NTE5", "algorithm": "ML-KEM-768+X25519"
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
    let app = router(MemoryBackend::default(), Config::default());
    let (s, created) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(serde_json::json!({
            "encrypted_data": classic(false), "expiration": 3600
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(created["one_time"], true);
    let id = created["id"].as_str().unwrap();

    let (s, status) = call(&app, "GET", &format!("/api/secrets/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status["has_passphrase"], false);

    let (s, opened) = call(&app, "POST", &format!("/api/secrets/{id}/open"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(opened["encrypted_data"]["ciphertext"], "Y3Q");
    assert_eq!(opened["metadata"]["id"], id);

    let (s, err) = call(&app, "POST", &format!("/api/secrets/{id}/open"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(err["error"], "not_found");
}

#[tokio::test]
async fn concurrent_opens_of_a_one_time_secret_succeed_once() {
    let app = router(MemoryBackend::default(), Config::default());
    let (_, created) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(serde_json::json!({
            "encrypted_data": classic(false), "expiration": 3600, "one_time": true
        })),
    )
    .await;
    let uri = format!("/api/secrets/{}/open", created["id"].as_str().unwrap());
    let opens = (0..25).map(|_| {
        let app = app.clone();
        let uri = uri.clone();
        tokio::spawn(async move { call(&app, "POST", &uri, None).await.0 })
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
    let app = router(MemoryBackend::default(), Config::default());
    let (_, created) = call(&app, "POST", "/api/secrets", Some(serde_json::json!({
        "encrypted_data": classic(true), "expiration": 604800, "one_time": false, "is_file": true
    }))).await;
    let id = created["id"].as_str().unwrap();
    for _ in 0..2 {
        let (s, _) = call(&app, "POST", &format!("/api/secrets/{id}/open"), None).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (_, status) = call(&app, "GET", &format!("/api/secrets/{id}"), None).await;
    assert_eq!(status["has_passphrase"], true);
    assert_eq!(status["is_file"], true);

    let (s, err) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(serde_json::json!({
            "encrypted_data": classic(false), "expiration": 60
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_expiration");
}

#[tokio::test]
async fn request_reply_collect() {
    let app = router(MemoryBackend::default(), Config::default());
    let (s, created) = call(
        &app,
        "POST",
        "/api/requests",
        Some(serde_json::json!({
            "public_key": public_key(), "expiration": 86400
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();
    let auth = format!("Bearer {token}");

    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, _) = call(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({
            "encrypted_data": classic(false)
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, _) = call(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({
            "encrypted_data": pqc_reply(), "is_file": true
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = call(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({
            "encrypted_data": pqc_reply()
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (_, status) = call(&app, "GET", &format!("/api/requests/{id}"), None).await;
    assert_eq!(status["fulfilled"], true);

    let (s, _) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &[("authorization", "Bearer wrong")],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, reply) = call_with(
        &app,
        "POST",
        &format!("/api/requests/{id}/collect"),
        None,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(reply["is_file"], true);
    let (s, _) = call(&app, "GET", &format!("/api/requests/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn email_is_unavailable_without_config() {
    let app = router(MemoryBackend::default(), Config::default());
    let (_, config) = call(&app, "GET", "/api/config", None).await;
    assert_eq!(config["email"], false);
    assert_eq!(config["public_url"], serde_json::Value::Null);
    let (_, created) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(serde_json::json!({
            "encrypted_data": classic(false), "expiration": 3600
        })),
    )
    .await;
    let (s, err) = call(
        &app,
        "POST",
        &format!("/api/secrets/{}/email", created["id"].as_str().unwrap()),
        Some(serde_json::json!({ "to": "a@example.com" })),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err["error"], "email_unavailable");
    let (s, _) = call(
        &app,
        "POST",
        "/api/requests",
        Some(serde_json::json!({
            "public_key": public_key(), "expiration": 3600, "notify_email": "a@example.com"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn emailed_link_has_no_key_unless_asked() {
    let backend = MemoryBackend::default();
    let app = router(backend.clone(), email_config());
    let (_, config) = call(&app, "GET", "/api/config", None).await;
    assert_eq!(config["email"], true);
    assert_eq!(
        config["public_url"],
        email_config().public_url.unwrap().as_str()
    );
    let (_, created) = call(
        &app,
        "POST",
        "/api/secrets",
        Some(serde_json::json!({
            "encrypted_data": classic(false), "expiration": 3600
        })),
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/api/secrets/{id}/email");

    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com, b@example.com" })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com", "key": "not a key!" })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com", "key": key })),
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
    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, err) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err["error"], "rate_limited");

    // The opened secret can't be emailed.
    call(&app, "POST", &format!("/api/secrets/{id}/open"), None).await;
    let (s, _) = call(
        &app,
        "POST",
        &uri,
        Some(serde_json::json!({ "to": "a@example.com" })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reply_notifies_the_requester_once() {
    let backend = MemoryBackend::default();
    let app = router(backend.clone(), email_config());
    let (_, created) = call(
        &app,
        "POST",
        "/api/requests",
        Some(serde_json::json!({
            "public_key": public_key(), "expiration": 3600, "notify_email": "me@example.com"
        })),
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let (s, _) = call(
        &app,
        "POST",
        &format!("/api/requests/{id}/reply"),
        Some(serde_json::json!({
            "encrypted_data": pqc_reply()
        })),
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
    assert!(m.requests[id].1.is_none(), "address kept after sending");
}

#[tokio::test]
async fn rate_limit_and_turnstile() {
    let backend = MemoryBackend {
        rate_limit: Some(1),
        ..Default::default()
    };
    let app = router(backend, Config::default());
    let body = serde_json::json!({ "encrypted_data": classic(false), "expiration": 3600 });
    let (s, _) = call(&app, "POST", "/api/secrets", Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = call(&app, "POST", "/api/secrets", Some(body.clone())).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    let config = Config {
        turnstile: Some(TurnstileConfig {
            secret_key: "s".into(),
            site_key: "site".into(),
            verify_url: "https://challenges.test/siteverify".into(),
        }),
        ..Config::default()
    };
    let refusing = router(MemoryBackend::default(), config.clone());
    let (_, c) = call(&refusing, "GET", "/api/config", None).await;
    assert_eq!(c["turnstile_site_key"], "site");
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
    let app = router(MemoryBackend::default(), Config::default());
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

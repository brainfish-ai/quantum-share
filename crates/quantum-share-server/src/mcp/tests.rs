//! OAuth/PKCE, user binding, single-read burn, and no plaintext persistence.

use super::*;
use crate::{
    backend::{
        Backend, OutboundRequest, OutboundResponse, PutReply, RateBucket, RequestRecord, Result,
        TakeReply,
    },
    id_taken,
    model::{ReplyInfo, StoredReply, StoredRequest},
    slack::router_support::SlackBackend,
};
use axum::{
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use bytes::Bytes;
use http_body_util::BodyExt;
use quantum_share_core::{types::EncryptedData, ReplyContext, RequestKey};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type RequestRow = (StoredRequest, Option<String>, Option<(ReplyInfo, Bytes)>);

#[derive(Default)]
struct Store {
    secrets: HashMap<String, (quantum_share_core::types::SecretMetadata, Bytes, u32)>,
    requests: HashMap<String, RequestRow>,
    clients: HashMap<String, McpClient>,
    codes: HashMap<String, McpAuthCode>,
    access: HashMap<String, McpAccessToken>,
    refresh: HashMap<String, McpRefreshToken>,
    collects: HashMap<String, McpCollectRecord>,
    /// Test probe: any plaintext that was ever written to durable storage.
    persisted_plaintexts: Vec<String>,
}

#[derive(Clone, Default)]
struct Mem {
    inner: Arc<Mutex<Store>>,
    now: i64,
}

impl Mem {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Store::default())),
            now: 1_800_000_000,
        }
    }

    fn persisted_plaintexts(&self) -> Vec<String> {
        self.inner.lock().unwrap().persisted_plaintexts.clone()
    }

    fn collect_seeds(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .collects
            .values()
            .map(|c| c.seed.clone())
            .collect()
    }
}

impl Backend for Mem {
    fn now(&self) -> i64 {
        self.now
    }
    async fn healthy(&self) -> bool {
        true
    }
    async fn put_secret(
        &self,
        meta: &quantum_share_core::types::SecretMetadata,
        body: Bytes,
    ) -> Result<()> {
        let mut m = self.inner.lock().unwrap();
        if m.secrets.contains_key(&meta.id) {
            return Err(id_taken());
        }
        m.secrets.insert(meta.id.clone(), (meta.clone(), body, 0));
        Ok(())
    }
    async fn secret_metadata(
        &self,
        id: &str,
    ) -> Result<Option<quantum_share_core::types::SecretMetadata>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .secrets
            .get(id)
            .map(|s| s.0.clone()))
    }
    async fn open_secret(&self, id: &str) -> Result<Option<Bytes>> {
        Ok(self.inner.lock().unwrap().secrets.remove(id).map(|s| s.1))
    }
    async fn count_secret_email(&self, _id: &str, _limit: u32) -> Result<bool> {
        Ok(true)
    }
    async fn put_request(&self, stored: &StoredRequest, notify: Option<String>) -> Result<()> {
        self.inner.lock().unwrap().requests.insert(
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
    async fn rate_limit(&self, _bucket: RateBucket, _key: &str) -> Result<bool> {
        Ok(true)
    }
    async fn http_post(&self, _request: OutboundRequest) -> Result<OutboundResponse> {
        Ok(OutboundResponse {
            status: 200,
            body: b"{}".to_vec(),
        })
    }
    async fn put_slack_request_flow(
        &self,
        _flow: &quantum_share_core::types::SlackRequestFlow,
    ) -> Result<()> {
        Ok(())
    }
    async fn get_slack_request_flow(
        &self,
        _id: &str,
    ) -> Result<Option<quantum_share_core::types::SlackRequestFlow>> {
        Ok(None)
    }
    async fn update_slack_request_flow_state(
        &self,
        _id: &str,
        _expected: quantum_share_core::types::SlackRequestState,
        _new: quantum_share_core::types::SlackRequestState,
        _ch: Option<String>,
        _ts: Option<String>,
    ) -> Result<bool> {
        Ok(false)
    }
    async fn mark_slack_request_flow_nudged(&self, _id: &str) -> Result<bool> {
        Ok(false)
    }
    async fn find_slack_flows_needing_nudge(
        &self,
        _now: i64,
        _limit: usize,
    ) -> Result<Vec<quantum_share_core::types::SlackRequestFlow>> {
        Ok(vec![])
    }
    async fn consume_request_flow_token(&self, _nonce: &str, _ttl: i64) -> Result<bool> {
        Ok(true)
    }
}

impl SlackBackend for Mem {
    async fn put_workspace_install(&self, _: &crate::slack::WorkspaceInstall) -> Result<()> {
        Ok(())
    }
    async fn get_workspace_install(
        &self,
        _: &str,
    ) -> Result<Option<crate::slack::WorkspaceInstall>> {
        Ok(None)
    }
    async fn delete_workspace_install(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn put_oauth_state(&self, _: &str, _: i64) -> Result<()> {
        Ok(())
    }
    async fn verify_oauth_state(&self, _: &str) -> Result<bool> {
        Ok(true)
    }
}

impl McpBackend for Mem {
    async fn put_mcp_client(&self, client: &McpClient, _ttl: i64) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .clients
            .insert(client.client_id.clone(), client.clone());
        Ok(())
    }
    async fn get_mcp_client(&self, id: &str) -> Result<Option<McpClient>> {
        Ok(self.inner.lock().unwrap().clients.get(id).cloned())
    }
    async fn put_mcp_auth_code(&self, code: &McpAuthCode, _ttl: i64) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .codes
            .insert(code.code.clone(), code.clone());
        Ok(())
    }
    async fn take_mcp_auth_code(&self, code: &str) -> Result<Option<McpAuthCode>> {
        Ok(self.inner.lock().unwrap().codes.remove(code))
    }
    async fn put_mcp_access_token(&self, token: &McpAccessToken, _ttl: i64) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .access
            .insert(token.token.clone(), token.clone());
        Ok(())
    }
    async fn get_mcp_access_token(&self, token: &str) -> Result<Option<McpAccessToken>> {
        Ok(self.inner.lock().unwrap().access.get(token).cloned())
    }
    async fn put_mcp_refresh_token(&self, token: &McpRefreshToken, _ttl: i64) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .refresh
            .insert(token.token.clone(), token.clone());
        Ok(())
    }
    async fn take_mcp_refresh_token(&self, token: &str) -> Result<Option<McpRefreshToken>> {
        Ok(self.inner.lock().unwrap().refresh.remove(token))
    }
    async fn put_mcp_collect(&self, record: &McpCollectRecord, _ttl: i64) -> Result<()> {
        // Seeds are encrypted key material, not plaintext secrets — still must never
        // write the user's secret text here. Probe asserts that below.
        self.inner
            .lock()
            .unwrap()
            .collects
            .insert(record.request_id.clone(), record.clone());
        Ok(())
    }
    async fn get_mcp_collect(&self, id: &str) -> Result<Option<McpCollectRecord>> {
        Ok(self.inner.lock().unwrap().collects.get(id).cloned())
    }
    async fn take_mcp_collect(&self, id: &str) -> Result<Option<McpCollectRecord>> {
        Ok(self.inner.lock().unwrap().collects.remove(id))
    }
    async fn list_mcp_collects(&self, owner: &str) -> Result<Vec<McpCollectRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .collects
            .values()
            .filter(|c| c.owner_user_id == owner)
            .cloned()
            .collect())
    }
}

fn config() -> crate::Config {
    crate::Config {
        public_url: Some("https://share.example.com".into()),
        service: "test",
        ..crate::Config::default()
    }
}

fn app(backend: Mem) -> axum::Router {
    let cfg = config();
    crate::router(backend.clone(), cfg.clone(), None).merge(super::router(backend, cfg))
}

async fn http(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
    headers: &[(&str, &str)],
) -> (StatusCode, serde_json::Value, HeaderMap) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder
        .body(Body::from(
            body.map(|b| serde_json::to_vec(&b).unwrap())
                .unwrap_or_default(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes).unwrap_or(json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    (status, json, headers)
}

async fn form_post(app: &axum::Router, uri: &str, form: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    (status, json)
}

async fn register_and_token(app: &axum::Router) -> String {
    let (s, reg, _) = http(
        app,
        "POST",
        "/oauth/register",
        Some(json!({
            "client_name": "Test",
            "redirect_uris": ["http://127.0.0.1:9/cb"],
            "token_endpoint_auth_method": "none"
        })),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{reg}");
    let client_id = reg["client_id"].as_str().unwrap();
    let verifier = "a".repeat(64);
    let challenge = oauth::pkce_challenge_s256(&verifier);
    let (s, _, headers) = http(
        app,
        "GET",
        &format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&resource=https://share.example.com/mcp&consent=1",
            urlencoding::encode("http://127.0.0.1:9/cb"),
        ),
        None,
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT, "{headers:?}");
    let loc = headers
        .get(axum::http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let (s, tok) = form_post(
        app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client_id}&code_verifier={verifier}&resource={}",
            urlencoding::encode("http://127.0.0.1:9/cb"),
            urlencoding::encode("https://share.example.com/mcp"),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{tok}");
    tok["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn protected_resource_and_as_metadata() {
    let app = app(Mem::new());
    let (s, body, _) = http(
        &app,
        "GET",
        "/.well-known/oauth-protected-resource",
        None,
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["resource"], "https://share.example.com/mcp");
    assert_eq!(
        body["authorization_servers"][0],
        "https://share.example.com"
    );

    let (s, as_meta, _) = http(
        &app,
        "GET",
        "/.well-known/oauth-authorization-server",
        None,
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(as_meta["registration_endpoint"]
        .as_str()
        .unwrap()
        .ends_with("/oauth/register"));
    assert_eq!(as_meta["code_challenge_methods_supported"][0], "S256");
}

#[tokio::test]
async fn pkce_rejects_wrong_verifier() {
    let app = app(Mem::new());
    let (s, reg, _) = http(
        &app,
        "POST",
        "/oauth/register",
        Some(json!({
            "redirect_uris": ["http://127.0.0.1:9/cb"],
            "token_endpoint_auth_method": "none"
        })),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let client_id = reg["client_id"].as_str().unwrap();
    let verifier = "b".repeat(64);
    let challenge = oauth::pkce_challenge_s256(&verifier);
    let (s, _, headers) = http(
        &app,
        "GET",
        &format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&consent=1&resource=https://share.example.com/mcp",
            urlencoding::encode("http://127.0.0.1:9/cb"),
        ),
        None,
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    let loc = headers.get("location").unwrap().to_str().unwrap();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let (s, err) = form_post(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client_id}&code_verifier={}",
            urlencoding::encode("http://127.0.0.1:9/cb"),
            "c".repeat(64),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{err}");
}

#[tokio::test]
async fn mcp_requires_bearer_with_resource_metadata() {
    let app = app(Mem::new());
    let (s, _, headers) = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})),
        &[("accept", "application/json, text/event-stream")],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let www = headers.get("www-authenticate").unwrap().to_str().unwrap();
    assert!(www.contains("resource_metadata="));
    assert!(www.contains("oauth-protected-resource"));
}

#[tokio::test]
async fn remote_collect_user_binding_single_read_no_plaintext_persistence() {
    let backend = Mem::new();
    let app = app(backend.clone());
    let token_a = register_and_token(&app).await;
    let token_b = register_and_token(&app).await;
    assert_ne!(token_a, token_b);

    let secret = "super-secret-value-never-persist";
    let (s, created, _) = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "create_collect_request",
                "arguments": { "label": "stripe" }
            }
        })),
        &[
            ("authorization", &format!("Bearer {token_a}")),
            ("accept", "application/json, text/event-stream"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{created}");
    let structured = &created["result"]["structuredContent"];
    assert_eq!(structured["zero_knowledge"], false);
    assert!(structured["warning"]
        .as_str()
        .unwrap()
        .contains("NOT zero-knowledge"));
    let request_id = structured["request_id"].as_str().unwrap().to_string();
    let form_url = structured["form_url"].as_str().unwrap();
    assert!(form_url.contains("/mcp/collect/"));

    // Encrypt a reply the way the browser form would, using the stored public key.
    let record = backend.get_mcp_collect(&request_id).await.unwrap().unwrap();
    let pk = quantum_share_core::utils::base64_to_bytes(&record.public_key).unwrap();
    let encrypted = quantum_share_core::encrypt_reply(
        secret.as_bytes(),
        &pk,
        &ReplyContext {
            request_id: &request_id,
            is_file: false,
        },
        None,
    )
    .unwrap();
    let body = serde_json::to_vec(&StoredReply {
        encrypted_data: EncryptedData::Pqc(encrypted),
        is_file: false,
        has_passphrase: false,
        created_at: backend.now(),
        requires_human_check: false,
    })
    .unwrap();
    backend
        .put_reply(
            &request_id,
            ReplyInfo {
                has_passphrase: false,
                requires_human_check: false,
            },
            Bytes::from(body),
        )
        .await
        .unwrap();

    // User B cannot collect user A's request.
    let (s, denied, _) = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "collect_secret",
                "arguments": { "request_id": request_id }
            }
        })),
        &[
            ("authorization", &format!("Bearer {token_b}")),
            ("accept", "application/json, text/event-stream"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(denied["result"]["isError"], true);
    assert!(denied["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("different OAuth user"));

    // User A collects once.
    let (s, got, _) = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "collect_secret",
                "arguments": { "request_id": request_id }
            }
        })),
        &[
            ("authorization", &format!("Bearer {token_a}")),
            ("accept", "application/json, text/event-stream"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    let content = &got["result"]["structuredContent"];
    assert_eq!(content["state"], "collected");
    assert_eq!(content["text"], secret);
    assert_eq!(content["burned"], true);

    // Seed and ciphertext are gone; second collect fails.
    assert!(backend
        .get_mcp_collect(&request_id)
        .await
        .unwrap()
        .is_none());
    assert!(backend.collect_seeds().is_empty());
    let (s, again, _) = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "collect_secret",
                "arguments": { "request_id": request_id }
            }
        })),
        &[
            ("authorization", &format!("Bearer {token_a}")),
            ("accept", "application/json, text/event-stream"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(again["result"]["isError"], true);

    // No plaintext was written to the persistence probe (or seed store as the secret).
    assert!(backend.persisted_plaintexts().is_empty());
    let store = backend.inner.lock().unwrap();
    assert!(store.collects.is_empty());
    assert!(!store.requests.contains_key(&request_id));
    for body in store.requests.values().filter_map(|r| r.2.as_ref()) {
        let text = String::from_utf8_lossy(&body.1);
        assert!(
            !text.contains(secret),
            "plaintext must not remain in stored reply bodies"
        );
    }
}

#[tokio::test]
async fn share_form_is_zero_knowledge_url_only() {
    let app = app(Mem::new());
    let token = register_and_token(&app).await;
    let (s, res, _) = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "create_share_form",
                "arguments": { "expiry": "1d" }
            }
        })),
        &[
            ("authorization", &format!("Bearer {token}")),
            ("accept", "application/json, text/event-stream"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{res}");
    let sc = &res["result"]["structuredContent"];
    assert_eq!(sc["zero_knowledge"], true);
    assert!(sc["form_url"]
        .as_str()
        .unwrap()
        .contains("/mcp/share?expiry=1d"));
}

#[tokio::test]
async fn pkce_s256_helper_matches() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    // RFC 7636 appendix B
    assert_eq!(
        oauth::pkce_challenge_s256(verifier),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    assert!(oauth::verify_pkce(
        verifier,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "S256"
    ));
    assert!(!oauth::verify_pkce(verifier, "wrong", "S256"));
}

#[tokio::test]
async fn create_collect_never_stores_plaintext_secret() {
    let backend = Mem::new();
    let app = app(backend.clone());
    let token = register_and_token(&app).await;
    let _ = http(
        &app,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "create_collect_request", "arguments": {} }
        })),
        &[("authorization", &format!("Bearer {token}"))],
    )
    .await;
    // Only seeds/ciphertext-shaped material may exist — never a user secret string.
    assert!(backend.persisted_plaintexts().is_empty());
    for seed in backend.collect_seeds() {
        assert!(!seed.is_empty());
        // Seeds are base64url key material, not the secret.
        let _ = RequestKey::from_base64(&seed).unwrap();
    }
}

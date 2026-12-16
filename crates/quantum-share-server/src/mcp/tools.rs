//! MCP tools for the hosted remote server.
//!
//! Secrets are never accepted as tool arguments. Share returns a browser form URL
//! (zero-knowledge). Collect creates a labelled remote request whose seed lives on
//! the server; plaintext exists only in memory at retrieval time.

use crate::{
    backend::{Backend, TakeReply},
    error::ApiError,
    model::StoredRequest,
};
use quantum_share_core::{
    types::{EncryptedData, RecipientRequest, FORMAT_V2},
    utils::{bytes_to_base64, generate_id},
    ReplyContext, ReplyKey, RequestKey,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{
    oauth::{McpAccessToken, McpBackend, McpCollectRecord},
    McpState, REMOTE_COLLECT_TTL_SECS,
};

const NOT_ZK: &str =
    "NOT zero-knowledge: the Quantum Share server holds a decryption key for this \
request and decrypts the reply in memory when you collect it. Plaintext is never stored, logged \
or cached, and the ciphertext is burned on first retrieval. Only your OAuth-authenticated account \
can collect it. For zero-knowledge collect (keys only on your machine), use local `qshare mcp`.";

pub fn tool_list() -> Value {
    json!([
        {
            "name": "create_share_form",
            "description": "Return a browser form URL so the user can share a secret. \
    The user types the secret in the browser; it is encrypted client-side before upload \
    (zero-knowledge — the server never sees plaintext or the link key). The share link is \
    shown only in the browser. Do NOT ask the user to paste the secret into chat. \
    Optional expiry: \"1h\" (default), \"1d\", or \"1w\".",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expiry": {
                        "type": "string",
                        "enum": ["1h", "1d", "1w"],
                        "description": "How long the link works if nobody opens it."
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "Share via browser form (zero-knowledge)",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "create_collect_request",
            "description": "Create a form link so someone can send a secret to the agent. \
    NOT zero-knowledge: the server holds the request's private key and will decrypt the reply \
    in memory when collect_secret is called. Plaintext is never stored. Bound to your OAuth \
    user; single-read; expires in at most 1 hour. Tell the sender the form is NOT zero-knowledge. \
    For zero-knowledge requests, use local `qshare mcp` instead.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": {
                        "type": "string",
                        "description": "Short label for your own tracking (not shown on the form)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "Request a secret (remote collect, NOT zero-knowledge)",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "collect_secret",
            "description": "Retrieve a secret submitted to a remote collect request, once. \
    NOT zero-knowledge: decryption happens in server memory; plaintext is returned to you and \
    never stored. The reply is burned on this call. Only the OAuth user who created the request \
    can collect it. Returns waiting if nobody has replied yet.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "description": "The request_id from create_collect_request."
                    }
                },
                "required": ["request_id"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Collect secret (one time, NOT zero-knowledge)",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "list_collect_requests",
            "description": "List this account's open remote-collect requests and whether each \
    has a reply waiting. Returns no secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "title": "List remote collect requests",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        }
    ])
}

pub async fn call_tool<B: Backend + McpBackend>(
    state: &McpState<B>,
    auth: &McpAccessToken,
    name: &str,
    arguments: &Value,
) -> Result<Value, String> {
    match name {
        "create_share_form" => create_share_form(state, arguments),
        "create_collect_request" => create_collect_request(state, auth, arguments).await,
        "collect_secret" => collect_secret(state, auth, arguments).await,
        "list_collect_requests" => list_collect_requests(state, auth).await,
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn create_share_form<B>(state: &McpState<B>, arguments: &Value) -> Result<Value, String> {
    if arguments
        .as_object()
        .is_some_and(|o| o.keys().any(|k| k != "expiry"))
    {
        return Err("unknown argument; only expiry is allowed".into());
    }
    let expiry = arguments
        .get("expiry")
        .and_then(|v| v.as_str())
        .unwrap_or("1h");
    if !matches!(expiry, "1h" | "1d" | "1w") {
        return Err("expiry must be 1h, 1d or 1w".into());
    }
    let form_url = format!(
        "{}/mcp/share?expiry={}",
        state.public_url,
        urlencoding::encode(expiry)
    );
    Ok(json!({
        "form_url": form_url,
        "zero_knowledge": true,
        "note": "Open the form_url in a browser. Type the secret there — never in chat. \
    Encryption happens in the browser; the share link (with the key after #) stays in the browser. \
    The Quantum Share server never sees the plaintext or the link key."
    }))
}

async fn create_collect_request<B: Backend + McpBackend>(
    state: &McpState<B>,
    auth: &McpAccessToken,
    arguments: &Value,
) -> Result<Value, String> {
    if arguments
        .as_object()
        .is_some_and(|o| o.keys().any(|k| k != "label"))
    {
        return Err("unknown argument; only label is allowed".into());
    }
    let label = arguments
        .get("label")
        .and_then(|v| v.as_str())
        .map(|s| s.chars().take(120).collect::<String>());

    let key = RequestKey::generate().map_err(|e| e.to_string())?;
    let seed = Zeroizing::new(bytes_to_base64(key.seed()));
    let public_key = bytes_to_base64(&key.public_key());
    let collect_token_hash =
        quantum_share_core::token_hash(&key.collect_token()).map_err(|e| e.to_string())?;
    let fp = quantum_share_core::fingerprint(&key.public_key());
    let reply_token = quantum_share_core::reply_token(&fp).map_err(|e| e.to_string())?;
    let reply_token_hash =
        quantum_share_core::token_hash(&reply_token).map_err(|e| e.to_string())?;
    let id = generate_id().map_err(|e| e.to_string())?;
    let now = state.backend.now();
    let expires_at = now + REMOTE_COLLECT_TTL_SECS;

    let stored = StoredRequest {
        request: RecipientRequest {
            request_id: id.clone(),
            public_key: public_key.clone(),
            created_at: now,
            expires_at,
        },
        v: FORMAT_V2,
        token: None,
        collect_token_hash: Some(collect_token_hash),
        reply_token_hash: Some(reply_token_hash),
    };
    state
        .backend
        .put_request(&stored, None)
        .await
        .map_err(api_err)?;

    let record = McpCollectRecord {
        request_id: id.clone(),
        owner_user_id: auth.user_id.clone(),
        seed: seed.to_string(),
        public_key,
        expires_at,
        label,
        created_at: now,
    };
    state
        .backend
        .put_mcp_collect(&record, REMOTE_COLLECT_TTL_SECS)
        .await
        .map_err(api_err)?;

    let form_url = format!("{}/mcp/collect/{id}#{fp}", state.public_url);

    Ok(json!({
        "request_id": id,
        "form_url": form_url,
        "fingerprint": quantum_share_core::format_fingerprint(&fp),
        "expires_at": expires_at,
        "zero_knowledge": false,
        "warning": NOT_ZK,
        "note": "Send form_url to the person who has the secret. Their browser encrypts to \
    this request's public key. Call collect_secret with request_id when they have submitted. \
    Expiry is 1 hour."
    }))
}

async fn collect_secret<B: Backend + McpBackend>(
    state: &McpState<B>,
    auth: &McpAccessToken,
    arguments: &Value,
) -> Result<Value, String> {
    let request_id = arguments
        .get("request_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "request_id is required".to_string())?;
    if arguments
        .as_object()
        .is_some_and(|o| o.keys().any(|k| k != "request_id"))
    {
        return Err("unknown argument; only request_id is allowed".into());
    }

    let Some(record) = state
        .backend
        .get_mcp_collect(request_id)
        .await
        .map_err(api_err)?
    else {
        return Err(
            "no remote-collect request with that id for this deployment (expired or unknown)"
                .into(),
        );
    };
    if record.owner_user_id != auth.user_id {
        return Err("this collect request belongs to a different OAuth user".into());
    }
    if record.expires_at <= state.backend.now() {
        let _ = state.backend.take_mcp_collect(request_id).await;
        let _ = state.backend.delete_request(request_id).await;
        return Err("this collect request has expired".into());
    }

    match state
        .backend
        .take_reply(request_id)
        .await
        .map_err(api_err)?
    {
        TakeReply::Pending => Ok(json!({
            "state": "waiting",
            "zero_knowledge": false,
            "note": "Nobody has submitted a secret yet. The request is unchanged; try again later."
        })),
        TakeReply::NotFound => Err("this collect request is gone or already collected".into()),
        TakeReply::Reply(body) => {
            // Remove the seed before decrypting so a crash after decrypt cannot leave
            // both plaintext-capable material and a recoverable path.
            let Some(taken) = state
                .backend
                .take_mcp_collect(request_id)
                .await
                .map_err(api_err)?
            else {
                return Err("collect metadata missing; ciphertext was already burned".into());
            };
            if taken.owner_user_id != auth.user_id {
                return Err("this collect request belongs to a different OAuth user".into());
            }

            let seed = Zeroizing::new(taken.seed);
            let plaintext = decrypt_reply_in_memory(request_id, &body, &seed)?;
            // `plaintext` is Zeroizing and drops at end of scope; never log it.
            let text = match std::str::from_utf8(&plaintext) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    return Err(
                        "the reply was a file or binary; remote collect only returns text. \
Ask them to resend as text, or use local qshare mcp."
                            .into(),
                    );
                }
            };
            Ok(json!({
                "state": "collected",
                "text": text,
                "burned": true,
                "zero_knowledge": false,
                "warning": NOT_ZK,
                "note": "ONE TIME: the reply was deleted from the server as it was collected. \
            Do not repeat the secret unless the user asks."
            }))
        }
    }
}

/// Decrypts a stored collect reply body in memory. Caller must hold Zeroizing seed.
fn decrypt_reply_in_memory(
    request_id: &str,
    body: &[u8],
    seed_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let reply: crate::model::StoredReply =
        serde_json::from_slice(body).map_err(|_| "stored reply was not valid JSON".to_string())?;
    if reply.is_file {
        return Err("the reply was a file; remote collect only returns text secrets".into());
    }
    let EncryptedData::Pqc(encrypted) = reply.encrypted_data else {
        return Err("reply is not a PQC envelope".into());
    };
    let key = RequestKey::from_base64(seed_b64).map_err(|e| e.to_string())?;
    let ctx = ReplyContext {
        request_id,
        is_file: false,
    };
    quantum_share_core::decrypt_reply(&encrypted, ReplyKey::XWing(&key), &ctx, None)
        .map_err(|_| "cannot decrypt reply (wrong key or damaged ciphertext)".to_string())
}

async fn list_collect_requests<B: Backend + McpBackend>(
    state: &McpState<B>,
    auth: &McpAccessToken,
) -> Result<Value, String> {
    let records = state
        .backend
        .list_mcp_collects(&auth.user_id)
        .await
        .map_err(api_err)?;
    let mut out = Vec::new();
    for r in records {
        if r.expires_at <= state.backend.now() {
            continue;
        }
        let fulfilled = match state.backend.get_request(&r.request_id).await {
            Ok(Some(rec)) => rec.reply.is_some(),
            _ => false,
        };
        out.push(json!({
            "request_id": r.request_id,
            "label": r.label,
            "expires_at": r.expires_at,
            "state": if fulfilled { "ready" } else { "waiting" },
            "zero_knowledge": false,
        }));
    }
    Ok(json!({
        "requests": out,
        "warning": NOT_ZK,
    }))
}

fn api_err(e: ApiError) -> String {
    match e {
        ApiError::NotFound => "not found".into(),
        ApiError::Unauthorized => "unauthorized".into(),
        ApiError::Conflict(_, msg) | ApiError::BadRequest(_, msg) | ApiError::Forbidden(_, msg) => {
            msg
        }
        ApiError::Gone(_, msg) => msg,
        ApiError::TooManyRequests => "rate limited".into(),
        ApiError::Unavailable(_, msg) => msg,
        ApiError::Storage(_) | ApiError::Internal(_) => "internal error".into(),
    }
}

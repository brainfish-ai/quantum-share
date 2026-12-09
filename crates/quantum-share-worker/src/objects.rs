//! Durable Objects: one per secret and one per request.
//!
//! Each object holds metadata, expiry, counters and small ciphertexts, and decides every
//! state change for its secret or request. A Durable Object handles one event at a time and
//! closes its input gate while storage calls are in flight, so a read followed by a delete
//! in one handler can't interleave with a second open. That is what makes burn-after-read
//! atomic. Large ciphertexts live in R2; objects only hold their keys.

use quantum_share_core::types::SecretMetadata;
use quantum_share_server::model::{ReplyInfo, StoredRequest};
use serde::{Deserialize, Serialize};
use worker::{durable_object, Bucket, DurableObject, Env, Request, Response, Result, State};

pub const BUCKET: &str = "BUCKET";

/// Where a ciphertext body lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Blob {
    Inline(String),
    R2(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SecretOp {
    Create { meta: SecretMetadata, blob: Blob },
    Meta,
    Open,
    CountEmail { limit: u32 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RequestOp {
    Create {
        stored: StoredRequest,
        notify_email: Option<String>,
    },
    Get,
    Reply {
        info: ReplyInfo,
        blob: Blob,
    },
    Take,
    Delete,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyOutcome {
    Stored { notify_email: Option<String> },
    AlreadyFulfilled,
    NotFound,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeOutcome {
    Reply(Blob),
    Pending,
    NotFound,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OpenOutcome {
    pub blob: Option<Blob>,
    /// True when this open deleted a one-time secret, so its R2 body must go too.
    pub burned: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RequestView {
    pub stored: StoredRequest,
    pub reply: Option<ReplyInfo>,
}

/// Stored under `CLEANUP`: an R2 key to delete on the next alarm, kept after a burn so a
/// crash between the burn and the R2 delete can't leave ciphertext behind.
const CLEANUP: &str = "cleanup";
/// Retry delay for R2 cleanup after a burn.
const CLEANUP_DELAY_MS: i64 = 60_000;

fn now_ms() -> i64 {
    worker::Date::now().as_millis() as i64
}

fn conflict() -> Result<Response> {
    Response::error("exists", 409)
}

async fn delete_r2(bucket: &Bucket, blob: Option<&Blob>) -> Result<()> {
    if let Some(Blob::R2(key)) = blob {
        bucket.delete(key.clone()).await?;
    }
    Ok(())
}

/// Clears an object's state, leaving only an R2 key for the alarm to delete if one exists.
async fn burn(state: &State, blob: Option<Blob>) -> Result<()> {
    let storage = state.storage();
    storage.delete_all().await?;
    match blob {
        Some(Blob::R2(key)) => {
            storage.put(CLEANUP, key).await?;
            storage.set_alarm(now_ms() + CLEANUP_DELAY_MS).await?;
        }
        _ => storage.delete_alarm().await?,
    }
    Ok(())
}

/// Shared alarm: delete any R2 body, then everything else, unless the object is still live.
async fn expire(
    state: &State,
    env: &Env,
    expires_at: Option<i64>,
    blob: Option<Blob>,
) -> Result<()> {
    let storage = state.storage();
    if let Some(expires_at) = expires_at {
        if expires_at * 1000 > now_ms() {
            storage.set_alarm(expires_at * 1000).await?;
            return Ok(());
        }
    }
    let bucket = env.bucket(BUCKET)?;
    delete_r2(&bucket, blob.as_ref()).await?;
    if let Some(key) = storage.get::<String>(CLEANUP).await? {
        bucket.delete(key).await?;
    }
    storage.delete_all().await?;
    storage.delete_alarm().await?;
    Ok(())
}

#[durable_object]
pub struct SecretObject {
    state: State,
    env: Env,
}

impl SecretObject {
    async fn live_meta(&self) -> Result<Option<SecretMetadata>> {
        let meta: Option<SecretMetadata> = self.state.storage().get("meta").await?;
        Ok(meta.filter(|m| m.expires_at * 1000 > now_ms()))
    }
}

impl DurableObject for SecretObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let storage = self.state.storage();
        match req.json::<SecretOp>().await? {
            SecretOp::Create { meta, blob } => {
                if storage.get::<SecretMetadata>("meta").await?.is_some() {
                    return conflict();
                }
                let alarm = meta.expires_at * 1000;
                storage.put("meta", &meta).await?;
                storage.put("blob", &blob).await?;
                storage.set_alarm(alarm).await?;
                Response::empty().map(|r| r.with_status(201))
            }
            SecretOp::Meta => Response::from_json(&self.live_meta().await?),
            SecretOp::Open => {
                let Some(meta) = self.live_meta().await? else {
                    return Response::from_json(&OpenOutcome {
                        blob: None,
                        burned: false,
                    });
                };
                let blob: Option<Blob> = storage.get("blob").await?;
                if meta.one_time {
                    burn(&self.state, blob.clone()).await?;
                }
                Response::from_json(&OpenOutcome {
                    blob,
                    burned: meta.one_time,
                })
            }
            SecretOp::CountEmail { limit } => {
                if self.live_meta().await?.is_none() {
                    return Response::from_json(&false);
                }
                let sent: u32 = storage.get("emails").await?.unwrap_or(0);
                if sent >= limit {
                    return Response::from_json(&false);
                }
                storage.put("emails", sent + 1).await?;
                Response::from_json(&true)
            }
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let storage = self.state.storage();
        let meta: Option<SecretMetadata> = storage.get("meta").await?;
        let blob: Option<Blob> = storage.get("blob").await?;
        expire(&self.state, &self.env, meta.map(|m| m.expires_at), blob).await?;
        Response::ok("")
    }
}

#[durable_object]
pub struct RequestObject {
    state: State,
    env: Env,
}

impl RequestObject {
    async fn live(&self) -> Result<Option<StoredRequest>> {
        let stored: Option<StoredRequest> = self.state.storage().get("request").await?;
        Ok(stored.filter(|s| s.request.expires_at * 1000 > now_ms()))
    }
}

impl DurableObject for RequestObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let storage = self.state.storage();
        match req.json::<RequestOp>().await? {
            RequestOp::Create {
                stored,
                notify_email,
            } => {
                if storage.get::<StoredRequest>("request").await?.is_some() {
                    return conflict();
                }
                let alarm = stored.request.expires_at * 1000;
                storage.put("request", &stored).await?;
                if let Some(addr) = notify_email {
                    storage.put("notify", addr).await?;
                }
                storage.set_alarm(alarm).await?;
                Response::empty().map(|r| r.with_status(201))
            }
            RequestOp::Get => {
                let view = match self.live().await? {
                    Some(stored) => Some(RequestView {
                        stored,
                        reply: storage.get("reply_info").await?,
                    }),
                    None => None,
                };
                Response::from_json(&view)
            }
            RequestOp::Reply { info, blob } => {
                if self.live().await?.is_none() {
                    return Response::from_json(&ReplyOutcome::NotFound);
                }
                if storage.get::<ReplyInfo>("reply_info").await?.is_some() {
                    return Response::from_json(&ReplyOutcome::AlreadyFulfilled);
                }
                let notify_email: Option<String> = storage.get("notify").await?;
                storage.put("reply_info", info).await?;
                storage.put("reply", &blob).await?;
                storage.delete("notify").await?;
                Response::from_json(&ReplyOutcome::Stored { notify_email })
            }
            RequestOp::Take => {
                if self.live().await?.is_none() {
                    return Response::from_json(&TakeOutcome::NotFound);
                }
                let Some(blob) = storage.get::<Blob>("reply").await? else {
                    return Response::from_json(&TakeOutcome::Pending);
                };
                burn(&self.state, Some(blob.clone())).await?;
                Response::from_json(&TakeOutcome::Reply(blob))
            }
            RequestOp::Delete => {
                let blob: Option<Blob> = storage.get("reply").await?;
                burn(&self.state, blob.clone()).await?;
                Response::from_json(&blob)
            }
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let storage = self.state.storage();
        let stored: Option<StoredRequest> = storage.get("request").await?;
        let blob: Option<Blob> = storage.get("reply").await?;
        expire(
            &self.state,
            &self.env,
            stored.map(|s| s.request.expires_at),
            blob,
        )
        .await?;
        Response::ok("")
    }
}

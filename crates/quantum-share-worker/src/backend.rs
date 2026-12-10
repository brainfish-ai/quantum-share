use crate::objects::{
    Blob, OpenOutcome, ReplyOutcome, RequestOp, RequestView, SecretOp, TakeOutcome, BUCKET,
};
use bytes::Bytes;
use quantum_share_core::types::SecretMetadata;
use quantum_share_server::{
    backend::{
        Backend, OutboundRequest, OutboundResponse, PutReply, RateBucket, RequestRecord, Result,
        TakeReply,
    },
    error::ApiError,
    id_taken,
    model::{ReplyInfo, StoredRequest},
    Settings,
};
use serde::{de::DeserializeOwned, Serialize};
use std::future::Future;
use worker::{
    send::{SendFuture, SendWrapper},
    Env, Fetch, Headers, Method, Request, RequestInit,
};

/// Bodies up to this size stay in the Durable Object; larger ones go to R2.
pub const INLINE_MAX_BYTES: usize = 64 * 1024;

const SECRETS: &str = "SECRETS";
const REQUESTS: &str = "REQUESTS";

#[derive(Clone)]
pub struct WorkerBackend {
    pub(crate) env: SendWrapper<Env>,
}

impl WorkerBackend {
    pub fn new(env: Env) -> Self {
        Self {
            env: SendWrapper::new(env),
        }
    }
}

pub struct EnvSettings<'a>(pub &'a Env);

impl Settings for EnvSettings<'_> {
    fn get(&self, name: &str) -> Option<String> {
        self.0
            .secret(name)
            .map(|s| s.to_string())
            .or_else(|_| self.0.var(name).map(|v| v.to_string()))
            .ok()
    }
}

fn storage(e: worker::Error) -> ApiError {
    ApiError::storage(e)
}

/// Sends one operation to the Durable Object named `id` and decodes its JSON answer.
async fn call<T: DeserializeOwned>(
    env: &Env,
    binding: &str,
    id: &str,
    op: &impl Serialize,
) -> Result<(u16, Option<T>)> {
    let stub = env
        .durable_object(binding)
        .and_then(|ns| ns.get_by_name(id))
        .map_err(storage)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(serde_json::to_string(op)?.into()));
    let req = Request::new_with_init("https://object/", &init).map_err(storage)?;
    let mut res = stub.fetch_with_request(req).await.map_err(storage)?;
    let status = res.status_code();
    // Creates answer 201 with no body; anything else outside 200 carries no JSON either.
    if status != 200 {
        return Ok((status, None));
    }
    Ok((status, Some(res.json().await.map_err(storage)?)))
}

async fn store_blob(env: &Env, key: String, body: Bytes) -> Result<Blob> {
    if body.len() <= INLINE_MAX_BYTES {
        let text = String::from_utf8(body.to_vec()).map_err(ApiError::internal)?;
        return Ok(Blob::Inline(text));
    }
    let bucket = env.bucket(BUCKET).map_err(storage)?;
    bucket
        .put(key.clone(), body.to_vec())
        .execute()
        .await
        .map_err(storage)?;
    Ok(Blob::R2(key))
}

async fn discard_blob(env: &Env, blob: &Blob) {
    if let Blob::R2(key) = blob {
        if let Ok(bucket) = env.bucket(BUCKET) {
            let _ = bucket.delete(key.clone()).await;
        }
    }
}

/// Reads a body. With `consume`, also deletes it from R2; the object's alarm retries if this fails.
async fn load_blob(env: &Env, blob: Blob, consume: bool) -> Result<Option<Bytes>> {
    match blob {
        Blob::Inline(text) => Ok(Some(Bytes::from(text))),
        Blob::R2(key) => {
            let bucket = env.bucket(BUCKET).map_err(storage)?;
            let Some(object) = bucket.get(key.clone()).execute().await.map_err(storage)? else {
                return Ok(None);
            };
            let body = match object.body() {
                Some(b) => b.bytes().await.map_err(storage)?,
                None => return Ok(None),
            };
            if consume {
                bucket.delete(key).await.map_err(storage)?;
            }
            Ok(Some(Bytes::from(body)))
        }
    }
}

fn sendable<F: Future>(f: F) -> SendFuture<F> {
    SendFuture::new(f)
}

impl Backend for WorkerBackend {
    fn now(&self) -> i64 {
        (worker::Date::now().as_millis() / 1000) as i64
    }

    fn healthy(&self) -> impl Future<Output = bool> + Send {
        let ok = self.env.durable_object(SECRETS).is_ok() && self.env.bucket(BUCKET).is_ok();
        async move { ok }
    }

    fn put_secret(
        &self,
        meta: &SecretMetadata,
        body: Bytes,
    ) -> impl Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let meta = meta.clone();
        sendable(async move {
            // Clients choose secret ids, so a second upload with a taken id must not overwrite,
            // or on conflict delete, the first one's blob.
            let attempt = quantum_share_core::utils::generate_id()?;
            let blob = store_blob(&env, format!("secrets/{}/{attempt}", meta.id), body).await?;
            let (status, _) = call::<()>(
                &env,
                SECRETS,
                &meta.id.clone(),
                &SecretOp::Create {
                    meta,
                    blob: blob.clone(),
                },
            )
            .await?;
            if status != 201 {
                discard_blob(&env, &blob).await;
                if status == 409 {
                    return Err(id_taken());
                }
                return Err(ApiError::internal(format!(
                    "secret object returned {status}"
                )));
            }
            Ok(())
        })
    }

    fn secret_metadata(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Option<SecretMetadata>>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            let (_, meta) =
                call::<Option<SecretMetadata>>(&env, SECRETS, &id, &SecretOp::Meta).await?;
            Ok(meta.flatten())
        })
    }

    fn open_secret(&self, id: &str) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            let (_, outcome) = call::<OpenOutcome>(&env, SECRETS, &id, &SecretOp::Open).await?;
            match outcome {
                Some(OpenOutcome {
                    blob: Some(blob),
                    burned,
                }) => load_blob(&env, blob, burned).await,
                _ => Ok(None),
            }
        })
    }

    fn count_secret_email(
        &self,
        id: &str,
        limit: u32,
    ) -> impl Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            let (_, ok) = call::<bool>(&env, SECRETS, &id, &SecretOp::CountEmail { limit }).await?;
            Ok(ok.unwrap_or(false))
        })
    }

    fn put_request(
        &self,
        stored: &StoredRequest,
        notify_email: Option<String>,
    ) -> impl Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let stored = stored.clone();
        sendable(async move {
            let id = stored.request.request_id.clone();
            let (status, _) = call::<()>(
                &env,
                REQUESTS,
                &id,
                &RequestOp::Create {
                    stored,
                    notify_email,
                },
            )
            .await?;
            if status != 201 {
                return Err(ApiError::internal(format!(
                    "request object returned {status}"
                )));
            }
            Ok(())
        })
    }

    fn get_request(&self, id: &str) -> impl Future<Output = Result<Option<RequestRecord>>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            let (_, view) =
                call::<Option<RequestView>>(&env, REQUESTS, &id, &RequestOp::Get).await?;
            Ok(view.flatten().map(|v| RequestRecord {
                stored: v.stored,
                reply: v.reply,
            }))
        })
    }

    fn put_reply(
        &self,
        id: &str,
        info: ReplyInfo,
        body: Bytes,
    ) -> impl Future<Output = Result<PutReply>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            // A unique key per attempt, so a losing concurrent reply can't overwrite the winner's.
            let attempt = quantum_share_core::utils::generate_id()?;
            let blob = store_blob(&env, format!("replies/{id}/{attempt}"), body).await?;
            let (_, outcome) = call::<ReplyOutcome>(
                &env,
                REQUESTS,
                &id,
                &RequestOp::Reply {
                    info,
                    blob: blob.clone(),
                },
            )
            .await?;
            Ok(match outcome {
                Some(ReplyOutcome::Stored { notify_email }) => PutReply::Stored { notify_email },
                Some(ReplyOutcome::AlreadyFulfilled) => {
                    discard_blob(&env, &blob).await;
                    PutReply::AlreadyFulfilled
                }
                _ => {
                    discard_blob(&env, &blob).await;
                    PutReply::NotFound
                }
            })
        })
    }

    fn take_reply(&self, id: &str) -> impl Future<Output = Result<TakeReply>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            let (_, outcome) = call::<TakeOutcome>(&env, REQUESTS, &id, &RequestOp::Take).await?;
            Ok(match outcome {
                Some(TakeOutcome::Reply(blob)) => match load_blob(&env, blob, true).await? {
                    Some(body) => TakeReply::Reply(body),
                    None => TakeReply::NotFound,
                },
                Some(TakeOutcome::Pending) => TakeReply::Pending,
                _ => TakeReply::NotFound,
            })
        })
    }

    fn delete_request(&self, id: &str) -> impl Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let id = id.to_string();
        sendable(async move {
            let (_, blob) = call::<Option<Blob>>(&env, REQUESTS, &id, &RequestOp::Delete).await?;
            if let Some(Some(blob)) = blob {
                discard_blob(&env, &blob).await;
            }
            Ok(())
        })
    }

    fn rate_limit(
        &self,
        bucket: RateBucket,
        key: &str,
    ) -> impl Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let key = key.to_string();
        sendable(async move {
            let binding = match bucket {
                RateBucket::Create => "CREATE_LIMITER",
                RateBucket::Email => "EMAIL_LIMITER",
            };
            let limiter = env.rate_limiter(binding).map_err(storage)?;
            let outcome = limiter.limit(key).await.map_err(storage)?;
            Ok(outcome.success)
        })
    }

    fn http_post(
        &self,
        request: OutboundRequest,
    ) -> impl Future<Output = Result<OutboundResponse>> + Send {
        sendable(async move {
            let headers = Headers::new();
            for (name, value) in &request.headers {
                headers.set(name, value).map_err(ApiError::internal)?;
            }
            let body = worker::js_sys::Uint8Array::from(request.body.as_slice());
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(body.into()));
            let req = Request::new_with_init(&request.url, &init).map_err(ApiError::internal)?;
            let mut res = Fetch::Request(req).send().await.map_err(|e| {
                worker::console_warn!("outbound request failed: {e}");
                ApiError::Unavailable(
                    "upstream_unavailable",
                    "an upstream service is unavailable".into(),
                )
            })?;
            let status = res.status_code();
            let body = res.bytes().await.unwrap_or_default();
            Ok(OutboundResponse { status, body })
        })
    }

    fn put_slack_request_flow(
        &self,
        flow: &quantum_share_core::types::SlackRequestFlow,
    ) -> impl Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let flow = flow.clone();
        sendable(async move {
            let do_obj = env.durable_object("SLACK_FLOWS").map_err(storage)?;
            let do_stub = do_obj
                .id_from_name("singleton")
                .map_err(storage)?
                .get_stub()
                .map_err(storage)?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_body(Some(serde_json::to_string(&flow)?.into()));
            let req = Request::new_with_init("https://fake-host/put", &init).map_err(storage)?;
            let res = do_stub.fetch_with_request(req).await.map_err(storage)?;
            let status = res.status_code();
            if status != 200 && status != 201 {
                return Err(ApiError::storage("failed to store Slack flow"));
            }
            Ok(())
        })
    }

    fn get_slack_request_flow(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<quantum_share_core::types::SlackRequestFlow>>> + Send
    {
        let env = self.env.clone();
        let request_id = request_id.to_string();
        sendable(async move {
            let do_obj = env.durable_object("SLACK_FLOWS").map_err(storage)?;
            let do_stub = do_obj
                .id_from_name("singleton")
                .map_err(storage)?
                .get_stub()
                .map_err(storage)?;
            let init = RequestInit::new();
            let req =
                Request::new_with_init(&format!("https://fake-host/get?id={request_id}"), &init)
                    .map_err(storage)?;
            let mut res = do_stub.fetch_with_request(req).await.map_err(storage)?;
            let status = res.status_code();
            if status == 404 {
                return Ok(None);
            }
            if status != 200 {
                return Err(ApiError::storage("failed to get Slack flow"));
            }
            let flow = res.json().await.map_err(storage)?;
            Ok(Some(flow))
        })
    }

    fn update_slack_request_flow_state(
        &self,
        request_id: &str,
        expected_state: quantum_share_core::types::SlackRequestState,
        new_state: quantum_share_core::types::SlackRequestState,
        dm_channel: Option<String>,
        dm_ts: Option<String>,
    ) -> impl Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let request_id = request_id.to_string();
        sendable(async move {
            let do_obj = env.durable_object("SLACK_FLOWS").map_err(storage)?;
            let do_stub = do_obj
                .id_from_name("singleton")
                .map_err(storage)?
                .get_stub()
                .map_err(storage)?;
            #[derive(serde::Serialize)]
            struct UpdateReq {
                request_id: String,
                expected_state: quantum_share_core::types::SlackRequestState,
                new_state: quantum_share_core::types::SlackRequestState,
                dm_channel: Option<String>,
                dm_ts: Option<String>,
            }
            let mut init = RequestInit::new();
            init.with_method(Method::Post).with_body(Some(
                serde_json::to_string(&UpdateReq {
                    request_id,
                    expected_state,
                    new_state,
                    dm_channel,
                    dm_ts,
                })?
                .into(),
            ));
            let req =
                Request::new_with_init("https://fake-host/update_state", &init).map_err(storage)?;
            let mut res = do_stub.fetch_with_request(req).await.map_err(storage)?;
            let status = res.status_code();
            if status != 200 {
                return Err(ApiError::storage("failed to update Slack flow state"));
            }
            let updated: bool = res.json().await.map_err(storage)?;
            Ok(updated)
        })
    }

    fn mark_slack_request_flow_nudged(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let request_id = request_id.to_string();
        sendable(async move {
            let do_obj = env.durable_object("SLACK_FLOWS").map_err(storage)?;
            let do_stub = do_obj
                .id_from_name("singleton")
                .map_err(storage)?
                .get_stub()
                .map_err(storage)?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post);
            let req = Request::new_with_init(
                &format!("https://fake-host/mark_nudged?id={request_id}"),
                &init,
            )
            .map_err(storage)?;
            let mut res = do_stub.fetch_with_request(req).await.map_err(storage)?;
            let status = res.status_code();
            if status != 200 {
                return Err(ApiError::storage("failed to mark nudged"));
            }
            let marked: bool = res.json().await.map_err(storage)?;
            Ok(marked)
        })
    }

    fn find_slack_flows_needing_nudge(
        &self,
        now: i64,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<quantum_share_core::types::SlackRequestFlow>>> + Send {
        let env = self.env.clone();
        sendable(async move {
            let do_obj = env.durable_object("SLACK_FLOWS").map_err(storage)?;
            let do_stub = do_obj
                .id_from_name("singleton")
                .map_err(storage)?
                .get_stub()
                .map_err(storage)?;
            let init = RequestInit::new();
            let req = Request::new_with_init(
                &format!("https://fake-host/find_needing_nudge?now={now}&limit={limit}"),
                &init,
            )
            .map_err(storage)?;
            let mut res = do_stub.fetch_with_request(req).await.map_err(storage)?;
            let status = res.status_code();
            if status != 200 {
                return Err(ApiError::storage("failed to find flows needing nudge"));
            }
            let flows = res.json().await.map_err(storage)?;
            Ok(flows)
        })
    }

    fn consume_request_flow_token(
        &self,
        token_nonce: &str,
        ttl_seconds: i64,
    ) -> impl Future<Output = Result<bool>> + Send {
        let env = self.env.clone();
        let token_nonce = token_nonce.to_string();
        sendable(async move {
            let do_obj = env.durable_object("SLACK_FLOWS").map_err(storage)?;
            let do_stub = do_obj
                .id_from_name("singleton")
                .map_err(storage)?
                .get_stub()
                .map_err(storage)?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post);
            let req = Request::new_with_init(
                &format!("https://fake-host/consume_token?nonce={token_nonce}&ttl={ttl_seconds}"),
                &init,
            )
            .map_err(storage)?;
            let mut res = do_stub.fetch_with_request(req).await.map_err(storage)?;
            let status = res.status_code();
            if status != 200 {
                return Err(ApiError::storage("failed to consume token"));
            }
            let consumed: bool = res.json().await.map_err(storage)?;
            Ok(consumed)
        })
    }
}

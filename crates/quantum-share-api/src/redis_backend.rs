//! Redis backend implementation for Quantum Share API

use bytes::Bytes;
use fred::{prelude::*, types::scan::Scanner};
use futures_util::stream::TryStreamExt;
use quantum_share_core::types::SecretMetadata;
use quantum_share_server::{
    backend::{
        Backend, OutboundRequest, OutboundResponse, PutReply, RateBucket, RequestRecord, Result,
        TakeReply,
    },
    error::ApiError,
    model::{ReplyInfo, StoredRequest},
};

#[derive(Clone)]
pub struct RedisBackend {
    pub redis: Pool,
    pub http: reqwest::Client,
    /// Requests per client address per minute. Zero turns the limit off.
    pub create_per_minute: u32,
    pub email_per_minute: u32,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_secs() as i64
}

fn secret_key(id: &str) -> String {
    format!("secret:{id}")
}
fn secret_meta_key(id: &str) -> String {
    format!("secret:{id}:meta")
}
fn secret_emails_key(id: &str) -> String {
    format!("secret:{id}:emails")
}
fn request_key(id: &str) -> String {
    format!("request:{id}")
}
fn notify_key(id: &str) -> String {
    format!("request:{id}:notify")
}
fn reply_key(id: &str) -> String {
    format!("request:{id}:reply")
}
fn reply_info_key(id: &str) -> String {
    format!("request:{id}:reply_info")
}
fn slack_flow_key(request_id: &str) -> String {
    format!("slack:flow:{request_id}")
}

fn storage(e: fred::error::Error) -> ApiError {
    ApiError::storage(e)
}

impl RedisBackend {
    /// SET with expiry, only if the key is new. Returns whether it was set.
    async fn set_new(&self, key: String, value: impl Into<Value> + Send, ttl: i64) -> Result<bool> {
        if ttl <= 0 {
            return Err(ApiError::NotFound);
        }
        let set: Option<String> = self
            .redis
            .set(
                key,
                value,
                Some(Expiration::EX(ttl)),
                Some(SetOptions::NX),
                false,
            )
            .await
            .map_err(storage)?;
        Ok(set.is_some())
    }

    async fn ttl_of(&self, key: &str) -> Result<i64> {
        self.redis.ttl(key).await.map_err(storage)
    }
}

impl Backend for RedisBackend {
    fn now(&self) -> i64 {
        now()
    }

    async fn healthy(&self) -> bool {
        self.redis.ping::<String>(None).await.is_ok()
    }

    async fn put_secret(&self, meta: &SecretMetadata, body: Bytes) -> Result<()> {
        let ttl = meta.expires_at - now();
        if !self.set_new(secret_key(&meta.id), body, ttl).await? {
            return Err(quantum_share_server::id_taken());
        }
        let meta_json = serde_json::to_string(meta)?;
        self.set_new(secret_meta_key(&meta.id), meta_json, ttl)
            .await?;
        Ok(())
    }

    async fn secret_metadata(&self, id: &str) -> Result<Option<SecretMetadata>> {
        let json: Option<String> = self.redis.get(secret_meta_key(id)).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    /// One-time secrets are read and removed by a single GETDEL, so two opens can't both win.
    async fn open_secret(&self, id: &str) -> Result<Option<Bytes>> {
        let Some(meta) = self.secret_metadata(id).await? else {
            return Ok(None);
        };
        if !meta.one_time {
            return self.redis.get(secret_key(id)).await.map_err(storage);
        }
        let body: Option<Bytes> = self.redis.getdel(secret_key(id)).await.map_err(storage)?;
        if body.is_some() {
            let _: i64 = self
                .redis
                .del(vec![secret_meta_key(id), secret_emails_key(id)])
                .await
                .map_err(storage)?;
        }
        Ok(body)
    }

    async fn count_secret_email(&self, id: &str, limit: u32) -> Result<bool> {
        let key = secret_emails_key(id);
        let n: i64 = self.redis.incr(&key).await.map_err(storage)?;
        if n == 1 {
            let ttl = self.ttl_of(&secret_meta_key(id)).await?.max(1);
            let _: bool = self.redis.expire(&key, ttl, None).await.map_err(storage)?;
        }
        Ok(n <= i64::from(limit))
    }

    async fn put_request(
        &self,
        stored: &StoredRequest,
        notify_email: Option<String>,
    ) -> Result<()> {
        let id = &stored.request.request_id;
        let ttl = stored.request.expires_at - now();
        if !self
            .set_new(request_key(id), serde_json::to_string(stored)?, ttl)
            .await?
        {
            return Err(quantum_share_server::id_taken());
        }
        if let Some(addr) = notify_email {
            self.set_new(notify_key(id), addr, ttl).await?;
        }
        Ok(())
    }

    async fn get_request(&self, id: &str) -> Result<Option<RequestRecord>> {
        let (stored, info): (Option<String>, Option<String>) = self
            .redis
            .mget(vec![request_key(id), reply_info_key(id)])
            .await
            .map_err(storage)?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        Ok(Some(RequestRecord {
            stored: serde_json::from_str(&stored)?,
            reply: info.map(|i| serde_json::from_str(&i)).transpose()?,
        }))
    }

    async fn put_reply(&self, id: &str, info: ReplyInfo, body: Bytes) -> Result<PutReply> {
        let ttl = self.ttl_of(&request_key(id)).await?;
        if ttl <= 0 {
            return Ok(PutReply::NotFound);
        }
        if !self.set_new(reply_key(id), body, ttl).await? {
            return Ok(PutReply::AlreadyFulfilled);
        }
        self.set_new(reply_info_key(id), serde_json::to_string(&info)?, ttl)
            .await?;
        let notify_email = self.redis.getdel(notify_key(id)).await.map_err(storage)?;
        Ok(PutReply::Stored { notify_email })
    }

    async fn take_reply(&self, id: &str) -> Result<TakeReply> {
        let body: Option<Bytes> = self.redis.getdel(reply_key(id)).await.map_err(storage)?;
        let Some(body) = body else {
            let exists: i64 = self.redis.exists(request_key(id)).await.map_err(storage)?;
            return Ok(if exists > 0 {
                TakeReply::Pending
            } else {
                TakeReply::NotFound
            });
        };
        self.delete_request(id).await?;
        Ok(TakeReply::Reply(body))
    }

    async fn delete_request(&self, id: &str) -> Result<()> {
        let _: i64 = self
            .redis
            .del(vec![
                request_key(id),
                notify_key(id),
                reply_key(id),
                reply_info_key(id),
            ])
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn rate_limit(&self, bucket: RateBucket, key: &str) -> Result<bool> {
        let per_minute = match bucket {
            RateBucket::Create => self.create_per_minute,
            RateBucket::Email => self.email_per_minute,
        };
        if per_minute == 0 {
            return Ok(true);
        }
        let window = format!("ratelimit:{}:{key}:{}", bucket.name(), now() / 60);
        let n: i64 = self.redis.incr(&window).await.map_err(storage)?;
        if n == 1 {
            let _: bool = self
                .redis
                .expire(&window, 120, None)
                .await
                .map_err(storage)?;
        }
        Ok(n <= i64::from(per_minute))
    }

    async fn http_post(&self, request: OutboundRequest) -> Result<OutboundResponse> {
        let mut req = self.http.post(&request.url).body(request.body);
        for (name, value) in request.headers {
            req = req.header(name, value);
        }
        let res = req.send().await.map_err(|e| {
            tracing::warn!(error = %e.without_url(), "outbound request failed");
            ApiError::Unavailable(
                "upstream_unavailable",
                "an upstream service is unavailable".into(),
            )
        })?;
        let status = res.status().as_u16();
        let body = res.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        Ok(OutboundResponse { status, body })
    }

    async fn put_slack_request_flow(
        &self,
        flow: &quantum_share_core::types::SlackRequestFlow,
    ) -> Result<()> {
        let ttl = flow.expires_at - now();
        if !self
            .set_new(
                slack_flow_key(&flow.request_id),
                serde_json::to_string(flow)?,
                ttl,
            )
            .await?
        {
            return Err(quantum_share_server::id_taken());
        }
        Ok(())
    }

    async fn get_slack_request_flow(
        &self,
        request_id: &str,
    ) -> Result<Option<quantum_share_core::types::SlackRequestFlow>> {
        let json: Option<String> = self
            .redis
            .get(slack_flow_key(request_id))
            .await
            .map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn update_slack_request_flow_state(
        &self,
        request_id: &str,
        expected_state: quantum_share_core::types::SlackRequestState,
        new_state: quantum_share_core::types::SlackRequestState,
        dm_channel: Option<String>,
        dm_ts: Option<String>,
    ) -> Result<bool> {
        // Lua script for atomic compare-and-set on flow state
        // Returns 1 if updated, 0 if the expected state didn't match or key doesn't exist
        let script = r#"
            local key = KEYS[1]
            local expected_state = ARGV[1]
            local new_state = ARGV[2]
            local dm_channel = ARGV[3]
            local dm_ts = ARGV[4]
            local now = tonumber(ARGV[5])
            
            local json = redis.call('GET', key)
            if not json then
                return 0
            end
            
            local flow = cjson.decode(json)
            if flow.state ~= expected_state then
                return 0
            end
            
            flow.state = new_state
            if dm_channel ~= '' then
                if new_state == 'recipient_ready' then
                    flow.sender_dm_channel = dm_channel
                    if dm_ts ~= '' then
                        flow.sender_dm_ts = dm_ts
                    end
                else
                    flow.recipient_dm_channel = dm_channel
                    if dm_ts ~= '' then
                        flow.recipient_dm_ts = dm_ts
                    end
                end
            end
            
            local ttl = flow.expires_at - now
            if ttl > 0 then
                redis.call('SET', key, cjson.encode(flow), 'EX', ttl)
                return 1
            end
            return 0
        "#;

        let result: i64 = self
            .redis
            .eval(
                script,
                vec![slack_flow_key(request_id)],
                vec![
                    serde_json::to_string(&expected_state)?.trim_matches('"'),
                    serde_json::to_string(&new_state)?.trim_matches('"'),
                    dm_channel.as_deref().unwrap_or(""),
                    dm_ts.as_deref().unwrap_or(""),
                    &now().to_string(),
                ],
            )
            .await
            .map_err(storage)?;

        Ok(result == 1)
    }

    async fn mark_slack_request_flow_nudged(&self, request_id: &str) -> Result<bool> {
        // Lua script for atomic compare-and-set on nudged flag
        // Returns 1 if marked, 0 if already nudged or key doesn't exist
        let script = r#"
            local key = KEYS[1]
            local now = tonumber(ARGV[1])
            
            local json = redis.call('GET', key)
            if not json then
                return 0
            end
            
            local flow = cjson.decode(json)
            if flow.nudged then
                return 0
            end
            
            flow.nudged = true
            local ttl = flow.expires_at - now
            if ttl > 0 then
                redis.call('SET', key, cjson.encode(flow), 'EX', ttl)
                return 1
            end
            return 0
        "#;

        let result: i64 = self
            .redis
            .eval(
                script,
                vec![slack_flow_key(request_id)],
                vec![now().to_string()],
            )
            .await
            .map_err(storage)?;

        Ok(result == 1)
    }

    async fn find_slack_flows_needing_nudge(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<Vec<quantum_share_core::types::SlackRequestFlow>> {
        // Redis doesn't have native secondary index queries, so we scan keys
        // In production, this would be better with a proper index (e.g., via Redis Search)
        // For now, we scan slack:flow:* keys and filter in memory
        let mut scan_stream = self.redis.next().scan("slack:flow:*", Some(100), None);
        let mut flows = Vec::new();
        while let Some(mut page) = scan_stream.try_next().await.map_err(storage)? {
            if let Some(keys) = page.take_results() {
                let key_strings: Vec<String> = keys
                    .into_iter()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect();
                if key_strings.is_empty() {
                    continue;
                }
                let jsons: Vec<Option<String>> =
                    self.redis.mget(key_strings).await.map_err(storage)?;
                for json in jsons.into_iter().flatten() {
                    let json: String = json;
                    if let Ok(flow) =
                        serde_json::from_str::<quantum_share_core::types::SlackRequestFlow>(&json)
                    {
                        if !flow.nudged
                            && flow.nudge_due_at.is_some()
                            && flow.nudge_due_at.unwrap() <= now
                            && (flow.state == quantum_share_core::types::SlackRequestState::Created
                                || flow.state
                                    == quantum_share_core::types::SlackRequestState::SecretReady)
                        {
                            flows.push(flow);
                            if flows.len() >= limit {
                                return Ok(flows);
                            }
                        }
                    }
                }
            }
            page.next();
        }
        Ok(flows)
    }

    async fn consume_request_flow_token(
        &self,
        token_nonce: &str,
        ttl_seconds: i64,
    ) -> Result<bool> {
        let key = format!("token:{token_nonce}");
        // Try to set NX (only if not exists) with expiry
        let result: Option<String> = self
            .redis
            .set(
                &key,
                "1",
                Some(fred::types::Expiration::EX(ttl_seconds)),
                Some(fred::types::SetOptions::NX),
                false,
            )
            .await
            .map_err(storage)?;
        // If SET NX succeeded, result is "OK", meaning token was consumed
        Ok(result.is_some())
    }
}

impl quantum_share_server::slack::router_support::SlackBackend for RedisBackend {
    async fn put_workspace_install(
        &self,
        install: &quantum_share_server::slack::WorkspaceInstall,
    ) -> quantum_share_server::backend::Result<()> {
        let key = format!("slack:workspace:{}", install.team_id);
        let value = serde_json::to_string(install)?;

        // Store with 10 year TTL (workspace installs persist until uninstall)
        let _: () = self
            .redis
            .set(
                key,
                value,
                Some(fred::types::Expiration::EX(315360000)), // ~10 years
                None,
                false,
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn get_workspace_install(
        &self,
        team_id: &str,
    ) -> quantum_share_server::backend::Result<Option<quantum_share_server::slack::WorkspaceInstall>>
    {
        let key = format!("slack:workspace:{}", team_id);
        let json: Option<String> = self.redis.get(key).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn delete_workspace_install(
        &self,
        team_id: &str,
    ) -> quantum_share_server::backend::Result<()> {
        let key = format!("slack:workspace:{}", team_id);
        let _: i64 = self.redis.del(key).await.map_err(storage)?;
        Ok(())
    }

    async fn put_oauth_state(
        &self,
        state: &str,
        ttl_secs: i64,
    ) -> quantum_share_server::backend::Result<()> {
        let key = format!("slack:oauth:{}", state);
        let _: () = self
            .redis
            .set(
                key,
                "pending",
                Some(fred::types::Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn verify_oauth_state(&self, state: &str) -> quantum_share_server::backend::Result<bool> {
        let key = format!("slack:oauth:{}", state);
        // Atomic GETDEL - get the value and delete in one operation
        let result: Option<String> = self.redis.getdel(key).await.map_err(storage)?;
        Ok(result.is_some())
    }
}

impl quantum_share_server::mcp::McpBackend for RedisBackend {
    async fn put_mcp_client(
        &self,
        client: &quantum_share_server::mcp::McpClient,
        ttl_secs: i64,
    ) -> Result<()> {
        let key = format!("mcp:client:{}", client.client_id);
        let _: () = self
            .redis
            .set(
                key,
                serde_json::to_string(client)?,
                Some(Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn get_mcp_client(
        &self,
        client_id: &str,
    ) -> Result<Option<quantum_share_server::mcp::McpClient>> {
        let key = format!("mcp:client:{client_id}");
        let json: Option<String> = self.redis.get(key).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn put_mcp_auth_code(
        &self,
        code: &quantum_share_server::mcp::McpAuthCode,
        ttl_secs: i64,
    ) -> Result<()> {
        let key = format!("mcp:code:{}", code.code);
        let _: () = self
            .redis
            .set(
                key,
                serde_json::to_string(code)?,
                Some(Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn take_mcp_auth_code(
        &self,
        code: &str,
    ) -> Result<Option<quantum_share_server::mcp::McpAuthCode>> {
        let key = format!("mcp:code:{code}");
        let json: Option<String> = self.redis.getdel(key).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn put_mcp_access_token(
        &self,
        token: &quantum_share_server::mcp::McpAccessToken,
        ttl_secs: i64,
    ) -> Result<()> {
        let key = format!("mcp:access:{}", token.token);
        let _: () = self
            .redis
            .set(
                key,
                serde_json::to_string(token)?,
                Some(Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn get_mcp_access_token(
        &self,
        token: &str,
    ) -> Result<Option<quantum_share_server::mcp::McpAccessToken>> {
        let key = format!("mcp:access:{token}");
        let json: Option<String> = self.redis.get(key).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn put_mcp_refresh_token(
        &self,
        token: &quantum_share_server::mcp::McpRefreshToken,
        ttl_secs: i64,
    ) -> Result<()> {
        let key = format!("mcp:refresh:{}", token.token);
        let _: () = self
            .redis
            .set(
                key,
                serde_json::to_string(token)?,
                Some(Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn take_mcp_refresh_token(
        &self,
        token: &str,
    ) -> Result<Option<quantum_share_server::mcp::McpRefreshToken>> {
        let key = format!("mcp:refresh:{token}");
        let json: Option<String> = self.redis.getdel(key).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn put_mcp_collect(
        &self,
        record: &quantum_share_server::mcp::McpCollectRecord,
        ttl_secs: i64,
    ) -> Result<()> {
        let key = format!("mcp:collect:{}", record.request_id);
        let index = format!("mcp:collects:{}", record.owner_user_id);
        let _: () = self
            .redis
            .set(
                key,
                serde_json::to_string(record)?,
                Some(Expiration::EX(ttl_secs)),
                None,
                false,
            )
            .await
            .map_err(storage)?;
        let _: () = self
            .redis
            .sadd(index.clone(), &record.request_id)
            .await
            .map_err(storage)?;
        let _: () = self
            .redis
            .expire::<(), _>(index, ttl_secs, None)
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn get_mcp_collect(
        &self,
        request_id: &str,
    ) -> Result<Option<quantum_share_server::mcp::McpCollectRecord>> {
        let key = format!("mcp:collect:{request_id}");
        let json: Option<String> = self.redis.get(key).await.map_err(storage)?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    async fn take_mcp_collect(
        &self,
        request_id: &str,
    ) -> Result<Option<quantum_share_server::mcp::McpCollectRecord>> {
        let key = format!("mcp:collect:{request_id}");
        let json: Option<String> = self.redis.getdel(key).await.map_err(storage)?;
        let Some(json) = json else {
            return Ok(None);
        };
        let record: quantum_share_server::mcp::McpCollectRecord = serde_json::from_str(&json)?;
        let index = format!("mcp:collects:{}", record.owner_user_id);
        let _: () = self
            .redis
            .srem::<(), _, _>(index, request_id)
            .await
            .map_err(storage)?;
        Ok(Some(record))
    }

    async fn list_mcp_collects(
        &self,
        owner_user_id: &str,
    ) -> Result<Vec<quantum_share_server::mcp::McpCollectRecord>> {
        let index = format!("mcp:collects:{owner_user_id}");
        let ids: Vec<String> = self.redis.smembers(index).await.map_err(storage)?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(r) = self.get_mcp_collect(&id).await? {
                out.push(r);
            }
        }
        Ok(out)
    }
}

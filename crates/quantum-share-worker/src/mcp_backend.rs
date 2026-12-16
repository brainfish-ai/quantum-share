//! MCP OAuth / remote-collect storage on the McpObject Durable Object.

use crate::backend::WorkerBackend;
use crate::mcp_object::McpOp;
use quantum_share_server::{
    backend::Result,
    error::ApiError,
    mcp::{McpAccessToken, McpAuthCode, McpBackend, McpClient, McpCollectRecord, McpRefreshToken},
};
use serde::de::DeserializeOwned;
use worker::{Method, Request, RequestInit};

const MCP: &str = "MCP";
const MCP_ID: &str = "mcp";

async fn call<T: DeserializeOwned>(env: &worker::Env, op: &McpOp) -> Result<Option<T>> {
    let stub = env
        .durable_object(MCP)
        .and_then(|ns| ns.get_by_name(MCP_ID))
        .map_err(|e| ApiError::storage(format!("MCP DO: {e}")))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(serde_json::to_string(op)?.into()));
    let req = Request::new_with_init("https://mcp-object/", &init)
        .map_err(|e| ApiError::storage(format!("MCP request: {e}")))?;
    let mut res = stub
        .fetch_with_request(req)
        .await
        .map_err(|e| ApiError::storage(format!("MCP fetch: {e}")))?;
    let status = res.status_code();
    if status == 204 || status == 201 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(ApiError::storage(format!("MCP DO status {status}")));
    }
    // Empty body for put ops that return Response::empty() (200 with no JSON).
    let text = res
        .text()
        .await
        .map_err(|e| ApiError::storage(format!("MCP body: {e}")))?;
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&text)?))
}

async fn call_unit(env: &worker::Env, op: &McpOp) -> Result<()> {
    let _: Option<()> = call(env, op).await?;
    Ok(())
}

impl McpBackend for WorkerBackend {
    fn put_mcp_client(
        &self,
        client: &McpClient,
        ttl_secs: i64,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let client = client.clone();
        worker::send::SendFuture::new(async move {
            call_unit(&env, &McpOp::PutClient { client, ttl_secs }).await
        })
    }

    fn get_mcp_client(
        &self,
        client_id: &str,
    ) -> impl std::future::Future<Output = Result<Option<McpClient>>> + Send {
        let env = self.env.clone();
        let client_id = client_id.to_string();
        worker::send::SendFuture::new(
            async move { call(&env, &McpOp::GetClient { client_id }).await },
        )
    }

    fn put_mcp_auth_code(
        &self,
        code: &McpAuthCode,
        ttl_secs: i64,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let code = code.clone();
        worker::send::SendFuture::new(async move {
            call_unit(&env, &McpOp::PutAuthCode { code, ttl_secs }).await
        })
    }

    fn take_mcp_auth_code(
        &self,
        code: &str,
    ) -> impl std::future::Future<Output = Result<Option<McpAuthCode>>> + Send {
        let env = self.env.clone();
        let code = code.to_string();
        worker::send::SendFuture::new(
            async move { call(&env, &McpOp::TakeAuthCode { code }).await },
        )
    }

    fn put_mcp_access_token(
        &self,
        token: &McpAccessToken,
        ttl_secs: i64,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let token = token.clone();
        worker::send::SendFuture::new(async move {
            call_unit(&env, &McpOp::PutAccessToken { token, ttl_secs }).await
        })
    }

    fn get_mcp_access_token(
        &self,
        token: &str,
    ) -> impl std::future::Future<Output = Result<Option<McpAccessToken>>> + Send {
        let env = self.env.clone();
        let token = token.to_string();
        worker::send::SendFuture::new(
            async move { call(&env, &McpOp::GetAccessToken { token }).await },
        )
    }

    fn put_mcp_refresh_token(
        &self,
        token: &McpRefreshToken,
        ttl_secs: i64,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let token = token.clone();
        worker::send::SendFuture::new(async move {
            call_unit(&env, &McpOp::PutRefreshToken { token, ttl_secs }).await
        })
    }

    fn take_mcp_refresh_token(
        &self,
        token: &str,
    ) -> impl std::future::Future<Output = Result<Option<McpRefreshToken>>> + Send {
        let env = self.env.clone();
        let token = token.to_string();
        worker::send::SendFuture::new(async move {
            call(&env, &McpOp::TakeRefreshToken { token }).await
        })
    }

    fn put_mcp_collect(
        &self,
        record: &McpCollectRecord,
        ttl_secs: i64,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let env = self.env.clone();
        let record = record.clone();
        worker::send::SendFuture::new(async move {
            call_unit(&env, &McpOp::PutCollect { record, ttl_secs }).await
        })
    }

    fn get_mcp_collect(
        &self,
        request_id: &str,
    ) -> impl std::future::Future<Output = Result<Option<McpCollectRecord>>> + Send {
        let env = self.env.clone();
        let request_id = request_id.to_string();
        worker::send::SendFuture::new(
            async move { call(&env, &McpOp::GetCollect { request_id }).await },
        )
    }

    fn take_mcp_collect(
        &self,
        request_id: &str,
    ) -> impl std::future::Future<Output = Result<Option<McpCollectRecord>>> + Send {
        let env = self.env.clone();
        let request_id = request_id.to_string();
        worker::send::SendFuture::new(async move {
            call(&env, &McpOp::TakeCollect { request_id }).await
        })
    }

    fn list_mcp_collects(
        &self,
        owner_user_id: &str,
    ) -> impl std::future::Future<Output = Result<Vec<McpCollectRecord>>> + Send {
        let env = self.env.clone();
        let owner_user_id = owner_user_id.to_string();
        worker::send::SendFuture::new(async move {
            let list: Option<Vec<McpCollectRecord>> =
                call(&env, &McpOp::ListCollects { owner_user_id }).await?;
            Ok(list.unwrap_or_default())
        })
    }
}

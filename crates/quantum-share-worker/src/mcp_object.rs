//! Singleton Durable Object for MCP OAuth state and remote-collect metadata.
//!
//! Stores client registrations, auth codes, tokens and collect seeds. Plaintext
//! secrets are never written here — only ciphertext lives in RequestObject, and
//! seeds are deleted on collect.

use quantum_share_server::mcp::{
    McpAccessToken, McpAuthCode, McpClient, McpCollectRecord, McpRefreshToken,
};
use serde::{Deserialize, Serialize};
use worker::{durable_object, DurableObject, Env, Request, Response, Result, State};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpOp {
    PutClient {
        client: McpClient,
        ttl_secs: i64,
    },
    GetClient {
        client_id: String,
    },
    PutAuthCode {
        code: McpAuthCode,
        ttl_secs: i64,
    },
    TakeAuthCode {
        code: String,
    },
    PutAccessToken {
        token: McpAccessToken,
        ttl_secs: i64,
    },
    GetAccessToken {
        token: String,
    },
    PutRefreshToken {
        token: McpRefreshToken,
        ttl_secs: i64,
    },
    TakeRefreshToken {
        token: String,
    },
    PutCollect {
        record: McpCollectRecord,
        ttl_secs: i64,
    },
    GetCollect {
        request_id: String,
    },
    TakeCollect {
        request_id: String,
    },
    ListCollects {
        owner_user_id: String,
    },
}

fn now_secs() -> i64 {
    (worker::Date::now().as_millis() / 1000) as i64
}

#[derive(Serialize, Deserialize)]
struct Expiring<T> {
    expires_at: i64,
    value: T,
}

#[durable_object]
pub struct McpObject {
    state: State,
    _env: Env,
}

impl DurableObject for McpObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, _env: env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let op: McpOp = req.json().await?;
        let storage = self.state.storage();
        let now = now_secs();

        match op {
            McpOp::PutClient { client, ttl_secs } => {
                let key = format!("client:{}", client.client_id);
                storage
                    .put(
                        &key,
                        Expiring {
                            expires_at: now + ttl_secs,
                            value: client,
                        },
                    )
                    .await?;
                Response::empty()
            }
            McpOp::GetClient { client_id } => {
                let key = format!("client:{client_id}");
                let row: Option<Expiring<McpClient>> = storage.get(&key).await?;
                match row {
                    Some(e) if e.expires_at > now => Response::from_json(&Some(e.value)),
                    Some(_) => {
                        storage.delete(&key).await?;
                        Response::from_json(&None::<McpClient>)
                    }
                    None => Response::from_json(&None::<McpClient>),
                }
            }
            McpOp::PutAuthCode { code, ttl_secs } => {
                let key = format!("code:{}", code.code);
                storage
                    .put(
                        &key,
                        Expiring {
                            expires_at: now + ttl_secs,
                            value: code,
                        },
                    )
                    .await?;
                Response::empty()
            }
            McpOp::TakeAuthCode { code } => {
                let key = format!("code:{code}");
                let row: Option<Expiring<McpAuthCode>> = storage.get(&key).await?;
                storage.delete(&key).await?;
                match row {
                    Some(e) if e.expires_at > now => Response::from_json(&Some(e.value)),
                    _ => Response::from_json(&None::<McpAuthCode>),
                }
            }
            McpOp::PutAccessToken { token, ttl_secs } => {
                let key = format!("access:{}", token.token);
                storage
                    .put(
                        &key,
                        Expiring {
                            expires_at: now + ttl_secs,
                            value: token,
                        },
                    )
                    .await?;
                Response::empty()
            }
            McpOp::GetAccessToken { token } => {
                let key = format!("access:{token}");
                let row: Option<Expiring<McpAccessToken>> = storage.get(&key).await?;
                match row {
                    Some(e) if e.expires_at > now => Response::from_json(&Some(e.value)),
                    Some(_) => {
                        storage.delete(&key).await?;
                        Response::from_json(&None::<McpAccessToken>)
                    }
                    None => Response::from_json(&None::<McpAccessToken>),
                }
            }
            McpOp::PutRefreshToken { token, ttl_secs } => {
                let key = format!("refresh:{}", token.token);
                storage
                    .put(
                        &key,
                        Expiring {
                            expires_at: now + ttl_secs,
                            value: token,
                        },
                    )
                    .await?;
                Response::empty()
            }
            McpOp::TakeRefreshToken { token } => {
                let key = format!("refresh:{token}");
                let row: Option<Expiring<McpRefreshToken>> = storage.get(&key).await?;
                storage.delete(&key).await?;
                match row {
                    Some(e) if e.expires_at > now => Response::from_json(&Some(e.value)),
                    _ => Response::from_json(&None::<McpRefreshToken>),
                }
            }
            McpOp::PutCollect { record, ttl_secs } => {
                let key = format!("collect:{}", record.request_id);
                let index_key = format!("collects:{}", record.owner_user_id);
                let mut ids: Vec<String> = storage.get(&index_key).await?.unwrap_or_default();
                if !ids.contains(&record.request_id) {
                    ids.push(record.request_id.clone());
                }
                storage.put(&index_key, ids).await?;
                storage
                    .put(
                        &key,
                        Expiring {
                            expires_at: now + ttl_secs,
                            value: record,
                        },
                    )
                    .await?;
                Response::empty()
            }
            McpOp::GetCollect { request_id } => {
                let key = format!("collect:{request_id}");
                let row: Option<Expiring<McpCollectRecord>> = storage.get(&key).await?;
                match row {
                    Some(e) if e.expires_at > now => Response::from_json(&Some(e.value)),
                    Some(_) => {
                        storage.delete(&key).await?;
                        Response::from_json(&None::<McpCollectRecord>)
                    }
                    None => Response::from_json(&None::<McpCollectRecord>),
                }
            }
            McpOp::TakeCollect { request_id } => {
                let key = format!("collect:{request_id}");
                let row: Option<Expiring<McpCollectRecord>> = storage.get(&key).await?;
                storage.delete(&key).await?;
                if let Some(ref e) = row {
                    let index_key = format!("collects:{}", e.value.owner_user_id);
                    let ids: Vec<String> = storage.get(&index_key).await?.unwrap_or_default();
                    let ids: Vec<String> = ids.into_iter().filter(|id| id != &request_id).collect();
                    storage.put(&index_key, ids).await?;
                }
                match row {
                    Some(e) if e.expires_at > now => Response::from_json(&Some(e.value)),
                    _ => Response::from_json(&None::<McpCollectRecord>),
                }
            }
            McpOp::ListCollects { owner_user_id } => {
                let index_key = format!("collects:{owner_user_id}");
                let ids: Vec<String> = storage.get(&index_key).await?.unwrap_or_default();
                let mut out = Vec::new();
                for id in ids {
                    let key = format!("collect:{id}");
                    if let Some(e) = storage.get::<Expiring<McpCollectRecord>>(&key).await? {
                        if e.expires_at > now {
                            out.push(e.value);
                        }
                    }
                }
                Response::from_json(&out)
            }
        }
    }
}

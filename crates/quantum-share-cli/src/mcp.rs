//! `qshare mcp`: a Model Context Protocol server on stdin and stdout.
//!
//! It runs on the agent's machine and encrypts and decrypts there, with the same code as the
//! CLI, so the Quantum Share server only ever sees ciphertext. It writes nothing to stdout but
//! protocol messages, and never writes tool arguments or results anywhere else.

use crate::client::{self, is_gone, Api, Collecting, Opened};
use crate::keys::{create_private_dir, write_private, KeyFile, KeyStore};
use anyhow::{Context, Result};
use quantum_share_core::{self as core, types::FORMAT_V2, utils::base64_to_bytes};
use rmcp::{
    handler::server::wrapper::Parameters, tool, tool_handler, tool_router, Json, ServerHandler,
    ServiceExt,
};
use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// How long a link works if nobody uses it.
#[derive(Clone, Copy, Deserialize, JsonSchema)]
enum Expiry {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "1d")]
    Day,
    #[serde(rename = "1w")]
    Week,
}

impl Expiry {
    fn seconds(self) -> u32 {
        match self {
            Expiry::Hour => 3600,
            Expiry::Day => 86_400,
            Expiry::Week => 604_800,
        }
    }

    fn words(self) -> &'static str {
        match self {
            Expiry::Hour => "1 hour",
            Expiry::Day => "1 day",
            Expiry::Week => "1 week",
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShareParams {
    /// The secret, as text. At most 10 MiB.
    #[schemars(with = "String")]
    text: Zeroizing<String>,
    /// How long the link works if nobody opens it: "1h" (the default), "1d" or "1w".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Expiry")]
    expiry: Option<Expiry>,
    /// A passphrase the recipient must also enter, sent separately from the link. Omit it unless asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    passphrase: Option<Zeroizing<String>>,
}

#[derive(Serialize, JsonSchema)]
pub struct ShareResult {
    /// The one-time link. Its key is after the `#`, so anyone with the whole link can open it.
    link: String,
    expires_in: &'static str,
    passphrase_required: bool,
    note: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenParams {
    /// The whole link, including the part after `#`, e.g. https://share.brainfish.ai/s/ID#KEY.
    #[schemars(with = "String")]
    link: Zeroizing<String>,
    /// The passphrase, if the sender set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    passphrase: Option<Zeroizing<String>>,
}

/// A file someone sent, saved on this machine rather than returned.
#[derive(Serialize, JsonSchema)]
pub struct SavedFile {
    path: String,
    name: String,
    #[schemars(schema_with = "byte_count")]
    bytes: usize,
}

/// schemars gives `usize` the nonstandard format "uint", which JSON Schema validators warn about.
fn byte_count(_: &mut SchemaGenerator) -> Schema {
    json_schema!({ "type": "integer", "minimum": 0 })
}

#[derive(Serialize, JsonSchema)]
pub struct OpenResult {
    /// The secret. Absent when it was a file; see `saved_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_file: Option<SavedFile>,
    /// Whether the server deleted the secret when it was opened, so the link no longer works.
    burned: bool,
    warning: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRequestParams {
    /// How long the request link works: "1h", "1d" (the default) or "1w".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Expiry")]
    expiry: Option<Expiry>,
}

#[derive(Serialize, JsonSchema)]
pub struct CreateRequestResult {
    /// The link to send to whoever has the secret.
    link: String,
    /// What the replier's browser should show before they send anything.
    fingerprint: String,
    /// Pass this to collect_reply.
    request_id: String,
    /// Unix time, in seconds, when the request stops accepting a reply.
    expires_at: i64,
    /// The private key file on this machine. `qshare collect --keys` reads it too.
    key_file: String,
    note: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplyParams {
    /// The whole request link, including the fingerprint after `#`, e.g.
    /// https://share.brainfish.ai/r/ID#FINGERPRINT.
    link: String,
    /// The secret to send, as text. At most 10 MiB.
    #[schemars(with = "String")]
    text: Zeroizing<String>,
    /// A passphrase the requester must also enter. Omit it unless the user asks for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    passphrase: Option<Zeroizing<String>>,
}

#[derive(Serialize, JsonSchema)]
pub struct ReplyResult {
    request_id: String,
    note: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CollectParams {
    /// The request_id from create_request or list_requests. The request link works too.
    request: String,
    /// The passphrase, if the replier set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    passphrase: Option<Zeroizing<String>>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum CollectState {
    /// Nobody has replied yet. Nothing changed; try again later.
    Waiting,
    /// The reply was decrypted and deleted from the server.
    Collected,
}

#[derive(Serialize, JsonSchema)]
pub struct CollectResult {
    state: CollectState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_file: Option<SavedFile>,
    note: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum RequestState {
    /// Open, with no reply yet.
    Waiting,
    /// A reply is waiting for collect_reply.
    Replied,
    /// Expired or collected elsewhere. Its key file can be deleted.
    Gone,
    /// The server couldn't be asked.
    Unknown,
}

#[derive(Serialize, JsonSchema)]
pub struct RequestSummary {
    request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    fingerprint: Option<String>,
    state: RequestState,
    /// Unix time, in seconds.
    expires_at: i64,
    server: String,
}

#[derive(Serialize, JsonSchema)]
pub struct ListResult {
    requests: Vec<RequestSummary>,
}

struct State {
    api: Api,
    store: KeyStore,
    received: PathBuf,
}

#[derive(Clone)]
pub struct QuantumShare {
    state: Arc<State>,
}

/// An error for the model to read. `{:#}` keeps anyhow's context chain on one line.
fn fail(err: anyhow::Error) -> String {
    format!("{err:#}")
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn pass(p: &Option<Zeroizing<String>>) -> Option<&str> {
    p.as_ref().map(|p| p.as_str()).filter(|p| !p.is_empty())
}

/// Saves a received file under `dir` with the sender's name, adding a number when the name is
/// taken. The model gets the path, never the bytes.
fn save_received(dir: &Path, name: &str, bytes: &[u8]) -> Result<SavedFile> {
    create_private_dir(dir)?;
    let name = client::safe_file_name(name)
        .unwrap_or("secret.bin")
        .to_string();
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    for n in 0..1000 {
        let candidate = if n == 0 {
            name.clone()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let path = dir.join(&candidate);
        if path.exists() {
            continue;
        }
        write_private(&path, bytes)?;
        return Ok(SavedFile {
            path: path.display().to_string(),
            name: candidate,
            bytes: bytes.len(),
        });
    }
    anyhow::bail!("too many files named {name} in {}", dir.display())
}

/// Text stays text. Files, and text that isn't UTF-8, are written to disk instead.
fn deliver(
    state: &State,
    opened: Opened,
    fallback: &str,
) -> Result<(Option<String>, Option<SavedFile>)> {
    if opened.is_file {
        let (header, bytes) = client::unpack_file(&opened.data)?;
        return Ok((
            None,
            Some(save_received(&state.received, &header.name, bytes)?),
        ));
    }
    match std::str::from_utf8(&opened.data) {
        Ok(text) => Ok((Some(text.to_string()), None)),
        Err(_) => Ok((
            None,
            Some(save_received(&state.received, fallback, &opened.data)?),
        )),
    }
}

impl QuantumShare {
    fn new(state: Arc<State>) -> Self {
        Self { state }
    }

    /// Runs blocking HTTP and crypto off the async runtime.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&State) -> Result<T> + Send + 'static,
    ) -> Result<T, String> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || f(&state))
            .await
            .map_err(|_| "the operation stopped unexpectedly".to_string())?
            .map_err(fail)
    }
}

#[tool_router]
impl QuantumShare {
    #[tool(
        description = "Encrypt a secret on this machine and return a link that opens it once. \
The server deletes it when it is opened or when it expires, whichever is first. Give the link \
only to the intended recipient: anyone with the whole link can open it. If you set a \
passphrase, tell the user to send it a different way. The text you pass is already in the \
model's context and may be in the MCP client's logs; it is encrypted on this machine before \
upload, so the Quantum Share server never sees it.",
        annotations(
            title = "Share a secret",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn share_secret(
        &self,
        Parameters(p): Parameters<ShareParams>,
    ) -> Result<Json<ShareResult>, String> {
        let expires = p.expiry.unwrap_or(Expiry::Hour);
        let passphrase_required = pass(&p.passphrase).is_some();
        self.blocking(move |s| {
            let shared = client::share(
                &s.api,
                p.text.as_bytes(),
                false,
                expires.seconds(),
                true,
                pass(&p.passphrase),
            )?;
            Ok(Json(ShareResult {
                link: shared.link(&s.api).to_string(),
                expires_in: expires.words(),
                passphrase_required,
                note: format!(
                    "The link opens once, then stops working. It expires in {} if nobody opens it.",
                    expires.words()
                ),
            }))
        })
        .await
    }

    #[tool(
        description = "Open a Quantum Share link (https://…/s/ID#KEY) and return the secret. \
ONE TIME: a one-time secret is deleted from the server as it is opened, so the link stops \
working for everyone, including the user. A wrong passphrase also uses it up. If the secret \
needs a passphrase and none is given, nothing is opened and the error says so. Files are saved \
on this machine and their path is returned instead of their contents. The plaintext this tool \
returns enters the model's context, and the MCP client may keep it in logs or transcripts. Only \
call it when the user asks to read the secret, and don't repeat the secret unless they ask.",
        annotations(
            title = "Open a secret (one time)",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn open_secret(
        &self,
        Parameters(p): Parameters<OpenParams>,
    ) -> Result<Json<OpenResult>, String> {
        self.blocking(move |s| {
            let (id, key) = client::parse_link(&p.link);
            let key = Zeroizing::new(key.context(
                "the link has no key after '#'; ask for the whole link, or for the key separately",
            )?);
            let opening = match client::start_open(&s.api, &id, &key) {
                Err(e) if is_gone(&e) => anyhow::bail!(
                    "this link doesn't work: it was opened already, it expired, or it never \
                     existed. Ask the sender for a new one"
                ),
                other => other?,
            };
            let passphrase = pass(&p.passphrase);
            if opening.status.has_passphrase && passphrase.is_none() {
                anyhow::bail!(
                    "this secret needs a passphrase. Nothing was opened and the link still works; \
                     ask the user for the passphrase and call open_secret again with it"
                );
            }
            let one_time = opening.status.one_time;
            let opened = client::finish_open(&s.api, opening, passphrase).with_context(|| {
                if one_time {
                    "the secret was deleted from the server as it was opened, so ask the sender \
                     for a new link"
                } else {
                    "the link still works until it expires"
                }
            })?;
            let burned = opened.burned;
            let (text, saved_file) = deliver(s, opened, &format!("secret-{id}.bin"))?;
            Ok(Json(OpenResult {
                text,
                saved_file,
                burned,
                warning: if burned {
                    "This link is now burned: the server deleted the secret, and the link won't \
                     open again for anyone."
                        .into()
                } else {
                    "The sender allowed more than one view, so the link works until it expires."
                        .into()
                },
            }))
        })
        .await
    }

    #[tool(
        description = "Create a request link so someone can send the user a secret. The private \
key is generated and kept on this machine (a 0600 file in qshare's data directory); only the \
public key goes to the server. Send the link to whoever has the secret. Their browser shows the \
fingerprint, which they can compare with the one returned here. Then call collect_reply with \
the request_id. One request takes one reply.",
        annotations(
            title = "Request a secret",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn create_request(
        &self,
        Parameters(p): Parameters<CreateRequestParams>,
    ) -> Result<Json<CreateRequestResult>, String> {
        let expires = p.expiry.unwrap_or(Expiry::Day);
        self.blocking(move |s| {
            let request = client::create_request(&s.api, expires.seconds())?;
            let key_file = s.store.save(&request.key_file)?;
            Ok(Json(CreateRequestResult {
                link: request.link,
                fingerprint: request.fingerprint,
                request_id: request.key_file.id.clone(),
                expires_at: request.key_file.expires_at,
                key_file: key_file.display().to_string(),
                note: format!(
                    "Send the link to whoever has the secret. It accepts one reply within {}.",
                    expires.words()
                ),
            }))
        })
        .await
    }

    #[tool(
        description = "Answer a request link (https://…/r/ID#FINGERPRINT) with a secret. The \
request's public key is fetched and checked against the fingerprint in the link before \
anything is encrypted, so a server that swapped the key is caught. The secret is encrypted on \
this machine to that key (X-Wing: ML-KEM-768 + X25519), and only the requester can decrypt it. \
A request takes one reply. The text you pass is already in the model's context and may be in \
the MCP client's logs; the Quantum Share server never sees it.",
        annotations(
            title = "Reply to a request",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn reply_to_request(
        &self,
        Parameters(p): Parameters<ReplyParams>,
    ) -> Result<Json<ReplyResult>, String> {
        self.blocking(move |s| {
            let request = match client::verify_request(&s.api, &p.link) {
                Err(e) if is_gone(&e) => anyhow::bail!(
                    "this request doesn't exist any more: it expired, was answered and collected, \
                     or never existed"
                ),
                other => other?,
            };
            client::send_reply(
                &s.api,
                &request,
                p.text.as_bytes(),
                false,
                pass(&p.passphrase),
            )?;
            Ok(Json(ReplyResult {
                request_id: client::parse_link(&p.link).0,
                note: "Sent. Only the holder of the request's private key can open it.".into(),
            }))
        })
        .await
    }

    #[tool(
        description = "Fetch and decrypt the reply to a request made with create_request. ONE \
TIME: the server deletes the reply as it is collected, and the local key file is deleted after, \
so it can be read only once. If nobody has replied yet, nothing changes and the state is \
\"waiting\". If the reply needs a passphrase and none is given, nothing is collected and the \
error says so. Files are saved on this machine and their path is returned instead of their \
contents. The plaintext this tool returns enters the model's context, and the MCP client may \
keep it in logs or transcripts. Only call it when the user asks to read the reply, and don't \
repeat the secret unless they ask.",
        annotations(
            title = "Collect a reply (one time)",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn collect_reply(
        &self,
        Parameters(p): Parameters<CollectParams>,
    ) -> Result<Json<CollectResult>, String> {
        self.blocking(move |s| {
            let id = client::parse_link(&p.request).0;
            let key_file = s.store.load(&id)?;
            let collecting = Collecting::new(&key_file)?;
            let status = match collecting.status() {
                Err(e) if is_gone(&e) => {
                    let _ = s.store.remove(&id);
                    anyhow::bail!(
                        "the server no longer has this request: it expired or its reply was \
                         collected already. Its local key is deleted"
                    );
                }
                other => other?,
            };
            if !status.fulfilled {
                return Ok(Json(CollectResult {
                    state: CollectState::Waiting,
                    text: None,
                    saved_file: None,
                    note: "Nobody has replied yet. Nothing changed; try again later.".into(),
                }));
            }
            let passphrase = pass(&p.passphrase);
            if status.has_passphrase && passphrase.is_none() {
                anyhow::bail!(
                    "the reply needs a passphrase. Nothing was collected; ask the user for it and \
                     call collect_reply again with it"
                );
            }
            let opened = collecting
                .collect(passphrase)
                .context("the server deleted the reply as it was collected")?;
            let _ = s.store.remove(&id);
            let (text, saved_file) = deliver(s, opened, &format!("reply-{id}.bin"))?;
            Ok(Json(CollectResult {
                state: CollectState::Collected,
                text,
                saved_file,
                note: "The reply is now deleted from the server, and this request's key is \
                       deleted from this machine."
                    .into(),
            }))
        })
        .await
    }

    #[tool(
        description = "List the requests made with create_request on this machine that haven't \
been collected, with whether each has a reply waiting. Asks the server for each request's \
state; changes nothing and returns no secrets.",
        annotations(
            title = "List requests",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_requests(
        &self,
        Parameters(_): Parameters<ListParams>,
    ) -> Result<Json<ListResult>, String> {
        self.blocking(|s| {
            let mut requests = Vec::new();
            for key_file in s.store.list()? {
                requests.push(summarize(&key_file));
            }
            Ok(Json(ListResult { requests }))
        })
        .await
    }
}

fn summarize(key_file: &KeyFile) -> RequestSummary {
    let state = match Collecting::new(key_file).and_then(|c| c.status()) {
        Ok(s) if s.fulfilled => RequestState::Replied,
        Ok(_) => RequestState::Waiting,
        Err(e) if is_gone(&e) => RequestState::Gone,
        Err(_) => RequestState::Unknown,
    };
    let fp = (key_file.v == FORMAT_V2)
        .then(|| base64_to_bytes(&key_file.public_key).ok())
        .flatten()
        .map(|pk| core::fingerprint(&pk));
    RequestSummary {
        request_id: key_file.id.clone(),
        link: fp.as_ref().map(|fp| {
            format!(
                "{}/r/{}#{fp}",
                key_file.server.trim_end_matches('/'),
                key_file.id
            )
        }),
        fingerprint: fp.as_deref().map(core::format_fingerprint),
        state,
        expires_at: key_file.expires_at,
        server: key_file.server.clone(),
    }
}

#[tool_handler(
    name = "quantum-share",
    instructions = "Quantum Share sends secrets (passwords, API keys, recovery codes) \
through links that open once. Everything is encrypted and decrypted on this machine; the server \
stores only ciphertext. To send a secret, call share_secret and give the user the link. To \
receive one, call create_request, have the user send the request link to whoever holds the \
secret, and call collect_reply once they have answered; list_requests shows which requests have \
replies. open_secret and reply_to_request take links that someone sent the user. Opening a \
secret or collecting a reply deletes it from the server, so only do that when the user asks. \
Secrets you pass in or get back are in the model's context: don't repeat them, store them or \
pass them to other tools unless the user asks."
)]
impl ServerHandler for QuantumShare {}

/// Serves MCP on stdio until the client closes stdin.
pub fn run(api: Api, data_dir: PathBuf) -> Result<()> {
    let store = KeyStore::open(data_dir.join("requests"))?;
    let _ = store.prune_expired(now());
    let server_url = api.base.clone();
    let state = Arc::new(State {
        api,
        store,
        received: data_dir.join("received"),
    });
    eprintln!(
        "qshare mcp {}: serving on stdio for {server_url}; data in {}",
        env!("CARGO_PKG_VERSION"),
        data_dir.display()
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on({
        let server = QuantumShare::new(state.clone());
        async move {
            let service = match server.serve(rmcp::transport::stdio()).await {
                Ok(service) => service,
                // The client closed stdin before its first request: a session that ended
                // without using any tool, not a failure.
                Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            service.waiting().await?;
            anyhow::Ok(())
        }
    });
    drop(runtime);
    // The blocking HTTP client must be dropped outside the async runtime.
    drop(state);
    result
}

#[cfg(test)]
mod tests;

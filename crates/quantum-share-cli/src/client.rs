//! The steps behind each command, shared by the CLI and the MCP server. Nothing here reads a
//! terminal or prints: callers collect input and decide what to show.

use crate::keys::KeyFile;
use anyhow::{bail, Context, Result};
use quantum_share_core::{
    self as core, types::*, utils::*, LegacyRequestKey, ReplyContext, ReplyKey, RequestKey,
    SecretContext,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

/// An error response from the server, kept typed so callers can tell "gone" from "broken".
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (HTTP {})", self.message, self.status)
    }
}

impl std::error::Error for ApiError {}

/// Whether `err` is the server saying the secret or request doesn't exist: never created,
/// expired, already opened or already collected. The API doesn't say which.
pub fn is_gone(err: &anyhow::Error) -> bool {
    err.downcast_ref::<ApiError>()
        .is_some_and(|e| e.status == 404)
}

pub struct Api {
    pub base: String,
    http: reqwest::blocking::Client,
}

impl Api {
    pub fn new(server: &str) -> Self {
        Self {
            base: server.trim_end_matches('/').to_string(),
            http: reqwest::blocking::Client::new(),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body: serde_json::Value = resp.json().unwrap_or_default();
        let message = body["message"].as_str().unwrap_or("request failed");
        Err(ApiError {
            status: status.as_u16(),
            message: message.to_string(),
        }
        .into())
    }

    fn get(&self, path: &str, token: Option<&str>) -> Result<serde_json::Value> {
        let mut req = self.http.get(self.url(path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let resp = req
            .send()
            .with_context(|| format!("cannot reach {}", self.base))?;
        Ok(Self::check(resp)?.json()?)
    }

    fn post<T: Serialize>(
        &self,
        path: &str,
        body: &T,
        token: Option<&str>,
    ) -> Result<reqwest::blocking::Response> {
        let mut req = self.http.post(self.url(path)).json(body);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let resp = req
            .send()
            .with_context(|| format!("cannot reach {}", self.base))?;
        Self::check(resp)
    }
}

/// Refuses plaintext the server would not accept once encrypted.
pub fn check_size(len: usize) -> Result<()> {
    if len > MAX_PLAINTEXT_BYTES {
        bail!(
            "the secret is {len} bytes; the limit is {MAX_PLAINTEXT_BYTES} bytes ({} MiB)",
            MAX_PLAINTEXT_BYTES / (1024 * 1024)
        );
    }
    if len == 0 {
        bail!("nothing to encrypt");
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub struct FileHeader {
    pub name: String,
    #[serde(rename = "type", default)]
    pub mime: String,
}

/// File plaintext: 4-byte big-endian header length, JSON header, file bytes.
pub fn pack_file(name: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let header = serde_json::to_vec(&FileHeader {
        name: name.to_string(),
        mime: String::new(),
    })?;
    let mut out = Vec::with_capacity(4 + header.len() + bytes.len());
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(bytes);
    Ok(out)
}

pub fn unpack_file(data: &[u8]) -> Result<(FileHeader, &[u8])> {
    if data.len() < 4 {
        bail!("file data is truncated");
    }
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    let header = data.get(4..4 + len).context("file header is truncated")?;
    Ok((serde_json::from_slice(header)?, &data[4 + len..]))
}

/// The final component of a sender-chosen file name, so it cannot point outside a directory.
pub fn safe_file_name(name: &str) -> Option<&str> {
    Path::new(name).file_name().and_then(|n| n.to_str())
}

/// Splits `https://host/s/ID#FRAGMENT` (or a bare ID) into ID and fragment.
pub fn parse_link(link: &str) -> (String, Option<String>) {
    let (path, fragment) = match link.trim().split_once('#') {
        Some((p, f)) if !f.is_empty() => (p, Some(f.to_string())),
        Some((p, _)) => (p, None),
        None => (link.trim(), None),
    };
    let id = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_string();
    (id, fragment)
}

/// The lifetime the sender chose, as the recipient binds it: `expires_at - created_at`.
fn ttl_of(metadata: &serde_json::Value) -> Result<u32> {
    let expires = metadata["expires_at"].as_i64().context("no expiry")?;
    let created = metadata["created_at"]
        .as_i64()
        .context("no creation time")?;
    u32::try_from(expires - created).context("bad lifetime")
}

/// A secret the server now holds. The link key never left this process.
pub struct Shared {
    pub id: String,
    pub key: Zeroizing<String>,
}

impl Shared {
    /// The full link, with the key after `#`.
    pub fn link(&self, api: &Api) -> Zeroizing<String> {
        Zeroizing::new(api.url(&format!("/s/{}#{}", self.id, *self.key)))
    }

    /// The link without its key, for sending the key separately.
    pub fn bare_link(&self, api: &Api) -> String {
        api.url(&format!("/s/{}", self.id))
    }
}

pub fn share(
    api: &Api,
    data: &[u8],
    is_file: bool,
    ttl_seconds: u32,
    one_time: bool,
    passphrase: Option<&str>,
) -> Result<Shared> {
    check_size(data.len())?;
    let id = generate_id()?;
    let ctx = SecretContext {
        id: &id,
        ttl_seconds,
        one_time,
        is_file,
    };
    let sealed = core::encrypt_secret(data, &ctx, passphrase)?;
    api.post(
        "/api/secrets",
        &serde_json::json!({
            "id": id,
            "retrieval_token_hash": sealed.retrieval_token_hash,
            "encrypted_data": EncryptedData::Classic(sealed.encrypted),
            "expiration": ttl_seconds,
            "one_time": one_time,
            "is_file": is_file,
        }),
        None,
    )?;
    Ok(Shared {
        id,
        key: Zeroizing::new(bytes_to_base64(sealed.link_key.as_ref())),
    })
}

/// What the server says about a secret before anyone opens it. Reading this burns nothing.
pub struct SecretStatus {
    pub has_passphrase: bool,
    pub one_time: bool,
    pub requires_human_check: bool,
}

/// A secret whose link checked out, ready to open.
pub struct Opening {
    id: String,
    key: Zeroizing<[u8; 32]>,
    token: String,
    pub status: SecretStatus,
}

/// Plaintext from a secret or a reply.
pub struct Opened {
    pub data: Zeroizing<Vec<u8>>,
    pub is_file: bool,
    /// Whether the server deleted it on opening.
    pub burned: bool,
}

/// Checks that `id` exists and `key` (base64, from the link's fragment) unlocks it.
pub fn start_open(api: &Api, id: &str, key: &str) -> Result<Opening> {
    let key = base64_to_array::<32>(key).context("the key must be 32 bytes")?;
    let token = core::retrieval_token(&key);
    let status_json = api.get(&format!("/api/secrets/{id}"), Some(&token))?;
    let status = SecretStatus {
        has_passphrase: status_json["has_passphrase"].as_bool() == Some(true),
        one_time: status_json["one_time"].as_bool() != Some(false),
        requires_human_check: status_json["requires_human_check"].as_bool() == Some(true),
    };

    if status.requires_human_check {
        bail!(
            "This secret requires human verification. Open it in your browser:\n{}/s/{}#{}",
            api.base,
            id,
            bytes_to_base64(&key[..])
        );
    }

    Ok(Opening {
        id: id.to_string(),
        key,
        token,
        status,
    })
}

/// Fetches and decrypts the secret. A one-time secret is deleted by the server here, before
/// decryption, so a wrong passphrase still uses it up.
pub fn finish_open(api: &Api, opening: Opening, passphrase: Option<&str>) -> Result<Opened> {
    let Opening { id, key, token, .. } = opening;
    let stored: serde_json::Value = api
        .post(
            &format!("/api/secrets/{id}/open"),
            &serde_json::json!({}),
            Some(&token),
        )?
        .json()?;
    let EncryptedData::Classic(encrypted) =
        serde_json::from_value(stored["encrypted_data"].clone())?
    else {
        bail!("this secret was encrypted to a request key; collect it with its request key");
    };
    let meta = &stored["metadata"];
    let is_file = meta["is_file"].as_bool().unwrap_or(false);
    let one_time = meta["one_time"].as_bool().unwrap_or(true);
    let ctx = SecretContext {
        id: &id,
        ttl_seconds: ttl_of(meta)?,
        one_time,
        is_file,
    };
    let data = core::decrypt_secret(&encrypted, &key, &ctx, passphrase)
        .context("wrong key or passphrase, or the server changed the secret's details")?;
    Ok(Opened {
        data,
        is_file,
        burned: one_time,
    })
}

/// A request the server now holds, and the private half to keep.
pub struct NewRequest {
    pub key_file: KeyFile,
    pub link: String,
    /// The fingerprint in groups of four, as people compare it.
    pub fingerprint: String,
}

pub fn create_request(api: &Api, ttl_seconds: u32) -> Result<NewRequest> {
    let key = RequestKey::generate()?;
    let public_key = bytes_to_base64(&key.public_key());
    let resp: serde_json::Value = api
        .post(
            "/api/requests",
            &serde_json::json!({
                "v": FORMAT_V2,
                "public_key": public_key,
                "collect_token_hash": core::token_hash(&key.collect_token())?,
                "expiration": ttl_seconds,
            }),
            None,
        )?
        .json()?;
    let id = resp["id"]
        .as_str()
        .context("server sent no id")?
        .to_string();
    let fp = core::fingerprint(&key.public_key());
    Ok(NewRequest {
        link: api.url(&format!("/r/{id}#{fp}")),
        fingerprint: core::format_fingerprint(&fp),
        key_file: KeyFile {
            v: FORMAT_V2,
            server: api.base.clone(),
            id,
            seed: Some(bytes_to_base64(key.seed())),
            token: None,
            ml_kem_seed: None,
            x25519_secret: None,
            expires_at: resp["expires_at"].as_i64().unwrap_or_default(),
            public_key,
        },
    })
}

/// A request whose public key matched the fingerprint in its link.
pub struct VerifiedRequest {
    id: String,
    public_key: Vec<u8>,
    token: String,
}

pub fn verify_request(api: &Api, link: &str) -> Result<VerifiedRequest> {
    let (id, fragment) = parse_link(link);
    let fragment =
        fragment.context("the link has no fingerprint after '#'; ask for the full link")?;
    if core::is_legacy_fingerprint(&fragment) {
        bail!("this request link is from an older version of Quantum Share; ask for a new link");
    }
    let fingerprint = core::normalize_fingerprint(&fragment)
        .context("the link's fingerprint is damaged; ask for the full link")?;
    let token = core::reply_token(&fingerprint)?;
    let req = api.get(&format!("/api/requests/{id}"), Some(&token))?;
    if req["fulfilled"].as_bool() == Some(true) {
        bail!("this request already has a reply");
    }
    let pk_b64 = req["public_key"].as_str().context("server sent no key")?;
    let public_key = base64_to_bytes(pk_b64)?;
    if core::fingerprint(&public_key) != fingerprint {
        bail!("the server's key does not match the link; do not send anything");
    }
    Ok(VerifiedRequest {
        id,
        public_key,
        token,
    })
}

pub fn send_reply(
    api: &Api,
    req: &VerifiedRequest,
    data: &[u8],
    is_file: bool,
    passphrase: Option<&str>,
) -> Result<()> {
    check_size(data.len())?;
    let ctx = ReplyContext {
        request_id: &req.id,
        is_file,
    };
    let encrypted = core::encrypt_reply(data, &req.public_key, &ctx, passphrase)?;
    api.post(
        &format!("/api/requests/{}/reply", req.id),
        &serde_json::json!({
            "encrypted_data": EncryptedData::Pqc(encrypted),
            "is_file": is_file,
        }),
        Some(&req.token),
    )?;
    Ok(())
}

enum OwnedReplyKey {
    XWing(RequestKey),
    Legacy(LegacyRequestKey),
}

/// What the server says about one of our requests. Reading this changes nothing.
pub struct RequestStatus {
    pub fulfilled: bool,
    pub has_passphrase: bool,
}

/// A request's private key, loaded and ready to collect with.
pub struct Collecting {
    api: Api,
    id: String,
    key: OwnedReplyKey,
    token: Zeroizing<String>,
}

impl Collecting {
    pub fn new(key_file: &KeyFile) -> Result<Self> {
        let (key, token) = match key_file.v {
            FORMAT_V2 => {
                let key = RequestKey::from_base64(
                    key_file
                        .seed
                        .as_deref()
                        .context("the key file has no seed")?,
                )?;
                let token = key.collect_token();
                (OwnedReplyKey::XWing(key), token)
            }
            _ => {
                let key = LegacyRequestKey::from_base64(
                    key_file.ml_kem_seed.as_deref().context("bad key file")?,
                    key_file.x25519_secret.as_deref().context("bad key file")?,
                )?;
                let token = key_file.token.clone().context("bad key file")?;
                (OwnedReplyKey::Legacy(key), token)
            }
        };
        Ok(Self {
            api: Api::new(&key_file.server),
            id: key_file.id.clone(),
            key,
            token: Zeroizing::new(token),
        })
    }

    pub fn status(&self) -> Result<RequestStatus> {
        let status = self
            .api
            .get(&format!("/api/requests/{}", self.id), Some(&self.token))?;
        Ok(RequestStatus {
            fulfilled: status["fulfilled"].as_bool() == Some(true),
            has_passphrase: status["has_passphrase"].as_bool() == Some(true),
        })
    }

    /// Fetches and decrypts the reply. The server deletes it here, before decryption.
    pub fn collect(&self, passphrase: Option<&str>) -> Result<Opened> {
        let reply: serde_json::Value = self
            .api
            .post(
                &format!("/api/requests/{}/collect", self.id),
                &serde_json::json!({}),
                Some(&self.token),
            )?
            .json()?;
        let EncryptedData::Pqc(encrypted) =
            serde_json::from_value(reply["encrypted_data"].clone())?
        else {
            bail!("the reply is not encrypted to a request key");
        };
        let is_file = reply["is_file"].as_bool().unwrap_or(false);
        let ctx = ReplyContext {
            request_id: &self.id,
            is_file,
        };
        let key = match &self.key {
            OwnedReplyKey::XWing(k) => ReplyKey::XWing(k),
            OwnedReplyKey::Legacy(k) => ReplyKey::Legacy(k),
        };
        let data = core::decrypt_reply(&encrypted, key, &ctx, passphrase)
            .context("cannot decrypt; wrong key file or passphrase")?;
        Ok(Opened {
            data,
            is_file,
            burned: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_links() {
        assert_eq!(
            parse_link("https://x.test/s/abc#k3y"),
            ("abc".into(), Some("k3y".into()))
        );
        assert_eq!(parse_link("https://x.test/s/abc"), ("abc".into(), None));
        assert_eq!(parse_link("https://x.test/s/abc/#"), ("abc".into(), None));
        assert_eq!(parse_link(" abc \n"), ("abc".into(), None));
    }

    #[test]
    fn file_envelope_roundtrip() {
        let packed = pack_file("notes.txt", b"hello").unwrap();
        let (header, bytes) = unpack_file(&packed).unwrap();
        assert_eq!(header.name, "notes.txt");
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn rejects_truncated_envelope() {
        assert!(unpack_file(&[0, 0]).is_err());
        assert!(unpack_file(&[0, 0, 0, 9, b'{']).is_err());
    }

    #[test]
    fn file_names_stay_in_their_directory() {
        assert_eq!(safe_file_name("../../etc/passwd"), Some("passwd"));
        assert_eq!(safe_file_name("/tmp/x.txt"), Some("x.txt"));
        assert_eq!(safe_file_name(".."), None);
        assert_eq!(safe_file_name(""), None);
    }

    #[test]
    fn size_limit_matches_the_server() {
        assert!(check_size(MAX_PLAINTEXT_BYTES).is_ok());
        assert!(check_size(MAX_PLAINTEXT_BYTES + 1).is_err());
        assert!(check_size(0).is_err());
    }

    #[test]
    fn lifetime_comes_from_metadata() {
        let meta = serde_json::json!({ "created_at": 100, "expires_at": 3700 });
        assert_eq!(ttl_of(&meta).unwrap(), 3600);
        assert!(ttl_of(&serde_json::json!({ "created_at": 5, "expires_at": 1 })).is_err());
    }
}

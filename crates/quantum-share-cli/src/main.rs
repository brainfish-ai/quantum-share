use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use quantum_share_core::{
    self as core, types::*, utils::*, LegacyRequestKey, ReplyContext, ReplyKey, RequestKey,
    SecretContext,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "qshare", version)]
#[command(about = "Share secrets through one-time links. Encryption happens on this machine.")]
#[command(
    after_help = "Secrets on the command line end up in shell history and are visible to other \
local users. Pipe text on stdin, use -P to type a passphrase, or set QSHARE_PASSPHRASE."
)]
struct Cli {
    /// Quantum Share server. Links are built from this URL too.
    #[arg(
        long,
        global = true,
        env = "QSHARE_SERVER",
        default_value = "https://share.brainfish.ai"
    )]
    server: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum Expiry {
    #[value(name = "1h")]
    Hour,
    #[value(name = "1d")]
    Day,
    #[value(name = "1w")]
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
}

#[derive(Args)]
struct Passphrase {
    /// Type a passphrase without echo. QSHARE_PASSPHRASE is used when set.
    #[arg(short = 'P', long, conflicts_with = "passphrase")]
    ask_passphrase: bool,

    /// Passphrase as an argument. Visible to other local users; prefer -P or QSHARE_PASSPHRASE.
    #[arg(short, long, value_name = "PASSPHRASE")]
    passphrase: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a secret and print a link to it
    Create {
        /// Secret text. Reads stdin when omitted, which keeps it out of shell history.
        text: Option<String>,

        /// Encrypt this file instead of text
        #[arg(short, long, conflicts_with = "text")]
        file: Option<PathBuf>,

        /// Also require a passphrase to open the secret
        #[command(flatten)]
        passphrase: Passphrase,

        /// Delete after
        #[arg(short, long, value_enum, default_value = "1h")]
        expires: Expiry,

        /// Allow more than one view until it expires
        #[arg(long)]
        keep: bool,

        /// Print the link without the key, and the key on its own line
        #[arg(long)]
        separate_key: bool,
    },

    /// Open a link and print the secret
    Get {
        /// Link from `create`, e.g. https://host/s/ID#KEY. Read from stdin, or asked for without
        /// echo, when omitted.
        link: Option<String>,

        /// Decryption key, if the link does not include it. QSHARE_KEY is used when set.
        #[arg(short, long)]
        key: Option<String>,

        #[command(flatten)]
        passphrase: Passphrase,

        /// Write to this file. Files are saved under their original name by default.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Create a request link so someone can send you a secret encrypted to your key
    Request {
        /// Where to save your private key
        #[arg(long, default_value = "qshare-request.json")]
        keys: PathBuf,

        #[arg(short, long, value_enum, default_value = "1d")]
        expires: Expiry,
    },

    /// Answer a request link with a secret
    Reply {
        /// Request link, e.g. https://host/r/ID#FINGERPRINT
        link: String,

        /// Secret text. Reads stdin when omitted, which keeps it out of shell history.
        text: Option<String>,

        #[arg(short, long, conflicts_with = "text")]
        file: Option<PathBuf>,

        #[command(flatten)]
        passphrase: Passphrase,
    },

    /// Fetch and decrypt the reply to your request. The server deletes it afterwards.
    Collect {
        /// Key file written by `request` or saved from the web app
        #[arg(long, default_value = "qshare-request.json")]
        keys: PathBuf,

        #[command(flatten)]
        passphrase: Passphrase,

        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn format_v1() -> u8 {
    FORMAT_V1
}

/// Private half of a request. The web app saves the same format.
///
/// v2 holds the X-Wing seed; the collect token derives from it. v1 files hold the two private
/// keys and the token the server issued.
#[derive(Serialize, Deserialize)]
struct KeyFile {
    #[serde(default = "format_v1")]
    v: u8,
    server: String,
    id: String,
    public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ml_kem_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x25519_secret: Option<String>,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
struct FileHeader {
    name: String,
    #[serde(rename = "type", default)]
    mime: String,
}

/// File plaintext: 4-byte big-endian header length, JSON header, file bytes.
fn pack_file(path: &Path) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    let header = serde_json::to_vec(&FileHeader {
        name,
        mime: String::new(),
    })?;
    let mut out = Vec::with_capacity(4 + header.len() + bytes.len());
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(&bytes);
    Ok(out)
}

fn unpack_file(data: &[u8]) -> Result<(FileHeader, &[u8])> {
    if data.len() < 4 {
        bail!("file data is truncated");
    }
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    let header = data.get(4..4 + len).context("file header is truncated")?;
    Ok((serde_json::from_slice(header)?, &data[4 + len..]))
}

fn warn_argv(what: &str) {
    eprintln!(
        "Warning: {what} on the command line is saved in shell history and visible to other \
         local users while qshare runs."
    );
}

fn read_input(text: Option<String>, file: Option<&Path>) -> Result<(Zeroizing<Vec<u8>>, bool)> {
    if let Some(path) = file {
        return Ok((Zeroizing::new(pack_file(path)?), true));
    }
    match text {
        Some(t) => {
            warn_argv("the secret");
            Ok((Zeroizing::new(t.into_bytes()), false))
        }
        None => {
            if std::io::stdin().is_terminal() {
                eprintln!("Type the secret, then press Ctrl-D:");
            }
            let mut buf = Zeroizing::new(Vec::new());
            std::io::stdin().read_to_end(&mut buf)?;
            if buf.is_empty() {
                bail!("nothing to encrypt");
            }
            Ok((buf, false))
        }
    }
}

fn prompt_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .context("no terminal to ask on; set QSHARE_PASSPHRASE or pass -p")
}

impl Passphrase {
    /// The passphrase for encrypting: asked twice so a typo can't lock the recipient out.
    fn for_encrypting(self) -> Result<Option<Zeroizing<String>>> {
        if let Some(p) = self.given() {
            return Ok(Some(p));
        }
        if !self.ask_passphrase {
            return Ok(None);
        }
        let first = prompt_hidden("Passphrase: ")?;
        if first.is_empty() {
            bail!("the passphrase is empty");
        }
        if *prompt_hidden("Repeat passphrase: ")? != *first {
            bail!("the passphrases don't match");
        }
        Ok(Some(first))
    }

    /// The passphrase for decrypting, asked for when the secret needs one and none was given.
    fn for_decrypting(self, needed: bool) -> Result<Option<Zeroizing<String>>> {
        if let Some(p) = self.given() {
            return Ok(Some(p));
        }
        if needed || self.ask_passphrase {
            return prompt_hidden("Passphrase: ").map(Some);
        }
        Ok(None)
    }

    fn given(&self) -> Option<Zeroizing<String>> {
        if let Some(p) = &self.passphrase {
            warn_argv("a passphrase");
            return Some(Zeroizing::new(p.clone()));
        }
        std::env::var("QSHARE_PASSPHRASE")
            .ok()
            .filter(|v| !v.is_empty())
            .map(Zeroizing::new)
    }
}

fn write_output(data: &[u8], is_file: bool, output: Option<PathBuf>) -> Result<()> {
    if is_file {
        let (header, bytes) = unpack_file(data)?;
        let path = match output {
            Some(p) => p,
            None => {
                // Keep only the final component so a crafted name cannot escape the cwd.
                let name = Path::new(&header.name)
                    .file_name()
                    .context("file has no usable name; pass --output")?;
                let p = PathBuf::from(name);
                if p.exists() {
                    bail!("{} already exists; pass --output", p.display());
                }
                p
            }
        };
        fs::write(&path, bytes).with_context(|| format!("cannot write {}", path.display()))?;
        eprintln!("Saved {} ({} bytes)", path.display(), bytes.len());
    } else if let Some(path) = output {
        fs::write(&path, data).with_context(|| format!("cannot write {}", path.display()))?;
        eprintln!("Saved {}", path.display());
    } else {
        std::io::stdout().write_all(data)?;
        if !data.ends_with(b"\n") && std::io::stdout().is_terminal() {
            println!();
        }
    }
    Ok(())
}

/// Splits `https://host/s/ID#FRAGMENT` (or a bare ID) into ID and fragment.
fn parse_link(link: &str) -> (String, Option<String>) {
    let (path, fragment) = match link.split_once('#') {
        Some((p, f)) if !f.is_empty() => (p, Some(f.to_string())),
        Some((p, _)) => (p, None),
        None => (link, None),
    };
    let id = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_string();
    (id, fragment)
}

/// The link to open: from the argument (with a warning when it carries a key), stdin, or a
/// prompt without echo.
fn read_link(arg: Option<String>) -> Result<Zeroizing<String>> {
    if let Some(link) = arg {
        if link.contains('#') {
            warn_argv("a link with its key");
        }
        return Ok(Zeroizing::new(link));
    }
    if std::io::stdin().is_terminal() {
        return prompt_hidden("Link: ");
    }
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut buf)?;
    let link = Zeroizing::new(buf.trim().to_string());
    if link.is_empty() {
        bail!("no link given");
    }
    Ok(link)
}

/// The lifetime the sender chose, as the recipient binds it: `expires_at - created_at`.
fn ttl_of(metadata: &serde_json::Value) -> Result<u32> {
    let expires = metadata["expires_at"].as_i64().context("no expiry")?;
    let created = metadata["created_at"]
        .as_i64()
        .context("no creation time")?;
    u32::try_from(expires - created).context("bad lifetime")
}

struct Api {
    base: String,
    http: reqwest::blocking::Client,
}

impl Api {
    fn new(server: &str) -> Self {
        Self {
            base: server.trim_end_matches('/').to_string(),
            http: reqwest::blocking::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body: serde_json::Value = resp.json().unwrap_or_default();
        let message = body["message"].as_str().unwrap_or("request failed");
        bail!("{message} (HTTP {})", status.as_u16())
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let api = Api::new(&cli.server);

    match cli.command {
        Commands::Create {
            text,
            file,
            passphrase,
            expires,
            keep,
            separate_key,
        } => {
            let passphrase = passphrase.for_encrypting()?;
            let (data, is_file) = read_input(text, file.as_deref())?;
            let id = generate_id()?;
            let ctx = SecretContext {
                id: &id,
                ttl_seconds: expires.seconds(),
                one_time: !keep,
                is_file,
            };
            let sealed = core::encrypt_secret(&data, &ctx, passphrase.as_deref().map(|p| &**p))?;
            api.post(
                "/api/secrets",
                &serde_json::json!({
                    "id": id,
                    "retrieval_token_hash": sealed.retrieval_token_hash,
                    "encrypted_data": EncryptedData::Classic(sealed.encrypted),
                    "expiration": expires.seconds(),
                    "one_time": !keep,
                    "is_file": is_file,
                }),
                None,
            )?;
            let key = Zeroizing::new(bytes_to_base64(sealed.link_key.as_ref()));
            if separate_key {
                println!("{}", api.url(&format!("/s/{id}")));
                println!("{}", *key);
            } else {
                println!("{}", api.url(&format!("/s/{id}#{}", *key)));
            }
        }

        Commands::Get {
            link,
            key,
            passphrase,
            output,
        } => {
            let link = read_link(link)?;
            let (id, fragment) = parse_link(&link);
            if key.is_some() {
                warn_argv("a key");
            }
            let key = key
                .or(fragment)
                .or_else(|| std::env::var("QSHARE_KEY").ok().filter(|k| !k.is_empty()))
                .map(Zeroizing::new)
                .context("the link has no key after '#'; set QSHARE_KEY or pass --key")?;
            let key = base64_to_array::<32>(&key).context("the key must be 32 bytes")?;
            let token = core::retrieval_token(&key);

            let status = api.get(&format!("/api/secrets/{id}"), Some(&token))?;
            let passphrase =
                passphrase.for_decrypting(status["has_passphrase"].as_bool() == Some(true))?;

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
                bail!("this secret was encrypted to a request key; use `collect`");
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
            let data = core::decrypt_secret(
                &encrypted,
                &key,
                &ctx,
                passphrase.as_deref().map(|p| &**p),
            )
            .context("wrong key or passphrase, or the server changed the secret's details")?;
            write_output(&data, is_file, output)?;
            if one_time {
                eprintln!("This secret is now deleted from the server.");
            }
        }

        Commands::Request { keys, expires } => {
            if keys.exists() {
                bail!(
                    "{} already exists; pick another --keys path",
                    keys.display()
                );
            }
            let key = RequestKey::generate()?;
            let public_key = bytes_to_base64(&key.public_key());
            let resp: serde_json::Value = api
                .post(
                    "/api/requests",
                    &serde_json::json!({
                        "v": FORMAT_V2,
                        "public_key": public_key,
                        "collect_token_hash": core::token_hash(&key.collect_token())?,
                        "expiration": expires.seconds(),
                    }),
                    None,
                )?
                .json()?;
            let id = resp["id"]
                .as_str()
                .context("server sent no id")?
                .to_string();
            let seed = Zeroizing::new(bytes_to_base64(key.seed()));
            let key_file = KeyFile {
                v: FORMAT_V2,
                server: api.base.clone(),
                id: id.clone(),
                seed: Some(seed.to_string()),
                token: None,
                ml_kem_seed: None,
                x25519_secret: None,
                expires_at: resp["expires_at"].as_i64().unwrap_or_default(),
                public_key,
            };
            write_private(
                &keys,
                &Zeroizing::new(serde_json::to_vec_pretty(&key_file)?),
            )?;
            let fp = core::fingerprint(&key.public_key());
            println!("{}", api.url(&format!("/r/{id}#{fp}")));
            eprintln!("Fingerprint: {}", core::format_fingerprint(&fp));
            eprintln!(
                "Private key saved to {}. Run `qshare collect --keys {}` after they reply.",
                keys.display(),
                keys.display()
            );
        }

        Commands::Reply {
            link,
            text,
            file,
            passphrase,
        } => {
            let (id, fragment) = parse_link(&link);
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
            let pk_bytes = base64_to_bytes(pk_b64)?;
            if core::fingerprint(&pk_bytes) != fingerprint {
                bail!("the server's key does not match the link; do not send anything");
            }
            let passphrase = passphrase.for_encrypting()?;
            let (data, is_file) = read_input(text, file.as_deref())?;
            let ctx = ReplyContext {
                request_id: &id,
                is_file,
            };
            let encrypted =
                core::encrypt_reply(&data, &pk_bytes, &ctx, passphrase.as_deref().map(|p| &**p))?;
            api.post(
                &format!("/api/requests/{id}/reply"),
                &serde_json::json!({
                    "encrypted_data": EncryptedData::Pqc(encrypted),
                    "is_file": is_file,
                }),
                Some(&token),
            )?;
            eprintln!("Sent. Only the holder of the request's private key can open it.");
        }

        Commands::Collect {
            keys,
            passphrase,
            output,
        } => {
            let raw = Zeroizing::new(
                fs::read(&keys).with_context(|| format!("cannot read {}", keys.display()))?,
            );
            let key_file: KeyFile =
                serde_json::from_slice(&raw).context("not a Quantum Share key file")?;
            let (xwing, legacy, token) = match key_file.v {
                FORMAT_V2 => {
                    let key = RequestKey::from_base64(
                        key_file
                            .seed
                            .as_deref()
                            .context("the key file has no seed")?,
                    )?;
                    let token = key.collect_token();
                    (Some(key), None, token)
                }
                _ => {
                    let key = LegacyRequestKey::from_base64(
                        key_file.ml_kem_seed.as_deref().context("bad key file")?,
                        key_file.x25519_secret.as_deref().context("bad key file")?,
                    )?;
                    let token = key_file.token.clone().context("bad key file")?;
                    (None, Some(key), token)
                }
            };
            let api = Api::new(&key_file.server);
            let status = api.get(&format!("/api/requests/{}", key_file.id), Some(&token))?;
            if status["fulfilled"].as_bool() != Some(true) {
                bail!("nobody has replied to this request yet");
            }
            let passphrase =
                passphrase.for_decrypting(status["has_passphrase"].as_bool() == Some(true))?;
            let reply: serde_json::Value = api
                .post(
                    &format!("/api/requests/{}/collect", key_file.id),
                    &serde_json::json!({}),
                    Some(&token),
                )?
                .json()?;
            let EncryptedData::Pqc(encrypted) =
                serde_json::from_value(reply["encrypted_data"].clone())?
            else {
                bail!("the reply is not encrypted to a request key");
            };
            let is_file = reply["is_file"].as_bool().unwrap_or(false);
            let ctx = ReplyContext {
                request_id: &key_file.id,
                is_file,
            };
            let reply_key = match (&xwing, &legacy) {
                (Some(k), _) => ReplyKey::XWing(k),
                (_, Some(k)) => ReplyKey::Legacy(k),
                _ => unreachable!(),
            };
            let data = core::decrypt_reply(
                &encrypted,
                reply_key,
                &ctx,
                passphrase.as_deref().map(|p| &**p),
            )
            .context("cannot decrypt; wrong key file or passphrase")?;
            write_output(&data, is_file, output)?;
            eprintln!("The reply is now deleted from the server.");
            if fs::remove_file(&keys).is_ok() {
                eprintln!(
                    "Deleted {}: the request is closed, so its key has no more use.",
                    keys.display()
                );
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).with_context(|| format!("cannot create {}", path.display()))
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
        assert_eq!(parse_link("abc"), ("abc".into(), None));
    }

    #[test]
    fn file_envelope_roundtrip() {
        let dir = std::env::temp_dir().join(format!("qshare-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let packed = pack_file(&path).unwrap();
        let (header, bytes) = unpack_file(&packed).unwrap();
        assert_eq!(header.name, "notes.txt");
        assert_eq!(bytes, b"hello");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_truncated_envelope() {
        assert!(unpack_file(&[0, 0]).is_err());
        assert!(unpack_file(&[0, 0, 0, 9, b'{']).is_err());
    }

    #[test]
    fn reads_both_key_file_versions() {
        let v1: KeyFile = serde_json::from_str(
            r#"{"server":"s","id":"i","token":"t","public_key":"p","ml_kem_seed":"m","x25519_secret":"x","expires_at":1}"#,
        )
        .unwrap();
        assert_eq!(v1.v, FORMAT_V1);
        let v2: KeyFile = serde_json::from_str(
            r#"{"v":2,"server":"s","id":"i","public_key":"p","seed":"k","expires_at":1}"#,
        )
        .unwrap();
        assert_eq!(v2.seed.as_deref(), Some("k"));
        assert!(v2.token.is_none());
    }

    #[test]
    fn lifetime_comes_from_metadata() {
        let meta = serde_json::json!({ "created_at": 100, "expires_at": 3700 });
        assert_eq!(ttl_of(&meta).unwrap(), 3600);
        assert!(ttl_of(&serde_json::json!({ "created_at": 5, "expires_at": 1 })).is_err());
    }
}

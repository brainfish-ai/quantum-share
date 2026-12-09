use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use quantum_share_core::{classic, pqc, types::*, utils::*};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use x25519_dalek::StaticSecret;

#[derive(Parser)]
#[command(name = "qshare", version)]
#[command(about = "Share secrets through one-time links. Encryption happens on this machine.")]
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
    fn seconds(self) -> i64 {
        match self {
            Expiry::Hour => 3600,
            Expiry::Day => 86_400,
            Expiry::Week => 604_800,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a secret and print a link to it
    Create {
        /// Secret text. Reads stdin when omitted.
        text: Option<String>,

        /// Encrypt this file instead of text
        #[arg(short, long, conflicts_with = "text")]
        file: Option<PathBuf>,

        /// Also require this passphrase to open the secret
        #[arg(short, long)]
        passphrase: Option<String>,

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
        /// Link from `create`, e.g. https://host/s/ID#KEY
        link: String,

        /// Decryption key, if the link does not include it
        #[arg(short, long)]
        key: Option<String>,

        #[arg(short, long)]
        passphrase: Option<String>,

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

        /// Secret text. Reads stdin when omitted.
        text: Option<String>,

        #[arg(short, long, conflicts_with = "text")]
        file: Option<PathBuf>,

        #[arg(short, long)]
        passphrase: Option<String>,
    },

    /// Fetch and decrypt the reply to your request. The server deletes it afterwards.
    Collect {
        /// Key file written by `request` or saved from the web app
        #[arg(long, default_value = "qshare-request.json")]
        keys: PathBuf,

        #[arg(short, long)]
        passphrase: Option<String>,

        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// Private half of a request. The web app saves the same format.
#[derive(Serialize, Deserialize)]
struct KeyFile {
    server: String,
    id: String,
    token: String,
    public_key: String,
    ml_kem_seed: String,
    x25519_secret: String,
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

fn read_input(text: Option<String>, file: Option<&Path>) -> Result<(Vec<u8>, bool)> {
    if let Some(path) = file {
        return Ok((pack_file(path)?, true));
    }
    match text {
        Some(t) => Ok((t.into_bytes(), false)),
        None => {
            if std::io::stdin().is_terminal() {
                eprintln!("Type the secret, then press Ctrl-D:");
            }
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf)?;
            if buf.is_empty() {
                bail!("nothing to encrypt");
            }
            Ok((buf, false))
        }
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

    fn post<T: Serialize>(&self, path: &str, body: &T) -> Result<reqwest::blocking::Response> {
        let resp = self
            .http
            .post(self.url(path))
            .json(body)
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
            let (data, is_file) = read_input(text, file.as_deref())?;
            let (encrypted, key) = classic::encrypt_classic(&data, None, passphrase.as_deref())?;
            let resp: serde_json::Value = api
                .post(
                    "/api/secrets",
                    &serde_json::json!({
                        "encrypted_data": encrypted,
                        "expiration": expires.seconds(),
                        "one_time": !keep,
                        "is_file": is_file,
                    }),
                )?
                .json()?;
            let id = resp["id"].as_str().context("server sent no id")?;
            let key = bytes_to_base64(&key);
            if separate_key {
                println!("{}", api.url(&format!("/s/{id}")));
                println!("{key}");
            } else {
                println!("{}", api.url(&format!("/s/{id}#{key}")));
            }
        }

        Commands::Get {
            link,
            key,
            passphrase,
            output,
        } => {
            let (id, fragment) = parse_link(&link);
            let key = key
                .or(fragment)
                .context("the link has no key after '#'; pass --key")?;
            let key: [u8; 32] = base64_to_bytes(&key)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("the key must be 32 bytes"))?;

            let status: serde_json::Value = Api::check(
                api.http
                    .get(api.url(&format!("/api/secrets/{id}")))
                    .send()
                    .context("cannot reach server")?,
            )?
            .json()?;
            if status["has_passphrase"].as_bool() == Some(true) && passphrase.is_none() {
                bail!("this secret needs a passphrase; pass --passphrase");
            }

            let stored: serde_json::Value = api
                .post(&format!("/api/secrets/{id}/open"), &serde_json::json!({}))?
                .json()?;
            let encrypted: EncryptedData =
                serde_json::from_value(stored["encrypted_data"].clone())?;
            let EncryptedData::Classic(encrypted) = encrypted else {
                bail!("this secret was encrypted to a request key; use `collect`");
            };
            let data = classic::decrypt_classic(&encrypted, &key, passphrase.as_deref())
                .context("wrong key or passphrase")?;
            let is_file = stored["metadata"]["is_file"].as_bool().unwrap_or(false);
            write_output(&data, is_file, output)?;
            if stored["metadata"]["one_time"].as_bool() == Some(true) {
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
            let (public_key, secret_key) = pqc::generate_hybrid_keypair()?;
            let public_key = bytes_to_base64(&public_key.to_bytes());
            let resp: serde_json::Value = api
                .post(
                    "/api/requests",
                    &serde_json::json!({
                        "public_key": public_key,
                        "expiration": expires.seconds(),
                    }),
                )?
                .json()?;
            let id = resp["id"]
                .as_str()
                .context("server sent no id")?
                .to_string();
            let key_file = KeyFile {
                server: api.base.clone(),
                id: id.clone(),
                token: resp["token"]
                    .as_str()
                    .context("server sent no token")?
                    .into(),
                ml_kem_seed: bytes_to_base64(&secret_key.ml_kem_seed),
                x25519_secret: bytes_to_base64(secret_key.x25519.to_bytes().as_ref()),
                expires_at: resp["expires_at"].as_i64().unwrap_or_default(),
                public_key,
            };
            write_private(&keys, &serde_json::to_vec_pretty(&key_file)?)?;
            let fp = public_key_fingerprint(&base64_to_bytes(&key_file.public_key)?);
            println!("{}", api.url(&format!("/r/{id}#{fp}")));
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
            let (id, fingerprint) = parse_link(&link);
            let req: serde_json::Value = Api::check(
                api.http
                    .get(api.url(&format!("/api/requests/{id}")))
                    .send()
                    .context("cannot reach server")?,
            )?
            .json()?;
            if req["fulfilled"].as_bool() == Some(true) {
                bail!("this request already has a reply");
            }
            let pk_b64 = req["public_key"].as_str().context("server sent no key")?;
            let pk_bytes = base64_to_bytes(pk_b64)?;
            match fingerprint {
                Some(fp) if fp != public_key_fingerprint(&pk_bytes) => {
                    bail!("the server's key does not match the link; do not send anything")
                }
                Some(_) => {}
                None => eprintln!("The link has no key fingerprint, so the key was not verified."),
            }
            let pk = pqc::HybridPublicKey::from_bytes(&pk_bytes)?;
            let (data, is_file) = read_input(text, file.as_deref())?;
            let encrypted = pqc::encrypt_pqc(&data, &pk, passphrase.as_deref())?;
            api.post(
                &format!("/api/requests/{id}/reply"),
                &serde_json::json!({ "encrypted_data": encrypted, "is_file": is_file }),
            )?;
            eprintln!("Sent. Only the holder of the request's private key can open it.");
        }

        Commands::Collect {
            keys,
            passphrase,
            output,
        } => {
            let key_file: KeyFile = serde_json::from_slice(
                &fs::read(&keys).with_context(|| format!("cannot read {}", keys.display()))?,
            )
            .context("not a Quantum Share key file")?;
            let api = Api::new(&key_file.server);
            let status: serde_json::Value = Api::check(
                api.http
                    .get(api.url(&format!("/api/requests/{}", key_file.id)))
                    .send()
                    .context("cannot reach server")?,
            )?
            .json()?;
            if status["fulfilled"].as_bool() != Some(true) {
                bail!("nobody has replied to this request yet");
            }
            if status["has_passphrase"].as_bool() == Some(true) && passphrase.is_none() {
                bail!("the reply needs a passphrase; pass --passphrase");
            }
            let resp = api
                .http
                .post(api.url(&format!("/api/requests/{}/collect", key_file.id)))
                .bearer_auth(&key_file.token)
                .send()
                .context("cannot reach server")?;
            let reply: serde_json::Value = Api::check(resp)?.json()?;
            let EncryptedData::Pqc(encrypted) =
                serde_json::from_value(reply["encrypted_data"].clone())?
            else {
                bail!("the reply is not encrypted to a request key");
            };
            let seed: [u8; 64] = base64_to_bytes(&key_file.ml_kem_seed)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad ML-KEM seed in key file"))?;
            let x: [u8; 32] = base64_to_bytes(&key_file.x25519_secret)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad X25519 key in key file"))?;
            let secret_key = pqc::HybridSecretKey {
                x25519: StaticSecret::from(x),
                ml_kem_seed: seed,
            };
            let data = pqc::decrypt_pqc(&encrypted, &secret_key, passphrase.as_deref())
                .context("cannot decrypt; wrong key file or passphrase")?;
            write_output(&data, reply["is_file"].as_bool().unwrap_or(false), output)?;
            eprintln!("The reply is now deleted from the server.");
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
}

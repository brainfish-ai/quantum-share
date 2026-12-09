use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use quantum_share_core::{classic, pqc, types::*, utils::*};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "qshare")]
#[command(about = "Quantum Share - Post-quantum secure secret sharing", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new secret (classic mode)
    Create {
        /// Input file or text
        #[arg(value_name = "INPUT")]
        input: String,

        /// Treat input as file path
        #[arg(short, long)]
        file: bool,

        /// Optional passphrase for additional encryption layer
        #[arg(short, long)]
        passphrase: Option<String>,

        /// API server URL
        #[arg(long, default_value = "http://localhost:3000")]
        api: String,

        /// Expiration time in seconds (default: 3600 = 1 hour)
        #[arg(short, long, default_value = "3600")]
        expires: i64,

        /// One-time secret (burn after read)
        #[arg(short, long)]
        one_time: bool,
    },

    /// Create a PQC recipient request
    PqcRequest {
        /// API server URL
        #[arg(long, default_value = "http://localhost:3000")]
        api: String,

        /// Expiration time in seconds (default: 3600 = 1 hour)
        #[arg(short, long, default_value = "3600")]
        expires: i64,
    },

    /// Send a secret to a PQC recipient request
    PqcSend {
        /// Request ID or URL
        #[arg(value_name = "REQUEST")]
        request: String,

        /// Input file or text
        #[arg(value_name = "INPUT")]
        input: String,

        /// Treat input as file path
        #[arg(short, long)]
        file: bool,

        /// Optional passphrase
        #[arg(short, long)]
        passphrase: Option<String>,

        /// API server URL
        #[arg(long, default_value = "http://localhost:3000")]
        api: String,

        /// One-time secret (burn after read)
        #[arg(short, long)]
        one_time: bool,
    },

    /// Retrieve a secret
    Get {
        /// Secret ID or URL
        #[arg(value_name = "SECRET")]
        secret: String,

        /// Decryption key (for classic mode)
        #[arg(short, long)]
        key: Option<String>,

        /// Optional passphrase
        #[arg(short, long)]
        passphrase: Option<String>,

        /// API server URL
        #[arg(long, default_value = "http://localhost:3000")]
        api: String,

        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Create {
            input,
            file,
            passphrase,
            api,
            expires,
            one_time,
        } => {
            let data = if file {
                fs::read(&input).context("Failed to read input file")?
            } else {
                input.as_bytes().to_vec()
            };

            let (encrypted, key) = classic::encrypt_classic(&data, None, passphrase.as_deref())
                .context("Encryption failed")?;

            let secret_id = generate_id()?;
            let created_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;

            let metadata = SecretMetadata {
                id: secret_id.clone(),
                mode: EncryptionMode::Classic,
                has_passphrase: passphrase.is_some(),
                expires_at: created_at + expires,
                one_time,
                is_file: file,
                file_name: if file { Some(input.clone()) } else { None },
                file_size: Some(data.len()),
                created_at,
            };

            let request = serde_json::json!({
                "encrypted_data": encrypted,
                "metadata": metadata,
            });

            let client = reqwest::blocking::Client::new();
            let response: serde_json::Value = client
                .post(format!("{}/api/secrets", api))
                .json(&request)
                .send()
                .context("Failed to send request")?
                .json()
                .context("Failed to parse response")?;

            println!("✅ Secret created!");
            println!("URL: {}{}", api, response["url"].as_str().unwrap());
            println!("Key: {}", bytes_to_base64(&key));
            println!("\nShare this URL and key with the recipient.");
        }

        Commands::PqcRequest { api, expires } => {
            let (public_key, secret_key) = pqc::generate_hybrid_keypair()?;

            let request = serde_json::json!({
                "public_key": bytes_to_base64(&public_key.to_bytes()),
                "expires_in": expires,
            });

            let client = reqwest::blocking::Client::new();
            let response: serde_json::Value = client
                .post(format!("{}/api/requests", api))
                .json(&request)
                .send()
                .context("Failed to send request")?
                .json()
                .context("Failed to parse response")?;

            println!("✅ PQC Request created!");
            println!("URL: {}{}", api, response["url"].as_str().unwrap());
            println!("\nSecret keys (save these securely):");
            println!("ML-KEM seed: {}", bytes_to_base64(&secret_key.ml_kem_seed));
            println!(
                "X25519 secret: {}",
                bytes_to_base64(secret_key.x25519.to_bytes().as_ref())
            );
        }

        Commands::PqcSend {
            request,
            input,
            file,
            passphrase,
            api,
            one_time,
        } => {
            let request_id = extract_id(&request);
            let data = if file {
                fs::read(&input).context("Failed to read input file")?
            } else {
                input.as_bytes().to_vec()
            };

            // Get recipient's public key
            let client = reqwest::blocking::Client::new();
            let request_data: serde_json::Value = client
                .get(format!("{}/api/requests/{}", api, request_id))
                .send()
                .context("Failed to get request")?
                .json()
                .context("Failed to parse request")?;

            let public_key_b64 = request_data["public_key"].as_str().unwrap();
            let public_key_bytes = base64_to_bytes(public_key_b64)?;
            let public_key = pqc::HybridPublicKey::from_bytes(&public_key_bytes)?;

            // Encrypt to recipient's public key
            let encrypted = pqc::encrypt_pqc(&data, &public_key, passphrase.as_deref())?;

            let secret_id = generate_id()?;
            let created_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;

            let metadata = SecretMetadata {
                id: secret_id.clone(),
                mode: EncryptionMode::Pqc,
                has_passphrase: passphrase.is_some(),
                expires_at: created_at + 3600,
                one_time,
                is_file: file,
                file_name: if file { Some(input.clone()) } else { None },
                file_size: Some(data.len()),
                created_at,
            };

            let request = serde_json::json!({
                "encrypted_data": encrypted,
                "metadata": metadata,
            });

            let response: serde_json::Value = client
                .post(format!("{}/api/secrets", api))
                .json(&request)
                .send()
                .context("Failed to send secret")?
                .json()
                .context("Failed to parse response")?;

            println!("✅ Secret sent!");
            println!("URL: {}{}", api, response["url"].as_str().unwrap());
        }

        Commands::Get {
            secret,
            key,
            passphrase,
            api,
            output,
        } => {
            let secret_id = extract_id(&secret);

            let client = reqwest::blocking::Client::new();
            let response: serde_json::Value = client
                .get(format!("{}/api/secrets/{}", api, secret_id))
                .send()
                .context("Failed to get secret")?
                .json()
                .context("Failed to parse response")?;

            let encrypted_data: EncryptedData =
                serde_json::from_value(response["encrypted_data"].clone())?;
            let metadata: SecretMetadata = serde_json::from_value(response["metadata"].clone())?;

            let decrypted = match encrypted_data {
                EncryptedData::Classic(encrypted) => {
                    let key = key.context("Key required for classic mode")?;
                    let key_bytes = base64_to_bytes(&key)?;
                    let key_array: [u8; 32] = key_bytes
                        .as_slice()
                        .try_into()
                        .context("Invalid key length")?;
                    classic::decrypt_classic(&encrypted, &key_array, passphrase.as_deref())?
                }
                EncryptedData::Pqc(_) => {
                    anyhow::bail!("PQC decryption not yet implemented in CLI");
                }
            };

            // Mark as accessed
            client
                .post(format!("{}/api/secrets/{}/decrypt", api, secret_id))
                .send()
                .context("Failed to mark secret as accessed")?;

            if let Some(output_path) = output {
                fs::write(&output_path, &decrypted).context("Failed to write output file")?;
                println!("✅ Secret saved to: {}", output_path.display());
            } else {
                let text = String::from_utf8_lossy(&decrypted);
                println!("{}", text);
            }

            if metadata.one_time {
                println!("\n🔥 This was a one-time secret and has been deleted.");
            }
        }
    }

    Ok(())
}

fn extract_id(input: &str) -> String {
    if input.contains('/') {
        input.split('/').next_back().unwrap().to_string()
    } else {
        input.to_string()
    }
}

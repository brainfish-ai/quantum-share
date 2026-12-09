mod client;
mod keys;
mod mcp;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use client::{safe_file_name, unpack_file, Api, Collecting};
use keys::KeyFile;
use quantum_share_core::types::MAX_PLAINTEXT_BYTES;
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

    /// Run an MCP server on stdin and stdout, so AI agents can share and open secrets. Encryption
    /// stays on this machine; see docs/mcp.md.
    Mcp {
        /// Where request keys and received files are kept. Defaults to the platform's data
        /// directory, such as ~/.local/share/qshare.
        #[arg(long, env = "QSHARE_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
}

fn warn_argv(what: &str) {
    eprintln!(
        "Warning: {what} on the command line is saved in shell history and visible to other \
         local users while qshare runs."
    );
}

fn read_input(text: Option<String>, file: Option<&Path>) -> Result<(Zeroizing<Vec<u8>>, bool)> {
    if let Some(path) = file {
        let size = fs::metadata(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .len();
        if size > MAX_PLAINTEXT_BYTES as u64 {
            client::check_size(size as usize)?;
        }
        let bytes = Zeroizing::new(
            fs::read(path).with_context(|| format!("cannot read {}", path.display()))?,
        );
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        return Ok((Zeroizing::new(client::pack_file(name, &bytes)?), true));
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
                let name = safe_file_name(&header.name)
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
            let shared = client::share(
                &api,
                &data,
                is_file,
                expires.seconds(),
                !keep,
                passphrase.as_deref().map(|p| &**p),
            )?;
            if separate_key {
                println!("{}", shared.bare_link(&api));
                println!("{}", *shared.key);
            } else {
                println!("{}", *shared.link(&api));
            }
        }

        Commands::Get {
            link,
            key,
            passphrase,
            output,
        } => {
            let link = read_link(link)?;
            let (id, fragment) = client::parse_link(&link);
            if key.is_some() {
                warn_argv("a key");
            }
            let key = key
                .or(fragment)
                .or_else(|| std::env::var("QSHARE_KEY").ok().filter(|k| !k.is_empty()))
                .map(Zeroizing::new)
                .context("the link has no key after '#'; set QSHARE_KEY or pass --key")?;
            let opening = client::start_open(&api, &id, &key)?;
            let passphrase = passphrase.for_decrypting(opening.status.has_passphrase)?;
            let opened = client::finish_open(&api, opening, passphrase.as_deref().map(|p| &**p))?;
            write_output(&opened.data, opened.is_file, output)?;
            if opened.burned {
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
            let request = client::create_request(&api, expires.seconds())?;
            request.key_file.write_new(&keys)?;
            println!("{}", request.link);
            eprintln!("Fingerprint: {}", request.fingerprint);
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
            let request = client::verify_request(&api, &link)?;
            let passphrase = passphrase.for_encrypting()?;
            let (data, is_file) = read_input(text, file.as_deref())?;
            client::send_reply(
                &api,
                &request,
                &data,
                is_file,
                passphrase.as_deref().map(|p| &**p),
            )?;
            eprintln!("Sent. Only the holder of the request's private key can open it.");
        }

        Commands::Collect {
            keys,
            passphrase,
            output,
        } => {
            let key_file = KeyFile::read(&keys)?;
            let collecting = Collecting::new(&key_file)?;
            let status = collecting.status()?;
            if !status.fulfilled {
                bail!("nobody has replied to this request yet");
            }
            let passphrase = passphrase.for_decrypting(status.has_passphrase)?;
            let opened = collecting.collect(passphrase.as_deref().map(|p| &**p))?;
            write_output(&opened.data, opened.is_file, output)?;
            eprintln!("The reply is now deleted from the server.");
            if fs::remove_file(&keys).is_ok() {
                eprintln!(
                    "Deleted {}: the request is closed, so its key has no more use.",
                    keys.display()
                );
            }
        }

        Commands::Mcp { data_dir } => {
            let data_dir = data_dir
                .or_else(keys::default_data_dir)
                .context("no data directory; set QSHARE_DATA_DIR or pass --data-dir")?;
            mcp::run(api, data_dir)?;
        }
    }

    Ok(())
}

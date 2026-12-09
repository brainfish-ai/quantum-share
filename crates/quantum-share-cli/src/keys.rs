//! Request private keys on disk: the key file `qshare request` writes, and the directory of them
//! the MCP server keeps. Files are created 0600 in a 0700 directory and are not encrypted at
//! rest, the same as `qshare request`.

use anyhow::{Context, Result};
use quantum_share_core::{types::FORMAT_V1, validate_id};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

fn format_v1() -> u8 {
    FORMAT_V1
}

/// Private half of a request. The web app saves the same format.
///
/// v2 holds the X-Wing seed; the collect token derives from it. v1 files hold the two private
/// keys and the token the server issued.
#[derive(Serialize, Deserialize)]
pub struct KeyFile {
    #[serde(default = "format_v1")]
    pub v: u8,
    pub server: String,
    pub id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_kem_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x25519_secret: Option<String>,
    pub expires_at: i64,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.token.zeroize();
        self.ml_kem_seed.zeroize();
        self.x25519_secret.zeroize();
    }
}

impl KeyFile {
    pub fn read(path: &Path) -> Result<Self> {
        let raw = Zeroizing::new(
            fs::read(path).with_context(|| format!("cannot read {}", path.display()))?,
        );
        serde_json::from_slice(&raw).context("not a Quantum Share key file")
    }

    /// Writes the key file, refusing to replace an existing one.
    pub fn write_new(&self, path: &Path) -> Result<()> {
        write_private(path, &Zeroizing::new(serde_json::to_vec_pretty(self)?))
    }
}

/// Writes `data` to a new file that only this user can read, refusing to replace one.
#[cfg(unix)]
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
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
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

/// Creates `dir` and its parents, readable only by this user on Unix.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))
}

/// Where `qshare mcp` keeps its files when `--data-dir` and `QSHARE_DATA_DIR` are unset:
/// `$XDG_DATA_HOME/qshare`, `~/Library/Application Support/qshare` on macOS,
/// `~/.local/share/qshare` on other Unix systems, and `%APPDATA%\qshare` on Windows.
pub fn default_data_dir() -> Option<PathBuf> {
    let env = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        return env("APPDATA").map(|d| d.join("qshare"));
    }
    if let Some(xdg) = env("XDG_DATA_HOME") {
        return Some(xdg.join("qshare"));
    }
    let home = env("HOME")?;
    Some(if cfg!(target_os = "macos") {
        home.join("Library/Application Support/qshare")
    } else {
        home.join(".local/share/qshare")
    })
}

/// One key file per open request, named by the request id.
pub struct KeyStore {
    dir: PathBuf,
}

impl KeyStore {
    pub fn open(dir: PathBuf) -> Result<Self> {
        create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    /// The key file for request `id`. The id is checked first so it can't name another path.
    pub fn path(&self, id: &str) -> Result<PathBuf> {
        validate_id(id).map_err(|_| anyhow::anyhow!("not a request id: {id}"))?;
        Ok(self.dir.join(format!("{id}.json")))
    }

    pub fn save(&self, key_file: &KeyFile) -> Result<PathBuf> {
        let path = self.path(&key_file.id)?;
        key_file.write_new(&path)?;
        Ok(path)
    }

    pub fn load(&self, id: &str) -> Result<KeyFile> {
        let path = self.path(id)?;
        if !path.exists() {
            anyhow::bail!(
                "no saved key for request {id}; it was collected already, or made elsewhere"
            );
        }
        KeyFile::read(&path)
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let path = self.path(id)?;
        fs::remove_file(&path).with_context(|| format!("cannot delete {}", path.display()))
    }

    /// Every readable key file, soonest to expire first. Files that aren't key files are skipped.
    pub fn list(&self) -> Result<Vec<KeyFile>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(key_file) = KeyFile::read(&path) {
                if self.path(&key_file.id).is_ok_and(|p| p == path) {
                    out.push(key_file);
                }
            }
        }
        out.sort_by_key(|k| k.expires_at);
        Ok(out)
    }

    /// Deletes key files for requests that expired before `now` (Unix seconds). The server has
    /// already deleted those requests, so their keys can't open anything.
    pub fn prune_expired(&self, now: i64) -> Result<usize> {
        let mut removed = 0;
        for key_file in self.list()? {
            if key_file.expires_at > 0
                && key_file.expires_at < now
                && self.remove(&key_file.id).is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qshare-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn key_file(id: &str, expires_at: i64) -> KeyFile {
        KeyFile {
            v: 2,
            server: "https://x.test".into(),
            id: id.into(),
            public_key: "p".into(),
            seed: Some("s".into()),
            token: None,
            ml_kem_seed: None,
            x25519_secret: None,
            expires_at,
        }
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
    fn store_saves_lists_and_removes() {
        let dir = temp_dir("store");
        let store = KeyStore::open(dir.clone()).unwrap();
        let path = store.save(&key_file(ID, 2_000)).unwrap();
        assert!(
            store.save(&key_file(ID, 2_000)).is_err(),
            "never overwrites a key"
        );
        fs::write(dir.join("notes.txt"), "not a key").unwrap();
        fs::write(dir.join("broken.json"), "{").unwrap();

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, ID);
        assert_eq!(KeyFile::read(&path).unwrap().seed.as_deref(), Some("s"));

        store.remove(ID).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.load(ID).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn store_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("private");
        let store = KeyStore::open(dir.clone()).unwrap();
        let path = store.save(&key_file(ID, 2_000)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&path), 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ids_cannot_escape_the_store() {
        let dir = temp_dir("escape");
        let store = KeyStore::open(dir.clone()).unwrap();
        assert!(store.path("../../etc/passwd").is_err());
        assert!(store.path("a/b").is_err());
        assert!(store.path(ID).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prunes_only_expired_requests() {
        let dir = temp_dir("prune");
        let store = KeyStore::open(dir.clone()).unwrap();
        store.save(&key_file(ID, 100)).unwrap();
        store
            .save(&key_file("BBBBBBBBBBBBBBBBBBBBBA", 300))
            .unwrap();
        assert_eq!(store.prune_expired(200).unwrap(), 1);
        let left = store.list().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].expires_at, 300);
        fs::remove_dir_all(dir).unwrap();
    }
}

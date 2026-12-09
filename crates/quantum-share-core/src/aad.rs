//! Associated data for format v2.
//!
//! The AEAD tag covers what the recipient is told about a secret, so a server that changes the
//! id, the flags or the expiry makes decryption fail instead of misleading the recipient.
//!
//! Layout: `"quantum-share" 0x00 | version | purpose | flags | ttl (u32 BE) | id length | id`.

use crate::{types::FORMAT_V2, Error, Result};

const PREFIX: &[u8] = b"quantum-share\0";

const PURPOSE_SECRET: u8 = 1;
const PURPOSE_REPLY: u8 = 2;

const FLAG_ONE_TIME: u8 = 1;
const FLAG_PASSPHRASE: u8 = 2;
const FLAG_FILE: u8 = 4;

/// What a secret's ciphertext is bound to. The recipient rebuilds it from the server's
/// metadata: `ttl_seconds` is `expires_at - created_at`.
#[derive(Debug, Clone, Copy)]
pub struct SecretContext<'a> {
    pub id: &'a str,
    pub ttl_seconds: u32,
    pub one_time: bool,
    pub is_file: bool,
}

/// What a reply's ciphertext is bound to.
#[derive(Debug, Clone, Copy)]
pub struct ReplyContext<'a> {
    pub request_id: &'a str,
    pub is_file: bool,
}

/// Identifiers bound into associated data: 16 random bytes as base64url, as both kinds of ids
/// are generated.
pub fn validate_id(id: &str) -> Result<()> {
    let ok = id.len() == 22
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && crate::utils::base64_to_bytes(id).is_ok_and(|b| b.len() == 16);
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidId)
    }
}

fn build(purpose: u8, flags: u8, ttl: u32, id: &str) -> Result<Vec<u8>> {
    validate_id(id)?;
    let mut aad = Vec::with_capacity(PREFIX.len() + 8 + id.len());
    aad.extend_from_slice(PREFIX);
    aad.push(FORMAT_V2);
    aad.push(purpose);
    aad.push(flags);
    aad.extend_from_slice(&ttl.to_be_bytes());
    aad.push(id.len() as u8);
    aad.extend_from_slice(id.as_bytes());
    Ok(aad)
}

pub(crate) fn secret_aad(ctx: &SecretContext, has_passphrase: bool) -> Result<Vec<u8>> {
    let mut flags = 0;
    if ctx.one_time {
        flags |= FLAG_ONE_TIME;
    }
    if has_passphrase {
        flags |= FLAG_PASSPHRASE;
    }
    if ctx.is_file {
        flags |= FLAG_FILE;
    }
    build(PURPOSE_SECRET, flags, ctx.ttl_seconds, ctx.id)
}

pub(crate) fn reply_aad(ctx: &ReplyContext, has_passphrase: bool) -> Result<Vec<u8>> {
    let mut flags = FLAG_ONE_TIME;
    if has_passphrase {
        flags |= FLAG_PASSPHRASE;
    }
    if ctx.is_file {
        flags |= FLAG_FILE;
    }
    build(PURPOSE_REPLY, flags, 0, ctx.request_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn layout_is_stable() {
        let ctx = SecretContext {
            id: ID,
            ttl_seconds: 86_400,
            one_time: true,
            is_file: false,
        };
        let aad = secret_aad(&ctx, true).unwrap();
        let mut expected = b"quantum-share\0".to_vec();
        expected.extend_from_slice(&[2, 1, 0b011, 0, 1, 0x51, 0x80, 22]);
        expected.extend_from_slice(ID.as_bytes());
        assert_eq!(aad, expected);
    }

    #[test]
    fn ids_are_checked() {
        assert!(validate_id(ID).is_ok());
        assert!(validate_id("short").is_err());
        assert!(validate_id("AAAAAAAAAAAAAAAAAAAAA=").is_err());
        assert!(validate_id("AAAAAAAAAAAAAAAAAAAAA/").is_err());
    }
}

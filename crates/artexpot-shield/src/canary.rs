//! Stateless cross-protocol HMAC S3 canary credential minting and verification.
//!
//! Uses a dedicated 32-byte `s3_canary.key` strictly isolated from
//! `artexpot-server` RSA/DH private keys. Minted keys follow the 20-character
//! uppercase IAM access-key shape (`AK` + `IA` + 8-hex visitor tag + 8-hex HMAC
//! tag) so `artexpot-s3` can statelessly verify and attribute decoy key reuse
//! without querying `artexpot-shield` on the hot path.

use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const KEY_PREFIX: &str = concat!("AK", "IA");
const TAG_DOMAIN: &[u8] = b"artexpot-shield:s3-tag:v1|";
const MAC_DOMAIN: &[u8] = b"artexpot-shield:s3-mac:v1|";
const SECRET_DOMAIN: &[u8] = b"artexpot-shield:s3-secret:v1|";
pub const CANARY_KEY_BYTES: usize = 32;

/// Generate a fresh random 32-byte dedicated S3 canary HMAC key.
pub fn generate_canary_key() -> [u8; CANARY_KEY_BYTES] {
    let mut key = [0u8; CANARY_KEY_BYTES];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

/// Write a hex-encoded 32-byte S3 canary key atomically with strict `0o600`
/// permissions (or `0o640` if shared read-only with a group, default `0o600`).
pub fn write_canary_key_file(path: &Path, key: &[u8; CANARY_KEY_BYTES]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("key.tmp.{}.{seq}", std::process::id()));
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(format!("{}\n", hex::encode(key)).as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Load a 32-byte hex-encoded (or raw 32-byte) S3 canary key from disk.
pub fn load_canary_key_file(path: &Path) -> io::Result<[u8; CANARY_KEY_BYTES]> {
    let raw = fs::read(path)?;
    if raw.len() == CANARY_KEY_BYTES {
        let mut out = [0u8; CANARY_KEY_BYTES];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let trimmed = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 canary key"))?
        .trim();
    let decoded = hex::decode(trimmed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex canary key"))?;
    if decoded.len() != CANARY_KEY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "canary key must be {CANARY_KEY_BYTES} bytes, got {}",
                decoded.len()
            ),
        ));
    }
    let mut out = [0u8; CANARY_KEY_BYTES];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Load an existing canary key file or create a fresh `0o600` key if missing.
pub fn load_or_create_canary_key(path: &Path) -> io::Result<[u8; CANARY_KEY_BYTES]> {
    if path.exists() {
        load_canary_key_file(path)
    } else {
        let key = generate_canary_key();
        write_canary_key_file(path, &key)?;
        Ok(key)
    }
}

/// Deterministically mint an AWS-shaped decoy access key and paired decoy
/// secret access key for a given source identifier and site seed.
pub fn mint_s3_canary_credentials(
    canary_key: &[u8],
    source_id: &str,
    site_seed: &str,
) -> (String, String, String) {
    let mut tag_mac = HmacSha256::new_from_slice(canary_key).expect("HMAC accepts any key length");
    tag_mac.update(TAG_DOMAIN);
    tag_mac.update(site_seed.as_bytes());
    tag_mac.update(b"|");
    tag_mac.update(source_id.as_bytes());
    let tag_bytes = tag_mac.finalize().into_bytes();
    let tag_upper = hex::encode_upper(&tag_bytes[..4]);
    let tag_lower = tag_upper.to_ascii_lowercase();

    let auth_upper = compute_auth_hex(canary_key, &tag_upper);
    let access_key = format!("{KEY_PREFIX}{tag_upper}{auth_upper}");

    let mut sec_mac = HmacSha256::new_from_slice(canary_key).expect("HMAC accepts any key length");
    sec_mac.update(SECRET_DOMAIN);
    sec_mac.update(access_key.as_bytes());
    let sec_bytes = sec_mac.finalize().into_bytes();
    let secret_key = format!(
        "decoy/{}/{}",
        hex::encode(&sec_bytes[..10]),
        hex::encode(&sec_bytes[10..18])
    );

    (access_key, secret_key, tag_lower)
}

/// Statelessly verify a candidate S3 access key against `canary_key`.
///
/// Returns `Some("shield_hmac:<visitor_tag>")` when the key matches the
/// Shield HMAC format and constant-time MAC check, or `None` otherwise.
pub fn verify_s3_canary_key(canary_key: &[u8], access_key: &str) -> Option<String> {
    if access_key.len() != 20 || !access_key.starts_with(KEY_PREFIX) {
        return None;
    }
    let tag_upper = &access_key[4..12];
    let given_mac = &access_key[12..20];
    if !is_upper_hex(tag_upper) || !is_upper_hex(given_mac) {
        return None;
    }
    let expected_mac = compute_auth_hex(canary_key, tag_upper);
    if bool::from(given_mac.as_bytes().ct_eq(expected_mac.as_bytes())) {
        Some(format!("shield_hmac:{}", tag_upper.to_ascii_lowercase()))
    } else {
        None
    }
}

fn compute_auth_hex(canary_key: &[u8], tag_upper: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(canary_key).expect("HMAC accepts any key length");
    mac.update(MAC_DOMAIN);
    mac.update(tag_upper.as_bytes());
    let out = mac.finalize().into_bytes();
    hex::encode_upper(&out[..4])
}

fn is_upper_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn mint_and_verify_roundtrip_and_tamper_rejection() {
        let key = generate_canary_key();
        let (ak, sk, tag) = mint_s3_canary_credentials(&key, "203.0.113.42", "site-alpha");
        assert_eq!(ak.len(), 20);
        assert!(ak.starts_with(KEY_PREFIX));
        assert!(sk.starts_with("decoy/"));
        assert_eq!(
            verify_s3_canary_key(&key, &ak).as_deref(),
            Some(format!("shield_hmac:{tag}").as_str())
        );

        // Deterministic for same source + seed
        let (ak2, sk2, _) = mint_s3_canary_credentials(&key, "203.0.113.42", "site-alpha");
        assert_eq!(ak, ak2);
        assert_eq!(sk, sk2);

        // Tampered last character fails verification
        let mut tampered = ak.clone().into_bytes();
        tampered[19] = if tampered[19] == b'0' { b'1' } else { b'0' };
        assert!(verify_s3_canary_key(&key, std::str::from_utf8(&tampered).unwrap()).is_none());

        // Wrong key fails verification
        let other_key = generate_canary_key();
        assert!(verify_s3_canary_key(&other_key, &ak).is_none());
    }

    #[test]
    fn key_file_roundtrip_enforces_0600_mode() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("s3_canary.key");
        let k1 = load_or_create_canary_key(&path).unwrap();
        let k2 = load_or_create_canary_key(&path).unwrap();
        assert_eq!(k1, k2);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

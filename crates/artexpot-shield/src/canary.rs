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
pub const S3_BRIDGE_AUTH_DOMAIN: &[u8] = b"artexpot-shield:s3-bridge-auth:v1";
pub const S3_BRIDGE_MAX_SKEW_SECS: i64 = 60;
pub const EDGE_AUTH_MAX_SKEW_SECS: i64 = 60;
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

/// Derive the domain-separated 32-byte S3->Shield bridge authentication key from
/// `s3_canary.key`: `HMAC-SHA256(s3_canary_key, "artexpot-shield:s3-bridge-auth:v1")`.
pub fn derive_s3_bridge_key(canary_key: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(canary_key).expect("HMAC accepts any key length");
    mac.update(S3_BRIDGE_AUTH_DOMAIN);
    mac.finalize().into_bytes().into()
}

/// Compute `X-Shield-S3-Signature` (`"sha256=<hex>"`) over `"<ts>.<body>"` using the
/// domain-separated S3 bridge key derived from `s3_canary.key`.
pub fn sign_s3_bridge_request(canary_key: &[u8], ts: i64, body: &[u8]) -> String {
    let bridge_key = derive_s3_bridge_key(canary_key);
    let mut mac = HmacSha256::new_from_slice(&bridge_key).expect("HMAC accepts any key length");
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let out = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(out))
}

/// Verify `X-Shield-S3-Timestamp` and `X-Shield-S3-Signature` (`"sha256=<hex>"`)
/// in constant time with strict ±60s clock skew enforcement.
pub fn verify_s3_bridge_request(
    canary_key: &[u8],
    ts_header: Option<&str>,
    sig_header: Option<&str>,
    body: &[u8],
    now: i64,
) -> bool {
    let Some(ts_str) = ts_header.map(str::trim) else {
        return false;
    };
    let Ok(ts) = ts_str.parse::<i64>() else {
        return false;
    };
    if now.abs_diff(ts) > (S3_BRIDGE_MAX_SKEW_SECS as u64) {
        return false;
    }
    let Some(sig_str) = sig_header.map(str::trim) else {
        return false;
    };
    let Some(sig_hex) = sig_str.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(given) = hex::decode(sig_hex) else {
        return false;
    };
    if given.len() != 32 {
        return false;
    }
    let bridge_key = derive_s3_bridge_key(canary_key);
    let mut mac = HmacSha256::new_from_slice(&bridge_key).expect("HMAC accepts any key length");
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let expected: [u8; 32] = mac.finalize().into_bytes().into();
    bool::from(given.as_slice().ct_eq(&expected))
}

/// Compute `X-Shield-Edge-Sig` (`"sha256=<hex>"`) over
/// `"{ts}.{nonce}.{method}.{path}.{client_ip}.{verified_bot_0_or_1}"`.
pub fn sign_edge_request(
    edge_secret: &[u8],
    ts: i64,
    nonce: &str,
    method: &str,
    path: &str,
    client_ip: &str,
    verified_bot: bool,
) -> String {
    let payload = format!(
        "{ts}.{nonce}.{}.{path}.{client_ip}.{}",
        method.to_ascii_uppercase(),
        if verified_bot { "1" } else { "0" }
    );
    let mut mac = HmacSha256::new_from_slice(edge_secret).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    let out = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(out))
}

/// Verify an edge HMAC-SHA256 signature and ±60s timestamp skew in constant time.
/// Caller MUST also check and record `nonce` via `DecoySessionStore::check_and_record_nonce`.
#[allow(clippy::too_many_arguments)]
pub fn verify_edge_signature(
    edge_secret: &[u8],
    ts_header: Option<&str>,
    nonce_header: Option<&str>,
    sig_header: Option<&str>,
    method: &str,
    path: &str,
    client_ip: &str,
    verified_bot: bool,
    now: i64,
) -> Option<String> {
    let ts_str = ts_header?.trim();
    let ts = ts_str.parse::<i64>().ok()?;
    if now.abs_diff(ts) > (EDGE_AUTH_MAX_SKEW_SECS as u64) {
        return None;
    }
    let nonce = nonce_header?.trim();
    if nonce.is_empty() || nonce.len() > 128 || nonce.chars().any(char::is_whitespace) {
        return None;
    }
    let sig_hex = sig_header?.trim().strip_prefix("sha256=")?;
    let given = hex::decode(sig_hex).ok()?;
    if given.len() != 32 {
        return None;
    }
    let payload = format!(
        "{ts}.{nonce}.{}.{path}.{client_ip}.{}",
        method.to_ascii_uppercase(),
        if verified_bot { "1" } else { "0" }
    );
    let mut mac = HmacSha256::new_from_slice(edge_secret).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    let expected: [u8; 32] = mac.finalize().into_bytes().into();
    if bool::from(given.as_slice().ct_eq(&expected)) {
        Some(nonce.to_string())
    } else {
        None
    }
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

    #[test]
    fn s3_bridge_auth_verifies_valid_and_rejects_expired_or_tampered() {
        let key = generate_canary_key();
        let now = 1_764_547_200i64;
        let body = br#"{"source":"203.0.113.42","cred_src":"shield_hmac:a1b2c3d4"}"#;
        let sig = sign_s3_bridge_request(&key, now, body);
        let ts = now.to_string();

        assert!(verify_s3_bridge_request(
            &key,
            Some(&ts),
            Some(&sig),
            body,
            now + 60
        ));
        assert!(!verify_s3_bridge_request(
            &key,
            Some(&ts),
            Some(&sig),
            body,
            now + 61
        ));
        assert!(!verify_s3_bridge_request(
            &key,
            Some(&ts),
            Some(&sig),
            br#"{"source":"203.0.113.99"}"#,
            now
        ));
        assert!(!verify_s3_bridge_request(
            &key,
            None,
            Some(&sig),
            body,
            now
        ));
        assert!(!verify_s3_bridge_request(
            &key,
            Some(&ts),
            None,
            body,
            now
        ));
        let other = generate_canary_key();
        assert!(!verify_s3_bridge_request(
            &other,
            Some(&ts),
            Some(&sig),
            body,
            now
        ));
    }

    #[test]
    fn edge_hmac_matches_cloudflare_worker_vector_and_enforces_skew() {
        let secret = b"edge-parity-secret-v2";
        let ts = 1_764_547_200i64;
        let nonce = "deadbeef01020304";
        let sig = sign_edge_request(secret, ts, nonce, "GET", "/.env", "203.0.113.42", false);
        assert_eq!(
            sig,
            "sha256=d11d7f67c87d6b39abe0091b327e05aa98c73a6c23cfc507285fd02aa5c376f7"
        );
        let ts_s = ts.to_string();
        assert_eq!(
            verify_edge_signature(
                secret,
                Some(&ts_s),
                Some(nonce),
                Some(&sig),
                "GET",
                "/.env",
                "203.0.113.42",
                false,
                ts + 60,
            )
            .as_deref(),
            Some(nonce)
        );
        assert!(verify_edge_signature(
            secret,
            Some(&ts_s),
            Some(nonce),
            Some(&sig),
            "GET",
            "/.env",
            "203.0.113.42",
            false,
            ts + 61,
        )
        .is_none());
        assert!(verify_edge_signature(
            secret,
            Some(&ts_s),
            Some(nonce),
            Some(&sig),
            "GET",
            "/.env",
            "203.0.113.42",
            true,
            ts,
        )
        .is_none());
    }

    #[test]
    fn extreme_i64_timestamps_reject_cleanly_without_overflow() {
        let key = generate_canary_key();
        let secret = b"edge-parity-secret-v2";
        let now = 1_764_547_200i64;
        let body = br#"{"source":"203.0.113.42","cred_src":"shield_hmac:a1b2c3d4"}"#;

        for extreme in [i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1] {
            let ts_s = extreme.to_string();
            let s3_sig = sign_s3_bridge_request(&key, extreme, body);
            assert!(
                !verify_s3_bridge_request(&key, Some(&ts_s), Some(&s3_sig), body, now),
                "S3 bridge must reject extreme timestamp {extreme} without overflow"
            );

            let edge_sig = sign_edge_request(
                secret,
                extreme,
                "deadbeef01020304",
                "GET",
                "/.env",
                "203.0.113.42",
                false,
            );
            assert!(
                verify_edge_signature(
                    secret,
                    Some(&ts_s),
                    Some("deadbeef01020304"),
                    Some(&edge_sig),
                    "GET",
                    "/.env",
                    "203.0.113.42",
                    false,
                    now,
                )
                .is_none(),
                "edge auth must reject extreme timestamp {extreme} without overflow"
            );
        }
    }
}

//! Core protocol cryptography for ArtexPot v2:
//! - RFC 3526 Group 14 (MODP-2048, g = 2) Diffie-Hellman
//! - SHA-256-CTR + HMAC-SHA256 authenticated encryption (`seal` / `open`)
//! - Handshake & session key derivation (`k0`, `k1`, `m`, `K`, `sid`, `kc`, `ks`)
//! - RSA-3072 PKCS#1 v1.5 SHA-256 signing and verification for operator directives

use hmac::{Hmac, KeyInit, Mac};
use num_bigint::BigUint;
use rand::RngCore;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey, PublicKey};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Adapter exposing OS randomness (`rand::rngs::OsRng`) to `rsa` 0.10's `rand_core` 0.10 traits.
struct RsaOsRng;

impl rsa::rand_core::TryRng for RsaOsRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand::rngs::OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand::rngs::OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rand::rngs::OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for RsaOsRng {}

type HmacSha256 = Hmac<Sha256>;

/// RFC 3526 Group 14 (2048-bit MODP) prime in hex.
pub const MODP2048_HEX: &str = concat!(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd",
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f",
    "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b",
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa0510",
    "15728e5a8aacaa68ffffffffffffffff"
);

pub const DH_BYTES: usize = 256;
pub const NONCE_BYTES: usize = 16;
pub const MAC_BYTES: usize = 32;
pub const MIN_SEALED_BYTES: usize = NONCE_BYTES + MAC_BYTES;
pub const SID_BYTES: usize = 16;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("DH public value out of valid range (1 < A < P - 1)")]
    DhOutOfRange,
    #[error("invalid ciphertext length or MAC verification failed")]
    AuthenticationFailed,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("RSA operation failed: {0}")]
    Rsa(String),
}

pub fn modp2048_prime() -> &'static BigUint {
    static PRIME: OnceLock<BigUint> = OnceLock::new();
    PRIME.get_or_init(|| {
        BigUint::parse_bytes(MODP2048_HEX.as_bytes(), 16).expect("valid MODP-2048 prime hex")
    })
}

pub fn modp2048_generator() -> BigUint {
    BigUint::from(2u32)
}

/// Convert a BigUint into a fixed-width big-endian 256-byte array.
pub fn to_fixed_256(v: &BigUint) -> [u8; DH_BYTES] {
    let raw = v.to_bytes_be();
    let mut out = [0u8; DH_BYTES];
    let len = raw.len().min(DH_BYTES);
    out[DH_BYTES - len..].copy_from_slice(&raw[raw.len() - len..]);
    out
}

/// Validate that `1 < a < P - 1`.
pub fn validate_dh_public(bytes: &[u8; DH_BYTES]) -> Result<BigUint, CryptoError> {
    let a = BigUint::from_bytes_be(bytes);
    let p = modp2048_prime();
    let one = BigUint::from(1u32);
    let p_minus_one = p - &one;
    if a <= one || a >= p_minus_one {
        return Err(CryptoError::DhOutOfRange);
    }
    Ok(a)
}

/// Generate a fresh 256-bit DH private exponent (>= 2) and its public value `g^exp mod P`.
pub fn generate_dh_keypair() -> (BigUint, [u8; DH_BYTES]) {
    let mut rng = rand::thread_rng();
    let mut buf = [0u8; 32];
    rng.fill_bytes(&mut buf);
    let exp = BigUint::from_bytes_be(&buf) + BigUint::from(2u32);
    let pub_val = modp2048_generator().modpow(&exp, modp2048_prime());
    (exp, to_fixed_256(&pub_val))
}

/// Compute `base^exp mod P` encoded as 256 big-endian bytes.
pub fn dh_shared(peer_pub: &BigUint, priv_exp: &BigUint) -> [u8; DH_BYTES] {
    let shared = peer_pub.modpow(priv_exp, modp2048_prime());
    to_fixed_256(&shared)
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p);
    }
    hasher.finalize().into()
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// SHA-256-CTR XOR stream cipher matching upstream `X(k, n, m)`.
pub fn xor_ctr(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len());
    let blocks = msg.len() / 32 + 1;
    for i in 0..blocks {
        let ctr = (i as u64).to_be_bytes();
        let ks = sha256(&[key, nonce, &ctr]);
        let start = i * 32;
        let end = (start + 32).min(msg.len());
        for (j, &b) in msg[start..end].iter().enumerate() {
            out.push(b ^ ks[j]);
        }
    }
    out
}

/// Encrypt-then-MAC matching upstream `W(k, a, m)`:
/// `nonce(16) || ct || HMAC-SHA256(SHA256("m"||k), aad || nonce || ct)`.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_BYTES];
    rand::thread_rng().fill_bytes(&mut nonce);
    seal_with_nonce(key, aad, plaintext, nonce)
}

/// Deterministic variant of `seal` for reproducible test vectors.
pub fn seal_with_nonce(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    nonce: [u8; NONCE_BYTES],
) -> Vec<u8> {
    let ke = sha256(&[b"e", key]);
    let km = sha256(&[b"m", key]);
    let ct = xor_ctr(&ke, &nonce, plaintext);
    let tag = hmac_sha256(&km, &[aad, &nonce, &ct]);
    let mut out = Vec::with_capacity(NONCE_BYTES + ct.len() + MAC_BYTES);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

/// Verify MAC in constant time and decrypt, matching upstream `O(k, a, v)`.
pub fn open(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < MIN_SEALED_BYTES {
        return Err(CryptoError::AuthenticationFailed);
    }
    let nonce: [u8; NONCE_BYTES] = blob[..NONCE_BYTES]
        .try_into()
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let ct = &blob[NONCE_BYTES..blob.len() - MAC_BYTES];
    let tag = &blob[blob.len() - MAC_BYTES..];

    let km = sha256(&[b"m", key]);
    let expected = hmac_sha256(&km, &[aad, &nonce, ct]);
    if !ct_eq(tag, &expected) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let ke = sha256(&[b"e", key]);
    Ok(xor_ctr(&ke, &nonce, ct))
}

/// Derived session keys produced by a successful handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub k1: [u8; 32],
    pub m: [u8; 32],
    pub master_k: [u8; 32],
    pub sid: [u8; SID_BYTES],
    pub kc: [u8; 32],
    pub ks: [u8; 32],
}

/// Derive `k0 = SHA256("h0" || Z || A)` used to seal/open the client hello.
pub fn derive_k0(z: &[u8; DH_BYTES], a: &[u8; DH_BYTES]) -> [u8; 32] {
    sha256(&[b"h0", z, a])
}

/// Derive `k1`, `m`, `K`, `sid`, `kc`, `ks` from handshake values.
pub fn derive_session_keys(
    z: &[u8; DH_BYTES],
    y_shared: &[u8; DH_BYTES],
    a: &[u8; DH_BYTES],
    b: &[u8; DH_BYTES],
    reg_kc: &[u8],
    canary: &str,
) -> SessionKeys {
    let k1 = sha256(&[b"h1", z, y_shared, a, b]);
    let m = hmac_sha256(reg_kc, &[b"sess", a, b, canary.as_bytes()]);
    let master_k = sha256(&[b"k", &k1, &m, canary.as_bytes()]);
    let sid_full = sha256(&[b"sid", a, b, &m]);
    let mut sid = [0u8; SID_BYTES];
    sid.copy_from_slice(&sid_full[..SID_BYTES]);
    let kc = sha256(&[&master_k, b"c2s"]);
    let ks = sha256(&[&master_k, b"s2c"]);
    SessionKeys {
        k1,
        m,
        master_k,
        sid,
        kc,
        ks,
    }
}

/// Derive session keys on the client side given `m` received from the server reply.
pub fn derive_client_session_keys(
    z: &[u8; DH_BYTES],
    y_shared: &[u8; DH_BYTES],
    a: &[u8; DH_BYTES],
    b: &[u8; DH_BYTES],
    m: [u8; 32],
    canary: &str,
) -> SessionKeys {
    let k1 = sha256(&[b"h1", z, y_shared, a, b]);
    let master_k = sha256(&[b"k", &k1, &m, canary.as_bytes()]);
    let sid_full = sha256(&[b"sid", a, b, &m]);
    let mut sid = [0u8; SID_BYTES];
    sid.copy_from_slice(&sid_full[..SID_BYTES]);
    let kc = sha256(&[&master_k, b"c2s"]);
    let ks = sha256(&[&master_k, b"s2c"]);
    SessionKeys {
        k1,
        m,
        master_k,
        sid,
        kc,
        ks,
    }
}

/// Public RSA key metadata stored in `pub.json` (compatible with upstream `c2ctl.py`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RsaPubJson {
    pub n: String,
    pub e: u64,
    pub bits: usize,
    pub fp: String,
}

/// Generate an RSA PKCS#1 v1.5 signing keypair (`bits` = 3072 in production, 2048 allowed for fast tests).
pub fn generate_rsa_keypair(bits: usize) -> Result<(String, RsaPubJson), CryptoError> {
    let mut rng = RsaOsRng;
    let priv_key =
        PrivateKey::new(&mut rng, bits).map_err(|e| CryptoError::Rsa(e.to_string()))?;
    let pem = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| CryptoError::Rsa(e.to_string()))?
        .to_string();
    let pub_key = PublicKey::from(&priv_key);
    let n_bytes = pub_key.n().to_be_bytes_trimmed_vartime();
    let n_hex = hex::encode(&n_bytes);
    let fp = hex::encode(sha256(&[&n_bytes]))[..16].to_string();
    let pub_json = RsaPubJson {
        n: n_hex,
        e: 65537,
        bits,
        fp,
    };
    Ok((pem, pub_json))
}

/// Sign `payload` using RSA PKCS#1 v1.5 SHA-256.
pub fn rsa_sign(priv_pem: &str, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let priv_key = PrivateKey::from_pkcs8_pem(priv_pem)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    let sig = signing_key.sign(payload);
    Ok(sig.to_bytes().to_vec())
}

/// Verify an RSA PKCS#1 v1.5 SHA-256 signature against `pub.json`.
pub fn rsa_verify(
    pub_json: &RsaPubJson,
    payload: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    let n_bytes = hex::decode(&pub_json.n)
        .map_err(|_| CryptoError::InvalidKey("invalid hex modulus".into()))?;
    if n_bytes.is_empty() {
        return Err(CryptoError::InvalidKey("empty modulus".into()));
    }
    let n_bits = u32::try_from(n_bytes.len().saturating_mul(8))
        .map_err(|_| CryptoError::InvalidKey("modulus too large".into()))?;
    let n = BoxedUint::from_be_slice(&n_bytes, n_bits)
        .map_err(|_| CryptoError::InvalidKey("invalid modulus bytes".into()))?;
    let e = BoxedUint::from(pub_json.e);
    let pub_key =
        PublicKey::new(n, e).map_err(|err| CryptoError::InvalidKey(err.to_string()))?;
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key);
    let sig = match Signature::try_from(sig_bytes) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    Ok(verifying_key.verify(payload, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper_detection() {
        let key = sha256(&[b"test-key"]);
        let aad = b"c2s-session-1";
        let pt = b"{\"m\":\"p\",\"q\":1}";
        let blob = seal(&key, aad, pt);
        assert_eq!(blob.len(), pt.len() + MIN_SEALED_BYTES);
        assert_eq!(open(&key, aad, &blob).unwrap(), pt);

        // Flip ciphertext bit -> authentication failure
        let mut flipped = blob.clone();
        flipped[20] ^= 0x01;
        assert!(open(&key, aad, &flipped).is_err());

        // Wrong AAD -> authentication failure
        assert!(open(&key, b"wrong-aad", &blob).is_err());
    }

    #[test]
    fn dh_handshake_key_agreement() {
        let (s_priv, s_pub_bytes) = generate_dh_keypair();
        let (x_priv, a_bytes) = generate_dh_keypair();
        let (y_priv, b_bytes) = generate_dh_keypair();

        let s_pub = validate_dh_public(&s_pub_bytes).unwrap();
        let a_pub = validate_dh_public(&a_bytes).unwrap();
        let b_pub = validate_dh_public(&b_bytes).unwrap();

        let z_server = dh_shared(&a_pub, &s_priv);
        let z_client = dh_shared(&s_pub, &x_priv);
        assert_eq!(z_server, z_client);

        let y_server = dh_shared(&a_pub, &y_priv);
        let y_client = dh_shared(&b_pub, &x_priv);
        assert_eq!(y_server, y_client);

        let reg_kc = [0x42u8; 32];
        let canary = "selftest-rust-1";
        let srv_keys =
            derive_session_keys(&z_server, &y_server, &a_bytes, &b_bytes, &reg_kc, canary);
        let cli_keys = derive_client_session_keys(
            &z_client, &y_client, &a_bytes, &b_bytes, srv_keys.m, canary,
        );
        assert_eq!(srv_keys, cli_keys);
    }

    #[test]
    fn dh_rejects_trivial_public_values() {
        assert!(validate_dh_public(&[0u8; DH_BYTES]).is_err());
        let mut one = [0u8; DH_BYTES];
        one[DH_BYTES - 1] = 1;
        assert!(validate_dh_public(&one).is_err());
        let p_minus_one = to_fixed_256(&(modp2048_prime() - BigUint::from(1u32)));
        assert!(validate_dh_public(&p_minus_one).is_err());
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        let (pem, pub_json) = generate_rsa_keypair(2048).unwrap();
        let payload = b"{\"v\":2,\"id\":\"t1\",\"can\":\"selftest-a\"}";
        let sig = rsa_sign(&pem, payload).unwrap();
        assert!(rsa_verify(&pub_json, payload, &sig).unwrap());
        let mut bad = sig.clone();
        bad[0] ^= 0x80;
        assert!(!rsa_verify(&pub_json, payload, &bad).unwrap());
    }
}

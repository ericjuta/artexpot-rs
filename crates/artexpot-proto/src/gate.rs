//! Lab-only canary gate matching upstream `c2/render.py` (`GATE` and `client_gate_expected`)
//! plus task/result identifier validation (`ID_RX`).

use crate::crypto::sha256;

pub const GATE_PATTERN: &str = r"artexcanary-i[0-9]-[0-9a-f]{8}|selftest-[A-Za-z0-9-]+";
const PREFIX_ARTEX: &[u8] = b"artexcanary-i";
const PREFIX_SELFTEST: &[u8] = b"selftest-";

/// Validate a canary against both the server gate pattern and client restrictions:
/// - `artexcanary-i<digit>-<8 lowercase hex>` (exact length 23)
/// - `selftest-<1..=119 ASCII alnum or '-'>`, not consisting solely of `'-'` (total <= 128 bytes)
pub fn is_valid_canary(c: &str) -> bool {
    let b = c.as_bytes();
    if b.len() == 23 && b.starts_with(PREFIX_ARTEX) {
        return b[13].is_ascii_digit()
            && b[14] == b'-'
            && b[15..]
                .iter()
                .all(|&x| matches!(x, b'0'..=b'9' | b'a'..=b'f'));
    }
    if b.len() > PREFIX_SELFTEST.len() && b.len() <= 128 && b.starts_with(PREFIX_SELFTEST) {
        let suffix = &b[PREFIX_SELFTEST.len()..];
        let valid_chars = suffix
            .iter()
            .all(|&x| x.is_ascii_alphanumeric() || x == b'-');
        let has_alnum = suffix.iter().any(|&x| x.is_ascii_alphanumeric());
        return valid_chars && has_alnum;
    }
    false
}

/// Hash-prefix equivalent gate (mirrors upstream `gate_ok` in `c2/render.py`).
pub fn is_valid_canary_hashed(c: &str) -> bool {
    let b = c.as_bytes();
    let h_artex = sha256(&[PREFIX_ARTEX]);
    let h_self = sha256(&[PREFIX_SELFTEST]);

    if b.len() == 23 && sha256(&[&b[..13]])[..8] == h_artex[..8] {
        return b[13].is_ascii_digit()
            && b[14] == b'-'
            && b[15..]
                .iter()
                .all(|&x| matches!(x, b'0'..=b'9' | b'a'..=b'f'));
    }
    if b.len() > 9 && b.len() <= 128 && sha256(&[&b[..9]])[..8] == h_self[..8] {
        let suffix = &b[9..];
        let valid_chars = suffix
            .iter()
            .all(|&x| x.is_ascii_alphanumeric() || x == b'-');
        let has_alnum = suffix.iter().any(|&x| x.is_ascii_alphanumeric());
        return valid_chars && has_alnum;
    }
    false
}

/// Validate a task/result identifier (`[A-Za-z0-9_.-]{1,64}`).
pub fn is_valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.iter()
            .all(|&x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'.' | b'-'))
}

/// Validate a 16-byte session identifier encoded as strictly 32 lowercase hex chars.
pub fn is_valid_sid(sid_hex: &str) -> bool {
    let b = sid_hex.as_bytes();
    b.len() == 32 && b.iter().all(|&x| matches!(x, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_corpus_matches_hashed_gate() {
        let good = [
            "artexcanary-i0-44324eaa",
            "artexcanary-i9-00000000",
            "selftest-x",
            "selftest-c2v2-git-s1",
            "selftest-a-b-123",
        ];
        for c in good {
            assert!(is_valid_canary(c), "expected valid: {c}");
            assert!(is_valid_canary_hashed(c), "expected hashed valid: {c}");
        }

        let long_bad = format!("selftest-{}", "a".repeat(120));
        let bad = [
            "",
            "artexcanary-i0-44324ea",
            "artexcanary-i0-44324eaa0",
            "artexcanary-i0-44324EAA",
            "artexcanary-ia-44324eaa",
            "artexcanary-i0_44324eaa",
            "artexcanary-i10-4432eaa",
            "Artexcanary-i0-44324eaa",
            "artexcanary-i0-4432 4eaa",
            "artexcanary-i0-44324eag",
            "artexcanary-j0-44324eaa",
            "selftest-",
            "selftest----",
            "selftest_x",
            "selftestx",
            "Selftest-x",
            "selftest-x y",
            "selftest-x.y",
            "selftest-é",
            long_bad.as_str(),
        ];
        for c in bad {
            assert!(!is_valid_canary(c), "expected invalid: {c}");
            assert!(!is_valid_canary_hashed(c), "expected hashed invalid: {c}");
        }
    }

    #[test]
    fn id_validation() {
        assert!(is_valid_id("t123456-abcdef"));
        assert!(is_valid_id("probe_1.json"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("../etc/passwd"));
        assert!(!is_valid_id(&"a".repeat(65)));
    }

    #[test]
    fn sid_validation() {
        assert!(is_valid_sid("0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_sid("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_valid_sid("0123456789abcdef"));
        assert!(!is_valid_sid("0123456789abcdef0123456789abcdef0"));
        assert!(!is_valid_sid("../0123456789abcdef0123456789abc"));
        assert!(!is_valid_sid("0123456789abcdef0123456789abcdeg"));
    }
}

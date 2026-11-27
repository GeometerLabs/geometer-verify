//! The recovery code (ADR 0004 section 8): 16 random bytes `e` and a 4-byte check, written as 32 Crockford
//! base32 symbols in 8 groups of 4, and the rules for reading what a person types.
//!
//! ```text
//! check = SHA-256(label(recovery-code check) || e)[0..4)
//! code  = Crockford base32 of (e || check)        160 bits = 32 symbols, most significant bit first
//! wrap key = HKDF(e, slot salt, label(wrap recovery-code), 32)
//! ```

use super::error::{Code, VaultError};
use super::kdf::{self, labels};
use sha2::{Digest, Sha256};

/// Crockford's alphabet: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// `check` for entropy `e`.
pub fn check_of(e: &[u8; 16]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(kdf::label(labels::RECOVERY_CHECK));
    h.update(e);
    h.finalize()[..4].try_into().unwrap()
}

/// The code as shown: 8 groups of 4 symbols joined by `-`.
pub fn encode(e: &[u8; 16]) -> String {
    let mut bytes = e.to_vec();
    bytes.extend_from_slice(&check_of(e));
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut symbols = Vec::with_capacity(32);
    for b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            symbols.push(ALPHABET[((acc >> bits) & 31) as usize]);
        }
        acc &= (1 << bits) - 1;
    }
    debug_assert_eq!(symbols.len(), 32);
    symbols.chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
}

fn bad(kind: Option<&'static str>, why: &str) -> VaultError {
    VaultError { code: Code::BadRecoveryCode, message_kind: kind, detail: why.to_string() }
}

/// Reads what the user typed (exact rule 2), in this order: refuse any character outside printable ASCII
/// plus tab, CR and LF; remove space, tab, CR, LF, `-`, `.` and `_`; change `a`-`z` to `A`-`Z` by ASCII only;
/// read `O` as `0` and `I` or `L` as `1`; refuse any other symbol (including `U`) and any length other than
/// 32; decode and compare the check. A check mismatch is the "typo" message.
pub fn parse_input(input: &str) -> Result<[u8; 16], VaultError> {
    let mut symbols: Vec<u8> = Vec::new();
    for ch in input.chars() {
        let c = ch as u32;
        let allowed = (0x20..=0x7e).contains(&c) || matches!(c, 9 | 10 | 13);
        if !allowed {
            return Err(bad(None, "a character outside printable ASCII"));
        }
        let b = c as u8;
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'-' | b'.' | b'_') {
            continue;
        }
        let b = b.to_ascii_uppercase();
        let b = match b {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            other => other,
        };
        symbols.push(b);
    }
    let mut vals = Vec::with_capacity(32);
    for b in &symbols {
        match ALPHABET.iter().position(|a| a == b) {
            Some(v) => vals.push(v as u32),
            None => return Err(bad(None, "a symbol that is not in the alphabet")),
        }
    }
    if vals.len() != 32 {
        return Err(bad(None, "a code has 32 symbols"));
    }
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut bytes = Vec::with_capacity(20);
    for v in vals {
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    let e: [u8; 16] = bytes[..16].try_into().unwrap();
    if bytes[16..20] != check_of(&e) {
        return Err(bad(Some("typo"), "one character is wrong"));
    }
    Ok(e)
}

/// The wrap key of a recovery slot: `HKDF(e, slot salt, label(wrap recovery-code), 32)`.
pub fn wrap_key(e: &[u8; 16], salt: &[u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    kdf::hkdf(e, salt, &kdf::label(labels::WRAP_RECOVERY), &mut out);
    out
}

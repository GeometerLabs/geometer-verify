//! What the report's REPORT_DATA says about the server's keys.
//!
//! For Tinfoil, REPORT_DATA (64 bytes at report offset 0x50) is
//! SHA-256(server TLS public key) in the first 32 bytes, then the server's
//! HPKE X25519 public key in the second 32 bytes. The hardware signs these
//! bytes, so a key that matches them was vouched for by the attested code.

use crate::snp::Report;
use sha2::{Digest, Sha256};

/// The two halves of REPORT_DATA.
#[derive(Debug, Clone, Copy)]
pub struct Binding {
    pub tls_key_sha256: [u8; 32],
    pub hpke_public_key: [u8; 32],
}

pub fn split(report: &Report) -> Binding {
    Binding {
        tls_key_sha256: report.report_data[..32].try_into().expect("32 bytes"),
        hpke_public_key: report.report_data[32..].try_into().expect("32 bytes"),
    }
}

/// Compares a caller-supplied SHA-256 of the server's TLS public key with the
/// attested one. This is what stops a different server answering on the same name.
pub fn check_tls(b: &Binding, given: &[u8]) -> Result<(), String> {
    if given != b.tls_key_sha256 {
        return Err("the TLS key you gave does not match the one the hardware vouches for".into());
    }
    Ok(())
}

/// Compares an RFC 9458 key configuration (`/.well-known/hpke-keys`) with the
/// attested HPKE key. The config must be one X25519 key; the attested key must
/// be the same bytes. Returns a plain description of the suites on success.
pub fn check_hpke_keys(b: &Binding, config: &[u8]) -> Result<String, String> {
    // key_id (1) | kem_id (2) | public_key (32 for X25519) | suites_len (2) | suites (4 each)
    if config.len() < 37 {
        return Err("the HPKE key configuration is too short to be RFC 9458".into());
    }
    let kem = u16::from_be_bytes([config[1], config[2]]);
    if kem != 0x0020 {
        return Err(format!("the HPKE key configuration uses KEM 0x{kem:04x}, not X25519 (0x0020)"));
    }
    let key = &config[3..35];
    let suites_len = u16::from_be_bytes([config[35], config[36]]) as usize;
    if suites_len == 0 || suites_len % 4 != 0 || config.len() != 37 + suites_len {
        return Err("the HPKE key configuration is not exactly one key with its suite list".into());
    }
    if key != b.hpke_public_key {
        return Err("the HPKE key the server publishes differs from the one the hardware vouches for".into());
    }
    let suites: Vec<String> = config[37..]
        .chunks(4)
        .map(|s| {
            let kdf = u16::from_be_bytes([s[0], s[1]]);
            let aead = u16::from_be_bytes([s[2], s[3]]);
            let k = if kdf == 1 { "HKDF-SHA256".to_string() } else { format!("KDF 0x{kdf:04x}") };
            let a = match aead {
                1 => "AES-128-GCM".to_string(),
                2 => "AES-256-GCM".to_string(),
                3 => "ChaCha20-Poly1305".to_string(),
                x => format!("AEAD 0x{x:04x}"),
            };
            format!("{k} + {a}")
        })
        .collect();
    Ok(format!("same X25519 key as published; suites: {}", suites.join(", ")))
}

/// SHA-256 helper for callers that hold a DER public key instead of its hash.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

//! The notation and the primitives of ADR 0003 section 2 and ADR 0004 section 2, in one place:
//! `lp`, `label`, `u32be`/`u64be`, HKDF-SHA-256, AES-256-GCM, HMAC-SHA-256 and the keys derived from `M`.
//!
//! Everything here is a thin wrapper over RustCrypto (`hkdf`, `aes-gcm`, `hmac`, `sha2`): the point of this
//! module is that the byte strings fed to them are built exactly as the ADRs spell them.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// `label(t) = ascii(t) || 0x00` (ADR 0003 section 2).
pub fn label(t: &str) -> Vec<u8> {
    let mut v = t.as_bytes().to_vec();
    v.push(0);
    v
}

/// `u32be(n)`.
pub fn u32be(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}

/// `u64be(n)` (ADR 0004 section 1).
pub fn u64be(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

/// `lp(s) = u32be(len(s)) || s`, on bytes (the callers pass `utf8(s)`).
pub fn lp(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + s.len());
    v.extend_from_slice(&u32be(s.len() as u32));
    v.extend_from_slice(s);
    v
}

/// The labels of ADR 0004 section 2 that this reader uses (the record label is in `record`).
pub mod labels {
    pub const KEY_ID: &str = "geometer-trust vault v1 key-id";
    pub const RECORD_ROOT: &str = "geometer-trust vault v1 record-root";
    pub const SEARCH_KEY: &str = "geometer-trust vault v1 search-key";
    pub const SEARCH: &str = "geometer-trust vault v1 search";
    pub const RING_KEY: &str = "geometer-trust vault v1 ring-key";
    pub const RING_WRAP: &str = "geometer-trust vault v1 ring-wrap";
    pub const KEY_WRAP: &str = "geometer-trust vault v1 key-wrap";
    pub const WRAP_PASSKEY: &str = "geometer-trust vault v1 wrap passkey";
    pub const WRAP_PASSPHRASE: &str = "geometer-trust vault v1 wrap passphrase";
    pub const WRAP_RECOVERY: &str = "geometer-trust vault v1 wrap recovery-code";
    pub const RECOVERY_CHECK: &str = "geometer-trust vault v1 recovery-code check";
    pub const KEY_FILE_MAC: &str = "geometer-trust vault v1 key-file-mac";
    pub const PENDING_CODE: &str = "geometer-trust vault v1 pending-code";
    pub const PENDING_WRAP: &str = "geometer-trust vault v1 pending-code-wrap";
}

/// `HKDF(IKM, salt, info, L)` = HKDF-SHA-256 (RFC 5869). An empty salt is the RFC's default of zeros, which
/// is what `Hkdf::new(None, ..)` does.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let h = hkdf::Hkdf::<Sha256>::new(salt, ikm);
    h.expand(info, out).expect("output length is at most 255 * 32 bytes");
}

/// One 32-byte key from `M` (or another secret) with an empty salt and a label as `info` (ADR 0004 section 3).
pub fn derive32(ikm: &[u8], label_text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf(ikm, &[], &label(label_text), &mut out);
    out
}

/// The record root `RR = HKDF(M, empty, label(record-root), 32)` (ADR 0004 section 3, review R1). Per-value keys
/// and `kid` come from `RR`; `RK`, `KP`, `KM` and `SK` come from `M` and never from `RR`.
pub fn record_root(master: &[u8; 32]) -> [u8; 32] {
    derive32(master, labels::RECORD_ROOT)
}

/// `kid = HKDF(RR, empty, label(key-id), 16)` (ADR 0004 section 3, review R1).
pub fn kid_of(master: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    hkdf(&record_root(master), &[], &label(labels::KEY_ID), &mut out);
    out
}

/// AES-256-GCM encrypt: ciphertext followed by the 16-byte tag.
pub fn gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let c = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    c.encrypt(&Nonce::from(*nonce), Payload { msg: plaintext, aad }).expect("GCM encryption of a bounded message")
}

/// AES-256-GCM decrypt of `ciphertext || tag`; `None` when the tag does not verify.
pub fn gcm_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).ok()?;
    c.decrypt(&Nonce::from(*nonce), Payload { msg: sealed, aad }).ok()
}

/// HMAC-SHA-256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

/// HMAC-SHA-256 check in constant time.
pub fn hmac_sha256_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(msg);
    m.verify_slice(tag).is_ok()
}

/// Argon2id (RFC 9106) with every input the RFC has: a secret and associated data as well as the password
/// and salt. ADR 0004 section 7 uses neither extra input; the RFC 9106 section 5.3 vector uses both, which
/// is how the crate is checked (test-vectors.md section 2.2).
pub fn argon2id_full(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out_len: usize,
) -> Result<Vec<u8>, String> {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let mut b = ParamsBuilder::new();
    b.m_cost(m_kib).t_cost(t).p_cost(p).output_len(out_len);
    if !ad.is_empty() {
        b.data(AssociatedData::new(ad).map_err(|e| e.to_string())?);
    }
    let params = b.build().map_err(|e| e.to_string())?;
    let a = if secret.is_empty() {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    } else {
        Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params).map_err(|e| e.to_string())?
    };
    let mut out = vec![0u8; out_len];
    a.hash_password_into(password, salt, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// The passphrase slot's Argon2id call: version 0x13, a 32-byte tag, no secret, no associated data
/// (ADR 0004 section 7). One 64 MiB call takes a while, and the vectors open the same file with the same
/// passphrase many times, so the last results are remembered in this process (keyed by every input).
pub fn argon2id_slot(password: &[u8], salt: &[u8; 16], m_kib: u32, t: u32, p: u32) -> Result<[u8; 32], String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type Key = (Vec<u8>, [u8; 16], u32, u32, u32);
    static MEMO: OnceLock<Mutex<HashMap<Key, [u8; 32]>>> = OnceLock::new();
    let memo = MEMO.get_or_init(|| Mutex::new(HashMap::new()));
    let key: Key = (password.to_vec(), *salt, m_kib, t, p);
    if let Some(v) = memo.lock().unwrap().get(&key) {
        return Ok(*v);
    }
    let out = argon2id_full(password, salt, &[], &[], m_kib, t, p, 32)?;
    let out: [u8; 32] = out.try_into().unwrap();
    let mut guard = memo.lock().unwrap();
    if guard.len() >= 16 {
        guard.clear();
    }
    guard.insert(key, out);
    Ok(out)
}

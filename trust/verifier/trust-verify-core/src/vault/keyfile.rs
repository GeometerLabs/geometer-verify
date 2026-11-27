//! The key file (ADR 0004 sections 4, 5, 8 and 10): strict decoding, every refusal, slot unwrap for a
//! passphrase, a recovery code and a passkey PRF output, the key-file MAC, the previous-key ring and the
//! pending recovery code.
//!
//! The key file is one JSON object in the canonical encoding of the public pack format, which the vendored
//! `geo-contracts` implements: its strict parser (duplicate keys, lone surrogates and deep nesting refused),
//! its canonical writer (the MAC covers the canonical bytes) and its `Canon` rules for `u32` (a plain JSON
//! number), `u64` (a decimal string) and bytes (canonical standard base64 with padding). What is added here
//! is the shape of the file and the Vault's own rules.
//!
//! The stages are separate calls so that a refusal says when it happened (test-vectors.md section 3.4):
//! [`decode`] ("decode": before any prompt), [`unwrap_slot`] ("unlock": no slot opens) and
//! [`finish_unlock`] ("after-unlock": the `kid` check and the MAC, then the ring). [`unlock`] runs all three.

use super::error::{Code, VaultError};
use super::kdf::{self, label, labels, lp, u64be};
use super::recovery;
use geo_contracts::codec::{Bytes, Canon, only_fields, req};
use geo_contracts::json::{Json, parse, to_canonical};
use std::collections::BTreeMap;

const FORMAT: &str = "geometer.trust.vault-key-file";
/// A key file over this many bytes is refused before it is parsed (ADR 0004 section 4).
pub const MAX_FILE_BYTES: usize = 65_536;

/// Slot kind codes in the wrap's associated data (ADR 0004 section 5).
const KIND_PASSKEY: u8 = 0x01;
const KIND_PASSPHRASE: u8 = 0x02;
const KIND_RECOVERY: u8 = 0x03;

/// Argon2id parameters as stored in a passphrase slot: memory in KiB, passes, lanes, version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub v: u32,
}

/// The recovery code's entropy, wrapped under `KP`, while a new code is pending (ADR 0004 section 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCode {
    pub nonce: [u8; 12],
    pub wrapped: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Passkey { credential: Vec<u8>, prf_salt: [u8; 32] },
    Passphrase { salt: [u8; 16], argon2: Argon2Params },
    /// `pending` is `Some` exactly when the status is `pending`.
    Recovery { salt: [u8; 16], pending: Option<PendingCode> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub id: [u8; 8],
    pub created_ms: u64,
    pub nonce: [u8; 12],
    /// `M` and its tag.
    pub wrapped: [u8; 48],
    pub kind: SlotKind,
}

/// An older master key, wrapped under the current ring key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevKey {
    pub kid: [u8; 16],
    pub nonce: [u8; 12],
    pub wrapped: [u8; 48],
}

/// A decoded key file. Only [`decode`] makes one, so every rule of ADR 0004 section 4 has been applied.
#[derive(Clone, Debug)]
pub struct KeyFile {
    pub app: String,
    pub user: String,
    pub vault_id: [u8; 16],
    pub epoch: u64,
    pub revision: u64,
    pub kid: [u8; 16],
    pub created_ms: u64,
    pub slots: Vec<Slot>,
    pub previous: Vec<PrevKey>,
    pub retired: Vec<[u8; 16]>,
    pub mac: [u8; 32],
    /// Canonical bytes of the whole object: what a conforming writer would have written.
    pub canonical: Vec<u8>,
    /// Canonical bytes of the object without `mac`: what the MAC covers.
    pub mac_input: Vec<u8>,
}

fn damaged(why: impl Into<String>) -> VaultError {
    VaultError::new(Code::KeyFileDamaged, why)
}

/// Any codec error is a damaged file; only `v` has its own error.
fn dec<T>(r: Result<T, geo_contracts::DecodeError>) -> Result<T, VaultError> {
    r.map_err(|e| damaged(e.to_string()))
}

fn fixed<const N: usize>(b: Bytes, what: &str) -> Result<[u8; N], VaultError> {
    <[u8; N]>::try_from(b.0.as_slice()).map_err(|_| damaged(format!("{what} must be {N} bytes, got {}", b.0.len())))
}

fn field<T: Canon>(m: &BTreeMap<String, Json>, k: &str, path: &str) -> Result<T, VaultError> {
    dec(req::<T>(m, k, path))
}

fn bytes_field<const N: usize>(m: &BTreeMap<String, Json>, k: &str, path: &str) -> Result<[u8; N], VaultError> {
    fixed(field::<Bytes>(m, k, path)?, &format!("{path}.{k}"))
}

fn obj_of<'a>(j: &'a Json, path: &str) -> Result<&'a BTreeMap<String, Json>, VaultError> {
    dec(geo_contracts::codec::obj(j, path))
}

const TOP_FIELDS: &[&str] =
    &["format", "v", "app", "user", "vault_id", "epoch", "revision", "kid", "created_ms", "slots", "previous", "retired", "mac"];

fn decode_slot(j: &Json, path: &str) -> Result<Slot, VaultError> {
    let m = obj_of(j, path)?;
    let kind_name: String = field(m, "kind", path)?;
    let with = |extra: &[&'static str]| -> Vec<&'static str> {
        ["kind", "id", "created_ms", "nonce", "wrapped"].iter().chain(extra.iter()).copied().collect()
    };
    let kind = match kind_name.as_str() {
        "passkey" => {
            dec(only_fields(m, &with(&["credential", "prf_salt"]), path))?;
            let credential = field::<Bytes>(m, "credential", path)?.0;
            if credential.is_empty() || credential.len() > 1023 {
                return Err(damaged("a credential id is 1 to 1,023 bytes"));
            }
            SlotKind::Passkey { credential, prf_salt: bytes_field(m, "prf_salt", path)? }
        }
        "passphrase" => {
            dec(only_fields(m, &with(&["salt", "argon2"]), path))?;
            let a = obj_of(m.get("argon2").ok_or_else(|| damaged("passphrase slot without argon2"))?, &format!("{path}.argon2"))?;
            dec(only_fields(a, &["m", "t", "p", "v"], &format!("{path}.argon2")))?;
            let ap = format!("{path}.argon2");
            let argon2 = Argon2Params { m: field(a, "m", &ap)?, t: field(a, "t", &ap)?, p: field(a, "p", &ap)?, v: field(a, "v", &ap)? };
            SlotKind::Passphrase { salt: bytes_field(m, "salt", path)?, argon2 }
        }
        "recovery-code" => {
            dec(only_fields(m, &with(&["salt", "status", "pending_code"]), path))?;
            let status: String = field(m, "status", path)?;
            let pending_json = m.get("pending_code");
            let pending = match (status.as_str(), pending_json) {
                ("confirmed", None) => None,
                ("confirmed", Some(_)) => return Err(damaged("a confirmed recovery slot carries pending_code")),
                ("pending", None) => return Err(damaged("a pending recovery slot lacks pending_code")),
                ("pending", Some(pj)) => {
                    let pp = format!("{path}.pending_code");
                    let pm = obj_of(pj, &pp)?;
                    dec(only_fields(pm, &["nonce", "wrapped"], &pp))?;
                    Some(PendingCode { nonce: bytes_field(pm, "nonce", &pp)?, wrapped: bytes_field(pm, "wrapped", &pp)? })
                }
                (other, _) => return Err(damaged(format!("unknown recovery status {other:?}"))),
            };
            SlotKind::Recovery { salt: bytes_field(m, "salt", path)?, pending }
        }
        other => return Err(damaged(format!("unknown slot kind {other:?}"))),
    };
    Ok(Slot {
        id: bytes_field(m, "id", path)?,
        created_ms: field(m, "created_ms", path)?,
        nonce: bytes_field(m, "nonce", path)?,
        wrapped: bytes_field(m, "wrapped", path)?,
        kind,
    })
}

fn decode_previous(j: &Json, path: &str) -> Result<PrevKey, VaultError> {
    let m = obj_of(j, path)?;
    dec(only_fields(m, &["kid", "nonce", "wrapped"], path))?;
    Ok(PrevKey { kid: bytes_field(m, "kid", path)?, nonce: bytes_field(m, "nonce", path)?, wrapped: bytes_field(m, "wrapped", path)? })
}

fn list<'a>(m: &'a BTreeMap<String, Json>, k: &str) -> Result<&'a Vec<Json>, VaultError> {
    match m.get(k) {
        Some(Json::Arr(v)) => Ok(v),
        Some(_) => Err(damaged(format!("{k} must be a list"))),
        None => Err(damaged(format!("missing field {k}"))),
    }
}

fn has_duplicates<T: PartialEq>(v: &[T]) -> bool {
    v.iter().enumerate().any(|(i, x)| v[..i].contains(x))
}

/// ADR 0004 section 4, "Decoding is strict": everything before any prompt. `app` and `user` are the
/// caller's; a file for another app or user is refused. `v` other than 1 is `vault/unknown-version`,
/// everything else `vault/key-file-damaged`. The file's own bytes need not be canonical: the MAC is over
/// the canonical re-encoding.
pub fn decode(text: &str, app: &str, user: &str) -> Result<KeyFile, VaultError> {
    if text.len() > MAX_FILE_BYTES {
        return Err(damaged("the key file is over 65,536 bytes"));
    }
    let root = dec(parse(text.as_bytes()))?;
    let m = obj_of(&root, "$")?;
    // `v` first: a newer format may have other fields, and says so.
    match m.get("v") {
        None => return Err(damaged("missing field v")),
        Some(vj) => match dec(u32::from_json(vj, "$.v"))? {
            1 => {}
            n => return Err(VaultError::new(Code::UnknownVersion, format!("key file version {n}"))),
        },
    }
    dec(only_fields(m, TOP_FIELDS, "$"))?;
    if field::<String>(m, "format", "$")? != FORMAT {
        return Err(damaged("wrong format name"));
    }
    let file_app: String = field(m, "app", "$")?;
    let file_user: String = field(m, "user", "$")?;
    if file_app != app || file_user != user {
        return Err(damaged("this key file belongs to another app or user"));
    }
    let vault_id = bytes_field::<16>(m, "vault_id", "$")?;
    let epoch: u64 = field(m, "epoch", "$")?;
    let revision: u64 = field(m, "revision", "$")?;
    let kid = bytes_field::<16>(m, "kid", "$")?;
    let created_ms: u64 = field(m, "created_ms", "$")?;
    let mac = bytes_field::<32>(m, "mac", "$")?;
    // `epoch` or `revision` of 0, or `revision` lower than `epoch`.
    if epoch == 0 || revision == 0 || revision < epoch {
        return Err(damaged("epoch and revision start at 1 and revision is never below epoch"));
    }
    let slot_list = list(m, "slots")?;
    let prev_list = list(m, "previous")?;
    let ret_list = list(m, "retired")?;
    // Size limits, checked on the raw lists before the items are read.
    if slot_list.len() > 32 {
        return Err(damaged("more than 32 slots"));
    }
    if prev_list.len() > 32 {
        return Err(damaged("more than 32 previous keys"));
    }
    if ret_list.len() > 256 {
        return Err(damaged("more than 256 retired key ids"));
    }
    let slots = slot_list.iter().enumerate().map(|(i, j)| decode_slot(j, &format!("$.slots[{i}]"))).collect::<Result<Vec<_>, _>>()?;
    let previous = prev_list.iter().enumerate().map(|(i, j)| decode_previous(j, &format!("$.previous[{i}]"))).collect::<Result<Vec<_>, _>>()?;
    let retired = ret_list
        .iter()
        .enumerate()
        .map(|(i, j)| fixed::<16>(dec(Bytes::from_json(j, &format!("$.retired[{i}]")))?, "a retired key id"))
        .collect::<Result<Vec<_>, _>>()?;

    // Slot rules.
    let passkeys = slots.iter().filter(|s| matches!(s.kind, SlotKind::Passkey { .. })).count();
    if passkeys > 30 {
        return Err(damaged("more than 30 passkey slots"));
    }
    let phrases = slots.iter().filter(|s| matches!(s.kind, SlotKind::Passphrase { .. })).count();
    if phrases > 1 {
        return Err(damaged("more than one passphrase slot"));
    }
    let ids: Vec<[u8; 8]> = slots.iter().map(|s| s.id).collect();
    if has_duplicates(&ids) {
        return Err(damaged("two slots with the same id"));
    }
    let creds: Vec<&Vec<u8>> = slots.iter().filter_map(|s| if let SlotKind::Passkey { credential, .. } = &s.kind { Some(credential) } else { None }).collect();
    if has_duplicates(&creds) {
        return Err(damaged("two passkey slots with the same credential id"));
    }
    let recov: Vec<Option<&PendingCode>> =
        slots.iter().filter_map(|s| if let SlotKind::Recovery { pending, .. } = &s.kind { Some(pending.as_ref()) } else { None }).collect();
    if !(1..=2).contains(&recov.len()) {
        return Err(damaged("a key file has one or two recovery slots"));
    }
    if recov.iter().filter(|p| p.is_none()).count() > 1 {
        return Err(damaged("more than one confirmed recovery slot"));
    }
    if recov.iter().filter(|p| p.is_some()).count() > 1 {
        return Err(damaged("more than one pending recovery slot"));
    }
    // A `kid` appears once across `kid`, `previous` and `retired`.
    let mut all_kids = vec![kid];
    all_kids.extend(previous.iter().map(|p| p.kid));
    all_kids.extend(retired.iter().copied());
    if has_duplicates(&all_kids) {
        return Err(damaged("a key id appears twice across kid, previous and retired"));
    }
    // Argon2id bounds: the floor is the shipped default, the ceiling is provisional (ADR 0004 section 7).
    for s in &slots {
        if let SlotKind::Passphrase { argon2: a, .. } = &s.kind {
            if !(65_536..=262_144).contains(&a.m) || !(3..=10).contains(&a.t) || !(1..=16).contains(&a.p) || a.v != 19 {
                return Err(damaged("Argon2id parameters outside the allowed range"));
            }
        }
    }

    let mut without_mac = m.clone();
    without_mac.remove("mac");
    Ok(KeyFile {
        app: file_app,
        user: file_user,
        vault_id,
        epoch,
        revision,
        kid,
        created_ms,
        slots,
        previous,
        retired,
        mac,
        canonical: to_canonical(&root),
        mac_input: to_canonical(&Json::Obj(without_mac)),
    })
}

/// `aad = label(key-wrap) || 0x01 || vault_id || kind code || slot id || kid || u64be(epoch) || lp(app) || lp(user)`
/// (ADR 0004 section 5).
pub fn wrap_aad(f: &KeyFile, kind_code: u8, slot_id: &[u8; 8]) -> Vec<u8> {
    let mut v = label(labels::KEY_WRAP);
    v.push(1);
    v.extend_from_slice(&f.vault_id);
    v.push(kind_code);
    v.extend_from_slice(slot_id);
    v.extend_from_slice(&f.kid);
    v.extend_from_slice(&u64be(f.epoch));
    v.extend_from_slice(&lp(f.app.as_bytes()));
    v.extend_from_slice(&lp(f.user.as_bytes()));
    v
}

/// `aad = label(ring-wrap) || 0x01 || vault_id || kid2 || kid of the old key || u64be(epoch2) || lp(app) || lp(user)`
/// (ADR 0004 section 10, step 4), where `kid2` and `epoch2` are the file's own.
pub fn ring_aad(f: &KeyFile, old_kid: &[u8; 16]) -> Vec<u8> {
    let mut v = label(labels::RING_WRAP);
    v.push(1);
    v.extend_from_slice(&f.vault_id);
    v.extend_from_slice(&f.kid);
    v.extend_from_slice(old_kid);
    v.extend_from_slice(&u64be(f.epoch));
    v.extend_from_slice(&lp(f.app.as_bytes()));
    v.extend_from_slice(&lp(f.user.as_bytes()));
    v
}

/// `aad = label(pending-code-wrap) || 0x01 || vault_id || slot id || kid || u64be(epoch) || lp(app) || lp(user)`
/// (ADR 0004 section 8).
pub fn pending_aad(f: &KeyFile, slot_id: &[u8; 8]) -> Vec<u8> {
    let mut v = label(labels::PENDING_WRAP);
    v.push(1);
    v.extend_from_slice(&f.vault_id);
    v.extend_from_slice(slot_id);
    v.extend_from_slice(&f.kid);
    v.extend_from_slice(&u64be(f.epoch));
    v.extend_from_slice(&lp(f.app.as_bytes()));
    v.extend_from_slice(&lp(f.user.as_bytes()));
    v
}

/// What the person or the browser gives the Vault to open a slot.
#[derive(Clone, Copy, Debug)]
pub enum Unlock<'a> {
    Passphrase(&'a str),
    /// The code as typed (see [`recovery::parse_input`]).
    RecoveryCode(&'a str),
    /// The credential id the browser returned and the 32-byte PRF output for that slot's `prf_salt`. The
    /// PRF output is a given: only an authenticator makes it, so the vectors supply a fake one.
    Passkey { credential: &'a [u8], prf_output: &'a [u8] },
}

/// The wrap key of a passphrase slot: Argon2id of `utf8(NFC(passphrase))` then HKDF (ADR 0004 section 7).
pub fn passphrase_wrap_key(passphrase: &str, salt: &[u8; 16], a: &Argon2Params) -> Result<([u8; 32], [u8; 32]), VaultError> {
    use unicode_normalization::UnicodeNormalization;
    let pw: String = passphrase.nfc().collect();
    let out = kdf::argon2id_slot(pw.as_bytes(), salt, a.m, a.t, a.p).map_err(|e| damaged(format!("Argon2id refused its parameters: {e}")))?;
    let mut wk = [0u8; 32];
    kdf::hkdf(&out, &[], &label(labels::WRAP_PASSPHRASE), &mut wk);
    Ok((out, wk))
}

/// The wrap key of a passkey slot: `HKDF(prf_out, empty, label(wrap passkey), 32)` (ADR 0004 section 6).
pub fn passkey_wrap_key(prf_output: &[u8]) -> [u8; 32] {
    kdf::derive32(prf_output, labels::WRAP_PASSKEY)
}

fn open_master(wrap_key: &[u8; 32], slot: &Slot, aad: &[u8]) -> Option<[u8; 32]> {
    kdf::gcm_open(wrap_key, &slot.nonce, aad, &slot.wrapped)?.try_into().ok()
}

/// Opens one slot with the secret given and returns the master key `M` it wraps. Stage "unlock".
/// Which error a failure raises is the unlock method's own (ADR 0004 section 9): a wrong passphrase is
/// `vault/wrong-passphrase`; a recovery code that reads well but opens no slot is `vault/bad-recovery-code`
/// ("other-vault" message); a passkey that opens nothing is `vault/passkey-unwrap-failed` (this reader's own
/// name: the ADR gives none).
pub fn unwrap_slot(f: &KeyFile, u: &Unlock) -> Result<[u8; 32], VaultError> {
    match u {
        Unlock::Passphrase(p) => {
            // One passphrase slot at most; unlocking tries that one.
            let slot = f.slots.iter().find(|s| matches!(s.kind, SlotKind::Passphrase { .. }));
            if let Some(slot) = slot {
                if let SlotKind::Passphrase { salt, argon2 } = &slot.kind {
                    let (_, wk) = passphrase_wrap_key(p, salt, argon2)?;
                    if let Some(m) = open_master(&wk, slot, &wrap_aad(f, KIND_PASSPHRASE, &slot.id)) {
                        return Ok(m);
                    }
                }
            }
            Err(VaultError::new(Code::WrongPassphrase, "the passphrase does not open this key file"))
        }
        Unlock::RecoveryCode(c) => {
            let e = recovery::parse_input(c)?;
            // The confirmed slot first, then the pending one if the code did not open the first.
            let mut recov: Vec<&Slot> = f.slots.iter().filter(|s| matches!(s.kind, SlotKind::Recovery { .. })).collect();
            recov.sort_by_key(|s| matches!(&s.kind, SlotKind::Recovery { pending: Some(_), .. }));
            for slot in recov {
                if let SlotKind::Recovery { salt, .. } = &slot.kind {
                    let wk = recovery::wrap_key(&e, salt);
                    if let Some(m) = open_master(&wk, slot, &wrap_aad(f, KIND_RECOVERY, &slot.id)) {
                        return Ok(m);
                    }
                }
            }
            Err(VaultError::with_kind(Code::BadRecoveryCode, "other-vault", "this code belongs to another Vault, or it was replaced by a newer one"))
        }
        Unlock::Passkey { credential, prf_output } => {
            let slot = f.slots.iter().find(|s| matches!(&s.kind, SlotKind::Passkey { credential: c, .. } if c.as_slice() == *credential));
            let Some(slot) = slot else {
                return Err(VaultError::new(Code::PasskeyUnwrapFailed, "no passkey slot has this credential id"));
            };
            let wk = passkey_wrap_key(prf_output);
            open_master(&wk, slot, &wrap_aad(f, KIND_PASSKEY, &slot.id))
                .ok_or_else(|| VaultError::new(Code::PasskeyUnwrapFailed, "the PRF output does not open this slot"))
        }
    }
}

/// What an unlocked key file gives: the current master key and the previous ones (newest first) with their
/// key ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unlocked {
    pub master: [u8; 32],
    pub previous: Vec<([u8; 16], [u8; 32])>,
}

/// The ring key `RK`, the MAC key `KM` and the pending-code key `KP` of a master key (ADR 0004 section 3).
pub fn ring_key(master: &[u8; 32]) -> [u8; 32] {
    kdf::derive32(master, labels::RING_KEY)
}
pub fn mac_key(master: &[u8; 32]) -> [u8; 32] {
    kdf::derive32(master, labels::KEY_FILE_MAC)
}
pub fn pending_key(master: &[u8; 32]) -> [u8; 32] {
    kdf::derive32(master, labels::PENDING_CODE)
}

/// What happens after a slot opened (ADR 0004 section 9, unlock steps 5 and 6). Stage "after-unlock":
/// recompute `kid` from the unwrapped `M` (a mismatch stops the unlock; no other slot is tried), verify
/// the MAC under `KM`, then unwrap the previous keys from the ring and check each recomputed `kid`.
pub fn finish_unlock(f: &KeyFile, master: [u8; 32]) -> Result<Unlocked, VaultError> {
    if kdf::kid_of(&master) != f.kid {
        return Err(damaged("the unwrapped key does not have the key id the file names"));
    }
    if !kdf::hmac_sha256_verify(&mac_key(&master), &f.mac_input, &f.mac) {
        return Err(damaged("the key file was changed outside Trust (the MAC does not verify)"));
    }
    let rk = ring_key(&master);
    let mut previous = Vec::with_capacity(f.previous.len());
    for p in &f.previous {
        let old: [u8; 32] = kdf::gcm_open(&rk, &p.nonce, &ring_aad(f, &p.kid), &p.wrapped)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| damaged("a previous key does not unwrap"))?;
        if kdf::kid_of(&old) != p.kid {
            return Err(damaged("a previous key does not have the key id the file names"));
        }
        previous.push((p.kid, old));
    }
    Ok(Unlocked { master, previous })
}

/// Unlock steps 4 to 6 in one call (decode and the device-note check are the caller's, steps 1 and 2).
pub fn unlock(f: &KeyFile, u: &Unlock) -> Result<Unlocked, VaultError> {
    finish_unlock(f, unwrap_slot(f, u)?)
}

/// The recovery code of a pending slot, shown again until the user confirms it (ADR 0004 section 8):
/// the 16 entropy bytes unwrapped under `KP` and written as a code. `None` when there is no pending slot.
pub fn pending_code(f: &KeyFile, master: &[u8; 32]) -> Result<Option<String>, VaultError> {
    for s in &f.slots {
        if let SlotKind::Recovery { pending: Some(p), .. } = &s.kind {
            let e = kdf::gcm_open(&pending_key(master), &p.nonce, &pending_aad(f, &s.id), &p.wrapped)
                .and_then(|v| <[u8; 16]>::try_from(v).ok())
                .ok_or_else(|| damaged("the pending recovery code does not unwrap"))?;
            return Ok(Some(recovery::encode(&e)));
        }
    }
    Ok(None)
}

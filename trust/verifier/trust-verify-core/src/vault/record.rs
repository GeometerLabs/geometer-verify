//! The `gtv1.` stored value (ADR 0003): strict decoding, the context, HKDF `info` and associated data,
//! AES-256-GCM open (and seal, for the vectors), the check value and JSON values.
//!
//! The decrypt table of ADR 0003 section 5 is split where the ADR splits it (section 11): [`parse`] does
//! steps 1 to 6 and needs no key; [`open`] does steps 7 to 12. A refusal therefore says which call raised it,
//! and the vectors' named error is checked against the same stage.

use super::error::{Code, VaultError};
use super::kdf::{self, label, lp};

/// Label of the record `info` (ADR 0004 section 2).
const RECORD_LABEL: &str = "geometer-trust vault v1 record";
/// Bytes before the ciphertext: version, type, kid, r, check (ADR 0003 section 4).
pub const HEADER_LEN: usize = 54;
/// Header plus the 16-byte tag.
pub const OVERHEAD: usize = 70;
/// Largest plaintext (ADR 0003 section 1).
pub const MAX_PLAINTEXT: usize = 524_288;
/// Shortest and longest stored value in characters (ADR 0003 section 5 step 4).
pub const MIN_CHARS: usize = 99;
pub const MAX_CHARS: usize = 699_149;

/// The value type byte: `0x01` text, `0x02` JSON (ADR 0003 section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueType {
    Text = 1,
    Json = 2,
}

/// The context of one value: app, user, table, record id and field (ADR 0003 section 2). The id is already
/// its canonical string: the numbers and bigints that JavaScript turns into `String(x)` do not exist here.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub app: &'a str,
    pub user: &'a str,
    pub table: &'a str,
    pub id: &'a str,
    pub field: &'a str,
}

pub(crate) fn check_len(name: &str, s: &str, max: usize) -> Result<(), VaultError> {
    if s.is_empty() || s.len() > max {
        return Err(VaultError::new(Code::BadInput, format!("{name} must be 1 to {max} bytes, got {}", s.len())));
    }
    Ok(())
}

/// Length rules for `app` and `user` in ADR 0003 section 2: `vault/bad-input` before any cryptography runs.
pub fn check_app_user(app: &str, user: &str) -> Result<(), VaultError> {
    check_len("app", app, 128)?;
    check_len("user", user, 256)
}

impl Context<'_> {
    /// `ctx = lp(app) || lp(user) || lp(table) || lp(id) || lp(field)`.
    pub fn bytes(&self) -> Result<Vec<u8>, VaultError> {
        check_app_user(self.app, self.user)?;
        check_len("table", self.table, 512)?;
        check_len("id", self.id, 512)?;
        check_len("field", self.field, 128)?;
        let mut v = Vec::new();
        for s in [self.app, self.user, self.table, self.id, self.field] {
            v.extend_from_slice(&lp(s.as_bytes()));
        }
        Ok(v)
    }
}

/// What a stored value says about itself without any key (steps 1 to 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub version: u8,
    pub value_type: ValueType,
    pub kid: [u8; 16],
    pub r: [u8; 32],
    pub check: [u8; 4],
    /// The bytes behind the base64url: header (54), ciphertext, tag (16).
    pub bytes: Vec<u8>,
}

impl Parsed {
    pub fn ciphertext_len(&self) -> usize {
        self.bytes.len() - OVERHEAD
    }
}

fn changed(why: &str) -> VaultError {
    VaultError::new(Code::ChangedData, why)
}

/// Strict base64url (ADR 0003 section 5 step 5; exact rule 7), written here and not taken from a library:
/// only `A-Z a-z 0-9 - _`, no padding, no spaces, length mod 4 is not 1, the unused low bits of the last
/// character are zero, so one value has exactly one spelling.
pub fn base64url_decode_strict(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3 + 2);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in b {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // What is left in `acc` are the unused low bits of the last character: they must be zero.
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// base64url without padding, for building values with [`seal`] and search keys.
pub fn base64url_encode(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity(bytes.len() * 4 / 3 + 4);
    for ch in bytes.chunks(3) {
        let n = (ch[0] as u32) << 16 | (*ch.get(1).unwrap_or(&0) as u32) << 8 | *ch.get(2).unwrap_or(&0) as u32;
        for i in 0..=ch.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// ADR 0003 section 5, steps 1 to 6. No key is needed.
pub fn parse(stored: &str) -> Result<Parsed, VaultError> {
    // Step 1: it starts with lower-case `gtv`.
    if !stored.starts_with("gtv") {
        return Err(VaultError::new(Code::NotEncrypted, "this value is not a Vault value"));
    }
    // Step 2: the prefix grammar `^gtv([1-9][0-9]{0,8})\.`. A string that starts with `gtv` and does not
    // match claims to be a Vault value and is malformed.
    let rest = &stored[3..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let grammar_ok = (1..=9).contains(&digits) && !rest.starts_with('0') && rest.as_bytes().get(digits) == Some(&b'.');
    if !grammar_ok {
        return Err(changed("the prefix is not gtv<version>."));
    }
    // Step 3: only version 1 is known.
    let version: u32 = rest[..digits].parse().expect("at most 9 digits");
    if version != 1 {
        return Err(VaultError::new(Code::UnknownVersion, format!("version {version} is a newer format")));
    }
    let body = &rest[digits + 1..];
    // Step 4: the length in characters (JavaScript counts UTF-16 units), before any decoding.
    let chars = stored.encode_utf16().count();
    if !(MIN_CHARS..=MAX_CHARS).contains(&chars) {
        return Err(changed("the length is outside 99 to 699,149 characters"));
    }
    // Step 5: strict base64url.
    let bytes = base64url_decode_strict(body).ok_or_else(|| changed("not strict base64url"))?;
    // Step 6: version byte 0x01, type byte 0x01 or 0x02.
    if bytes.len() < OVERHEAD || bytes[0] != 1 {
        return Err(changed("the version byte is not 0x01"));
    }
    let value_type = match bytes[1] {
        1 => ValueType::Text,
        2 => ValueType::Json,
        _ => return Err(changed("the type byte is not 0x01 or 0x02")),
    };
    Ok(Parsed {
        version: bytes[0],
        value_type,
        kid: bytes[2..18].try_into().unwrap(),
        r: bytes[18..50].try_into().unwrap(),
        check: bytes[50..54].try_into().unwrap(),
        bytes,
    })
}

/// The master keys a Vault holds, and the key ids it knows were retired (the key file's and the device
/// note's lists together; ADR 0003 section 5 step 8).
#[derive(Clone, Copy, Debug)]
pub struct Keys<'a> {
    pub current: &'a [u8; 32],
    pub previous: &'a [[u8; 32]],
    pub retired_kids: &'a [[u8; 16]],
}

/// Every intermediate value of one encryption, in the order of ADR 0003 section 3. The vectors list them.
#[derive(Clone, Debug)]
pub struct Trace {
    pub kid: [u8; 16],
    pub ctx: Vec<u8>,
    pub info: Vec<u8>,
    pub okm: [u8; 48],
    pub header: Vec<u8>,
    pub aad: Vec<u8>,
    pub sealed: Vec<u8>,
    pub stored: String,
    /// The record root `RR` the keys came from (review R1).
    pub rr: [u8; 32],
}

/// `info = label(record) || 0x01 || type || kid || r || ctx` and `okm = HKDF(RR, empty, info, 48)`, where
/// `RR = HKDF(M, empty, label(record-root), 32)` (ADR 0003 section 3 steps 0 to 3; review R1).
fn derive(master: &[u8; 32], t: ValueType, kid: &[u8; 16], r: &[u8; 32], ctx: &[u8]) -> (Vec<u8>, [u8; 48]) {
    let mut info = label(RECORD_LABEL);
    info.push(1);
    info.push(t as u8);
    info.extend_from_slice(kid);
    info.extend_from_slice(r);
    info.extend_from_slice(ctx);
    let mut okm = [0u8; 48];
    kdf::hkdf(&kdf::record_root(master), &[], &info, &mut okm);
    (info, okm)
}

/// Encrypts with a given random value `r`. The reader never makes a value for real; this exists so that the
/// vectors can be reproduced byte for byte (ADR 0003 section 10: tests fix the random value).
pub fn seal(master: &[u8; 32], t: ValueType, r: &[u8; 32], c: &Context, plaintext: &[u8]) -> Result<Trace, VaultError> {
    let ctx = c.bytes()?;
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(VaultError::new(Code::TooLarge, format!("{} bytes is over 524,288", plaintext.len())));
    }
    let kid = kdf::kid_of(master);
    let (info, okm) = derive(master, t, &kid, r, &ctx);
    let mut header = vec![1u8, t as u8];
    header.extend_from_slice(&kid);
    header.extend_from_slice(r);
    header.extend_from_slice(&okm[44..48]);
    let mut aad = header.clone();
    aad.extend_from_slice(&ctx);
    let sealed = kdf::gcm_seal(okm[..32].try_into().unwrap(), okm[32..44].try_into().unwrap(), &aad, plaintext);
    let mut all = header.clone();
    all.extend_from_slice(&sealed);
    Ok(Trace { kid, rr: kdf::record_root(master), ctx, info, okm, header, aad, sealed, stored: format!("gtv1.{}", base64url_encode(&all)) })
}

/// The check value the reader computes for a context (`okm[44..48)`), for a value already parsed. The vectors
/// list the check a wrong context gives, which shows the refusal comes from the check and not by chance.
pub fn check_for(master: &[u8; 32], p: &Parsed, c: &Context) -> Result<[u8; 4], VaultError> {
    let ctx = c.bytes()?;
    let (_, okm) = derive(master, p.value_type, &p.kid, &p.r, &ctx);
    Ok(okm[44..48].try_into().unwrap())
}

/// A value that opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub plaintext: String,
    pub value_type: ValueType,
    pub kid: [u8; 16],
    /// True when the key is a previous key, not the current one (ADR 0003 section 5, "Old keys").
    pub needs_reencrypt: bool,
}

/// ADR 0003 section 5, steps 1 to 12, in that order. `expected` is the method the caller used:
/// `Text` for `decrypt`, `Json` for `decryptJSON`.
pub fn open(stored: &str, keys: &Keys, c: &Context, expected: ValueType) -> Result<Opened, VaultError> {
    // The context is refused before any cryptography runs (ADR 0003 section 2, "bad-input").
    let ctx = c.bytes()?;
    let p = parse(stored)?;
    // Step 7: the method must match the type.
    if p.value_type != expected {
        let (saved, use_) = if p.value_type == ValueType::Json { ("encryptJSON", "decryptJSON") } else { ("encrypt", "decrypt") };
        return Err(VaultError::new(Code::WrongType, format!("this value was saved with {saved}; use {use_}")));
    }
    // Step 8: a retired key never opens, whatever else is true.
    if keys.retired_kids.contains(&p.kid) {
        return Err(VaultError::new(Code::RetiredKey, "this value was written under a key that was retired"));
    }
    // Step 9: the kid must be the current key's or a previous key's. The master key for a kid is found by
    // recomputing each known key's kid, never by trusting a stored name.
    let mut found: Option<(&[u8; 32], bool)> = None;
    if kdf::kid_of(keys.current) == p.kid {
        found = Some((keys.current, false));
    } else if let Some(m) = keys.previous.iter().find(|m| kdf::kid_of(m) == p.kid) {
        found = Some((m, true));
    }
    let Some((master, needs_reencrypt)) = found else {
        return Err(VaultError::new(Code::WrongKey, "this value was encrypted with a key this Vault does not have"));
    };
    // Step 10: the check value says which mistake it was; it is not a security boundary.
    let (_, okm) = derive(master, p.value_type, &p.kid, &p.r, &ctx);
    if okm[44..48] != p.check {
        return Err(VaultError::new(Code::WrongContext, "the check value does not match this table, record, field, user or app"));
    }
    // Step 11: AES-256-GCM with aad = header || ctx.
    let mut aad = p.bytes[..HEADER_LEN].to_vec();
    aad.extend_from_slice(&ctx);
    let pt = kdf::gcm_open(okm[..32].try_into().unwrap(), okm[32..44].try_into().unwrap(), &aad, &p.bytes[HEADER_LEN..])
        .ok_or_else(|| changed("the tag does not verify"))?;
    // Step 12: valid UTF-8 (fatal), and for JSON, text that JSON.parse would accept.
    let text = String::from_utf8(pt).map_err(|_| changed("the plaintext is not valid UTF-8"))?;
    if p.value_type == ValueType::Json && !json_text_is_valid(&text) {
        return Err(changed("the plaintext is not JSON"));
    }
    Ok(Opened { plaintext: text, value_type: p.value_type, kid: p.kid, needs_reencrypt })
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while matches!(b.get(*i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *i += 1;
    }
}

/// A JSON string starting at the opening quote. A `\uXXXX` escape is any four hex digits: `JSON.parse`
/// does not pair surrogates.
fn skip_string(b: &[u8], i: &mut usize) -> bool {
    if b.get(*i) != Some(&b'"') {
        return false;
    }
    *i += 1;
    loop {
        match b.get(*i) {
            None => return false,
            Some(b'"') => {
                *i += 1;
                return true;
            }
            Some(b'\\') => {
                *i += 1;
                match b.get(*i) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *i += 1,
                    Some(b'u') => {
                        if b.len() < *i + 5 || !b[*i + 1..*i + 5].iter().all(u8::is_ascii_hexdigit) {
                            return false;
                        }
                        *i += 5;
                    }
                    _ => return false,
                }
            }
            Some(0..=0x1f) => return false,
            Some(_) => *i += 1,
        }
    }
}

fn skip_digits(b: &[u8], i: &mut usize) -> usize {
    let start = *i;
    while matches!(b.get(*i), Some(b'0'..=b'9')) {
        *i += 1;
    }
    *i - start
}

fn skip_number(b: &[u8], i: &mut usize) -> bool {
    if b.get(*i) == Some(&b'-') {
        *i += 1;
    }
    match b.get(*i) {
        Some(b'0') => *i += 1,
        Some(b'1'..=b'9') => {
            skip_digits(b, i);
        }
        _ => return false,
    }
    if b.get(*i) == Some(&b'.') {
        *i += 1;
        if skip_digits(b, i) == 0 {
            return false;
        }
    }
    if matches!(b.get(*i), Some(b'e' | b'E')) {
        *i += 1;
        if matches!(b.get(*i), Some(b'+' | b'-')) {
            *i += 1;
        }
        if skip_digits(b, i) == 0 {
            return false;
        }
    }
    true
}

/// An object key and its colon, after `{` or `,`.
fn skip_key(b: &[u8], i: &mut usize) -> bool {
    skip_ws(b, i);
    if !skip_string(b, i) {
        return false;
    }
    skip_ws(b, i);
    if b.get(*i) != Some(&b':') {
        return false;
    }
    *i += 1;
    true
}

/// True when `JSON.parse` would accept the text (RFC 8259 grammar: one value, whitespace around it).
/// Written by hand and iterative on purpose: `JSON.parse` has no nesting limit and accepts a lone
/// `\uD800` escape, while the strict parsers in this crate refuse both, and a value that TypeScript's
/// `JSON.stringify` can make must not be refused here (see the final notes: a gap the vectors do not cover).
pub fn json_text_is_valid(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    // Open containers: true = object, false = array.
    let mut stack: Vec<bool> = Vec::new();
    // `true` where a value must start; `false` right after a value ended.
    let mut want_value = true;
    loop {
        skip_ws(b, &mut i);
        if want_value {
            match b.get(i) {
                Some(b'[') => {
                    i += 1;
                    skip_ws(b, &mut i);
                    if b.get(i) == Some(&b']') {
                        i += 1;
                        want_value = false;
                    } else {
                        stack.push(false);
                    }
                }
                Some(b'{') => {
                    i += 1;
                    skip_ws(b, &mut i);
                    if b.get(i) == Some(&b'}') {
                        i += 1;
                        want_value = false;
                    } else {
                        stack.push(true);
                        if !skip_key(b, &mut i) {
                            return false;
                        }
                    }
                }
                Some(b'"') => {
                    if !skip_string(b, &mut i) {
                        return false;
                    }
                    want_value = false;
                }
                Some(b'-' | b'0'..=b'9') => {
                    if !skip_number(b, &mut i) {
                        return false;
                    }
                    want_value = false;
                }
                Some(b't') if b[i..].starts_with(b"true") => {
                    i += 4;
                    want_value = false;
                }
                Some(b'f') if b[i..].starts_with(b"false") => {
                    i += 5;
                    want_value = false;
                }
                Some(b'n') if b[i..].starts_with(b"null") => {
                    i += 4;
                    want_value = false;
                }
                _ => return false,
            }
            continue;
        }
        // A value just ended: close a container, continue one, or finish.
        match (stack.last().copied(), b.get(i)) {
            (None, None) => return true,
            (None, Some(_)) => return false,
            (Some(false), Some(b']')) | (Some(true), Some(b'}')) => {
                stack.pop();
                i += 1;
            }
            (Some(false), Some(b',')) => {
                i += 1;
                want_value = true;
            }
            (Some(true), Some(b',')) => {
                i += 1;
                if !skip_key(b, &mut i) {
                    return false;
                }
                want_value = true;
            }
            _ => return false,
        }
    }
}

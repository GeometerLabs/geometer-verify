//! Receipt file checker (ADR 0006 §5 and §6): reads the file the SDK exports,
//! checks the pack with the vendored public `geo-verify` against the anchor in
//! the file, checks every receipt body against `geometer.trust.receipt/1`, and
//! re-runs the hardware-evidence check for Sealed AI receipts whose evidence
//! bytes travel in the file.
//!
//! A pure function of its inputs (file bytes and an optional time override):
//! no files, no network, no clock, so the CLI and the WebAssembly front end
//! decide the same way.
//!
//! What the verdict means (decided here, written in the notes):
//! * `verified`: the pack is byte-for-byte what the anchor's key signed, every
//!   body follows the receipt rules, and every piece of hardware evidence the
//!   file carries re-checked clean.
//! * `invalid`: any of those failed.
//! * `unverifiable`: nothing wrong was found but the file could not be read or
//!   no anchor covers the entries (geo-verify's `incomplete` also lands here).
//! * Evidence that the file does not carry is reported per receipt as
//!   `not-checked` and never as a pass; it does not by itself lower the verdict,
//!   because a receipt file need not embed the (large) evidence. The result's
//!   `evidence_rechecked` says how many sealed receipts were really re-checked.
//!
//! The reader rules below mirror `sdk/src/proof/receipt.ts`; keep them in step.

use crate::result::{Check, Outcome, Verdict, VerifyResult};
use crate::{Inputs, Provider, pem, snp, tinfoil, verify};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use geo_contracts::json::{Json, parse, to_canonical};
use geo_contracts::{Anchor, Canon, EvidencePack, IntegrityState};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// What the file says it is.
const FORMAT: &str = "geometer.trust-receipts";
const BODY_TYPE: &str = "geometer.trust.receipt/1";
const LEDGER: &str = "geometer-trust/receipts/v1";
/// The published test key (the published test vectors, section 5). Receipts signed with it are samples.
const TEST_KEY_PUBLIC_HEX: &str = "c89dc50b3bb94aba7434f57b2bc4bb8dd802248d26ebc0fc09f6091486e6f797";

/// Media types of the public bytes that a Sealed AI receipt cites by digest.
pub const MEDIA_EVIDENCE: &str = "application/vnd.geometer.tinfoil-attestation+json";
pub const MEDIA_KEY_CONFIG: &str = "application/vnd.geometer.hpke-key-config";
pub const MEDIA_CERT_CHAIN: &str = "application/pem-certificate-chain";
pub const MEDIA_VCEK: &str = "application/pkix-cert";
pub const MEDIA_SIGSTORE_BUNDLE: &str = "application/vnd.sigstore.bundle+json";

/// Options of one run.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Check every receipt's evidence at this time (milliseconds since 1970)
    /// instead of at the receipt's own time.
    pub at_ms: Option<u64>,
    /// The device key id (`key:...`) the reader expected; a different signer fails.
    pub expect_device_key: Option<String>,
    /// `Some` runs the fingerprint check (`--openings`, ADR 0006 section 4): the bytes the reviewer holds, keyed
    /// `<receipt id>.request` or `<receipt id>.response`. An empty map still runs it and reports every
    /// fingerprint as not supplied. `None` leaves the fingerprints unchecked.
    pub openings: Option<BTreeMap<String, Vec<u8>>>,
}

/// What the fingerprint check found for one fingerprint of one receipt. Never carries the bytes.
#[derive(Serialize, Clone, Debug)]
pub struct FingerprintReport {
    pub seq: u64,
    pub receipt: String,
    /// `request` or `response`.
    pub which: &'static str,
    /// The `sha256:` fingerprint the signed receipt holds.
    pub fingerprint: String,
    /// `match`, `mismatch`, `not-supplied` (no bytes given) or `no-opening` (the file has no salt for it).
    pub status: &'static str,
}

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    pub code: String,
    pub seq: Option<u64>,
    pub detail: String,
}

/// What `geo-verify` said about the pack.
#[derive(Serialize, Clone, Debug)]
pub struct Integrity {
    pub state: &'static str,
    pub entries: u64,
    pub verified_from: Option<u64>,
    pub verified_to: Option<u64>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Clone, Debug)]
pub struct ReceiptReport {
    pub seq: u64,
    pub id: Option<String>,
    pub mode: Option<String>,
    pub outcome: Option<String>,
    pub at_ms: Option<u64>,
    pub verdict: Verdict,
    /// `envelope`, `body`, and for a sent Sealed AI receipt `evidence`.
    pub checks: Vec<Check>,
    /// The full evidence result when the evidence was re-checked.
    pub evidence: Option<VerifyResult>,
    pub notes: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct EvidenceCount {
    pub rechecked: u32,
    pub not_rechecked: u32,
}

#[derive(Serialize, Clone, Debug)]
pub struct ReceiptsResult {
    pub verdict: Verdict,
    pub tenant: Option<String>,
    /// `key:` id of the device key that signed the pack, when it could be read.
    pub device_key: Option<String>,
    pub integrity: Option<Integrity>,
    /// File-level checks: `file-format`, `pack-integrity`, `tenant-binding`, `blobs`, `device-key`.
    pub checks: Vec<Check>,
    pub receipts: Vec<ReceiptReport>,
    pub evidence_rechecked: EvidenceCount,
    /// Present only when the fingerprint check ran (`Options::openings`).
    pub fingerprints: Option<Vec<FingerprintReport>>,
    pub notes: Vec<String>,
    pub not_checked: Vec<String>,
}

impl ReceiptsResult {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("the result is plain data and always serializes")
    }
}

// ------------------------------------------------------------------ file

/// A public blob from the file's `blobs` list.
struct Blob {
    media_type: String,
    data: Vec<u8>,
}

/// The salts the file carries for one receipt (`openings` in the file), as hex.
#[derive(Default)]
struct Salts {
    request: Option<String>,
    response: Option<String>,
}

struct Parsed {
    pack: Json,
    anchor: Json,
    blobs: BTreeMap<String, Blob>,
    /// Receipt id to its salts. Empty when the file was exported without openings.
    openings: BTreeMap<String, Salts>,
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn text<'a>(j: &'a Json, path: &str) -> Result<&'a str, String> {
    match j {
        Json::Str(s) => Ok(s),
        _ => Err(format!("{path} must be text")),
    }
}

/// Reads the file's own envelope strictly: known keys only, blobs well formed
/// and each blob's digest equal to the SHA-256 of its bytes.
fn parse_file(bytes: &[u8]) -> Result<Parsed, (String, bool)> {
    // The bool says whether the damage is "the file is not a receipt file at all" (false)
    // or "a blob does not match its digest" (true, i.e. the content was altered).
    let root = parse(bytes).map_err(|e| (format!("the file is not valid JSON: {e}"), false))?;
    let Json::Obj(m) = root else { return Err(("the file must be one JSON object".into(), false)) };
    for k in m.keys() {
        if !["format", "v", "pack", "anchor", "blobs", "openings"].contains(&k.as_str()) {
            return Err((format!("the file has an unknown field `{k}`"), false));
        }
    }
    let get = |k: &str| m.get(k).ok_or_else(|| (format!("the file has no `{k}`"), false));
    if text(get("format")?, "format").map_err(|e| (e, false))? != FORMAT {
        return Err((format!("this is not a `{FORMAT}` file"), false));
    }
    if !matches!(get("v")?, Json::Num(n) if n == "1") {
        return Err(("this file's version is not 1".into(), false));
    }
    let mut blobs = BTreeMap::new();
    let Json::Arr(list) = get("blobs")? else { return Err(("`blobs` must be a list".into(), false)) };
    for (i, b) in list.iter().enumerate() {
        let path = format!("blobs[{i}]");
        let Json::Obj(bm) = b else { return Err((format!("{path} must be an object"), false)) };
        if bm.len() != 3 || !["digest", "media_type", "data"].iter().all(|k| bm.contains_key(*k)) {
            return Err((format!("{path} must hold exactly digest, media_type and data"), false));
        }
        let digest = text(&bm["digest"], &path).map_err(|e| (e, false))?.to_string();
        let media_type = text(&bm["media_type"], &path).map_err(|e| (e, false))?.to_string();
        let data = STANDARD
            .decode(text(&bm["data"], &path).map_err(|e| (e, false))?)
            .map_err(|_| (format!("{path}.data is not base64"), false))?;
        if sha256_digest(&data) != digest {
            return Err((format!("{path}: the bytes do not match the digest {digest}, so they were swapped or changed"), true));
        }
        blobs.insert(digest, Blob { media_type, data });
    }
    // Openings are the salts of the fingerprints (ADR 0006 section 4). They are not signed, and need not be: a
    // salt only helps if sha256(salt || bytes) equals a fingerprint inside a signed receipt.
    let mut openings = BTreeMap::new();
    if let Some(o) = m.get("openings") {
        let Json::Arr(list) = o else { return Err(("`openings` must be a list".into(), false)) };
        for (i, item) in list.iter().enumerate() {
            let path = format!("openings[{i}]");
            let Json::Obj(om) = item else { return Err((format!("{path} must be an object"), false)) };
            if let Some(k) = om.keys().find(|k| !["receipt", "request_salt", "response_salt"].contains(&k.as_str())) {
                return Err((format!("{path} has an unknown field `{k}`"), false));
            }
            let receipt = text(om.get("receipt").ok_or_else(|| (format!("{path} has no `receipt`"), false))?, &path).map_err(|e| (e, false))?.to_string();
            let mut salts = Salts::default();
            for (key, slot) in [("request_salt", &mut salts.request), ("response_salt", &mut salts.response)] {
                if let Some(v) = om.get(key) {
                    let t = text(v, &path).map_err(|e| (e, false))?;
                    if !is_hex(t, 32) {
                        return Err((format!("{path}.{key} must be 64 hex digits"), false));
                    }
                    *slot = Some(t.to_string());
                }
            }
            if openings.insert(receipt, salts).is_some() {
                return Err((format!("{path} repeats a receipt"), false));
            }
        }
    }
    Ok(Parsed { pack: get("pack")?.clone(), anchor: get("anchor")?.clone(), blobs, openings })
}

/// The pack and anchor as the canonical bytes the public `geo-verify` reads
/// (`pack.json` and `anchor.json`). Used by `trust-verify unpack`.
pub fn unpack(file: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    // A swapped blob does not stop unpacking: geo-verify only reads the pack and the anchor.
    match parse_file(file) {
        Ok(p) => Ok((to_canonical(&p.pack), to_canonical(&p.anchor))),
        Err((msg, true)) => {
            let root = parse(file).map_err(|e| e.to_string())?;
            let Json::Obj(m) = root else { return Err(msg) };
            match (m.get("pack"), m.get("anchor")) {
                (Some(p), Some(a)) => Ok((to_canonical(p), to_canonical(a))),
                _ => Err(msg),
            }
        }
        Err((msg, false)) => Err(msg),
    }
}

// ------------------------------------------------------------------ the receipt rules

const NEXT: &str = "";
#[derive(Clone, Copy)]
enum R {
    Str,
    U32,
    Bool,
    Digest,
    Hex(usize),
    Id22,
    Name,
    List(&'static R),
    OneOf(&'static [&'static str]),
    Check,
    Masked,
    Any,
}

fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| is_hex(h, 32))
}

fn u32_of(j: &Json) -> bool {
    matches!(j, Json::Num(n) if n.parse::<u32>().is_ok() && !n.contains(['e', 'E', '.', '+']))
}

fn apply(rule: R, j: &Json, path: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("{path}: {why}{NEXT}"));
    match (rule, j) {
        (R::Any, _) => Ok(()),
        (R::Str, Json::Str(_)) => Ok(()),
        (R::Str, _) => bad("must be text"),
        (R::U32, j) if u32_of(j) => Ok(()),
        (R::U32, _) => bad("must be a whole number"),
        (R::Bool, Json::Bool(_)) => Ok(()),
        (R::Bool, _) => bad("must be true or false"),
        (R::Digest, Json::Str(s)) if is_digest(s) => Ok(()),
        (R::Digest, _) => bad("must be a sha256 digest"),
        (R::Hex(n), Json::Str(s)) if is_hex(s, n) => Ok(()),
        (R::Hex(n), _) => bad(&format!("must be {n} bytes in lower-case hex")),
        (R::Id22, Json::Str(s)) if s.len() == 22 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') => Ok(()),
        (R::Id22, _) => bad("must be 16 random bytes in base64url"),
        (R::Name, Json::Str(s)) if !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') => Ok(()),
        (R::Name, _) => bad("must be an upper-case type name"),
        (R::OneOf(values), Json::Str(s)) if values.contains(&s.as_str()) => Ok(()),
        (R::OneOf(values), _) => bad(&format!("must be one of {}", values.join(", "))),
        (R::List(item), Json::Arr(items)) => items.iter().enumerate().try_for_each(|(i, x)| apply(*item, x, &format!("{path}[{i}]"))),
        (R::List(_), _) => bad("must be a list"),
        (R::Check, j) => shape(j, path, &[("check", R::Str), ("result", R::OneOf(&["passed", "failed", "not-applicable"]))], &[("detail", R::Str)]).map(|_| ()),
        (R::Masked, j) => shape(j, path, &[("type", R::Name), ("count", R::U32)], &[]).map(|_| ()),
    }
}

/// Checks an object's keys: every required one present and valid, optional ones valid, nothing else.
fn shape<'a>(j: &'a Json, path: &str, required: &[(&str, R)], optional: &[(&str, R)]) -> Result<&'a BTreeMap<String, Json>, String> {
    let Json::Obj(m) = j else { return Err(format!("{path}: must be an object")) };
    for k in m.keys() {
        if !required.iter().chain(optional).any(|(name, _)| name == k) {
            return Err(format!("{path}.{k}: is not a known field"));
        }
    }
    for (name, rule) in required {
        match m.get(*name) {
            Some(v) => apply(*rule, v, &format!("{path}.{name}"))?,
            None => return Err(format!("{path}.{name}: is missing")),
        }
    }
    for (name, rule) in optional {
        if let Some(v) = m.get(*name) {
            apply(*rule, v, &format!("{path}.{name}"))?;
        }
    }
    Ok(m)
}

fn s<'a>(m: &'a BTreeMap<String, Json>, k: &str) -> Option<&'a str> {
    match m.get(k) {
        Some(Json::Str(v)) => Some(v),
        _ => None,
    }
}

/// The fixed sentence for a mode and outcome (same text as the SDK).
fn statement(mode: &str, outcome: &str) -> Option<&'static str> {
    Some(match (mode, outcome) {
        ("vault", "key-event") => "Vault: this device created or changed the keys that encrypt saved fields. This receipt holds no saved data.",
        ("sealed-ai", "sent") => "Sealed AI: this device checked the server's hardware evidence, then encrypted the chat to that server only.",
        ("sealed-ai", "refused") => "Sealed AI: this device could not check the server, so the chat was not sent.",
        ("masked-ai", "sent") => "Masked AI: pattern-based; names only when you list them. Not encryption: the AI company reads everything that was not masked.",
        ("masked-ai", "refused") => "Masked AI: the chat was not sent.",
        _ => return None,
    })
}

const KNOWN_NOT_CHECKED: &[&str] = &[
    "app-code", "sdk-build", "device", "signer-identity", "server-behaviour", "chip-makers", "gpu", "unmasked-text", "ai-company", "fields-not-encrypted",
    "key-file-rollback",
];

fn required_not_checked(mode: &str, gpu_checked: bool) -> Vec<&'static str> {
    let mut v = vec!["app-code", "sdk-build", "device", "signer-identity"];
    match mode {
        "vault" => v.extend(["fields-not-encrypted", "key-file-rollback"]),
        "sealed-ai" => {
            v.extend(["server-behaviour", "chip-makers"]);
            if !gpu_checked {
                v.push("gpu");
            }
        }
        _ => v.extend(["unmasked-text", "ai-company"]),
    }
    v
}

fn check_ids(mode: &str) -> &'static [&'static str] {
    match mode {
        "vault" => &["key-file-saved", "recovery-code-shown"],
        "sealed-ai" => &["evidence-signature", "measurement", "tcb", "policy", "key-binding", "key-config-suite", "freshness", "answer-complete"],
        _ => &["masking-ran", "answer-complete"],
    }
}

/// The facts the evidence step needs from a Sealed AI receipt.
#[derive(Clone, Debug, Default)]
struct Sealed {
    tee: String,
    evidence: String,
    report: String,
    collateral: Vec<String>,
    measurement: String,
    measurement_source: String,
    measurement_ref: String,
    reported_tcb: String,
    key_config: String,
    hpke_public_key: String,
}

struct Body {
    id: String,
    mode: String,
    outcome: String,
    at_ms: u64,
    sealed: Option<Sealed>,
    /// The `sha256:` fingerprints of the request and response, when the receipt has them.
    prints: Vec<(&'static str, String)>,
}

/// Checks one receipt body against the receipt rules alone (no pack, no evidence); the reason when it fails.
pub fn validate_body(body: &str) -> Result<(), String> {
    read_body(body).map(|_| ())
}

/// Validates one receipt body: canonical bytes, then the shape and fixed words. Returns the facts later steps need.
fn read_body(body: &str) -> Result<Body, String> {
    let j = parse(body.as_bytes()).map_err(|e| format!("not valid canonical JSON ({e})"))?;
    if to_canonical(&j) != body.as_bytes() {
        return Err("the body is not in canonical form, so it was changed after it was written".into());
    }
    let m = shape(
        &j,
        "$",
        &[
            ("v", R::Any),
            ("id", R::Id22),
            ("mode", R::OneOf(&["vault", "sealed-ai", "masked-ai"])),
            ("outcome", R::OneOf(&["sent", "refused", "key-event"])),
            ("at_ms", R::Str),
            ("origin", R::Str),
            ("sdk", R::Str),
            ("device_key", R::OneOf(&["webcrypto", "software"])),
            ("statement", R::Str),
            ("checks", R::List(&R::Check)),
            ("not_checked", R::List(&R::Str)),
        ],
        &[("app", R::Str), ("vault", R::Any), ("sealed_ai", R::Any), ("masked_ai", R::Any)],
    )?;
    if !matches!(m.get("v"), Some(Json::Num(n)) if n == "1") {
        return Err("$.v: must be 1".into());
    }
    let at = s(m, "at_ms").unwrap_or("");
    let at_ms = if at == "0" || (!at.starts_with('0') && !at.is_empty() && at.len() <= 16 && at.bytes().all(|b| b.is_ascii_digit())) {
        at.parse::<u64>().map_err(|_| "$.at_ms: not a number")?
    } else {
        return Err("$.at_ms: must be milliseconds as a decimal string".into());
    };
    let (mode, outcome) = (s(m, "mode").unwrap_or(""), s(m, "outcome").unwrap_or(""));
    let fixed = statement(mode, outcome).ok_or_else(|| format!("$.outcome: {outcome} is not an outcome of {mode}"))?;
    if s(m, "statement") != Some(fixed) {
        return Err("$.statement: is not the fixed sentence for this mode and outcome".into());
    }
    for (key, wanted) in [("vault", "vault"), ("sealed_ai", "sealed-ai"), ("masked_ai", "masked-ai")] {
        match (mode == wanted, m.contains_key(key)) {
            (true, false) => return Err(format!("$.{key}: is missing for mode {mode}")),
            (false, true) => return Err(format!("$.{key}: must not be present in a {mode} receipt")),
            _ => {}
        }
    }
    // Checks: known ids for the mode, none twice.
    let Some(Json::Arr(checks)) = m.get("checks") else { unreachable!("shape checked it") };
    let mut seen: Vec<&str> = Vec::new();
    let mut results: BTreeMap<&str, &str> = BTreeMap::new();
    for c in checks {
        let Json::Obj(cm) = c else { unreachable!() };
        let (id, result) = (s(cm, "check").unwrap_or(""), s(cm, "result").unwrap_or(""));
        if !check_ids(mode).contains(&id) {
            return Err(format!("$.checks: \"{id}\" is not a check of {mode}"));
        }
        if seen.contains(&id) {
            return Err(format!("$.checks: \"{id}\" appears twice"));
        }
        seen.push(id);
        results.insert(id, result);
    }

    let mut sealed = None;
    let mut gpu_checked = false;
    match mode {
        "vault" => {
            shape(
                &m["vault"],
                "$.vault",
                &[
                    ("event", R::OneOf(&["created", "recovered", "passkey-added", "passphrase-set", "recovery-code-replaced", "rotated", "key-retired", "slot-removed", "key-file-changed"])),
                    ("kid", R::Str),
                    ("methods", R::List(&R::Str)),
                    ("record_format", R::OneOf(&["gtv1"])),
                ],
                &[],
            )?;
            let kid = s(match &m["vault"] { Json::Obj(v) => v, _ => unreachable!() }, "kid").unwrap_or("");
            if kid.is_empty() || !kid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err("$.vault.kid: must be a base64url key id".into());
            }
        }
        "sealed-ai" => {
            let (sm, g) = read_sealed(&m["sealed_ai"], outcome, &results)?;
            gpu_checked = g;
            sealed = sm;
        }
        _ => read_masked(&m["masked_ai"], outcome)?,
    }

    let Some(Json::Arr(listed)) = m.get("not_checked") else { unreachable!() };
    let ids: Vec<&str> = listed.iter().filter_map(|x| if let Json::Str(t) = x { Some(t.as_str()) } else { None }).collect();
    for id in &ids {
        if !KNOWN_NOT_CHECKED.contains(id) {
            return Err(format!("$.not_checked: \"{id}\" is not a known id"));
        }
    }
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    if unique.len() != ids.len() {
        return Err("$.not_checked: repeats an id".into());
    }
    for need in required_not_checked(mode, gpu_checked) {
        if !ids.contains(&need) {
            return Err(format!("$.not_checked: must include \"{need}\""));
        }
    }
    let part = match mode {
        "sealed-ai" => m.get("sealed_ai"),
        "masked-ai" => m.get("masked_ai"),
        _ => None,
    };
    let mut prints = Vec::new();
    if let Some(Json::Obj(pm)) = part {
        for k in ["request", "response"] {
            if let Some(d) = s(pm, k) {
                prints.push((k, d.to_string()));
            }
        }
    }
    Ok(Body { id: s(m, "id").unwrap_or("").to_string(), mode: mode.to_string(), outcome: outcome.to_string(), at_ms, sealed, prints })
}

/// Returns the facts for the evidence step (sent receipts only) and whether the GPU was checked.
fn read_sealed(j: &Json, outcome: &str, results: &BTreeMap<&str, &str>) -> Result<(Option<Sealed>, bool), String> {
    let sent = outcome == "sent";
    let facts: Vec<(&str, R)> = vec![
        ("tee", R::OneOf(&["amd-sev-snp", "intel-tdx"])),
        ("evidence", R::Digest),
        ("report", R::Digest),
        ("collateral", R::List(&R::Digest)),
        ("measurement", R::Hex(48)),
        ("measurement_source", R::OneOf(&["sdk-pin", "sigstore"])),
        ("measurement_ref", R::Str),
        ("reported_tcb", R::Hex(8)),
        ("key_config", R::Digest),
        ("hpke_public_key", R::Hex(32)),
        ("binding", R::Str),
        ("freshness", R::OneOf(&["nonce", "static"])),
    ];
    let always: Vec<(&str, R)> = vec![
        ("adapter", R::Str),
        ("endpoint", R::Str),
        ("protocol", R::Str),
        ("gpu", R::OneOf(&["not-checked-by-device", "checked"])),
    ];
    let prints: Vec<(&str, R)> = vec![("request", R::Digest), ("response", R::Digest), ("response_complete", R::Bool)];
    let (required, optional): (Vec<(&str, R)>, Vec<(&str, R)>) = if sent {
        ([always, facts, prints].concat(), vec![("nonce", R::Hex(32)), ("previous_release", R::Bool), ("model", R::Str)])
    } else {
        ([always, vec![("failure", R::Str)]].concat(), [facts, vec![("nonce", R::Hex(32)), ("previous_release", R::Bool), ("model", R::Str)]].concat())
    };
    let m = shape(j, "$.sealed_ai", &required, &optional)?;
    if !sent && (m.contains_key("request") || m.contains_key("response") || m.contains_key("response_complete")) {
        return Err("$.sealed_ai: a refused receipt has no fingerprints".into());
    }
    match (s(m, "freshness"), m.contains_key("nonce")) {
        (Some("nonce"), false) => return Err("$.sealed_ai.nonce: is missing for nonce freshness".into()),
        (f, true) if f != Some("nonce") => return Err("$.sealed_ai.nonce: is only for nonce freshness".into()),
        _ => {}
    }
    if sent {
        for id in check_ids("sealed-ai") {
            let Some(r) = results.get(id) else { return Err(format!("$.checks: a sent Sealed AI receipt must carry \"{id}\"")) };
            let allowed: &[&str] = match *id {
                "freshness" => &["passed", "not-applicable"],
                "answer-complete" => &["passed", "failed"],
                _ => &["passed"],
            };
            if !allowed.contains(r) {
                return Err(format!("$.checks: \"{id}\" cannot be {r} in a sent receipt"));
            }
        }
    }
    let gpu_checked = s(m, "gpu") == Some("checked");
    if !sent {
        return Ok((None, gpu_checked));
    }
    let g = |k: &str| s(m, k).unwrap_or("").to_string();
    let collateral = match m.get("collateral") {
        Some(Json::Arr(a)) => a.iter().filter_map(|x| if let Json::Str(t) = x { Some(t.clone()) } else { None }).collect(),
        _ => Vec::new(),
    };
    Ok((
        Some(Sealed {
            tee: g("tee"),
            evidence: g("evidence"),
            report: g("report"),
            collateral,
            measurement: g("measurement"),
            measurement_source: g("measurement_source"),
            measurement_ref: g("measurement_ref"),
            reported_tcb: g("reported_tcb"),
            key_config: g("key_config"),
            hpke_public_key: g("hpke_public_key"),
        }),
        gpu_checked,
    ))
}

fn read_masked(j: &Json, outcome: &str) -> Result<(), String> {
    let sent = outcome == "sent";
    let mut required: Vec<(&str, R)> = vec![
        ("provider", R::OneOf(&["openai", "anthropic", "gemini", "openai-compatible"])),
        ("detector", R::Str),
        ("listed_names", R::U32),
        ("masked", R::List(&R::Masked)),
    ];
    if sent {
        required.extend([("request", R::Digest), ("response", R::Digest), ("response_complete", R::Bool)]);
    }
    let m = shape(j, "$.masked_ai", &required, &[("endpoint", R::Str), ("provider_source", R::OneOf(&["app-route", "request-path"]))])?;
    if !sent && (m.contains_key("request") || m.contains_key("response") || m.contains_key("response_complete")) {
        return Err("$.masked_ai: a refused receipt has no fingerprints".into());
    }
    Ok(())
}

// ------------------------------------------------------------------ evidence step

/// Re-runs the hardware-evidence check for one sent Sealed AI receipt from the bytes in the file.
fn recheck_evidence(sealed: &Sealed, at_ms: u64, blobs: &BTreeMap<String, Blob>, notes: &mut Vec<String>) -> (Check, Option<VerifyResult>) {
    if sealed.tee != "amd-sev-snp" {
        return (Check::not_checked("evidence", false, format!("this checker re-checks AMD SEV-SNP evidence only; this receipt is {}", sealed.tee)), None);
    }
    let cited: Vec<&String> = [&sealed.evidence, &sealed.key_config].into_iter().chain(sealed.collateral.iter()).collect();
    if !cited.iter().any(|d| blobs.contains_key(*d)) {
        return (Check::not_checked("evidence", false, "the file does not carry the evidence bytes this receipt cites, so the hardware evidence was not re-checked"), None);
    }
    if let Some(missing) = cited.iter().find(|d| !blobs.contains_key(**d)) {
        return (Check::fail("evidence", format!("the file carries some of the bytes this receipt cites but not {missing}")), None);
    }
    let by_media = |media: &str| -> Option<&Blob> { sealed.collateral.iter().filter_map(|d| blobs.get(d)).find(|b| b.media_type == media) };
    let evidence = &blobs[&sealed.evidence];
    let chain = by_media(MEDIA_CERT_CHAIN).and_then(|b| std::str::from_utf8(&b.data).ok().and_then(|t| pem::certificates(t).ok()));
    let vcek = by_media(MEDIA_VCEK).and_then(|b| pem::der_or_pem(&b.data).ok());
    let bundle = by_media(MEDIA_SIGSTORE_BUNDLE).map(|b| b.data.clone());
    // For a release-approved measurement the reference reads `owner/name@tag`; the repository is the part before `@`.
    let repo = (sealed.measurement_source == "sigstore").then(|| sealed.measurement_ref.split('@').next().unwrap_or("").to_string()).filter(|r| r.contains('/'));
    if sealed.measurement_source == "sdk-pin" {
        notes.push(format!("the measurement's approval by the SDK's pin list ({}) was not re-checked: this checker holds no pin list, so the measurement is only compared with the evidence", sealed.measurement_ref));
    }
    let measurement = hex::decode(&sealed.measurement).ok();
    let inputs = Inputs {
        provider: Provider::Tinfoil,
        evidence: evidence.data.clone(),
        cert_chain: chain,
        vcek,
        expected_measurement: measurement,
        tls_key_sha256: None,
        hpke_keys: blobs.get(&sealed.key_config).map(|b| b.data.clone()),
        bundle: if repo.is_some() { bundle } else { None },
        expected_repo: repo,
        now_unix: Some((at_ms / 1000) as i64),
    };
    let result = verify(&inputs);
    let check = match result.verdict {
        Verdict::Invalid => {
            let names: Vec<&str> = result.checks.iter().filter(|c| c.result == Outcome::Fail).map(|c| c.name).collect();
            Check::fail("evidence", format!("the hardware evidence failed: {}", names.join(", ")))
        }
        Verdict::Unverifiable => {
            let names: Vec<&str> = result.checks.iter().filter(|c| c.required && c.result == Outcome::NotChecked).map(|c| c.name).collect();
            Check::not_checked("evidence", false, format!("the file does not carry everything needed to re-check the evidence ({} not checked)", names.join(", ")))
        }
        Verdict::Verified => match cross_check(sealed, evidence, &result) {
            Ok(()) => Check::pass("evidence", false, "the hardware evidence re-checked clean and matches what the receipt says"),
            Err(e) => Check::fail("evidence", e),
        },
    };
    (check, Some(result))
}

/// After a clean evidence check: the receipt's own claims must equal what the evidence proves.
fn cross_check(sealed: &Sealed, evidence: &Blob, result: &VerifyResult) -> Result<(), String> {
    let report = tinfoil::decode(&evidence.data)?;
    if sha256_digest(&report) != sealed.report {
        return Err("the receipt's report digest is not the digest of the report inside the evidence".into());
    }
    let parsed = snp::parse(&report)?;
    if u64::from_str_radix(&sealed.reported_tcb, 16) != Ok(parsed.reported_tcb) {
        return Err("the receipt's reported firmware version is not the one in the report".into());
    }
    if result.hpke_public_key.as_deref() != Some(sealed.hpke_public_key.as_str()) {
        return Err("the HPKE key in the receipt is not the key the hardware vouched for".into());
    }
    if result.measurement.as_deref() != Some(sealed.measurement.as_str()) {
        return Err("the measurement in the receipt is not the one in the report".into());
    }
    Ok(())
}

// ------------------------------------------------------------------ the whole file

/// A result for a request that could not be read (same idea as `VerifyResult::bad_request`).
pub fn bad_request(why: &str) -> ReceiptsResult {
    unverifiable(Check::not_checked("inputs", true, why))
}

fn unverifiable(check: Check) -> ReceiptsResult {
    ReceiptsResult {
        verdict: Verdict::Unverifiable,
        tenant: None,
        device_key: None,
        integrity: None,
        checks: vec![check],
        receipts: Vec::new(),
        evidence_rechecked: EvidenceCount { rechecked: 0, not_rechecked: 0 },
        fingerprints: None,
        notes: Vec::new(),
        not_checked: vec!["everything: the file could not be read, so no receipt was examined".into()],
    }
}

/// Checks a whole receipt file. Never panics on bad input.
pub fn check(file: &[u8], options: &Options) -> ReceiptsResult {
    let parsed = match parse_file(file) {
        Ok(p) => p,
        // Swapped blob bytes: the pack may still be fine, but the file as a whole is not what the device wrote.
        Err((why, true)) => {
            let mut r = unverifiable(Check::fail("blobs", why));
            r.verdict = Verdict::Invalid;
            return r;
        }
        Err((why, false)) => return unverifiable(Check::not_checked("file-format", true, why)),
    };
    let mut checks = vec![Check::pass("file-format", true, "a Geometer Trust receipt file")];
    let mut notes = Vec::new();

    // 1. The pack against the anchor, by the vendored public verifier itself.
    let (pack_bytes, anchor_bytes) = (to_canonical(&parsed.pack), to_canonical(&parsed.anchor));
    let mut integrity = None;
    match geo_verify::verify_bytes(&pack_bytes, std::slice::from_ref(&anchor_bytes)) {
        Err(e) => checks.push(Check::fail("pack-integrity", format!("the pack could not be read: {e}"))),
        Ok(report) => {
            let to_findings = |v: &[geo_verify::Finding]| v.iter().map(|f| Finding { code: f.code.clone(), seq: f.seq, detail: f.detail.clone() }).collect::<Vec<_>>();
            let mut findings = to_findings(&report.invalid);
            findings.extend(to_findings(&report.incomplete));
            let (state, detail): (&'static str, String) = (report.state.as_str(), report.text());
            checks.push(match report.state {
                // geo-verify still says "verified" when an older anchor covers only the first entries and the rest
                // (an unanchored tail) was written or rewritten later; a receipt file must be covered end to end.
                IntegrityState::VerifiedAgainstCheckpoint if !report.unverifiable.is_empty() => Check::not_checked(
                    "pack-integrity",
                    true,
                    format!(
                        "the anchor covers only entries {} to {}; entries {} are not covered, so they could have been rewritten",
                        report.verified.map(|v| v.0).unwrap_or(0),
                        report.verified.map(|v| v.1).unwrap_or(0),
                        report.unverifiable.iter().map(|(a, b)| format!("{a} to {b}")).collect::<Vec<_>>().join(", ")
                    ),
                ),
                IntegrityState::VerifiedAgainstCheckpoint => Check::pass(
                    "pack-integrity",
                    true,
                    "the entries are byte for byte what the key in the anchor signed (the anchor came in the same file, from the same device: this shows the file was not changed after that, not who controls the key)",
                ),
                IntegrityState::Invalid => Check::fail("pack-integrity", first_line(&report.invalid, &detail)),
                // geo-verify's "incomplete" (exit 2) has no exit code of its own here: nothing is claimed, so it is unverifiable.
                IntegrityState::Incomplete => Check::not_checked("pack-integrity", true, first_line(&report.incomplete, "some evidence is missing")),
                IntegrityState::Unverifiable => Check::not_checked("pack-integrity", true, "no anchor covers these entries"),
            });
            integrity = Some(Integrity {
                state,
                entries: report.entries,
                verified_from: report.verified.map(|v| v.0),
                verified_to: report.verified.map(|v| v.1),
                findings,
            });
        }
    }

    // 2. Pack and anchor must name the same device key, and the ledger must be ours.
    let pack = EvidencePack::decode(&pack_bytes).ok();
    let anchor = Anchor::decode(&anchor_bytes).ok();
    let (mut tenant, mut device_key) = (None, None);
    if let (Some(p), Some(a)) = (&pack, &anchor) {
        let id = hex::encode(Sha256::digest(hex::decode(&a.public_key).unwrap_or_default()));
        tenant = Some(p.tenant.to_string());
        device_key = Some(format!("key:{id}"));
        let ok = p.tenant.to_string() == format!("gtr:{id}") && a.checkpoint.key.to_string() == format!("key:{id}") && p.ledger == LEDGER;
        checks.push(if ok {
            Check::pass("tenant-binding", true, "the tenant, the anchor's key and the ledger name agree")
        } else {
            Check::fail("tenant-binding", format!("the tenant must be gtr: plus the SHA-256 of the anchor's public key, signed under that key, in ledger {LEDGER}"))
        });
        if a.public_key == TEST_KEY_PUBLIC_HEX {
            notes.push("TEST KEY: this file was signed with the published Geometer Trust test key. It is a sample, never a real receipt.".into());
        }
    }
    if let (Some(expected), Some(actual)) = (&options.expect_device_key, &device_key) {
        checks.push(if expected == actual {
            Check::pass("device-key", true, "the signing key is the one you expected")
        } else {
            Check::fail("device-key", format!("the signing key is {actual}, not the {expected} you expected"))
        });
    } else if options.expect_device_key.is_some() {
        checks.push(Check::fail("device-key", "no signing key could be read from the file"));
    }

    // 3. Every receipt body.
    let mut receipts = Vec::new();
    let mut evidence_count = EvidenceCount { rechecked: 0, not_rechecked: 0 };
    // (seq, receipt id, request or response, fingerprint) of every receipt that reads cleanly.
    let mut prints: Vec<(u64, String, &'static str, String)> = Vec::new();
    for e in pack.iter().flat_map(|p| p.entries.iter()) {
        let mut checks_r = Vec::new();
        let mut notes_r = Vec::new();
        let mut evidence = None;
        let envelope_ok = e.kind == geo_contracts::EvidenceKind::ObservedFact && e.body_type == BODY_TYPE && e.links.is_empty() && e.payload.is_none();
        checks_r.push(if envelope_ok {
            Check::pass("envelope", true, "an observed fact of type geometer.trust.receipt/1")
        } else {
            Check::fail("envelope", "the entry must be an observed_fact of body type geometer.trust.receipt/1 with no payload or links")
        });
        let body = read_body(&e.body);
        let mut parsed_body = None;
        match &body {
            Err(why) => checks_r.push(Check::fail("body", why.clone())),
            Ok(b) => {
                let same = b.id == e.subject && b.at_ms == e.at_ms;
                checks_r.push(if same {
                    Check::pass("body", true, "the receipt follows geometer.trust.receipt/1 and its fixed words")
                } else {
                    Check::fail("body", "the receipt's id and time must equal the entry's subject and at_ms")
                });
                parsed_body = Some(b);
            }
        }
        if let Some(b) = parsed_body {
            for (which, fp) in &b.prints {
                prints.push((e.seq, b.id.clone(), which, fp.clone()));
            }
            if let Some(sealed) = &b.sealed {
                let at = options.at_ms.unwrap_or(b.at_ms);
                let (c, r) = recheck_evidence(sealed, at, &parsed.blobs, &mut notes_r);
                if c.result == Outcome::Pass {
                    evidence_count.rechecked += 1;
                } else {
                    evidence_count.not_rechecked += 1;
                }
                checks_r.push(c);
                evidence = r;
            } else if b.mode == "sealed-ai" {
                // A refused Sealed AI receipt carries no evidence to re-check.
            }
        }
        receipts.push(ReceiptReport {
            seq: e.seq,
            id: parsed_body.map(|b| b.id.clone()),
            mode: parsed_body.map(|b| b.mode.clone()),
            outcome: parsed_body.map(|b| b.outcome.clone()),
            at_ms: parsed_body.map(|b| b.at_ms),
            verdict: VerifyResult::verdict_of(&checks_r),
            checks: checks_r,
            evidence,
            notes: notes_r,
        });
    }

    // 4. Fingerprints against the bytes a reviewer supplies (`--openings`).
    let fingerprints = options.openings.as_ref().map(|supplied| check_fingerprints(&prints, &parsed.openings, supplied, &mut checks, &mut notes));

    let mut all: Vec<Check> = checks.clone();
    for r in &receipts {
        all.extend(r.checks.iter().cloned());
    }
    let verdict = VerifyResult::verdict_of(&all);

    let mut not_checked = vec![
        "signer-identity: who controls the key that signed these receipts; an anchor from the same device proves only that the file was not changed afterwards (pass --expect-device-key to compare with a key you registered earlier)".to_string(),
        "app-code: the app's own code runs before encryption and after decryption, and could write a false receipt".to_string(),
        "device-clock: the time in each receipt comes from the device's own clock".to_string(),
    ];
    match &fingerprints {
        None => not_checked.push("fingerprints: the salted fingerprints were not compared with any transcript (give --openings and the text to compare)".to_string()),
        Some(f) => {
            let n = |st: &str| f.iter().filter(|x| x.status == st).count();
            if n("not-supplied") + n("no-opening") > 0 {
                not_checked.push(format!("fingerprints: {} of {} were not compared ({} without supplied text, {} without a salt in the file)", n("not-supplied") + n("no-opening"), f.len(), n("not-supplied"), n("no-opening")));
            }
        }
    }
    for r in &receipts {
        for c in &r.checks {
            if c.result == Outcome::NotChecked {
                not_checked.push(format!("receipt {} {}: {}", r.seq, c.name, c.detail));
            }
        }
        not_checked.extend(r.notes.iter().map(|n| format!("receipt {}: {n}", r.seq)));
    }
    ReceiptsResult { verdict, tenant, device_key, integrity, checks, receipts, evidence_rechecked: evidence_count, fingerprints, notes, not_checked }
}

/// Reads a map of supplied text from JSON: `{"<receipt id>.request": "the text", "<receipt id>.response": {"base64": "..."}}`.
/// A plain string is the UTF-8 bytes of the text; `{"base64": ...}` is for bytes that are not text. Used by the
/// command line's `--plaintext-json` and by the WebAssembly `plaintext` field.
pub fn plaintext_from_json(value: &serde_json::Value) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let serde_json::Value::Object(map) = value else { return Err("the supplied text must be a JSON object of `<receipt id>.request` / `<receipt id>.response` entries".into()) };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let bytes = match v {
            serde_json::Value::String(t) => t.as_bytes().to_vec(),
            serde_json::Value::Object(o) if o.len() == 1 => match o.get("base64") {
                Some(serde_json::Value::String(b)) => STANDARD.decode(b).map_err(|_| format!("`{k}`: the base64 is not valid"))?,
                _ => return Err(format!("`{k}`: use a string, or {{\"base64\": \"...\"}}")),
            },
            _ => return Err(format!("`{k}`: use a string, or {{\"base64\": \"...\"}}")),
        };
        out.insert(k.clone(), bytes);
    }
    Ok(out)
}

/// Recomputes `sha256(salt || bytes)` for every fingerprint that has a salt and supplied bytes (ADR 0006 section 4).
/// Adds one file-level `fingerprints` check when anything was compared: a pass if every compared fingerprint
/// matched, a fail if any did not. Fingerprints with no bytes or no salt are reported, never counted as a pass.
/// The bytes are only hashed; nothing here echoes them.
fn check_fingerprints(
    prints: &[(u64, String, &'static str, String)],
    salts: &BTreeMap<String, Salts>,
    supplied: &BTreeMap<String, Vec<u8>>,
    checks: &mut Vec<Check>,
    notes: &mut Vec<String>,
) -> Vec<FingerprintReport> {
    let mut out = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    for (seq, id, which, fp) in prints {
        let key = format!("{id}.{which}");
        let salt = salts.get(id).and_then(|s| if *which == "request" { s.request.as_ref() } else { s.response.as_ref() });
        let status = match (salt, supplied.get(&key)) {
            (None, _) => "no-opening",
            (Some(_), None) => "not-supplied",
            (Some(salt), Some(bytes)) => {
                used.insert(key.clone());
                let mut h = Sha256::new();
                h.update(hex::decode(salt).unwrap_or_default());
                h.update(bytes);
                if format!("sha256:{}", hex::encode(h.finalize())) == *fp { "match" } else { "mismatch" }
            }
        };
        out.push(FingerprintReport { seq: *seq, receipt: id.clone(), which, fingerprint: fp.clone(), status });
    }
    for k in supplied.keys().filter(|k| !used.contains(*k)) {
        // A name that points at nothing is easy to get wrong (a typo, a receipt from another file): say so.
        if !prints.iter().any(|(_, id, w, _)| format!("{id}.{w}") == *k) {
            notes.push(format!("the supplied text `{k}` does not name any fingerprint in this file, so it was not used"));
        }
    }
    let count = |st: &str| out.iter().filter(|f| f.status == st).count();
    let (matched, mismatched) = (count("match"), count("mismatch"));
    if mismatched > 0 {
        let which: Vec<String> = out.iter().filter(|f| f.status == "mismatch").map(|f| format!("receipt {} {}", f.seq, f.which)).collect();
        checks.push(Check::fail("fingerprints", format!("the supplied text does not produce the fingerprint of: {}. It is not what that receipt covers, or the salt was changed", which.join(", "))));
    } else if matched > 0 {
        checks.push(Check::pass("fingerprints", true, format!("{matched} fingerprint(s) match the supplied text exactly: those receipts cover exactly that text")));
    } else {
        notes.push("fingerprints: no text was supplied for any fingerprint that has a salt, so nothing was compared".into());
    }
    out
}

/// The first finding's detail, or a fallback line.
fn first_line(findings: &[geo_verify::Finding], fallback: &str) -> String {
    findings.first().map(|f| format!("{}{}", f.detail, f.seq.map(|s| format!(" (entry {s})")).unwrap_or_default())).unwrap_or_else(|| fallback.lines().next().unwrap_or("").to_string())
}

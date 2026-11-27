//! Release provenance: checks a Sigstore bundle that says "this repository's
//! GitHub Actions workflow published this code measurement".
//!
//! What is verified, in order (each failure names its step):
//!  1. `bundle`: the bundle has the expected shape (v0.2/v0.3, one DSSE signature, a log entry).
//!  2. `transparency-log`: the Rekor signed entry timestamp (SET) verifies under
//!     the Rekor key in the embedded Sigstore trusted root, and the logged entry
//!     is for this very envelope and certificate. The SET's integrated time is
//!     the signing time used below: Fulcio certificates live for ten minutes.
//!  3. `certificate-chain`: the Fulcio leaf chains to the trusted root's CA
//!     that was valid at that time; every certificate was valid then.
//!  4. `dsse-signature`: the DSSE envelope is signed by the leaf's P-256 key.
//!  5. `identity`: the leaf's GitHub OIDC claims say it was issued to the
//!     expected repository's workflow, on a tag, on a GitHub-hosted runner.
//!  6. `statement`: the signed in-toto statement has Tinfoil's multi-platform
//!     predicate type and carries a 48-byte SEV-SNP launch measurement.
//!
//! Also verified when the bundle carries them (Deferred D29, ADR 0009 decision 9 amended):
//!  - `transparency-log` (second part): the entry's Merkle inclusion proof (RFC 6962 section 2.1.1
//!    hashing, RFC 9162 section 2.1.3.2 verification) reaches the root of a signed checkpoint, and
//!    the checkpoint's signature verifies under the same Rekor key (signed-note format, c2sp.org/signed-note;
//!    Rekor checkpoint: origin line, tree size, base64 root hash).
//!  - the leaf certificate's embedded SCT (RFC 6962 section 3.2, precertificate entry) verifies under the
//!    CT log key from the trusted root (`ctlogs`), matched by log id.
//!  Each is reported in `Provenance.log_inclusion` and `Provenance.certificate_timestamp` as
//!  `verified` or `absent` (the bundle did not carry it); a bundle that carries one and fails it is refused.
//!
//! Not verified (see ADR 0009): TUF signatures on the trusted root.
//!
//! Format references: Sigstore bundle spec (protobuf-specs `sigstore_bundle`,
//! media type `application/vnd.dev.sigstore.bundle.v0.3+json`); DSSE v1
//! (secure-systems-lab/dsse, PAE); Rekor v1 SET (signature over the canonical
//! JSON of body, integratedTime, logID, logIndex); Fulcio OIDC extension arc
//! 1.3.6.1.4.1.57264.1 (fulcio docs/oid-info.md). Tinfoil's predicate:
//! `https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1` as read by
//! tinfoil-js packages/verifier (Apache-2.0): fields `snp_measurement`,
//! `tdx_measurement.{rtmr1,rtmr2}`; the SNP value is the report's launch measurement.

use crate::der;
use crate::x509::{self, Cert};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The Sigstore public-good trusted root, as published through the
/// sigstore/root-signing TUF repository: target `trusted_root.json`, TUF
/// targets version 14, fetched 2026-11-27 from
/// https://tuf-repo-cdn.sigstore.dev/targets/6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66.trusted_root.json
/// Pinned by SHA-256 below; replacing it is a code change and a release.
pub const TRUSTED_ROOT: &[u8] = include_bytes!("sigstore/trusted_root.json");
pub const TRUSTED_ROOT_SHA256: &str = "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66";

/// Predicate type Tinfoil signs for a release's code measurement.
pub const TINFOIL_PREDICATE: &str = "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1";
const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

// Fulcio extension OIDs, all 1.3.6.1.4.1.57264.1.N (content bytes 2b 06 01 04 01 83 bf 30 01 N).
const fn fulcio(n: u8) -> [u8; 10] {
    [0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, n]
}
/// Issuer (v2, DER string), runner environment, source repository URI,
/// source commit, source ref.
const OID_ISSUER_V2: [u8; 10] = fulcio(8);
const OID_RUNNER_ENV: [u8; 10] = fulcio(11);
const OID_REPO_URI: [u8; 10] = fulcio(12);
const OID_COMMIT: [u8; 10] = fulcio(13);
const OID_REF: [u8; 10] = fulcio(14);

/// A failed step and why, in plain words.
#[derive(Debug)]
pub struct ProvError {
    pub step: &'static str,
    pub why: String,
}
impl std::fmt::Display for ProvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.why)
    }
}
fn err<T>(step: &'static str, why: impl Into<String>) -> Result<T, ProvError> {
    Err(ProvError { step, why: why.into() })
}

/// What a verified bundle proves; reported in the result under `provenance`.
#[derive(Serialize, Clone, Debug)]
pub struct Provenance {
    pub repository: String,
    pub workflow: String,
    pub source_ref: String,
    pub source_commit: String,
    /// When Rekor logged the signature (unix seconds).
    pub signed_at: i64,
    pub subject_name: String,
    pub subject_sha256: String,
    pub predicate_type: String,
    /// The attested SEV-SNP launch measurement, hex (96 characters).
    pub snp_measurement: String,
    pub tdx_rtmr1: Option<String>,
    pub tdx_rtmr2: Option<String>,
    /// `verified` when the bundle's Merkle inclusion proof and signed checkpoint checked out, else `absent`.
    pub log_inclusion: &'static str,
    /// `verified` when the leaf certificate's embedded SCT checked out under the CT log key, else `absent`.
    pub certificate_timestamp: &'static str,
}

// --- bundle shape ----------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    verification_material: Material,
    dsse_envelope: Dsse,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Material {
    certificate: Option<RawBytes>,
    x509_certificate_chain: Option<CertChain>,
    tlog_entries: Vec<Tlog>,
}
#[derive(Deserialize)]
struct RawBytes {
    #[serde(rename = "rawBytes")]
    raw_bytes: String,
}
#[derive(Deserialize)]
struct CertChain {
    certificates: Vec<RawBytes>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tlog {
    log_index: Value,
    log_id: LogId,
    integrated_time: Value,
    inclusion_promise: Option<Promise>,
    inclusion_proof: Option<Proof>,
    canonicalized_body: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proof {
    log_index: Value,
    root_hash: String,
    tree_size: Value,
    hashes: Vec<String>,
    checkpoint: Option<Checkpoint>,
}
#[derive(Deserialize)]
struct Checkpoint {
    envelope: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogId {
    key_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Promise {
    signed_entry_timestamp: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dsse {
    payload: String,
    payload_type: String,
    signatures: Vec<Sig>,
}
#[derive(Deserialize)]
struct Sig {
    sig: String,
}

/// protobuf-JSON writes 64-bit integers as strings; accept either form.
fn int(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}
fn b64(s: &str, what: &str, step: &'static str) -> Result<Vec<u8>, ProvError> {
    STANDARD.decode(s).map_err(|_| ProvError { step, why: format!("{what} is not valid base64") })
}

/// RFC 3339 `YYYY-MM-DDTHH:MM:SS[.fff]Z` as used in the trusted root.
fn rfc3339(s: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    if s.len() < 20 || !s.ends_with('Z') {
        return None;
    }
    Some(der::civil_to_unix(n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?))
}

/// DSSE pre-authentication encoding: what the envelope signature covers.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).into_bytes();
    v.extend_from_slice(payload);
    v
}

/// Which workflow and which tags of the expected repository may sign a provider's releases.
///
/// Tinfoil owns its repository, so any workflow on any tag is accepted. Geometer's gateway shares the public
/// `GeometerLabs/geometer-verify` repository with the verifier (one folder per product), so there a certificate
/// is accepted only from the gateway's own workflow file, on a `gateway-v*` tag: a verifier release signed by
/// the same repository can never pass as a gateway release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseIdentity {
    /// Path inside the repository of the one workflow file that may sign (for example `.github/workflows/gateway-release.yml`); `None` accepts any workflow of the repository.
    pub workflow_file: Option<&'static str>,
    /// The signed ref must start with this (always begins with `refs/tags/`).
    pub ref_prefix: &'static str,
}

impl ReleaseIdentity {
    /// Any workflow of the repository on any release tag (Tinfoil's repository is Tinfoil's alone).
    pub const ANY_TAG: ReleaseIdentity = ReleaseIdentity { workflow_file: None, ref_prefix: "refs/tags/" };
}

/// Verifies `bundle_json` against the embedded Sigstore root and the expected
/// GitHub repository (`owner/name`) and returns what it attests.
pub fn verify_bundle(bundle_json: &[u8], expected_repo: &str) -> Result<Provenance, ProvError> {
    verify_bundle_for(bundle_json, expected_repo, TINFOIL_PREDICATE, &ReleaseIdentity::ANY_TAG)
}

/// Same, for a provider whose release statement carries another predicate type (Geometer's own gateway
/// signs `https://geometer.dev/trust/predicate/sev-snp-guest/v1`). Everything else (Rekor, Fulcio, DSSE, the
/// GitHub identity of the repository) is the same code, so a different predicate never relaxes a check.
pub fn verify_bundle_for(bundle_json: &[u8], expected_repo: &str, predicate_type: &str, identity: &ReleaseIdentity) -> Result<Provenance, ProvError> {
    if hex::encode(Sha256::digest(TRUSTED_ROOT)) != TRUSTED_ROOT_SHA256 {
        return err("trusted-root", "the embedded Sigstore root does not match its pinned fingerprint");
    }
    verify_bundle_with_root_for(bundle_json, expected_repo, TRUSTED_ROOT, predicate_type, identity)
}

/// Same as [`verify_bundle`] with a caller-supplied trusted-root JSON (tests
/// use it to show a bundle from another root is refused).
pub fn verify_bundle_with_root(bundle_json: &[u8], expected_repo: &str, root_json: &[u8]) -> Result<Provenance, ProvError> {
    verify_bundle_with_root_for(bundle_json, expected_repo, root_json, TINFOIL_PREDICATE, &ReleaseIdentity::ANY_TAG)
}

/// The shared body: a caller-supplied trusted root, the predicate type the statement must carry and the identity
/// (workflow file, tag prefix) allowed to sign.
pub fn verify_bundle_with_root_for(bundle_json: &[u8], expected_repo: &str, root_json: &[u8], predicate_type: &str, identity: &ReleaseIdentity) -> Result<Provenance, ProvError> {
    let valid_name = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    match expected_repo.split_once('/') {
        Some((o, r)) if valid_name(o) && valid_name(r) => {}
        _ => return err("identity", "the expected repository must look like owner/name"),
    }

    // 1. Shape.
    let b: Bundle = serde_json::from_slice(bundle_json).map_err(|e| ProvError { step: "bundle", why: format!("not a Sigstore bundle: {e}") })?;
    if !b.media_type.starts_with("application/vnd.dev.sigstore.bundle") {
        return err("bundle", format!("unsupported bundle type {}", b.media_type));
    }
    if b.dsse_envelope.payload_type != DSSE_PAYLOAD_TYPE {
        return err("bundle", "the signed payload is not an in-toto statement");
    }
    if b.dsse_envelope.signatures.len() != 1 {
        return err("bundle", "expected exactly one envelope signature");
    }
    let leaf_der = match (&b.verification_material.certificate, &b.verification_material.x509_certificate_chain) {
        (Some(c), _) => b64(&c.raw_bytes, "the certificate", "bundle")?,
        (None, Some(ch)) if !ch.certificates.is_empty() => b64(&ch.certificates[0].raw_bytes, "the certificate", "bundle")?,
        _ => return err("bundle", "the bundle carries no signing certificate"),
    };
    let payload = b64(&b.dsse_envelope.payload, "the payload", "bundle")?;
    let sig = b64(&b.dsse_envelope.signatures[0].sig, "the signature", "bundle")?;
    let Some(tlog) = b.verification_material.tlog_entries.first() else {
        return err("bundle", "the bundle has no transparency-log entry");
    };
    let leaf = Cert::parse(&leaf_der).map_err(|e| ProvError { step: "certificate-chain", why: format!("leaf certificate: {e}") })?;

    let root: Value = serde_json::from_slice(root_json).map_err(|_| ProvError { step: "trusted-root", why: "the trusted root is not JSON".into() })?;

    // 2. Rekor signed entry timestamp, then the entry's content.
    let log = check_log(tlog, &root, &payload, &sig, &leaf_der)?;
    let signed_at = log.time;

    // 3. Fulcio chain at that time.
    let issuer_spki = check_chain(&leaf, &root, signed_at)?;

    // 3b. The certificate's embedded CT timestamp, when it has one.
    let certificate_timestamp = check_sct(&leaf, &issuer_spki, &root)?;

    // 4. DSSE signature by the leaf's key.
    x509::verify_p256_sha256(&leaf.public_key, &pae(&b.dsse_envelope.payload_type, &payload), &sig)
        .map_err(|e| ProvError { step: "dsse-signature", why: format!("the envelope signature does not match the signing certificate ({e})") })?;

    // 5. Who signed.
    let (workflow, source_ref, commit) = check_identity(&leaf, expected_repo, identity)?;

    // 6. What was signed.
    let (pred, subject_name, subject_sha256, snp, rtmr1, rtmr2) = check_statement(&payload, predicate_type)?;
    Ok(Provenance {
        repository: expected_repo.to_string(),
        workflow,
        source_ref,
        source_commit: commit,
        signed_at,
        subject_name,
        subject_sha256,
        predicate_type: pred,
        snp_measurement: snp,
        tdx_rtmr1: rtmr1,
        tdx_rtmr2: rtmr2,
        log_inclusion: if log.inclusion { "verified" } else { "absent" },
        certificate_timestamp: if certificate_timestamp { "verified" } else { "absent" },
    })
}

/// Verifies the SET and that the logged entry is this envelope and this
/// certificate; returns the integrated (signing) time.
struct LogResult {
    time: i64,
    /// True when an inclusion proof and a signed checkpoint were present and verified.
    inclusion: bool,
}

fn check_log(t: &Tlog, root: &Value, payload: &[u8], sig: &[u8], leaf_der: &[u8]) -> Result<LogResult, ProvError> {
    const S: &str = "transparency-log";
    let Some(p) = &t.inclusion_promise else {
        return err(S, "the entry has no signed entry timestamp, so the signing time cannot be trusted");
    };
    let (Some(index), Some(time)) = (int(&t.log_index), int(&t.integrated_time)) else {
        return err(S, "the log index or time is not a number");
    };
    let key_id = b64(&t.log_id.key_id, "the log id", S)?;
    // Find the log in the trusted root by key id, and require the P-256 log we can verify.
    let log = root["tlogs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|l| l["logId"]["keyId"].as_str().and_then(|k| STANDARD.decode(k).ok()).as_deref() == Some(&key_id[..]));
    let Some(log) = log else {
        return err(S, "the log is not in the Sigstore trusted root");
    };
    if log["publicKey"]["keyDetails"].as_str() != Some("PKIX_ECDSA_P256_SHA_256") {
        return err(S, "the log signs with a scheme this checker does not support yet");
    }
    let start = log["publicKey"]["validFor"]["start"].as_str().and_then(rfc3339);
    let end = log["publicKey"]["validFor"]["end"].as_str().and_then(rfc3339);
    if start.is_none_or(|s| time < s) || end.is_some_and(|e| time > e) {
        return err(S, "the log key was not valid at the logged time");
    }
    let spki = b64(log["publicKey"]["rawBytes"].as_str().unwrap_or(""), "the log key", S)?;
    let key = x509::public_key_from_spki_der(&spki).map_err(|e| ProvError { step: S, why: format!("log key: {e}") })?;

    // The SET covers the canonical JSON (sorted keys, no spaces) of these four fields.
    let signed = format!(r#"{{"body":"{}","integratedTime":{time},"logID":"{}","logIndex":{index}}}"#, t.canonicalized_body, hex::encode(&key_id));
    let set = b64(&p.signed_entry_timestamp, "the signed entry timestamp", S)?;
    x509::verify_p256_sha256(&key, signed.as_bytes(), &set).map_err(|_| ProvError { step: S, why: "the signed entry timestamp does not verify under the Rekor key".into() })?;

    // The entry must describe this envelope: same payload hash, signature and certificate.
    let body: Value = serde_json::from_slice(&b64(&t.canonicalized_body, "the entry body", S)?).map_err(|_| ProvError { step: S, why: "the entry body is not JSON".into() })?;
    if body["kind"] != "dsse" {
        return err(S, "the logged entry is not a DSSE entry");
    }
    if body["spec"]["payloadHash"]["value"].as_str() != Some(hex::encode(Sha256::digest(payload)).as_str()) {
        return err(S, "the logged payload hash differs from the bundle's payload");
    }
    let logged = &body["spec"]["signatures"][0];
    if logged["signature"].as_str().and_then(|s| STANDARD.decode(s).ok()).as_deref() != Some(sig) {
        return err(S, "the logged signature differs from the bundle's signature");
    }
    let logged_cert = logged["verifier"].as_str().and_then(|v| STANDARD.decode(v).ok()).and_then(|pem| crate::pem::der_or_pem(&pem).ok());
    if logged_cert.as_deref() != Some(leaf_der) {
        return err(S, "the logged certificate differs from the bundle's certificate");
    }

    // The inclusion proof and checkpoint, when the bundle carries them (v0.3 bundles from GitHub do).
    let body_bytes = b64(&t.canonicalized_body, "the entry body", S)?;
    let inclusion = match &t.inclusion_proof {
        None => false,
        Some(p) => {
            check_inclusion(p, &body_bytes, &key, &key_id, log["baseUrl"].as_str().unwrap_or(""))?;
            true
        }
    };
    Ok(LogResult { time, inclusion })
}

/// RFC 6962 section 2.1.1 leaf hash: SHA-256(0x00 || entry); interior node: SHA-256(0x01 || left || right).
fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(entry);
    h.finalize().into()
}
fn node_hash(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// RFC 9162 section 2.1.3.2: recomputes the tree root from a leaf hash and its audit path.
/// Returns `None` when the path has the wrong length for this index and tree size.
pub fn root_from_inclusion_proof(leaf_index: u64, tree_size: u64, leaf: [u8; 32], path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if leaf_index >= tree_size {
        return None;
    }
    let (mut fnode, mut snode) = (leaf_index, tree_size - 1);
    let mut r = leaf;
    for p in path {
        if snode == 0 {
            return None; // the path is longer than the tree is deep
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    (snode == 0).then_some(r)
}

/// Verifies the entry's inclusion proof against the signed checkpoint.
///
/// The checkpoint is a signed note (c2sp.org/signed-note): text lines (origin, tree size, base64 root
/// hash), a blank line, then `\u{2014} <name> <base64(4-byte key hint || signature)>` lines. Rekor
/// signs with ECDSA P-256/SHA-256 (DER) and uses the first four bytes of the log id as the hint.
fn check_inclusion(p: &Proof, body: &[u8], key: &x509::PublicKey, key_id: &[u8], base_url: &str) -> Result<(), ProvError> {
    const S: &str = "transparency-log";
    let (Some(index), Some(size)) = (int(&p.log_index), int(&p.tree_size)) else {
        return err(S, "the inclusion proof's index or tree size is not a number");
    };
    let (Ok(index), Ok(size)) = (u64::try_from(index), u64::try_from(size)) else {
        return err(S, "the inclusion proof's index or tree size is negative");
    };
    let root_hash = b64(&p.root_hash, "the proof's root hash", S)?;
    let mut path = Vec::new();
    for h in &p.hashes {
        let v = b64(h, "a proof hash", S)?;
        path.push(<[u8; 32]>::try_from(v.as_slice()).map_err(|_| ProvError { step: S, why: "a proof hash is not 32 bytes".into() })?);
    }
    if path.len() > 64 {
        return err(S, "the inclusion proof is implausibly long");
    }

    // The signed checkpoint comes first: it is what the root hash must equal.
    let Some(cp) = &p.checkpoint else {
        return err(S, "the entry has an inclusion proof but no signed checkpoint, so the proof's root is unsigned");
    };
    let Some((text, sigs)) = cp.envelope.split_once("\n\n") else {
        return err(S, "the checkpoint is not a signed note");
    };
    let signed_text = format!("{text}\n");
    let mut lines = text.split('\n');
    let (origin, cp_size, cp_root) = (lines.next().unwrap_or(""), lines.next().unwrap_or(""), lines.next().unwrap_or(""));
    // The origin names the log: for Rekor `rekor.sigstore.dev - <tree id>`. Require the host from the trusted root.
    let host = base_url.trim_start_matches("https://").trim_end_matches('/');
    if host.is_empty() || !origin.starts_with(&format!("{host} - ")) {
        return err(S, format!("the checkpoint is for `{origin}`, not for the log `{host}` in the trusted root"));
    }
    if cp_size.parse::<u64>().ok() != Some(size) {
        return err(S, "the checkpoint's tree size differs from the inclusion proof's");
    }
    if b64(cp_root, "the checkpoint's root hash", S)? != root_hash {
        return err(S, "the checkpoint's root hash differs from the inclusion proof's");
    }
    let hint = key_id.get(..4).unwrap_or(&[]);
    let mut signature = None;
    for line in sigs.lines() {
        let Some(rest) = line.strip_prefix("\u{2014} ") else { continue };
        let Some((name, sig_b64)) = rest.split_once(' ') else { continue };
        if name != host {
            continue;
        }
        let raw = b64(sig_b64, "the checkpoint signature", S)?;
        if raw.len() > 4 && &raw[..4] == hint {
            signature = Some(raw[4..].to_vec());
            break;
        }
    }
    let Some(signature) = signature else {
        return err(S, "the checkpoint carries no signature from the Rekor key in the trusted root");
    };
    x509::verify_p256_sha256(key, signed_text.as_bytes(), &signature)
        .map_err(|_| ProvError { step: S, why: "the checkpoint's signature does not verify under the Rekor key".into() })?;

    // Then the Merkle path from this entry to that signed root.
    let got = root_from_inclusion_proof(index, size, leaf_hash(body), &path);
    if got.as_ref().map(|r| r.as_slice()) != Some(root_hash.as_slice()) {
        return err(S, "the entry is not in the log: its inclusion proof does not lead to the signed root hash");
    }
    Ok(())
}

/// Verifies leaf -> intermediate -> root against the CA valid at `t`.
/// Returns the SubjectPublicKeyInfo of the leaf's issuer (the intermediate), which the SCT check hashes.
fn check_chain(leaf: &Cert<'_>, root: &Value, t: i64) -> Result<Vec<u8>, ProvError> {
    const S: &str = "certificate-chain";
    let cas = root["certificateAuthorities"].as_array().cloned().unwrap_or_default();
    let ca = cas.iter().find(|ca| {
        let v = &ca["validFor"];
        v["start"].as_str().and_then(rfc3339).is_some_and(|s| t >= s) && v["end"].as_str().and_then(rfc3339).is_none_or(|e| t <= e)
    });
    let Some(ca) = ca else {
        return err(S, "no certificate authority in the trusted root was valid at the signing time");
    };
    let mut ders = Vec::new();
    for c in ca["certChain"]["certificates"].as_array().into_iter().flatten() {
        ders.push(b64(c["rawBytes"].as_str().unwrap_or(""), "a trusted-root certificate", S)?);
    }
    if ders.len() < 2 {
        return err(S, "the trusted root's chain is too short");
    }
    let mut chain = Vec::new();
    for d in &ders {
        chain.push(Cert::parse(d).map_err(|e| ProvError { step: S, why: format!("trusted-root certificate: {e}") })?);
    }

    let mut prev = leaf;
    for (i, issuer) in chain.iter().enumerate() {
        prev.verify_ecdsa_signed_by(issuer).map_err(|e| ProvError { step: S, why: format!("certificate {i} in the chain does not vouch for the one below it ({e})") })?;
        if !issuer.is_ca() {
            return err(S, "a certificate in the chain is not allowed to sign certificates");
        }
        prev = issuer;
    }
    // The last certificate is the trust anchor and must be self-signed.
    let anchor = chain.last().expect("length checked");
    anchor.verify_ecdsa_signed_by(anchor).map_err(|e| ProvError { step: S, why: format!("the trust anchor is not self-signed ({e})") })?;
    // Every certificate must have been valid when the signature was logged.
    for c in std::iter::once(leaf).chain(chain.iter()) {
        if t < c.not_before || t > c.not_after {
            return err(S, "a certificate was not valid at the signing time");
        }
    }
    if !leaf.has_ext_key_usage(x509::OID_CODE_SIGNING) {
        return err(S, "the signing certificate is not for code signing");
    }
    if leaf.is_ca() {
        return err(S, "the signing certificate is a CA certificate");
    }
    Ok(chain[0].spki_raw.to_vec())
}

/// OID 1.3.6.1.4.1.11129.2.4.2: the embedded SignedCertificateTimestampList (RFC 6962 section 3.3).
const OID_SCT_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

/// Checks the leaf's embedded SCT(s). Returns `Ok(false)` when the leaf carries none (reported as
/// `absent`), `Ok(true)` when at least one verifies under a CT log key in the trusted root, and an error
/// when the leaf carries SCTs but none verifies. An SCT from a log the trusted root does not list is
/// skipped (it proves nothing to us); one from a listed log that does not verify is refused.
///
/// What an SCT signs (RFC 6962 section 3.2, `digitally-signed struct` for a precert entry):
/// version(1)=0, signature_type(1)=0, timestamp(8), entry_type(2)=1, issuer_key_hash(32),
/// tbs_certificate(3-byte length, the leaf's TBS with the SCT extension removed), extensions(2-byte length).
fn check_sct(leaf: &Cert<'_>, issuer_spki: &[u8], root: &Value) -> Result<bool, ProvError> {
    const S: &str = "certificate-timestamp";
    let Some(ext) = leaf.extension_bytes(OID_SCT_LIST) else { return Ok(false) };
    // The extension value is an OCTET STRING holding the TLS-encoded list.
    let (inner, _) = der::expect(ext, der::OCTET_STRING).map_err(|e| ProvError { step: S, why: format!("the SCT extension is malformed ({e})") })?;
    let list = inner.value;
    let bad = |why: &str| -> ProvError { ProvError { step: S, why: format!("the embedded certificate timestamp is malformed: {why}") } };
    let take = |buf: &mut &[u8], n: usize| -> Result<Vec<u8>, ProvError> {
        if buf.len() < n {
            return Err(bad("it ends early"));
        }
        let (a, b) = buf.split_at(n);
        *buf = b;
        Ok(a.to_vec())
    };
    let be = |v: &[u8]| v.iter().fold(0usize, |a, b| (a << 8) | *b as usize);
    let mut cur = list;
    let total = be(&take(&mut cur, 2)?);
    if total != cur.len() {
        return Err(bad("the list length is wrong"));
    }
    let tbs = leaf.tbs_without_extension(OID_SCT_LIST).ok_or_else(|| bad("the certificate has no extension to remove"))?;
    if tbs.len() >= 1 << 24 {
        return Err(bad("the certificate is too large"));
    }
    let key_hash = Sha256::digest(issuer_spki);

    let mut verified = false;
    let mut listed_failure: Option<ProvError> = None;
    while !cur.is_empty() {
        let n = be(&take(&mut cur, 2)?);
        let mut sct: &[u8] = &take(&mut cur, n)?;
        let version = take(&mut sct, 1)?[0];
        let log_id = take(&mut sct, 32)?;
        let timestamp = take(&mut sct, 8)?;
        let ext_len = be(&take(&mut sct, 2)?);
        let sct_ext = take(&mut sct, ext_len)?;
        let (hash_alg, sig_alg) = (take(&mut sct, 1)?[0], take(&mut sct, 1)?[0]);
        let sig_len = be(&take(&mut sct, 2)?);
        let signature = take(&mut sct, sig_len)?;
        if !sct.is_empty() {
            return Err(bad("it has trailing bytes"));
        }
        if version != 0 {
            continue; // only v1 exists
        }
        // Find the CT log in the trusted root by id; one we do not know cannot vouch.
        let log = root["ctlogs"].as_array().into_iter().flatten().find(|l| {
            l["logId"]["keyId"].as_str().and_then(|k| STANDARD.decode(k).ok()).as_deref() == Some(&log_id[..])
        });
        let Some(log) = log else { continue };
        if log["publicKey"]["keyDetails"].as_str() != Some("PKIX_ECDSA_P256_SHA_256") || (hash_alg, sig_alg) != (4, 3) {
            listed_failure = Some(ProvError { step: S, why: "the CT log signs with a scheme this checker does not support".into() });
            continue;
        }
        // 8-byte big-endian milliseconds. Not `be()`: that folds into a usize, which is 32 bits in the WebAssembly build.
        let ts_ms = timestamp.as_slice().try_into().map(u64::from_be_bytes).map_err(|_| bad("the timestamp is not 8 bytes"))? as i64;
        let start = log["publicKey"]["validFor"]["start"].as_str().and_then(rfc3339);
        let end = log["publicKey"]["validFor"]["end"].as_str().and_then(rfc3339);
        if start.is_none_or(|s| ts_ms / 1000 < s) || end.is_some_and(|e| ts_ms / 1000 > e) {
            listed_failure = Some(ProvError { step: S, why: "the CT log key was not valid at the certificate timestamp".into() });
            continue;
        }
        let spki = b64(log["publicKey"]["rawBytes"].as_str().unwrap_or(""), "the CT log key", S)?;
        let key = x509::public_key_from_spki_der(&spki).map_err(|e| ProvError { step: S, why: format!("CT log key: {e}") })?;
        let mut signed = vec![0u8, 0u8]; // sct_version v1, signature_type certificate_timestamp
        signed.extend_from_slice(&timestamp);
        signed.extend_from_slice(&[0, 1]); // entry_type precert_entry
        signed.extend_from_slice(&key_hash);
        signed.extend_from_slice(&(tbs.len() as u32).to_be_bytes()[1..]);
        signed.extend_from_slice(&tbs);
        signed.extend_from_slice(&(sct_ext.len() as u16).to_be_bytes());
        signed.extend_from_slice(&sct_ext);
        match x509::verify_p256_sha256(&key, &signed, &signature) {
            Ok(()) => verified = true,
            Err(_) => {
                listed_failure = Some(ProvError { step: S, why: "the certificate's embedded timestamp does not verify under the CT log key in the trusted root".into() });
            }
        }
    }
    match (verified, listed_failure) {
        (true, _) => Ok(true),
        (false, Some(e)) => Err(e),
        (false, None) => Err(ProvError { step: S, why: "the certificate's embedded timestamps are all from logs that are not in the trusted root".into() }),
    }
}

/// The GitHub claims a Fulcio certificate carries, read out so the policy below can be tested without a certificate.
struct IdentityClaims {
    issuer: Option<String>,
    runner_environment: Option<String>,
    repository_uri: String,
    source_ref: String,
    commit: String,
    /// The certificate's workflow identity (SAN URI): `https://github.com/<repo>/.github/workflows/<file>@<ref>`.
    san: String,
}

/// Checks the GitHub OIDC claims in the leaf against the expected repository and release identity.
/// Returns (workflow identity URI, source ref, source commit).
fn check_identity(leaf: &Cert<'_>, repo: &str, identity: &ReleaseIdentity) -> Result<(String, String, String), ProvError> {
    check_claims(
        &IdentityClaims {
            issuer: leaf.text_extension(&OID_ISSUER_V2),
            runner_environment: leaf.text_extension(&OID_RUNNER_ENV),
            repository_uri: leaf.text_extension(&OID_REPO_URI).unwrap_or_default(),
            source_ref: leaf.text_extension(&OID_REF).unwrap_or_default(),
            commit: leaf.text_extension(&OID_COMMIT).unwrap_or_default(),
            san: leaf.san_uri().unwrap_or_default(),
        },
        repo,
        identity,
    )
}

fn check_claims(c: &IdentityClaims, repo: &str, identity: &ReleaseIdentity) -> Result<(String, String, String), ProvError> {
    const S: &str = "identity";
    if c.issuer.as_deref() != Some(GITHUB_OIDC_ISSUER) {
        return err(S, "the certificate was not issued to a GitHub Actions workflow");
    }
    if c.runner_environment.as_deref() != Some("github-hosted") {
        return err(S, "the workflow did not run on a GitHub-hosted runner");
    }
    if c.repository_uri != format!("https://github.com/{repo}") {
        return err(S, format!("the certificate is for repository `{}`, not `https://github.com/{repo}`", c.repository_uri));
    }
    let source_ref = &c.source_ref;
    if !source_ref.starts_with("refs/tags/") {
        return err(S, "the workflow did not run on a release tag");
    }
    // A shared repository: only this provider's own tags count (for the gateway, `refs/tags/gateway-v*`).
    if !source_ref.starts_with(identity.ref_prefix) {
        return err(S, format!("the release tag `{source_ref}` is not one of this provider's tags (they start with `{}`)", identity.ref_prefix));
    }
    // The SAN is `https://github.com/<repo>/.github/workflows/<file>@<ref>`; it must agree with the claims above.
    let prefix = format!("https://github.com/{repo}/.github/workflows/");
    if !c.san.starts_with(&prefix) || !c.san.ends_with(&format!("@{source_ref}")) {
        return err(S, format!("the workflow identity `{}` is not a workflow of `{repo}` on `{source_ref}`", c.san));
    }
    // And, when the provider names one workflow file, it must be exactly that file (not another workflow of the repository).
    if let Some(file) = identity.workflow_file {
        let want = format!("https://github.com/{repo}/{file}@{source_ref}");
        if c.san != want {
            return err(S, format!("the workflow identity `{}` is not the release workflow `{file}` of `{repo}`", c.san));
        }
    }
    if c.commit.len() != 40 || !c.commit.chars().all(|c| c.is_ascii_hexdigit()) {
        return err(S, "the certificate has no valid source commit");
    }
    Ok((c.san.clone(), c.source_ref.clone(), c.commit.clone()))
}

type Statement = (String, String, String, String, Option<String>, Option<String>);

/// Reads the signed in-toto statement: predicate type, first subject and the measurements.
fn check_statement(payload: &[u8], predicate_type: &str) -> Result<Statement, ProvError> {
    const S: &str = "statement";
    let v: Value = serde_json::from_slice(payload).map_err(|_| ProvError { step: S, why: "the signed payload is not JSON".into() })?;
    if v["_type"] != "https://in-toto.io/Statement/v1" {
        return err(S, "the signed payload is not an in-toto v1 statement");
    }
    if v["predicateType"] != predicate_type {
        return err(S, format!("the predicate type is {}, expected {predicate_type}", v["predicateType"]));
    }
    let subject = &v["subject"][0];
    let name = subject["name"].as_str().unwrap_or("").to_string();
    let digest = subject["digest"]["sha256"].as_str().unwrap_or("").to_string();
    if name.is_empty() || digest.len() != 64 {
        return err(S, "the statement names no subject with a SHA-256 digest");
    }
    let reg = |x: &Value, len: usize| -> Option<String> {
        x.as_str().filter(|s| s.len() == len * 2 && s.chars().all(|c| c.is_ascii_hexdigit())).map(str::to_lowercase)
    };
    let p = &v["predicate"];
    let Some(snp) = reg(&p["snp_measurement"], 48) else {
        return err(S, "the predicate has no 48-byte snp_measurement");
    };
    Ok((predicate_type.to_string(), name, digest, snp, reg(&p["tdx_measurement"]["rtmr1"], 48), reg(&p["tdx_measurement"]["rtmr2"], 48)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stmt(predicate_type: &str, snp: &str) -> Vec<u8> {
        format!(
            r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[{{"name":"tinfoil-deployment.json","digest":{{"sha256":"{}"}}}}],"predicateType":"{predicate_type}","predicate":{{"snp_measurement":"{snp}"}}}}"#,
            "a".repeat(64)
        )
        .into_bytes()
    }

    #[test]
    fn statement_with_the_right_type_and_measurement_is_read() {
        let (_, name, _, snp, _, _) = check_statement(&stmt(TINFOIL_PREDICATE, &"ab".repeat(48)), TINFOIL_PREDICATE).unwrap();
        assert_eq!(name, "tinfoil-deployment.json");
        assert_eq!(snp, "ab".repeat(48));
    }

    #[test]
    fn wrong_predicate_type_is_refused() {
        let e = check_statement(&stmt("https://slsa.dev/provenance/v1", &"ab".repeat(48)), TINFOIL_PREDICATE).unwrap_err();
        assert_eq!(e.step, "statement");
    }

    #[test]
    fn missing_or_short_measurement_is_refused() {
        assert_eq!(check_statement(&stmt(TINFOIL_PREDICATE, "abcd"), TINFOIL_PREDICATE).unwrap_err().step, "statement");
        assert_eq!(check_statement(b"not json", TINFOIL_PREDICATE).unwrap_err().step, "statement");
    }

    #[test]
    fn geometer_statement_needs_geometers_predicate_and_tinfoils_is_refused_for_it() {
        let geo = crate::geometer::RELEASE_PREDICATE;
        let (pred, _, _, snp, _, _) = check_statement(&stmt(geo, &"cd".repeat(48)), geo).unwrap();
        assert_eq!((pred.as_str(), snp.as_str()), (geo, "cd".repeat(48).as_str()));
        // A Tinfoil-typed statement must not pass as a Geometer release, nor the other way round.
        assert_eq!(check_statement(&stmt(TINFOIL_PREDICATE, &"cd".repeat(48)), geo).unwrap_err().step, "statement");
        assert_eq!(check_statement(&stmt(geo, &"cd".repeat(48)), TINFOIL_PREDICATE).unwrap_err().step, "statement");
    }

    fn claims(repo: &str, file: &str, git_ref: &str) -> IdentityClaims {
        IdentityClaims {
            issuer: Some(GITHUB_OIDC_ISSUER.to_string()),
            runner_environment: Some("github-hosted".into()),
            repository_uri: format!("https://github.com/{repo}"),
            source_ref: git_ref.into(),
            commit: "a".repeat(40),
            san: format!("https://github.com/{repo}/{file}@{git_ref}"),
        }
    }

    const GATEWAY: ReleaseIdentity = ReleaseIdentity { workflow_file: Some(".github/workflows/gateway-release.yml"), ref_prefix: "refs/tags/gateway-v" };
    const REPO: &str = "GeometerLabs/geometer-verify";

    #[test]
    fn gateway_identity_accepts_its_workflow_on_a_gateway_tag() {
        let c = claims(REPO, ".github/workflows/gateway-release.yml", "refs/tags/gateway-v0.1.0");
        let (san, r, _) = check_claims(&c, REPO, &GATEWAY).unwrap();
        assert!(san.ends_with("gateway-release.yml@refs/tags/gateway-v0.1.0") && r == "refs/tags/gateway-v0.1.0");
    }

    #[test]
    fn gateway_identity_refuses_the_verifiers_tag_and_other_workflows_of_the_shared_repository() {
        // The verifier is released from the same repository: its tag and its workflow must not pass as a gateway release.
        let verifier_tag = claims(REPO, ".github/workflows/gateway-release.yml", "refs/tags/v0.1.0");
        assert_eq!(check_claims(&verifier_tag, REPO, &GATEWAY).unwrap_err().step, "identity");
        let other_workflow = claims(REPO, ".github/workflows/trust-verify.yml", "refs/tags/gateway-v0.1.0");
        assert_eq!(check_claims(&other_workflow, REPO, &GATEWAY).unwrap_err().step, "identity");
        // A path that merely ends in the right name, or a branch ref, is no better.
        let nested = claims(REPO, ".github/workflows/x/gateway-release.yml", "refs/tags/gateway-v0.1.0");
        assert_eq!(check_claims(&nested, REPO, &GATEWAY).unwrap_err().step, "identity");
        let branch = claims(REPO, ".github/workflows/gateway-release.yml", "refs/heads/gateway-v0.1.0");
        assert_eq!(check_claims(&branch, REPO, &GATEWAY).unwrap_err().step, "identity");
        // Another repository is refused even with the right file and tag.
        let other_repo = claims("evil/geometer-verify", ".github/workflows/gateway-release.yml", "refs/tags/gateway-v0.1.0");
        assert_eq!(check_claims(&other_repo, REPO, &GATEWAY).unwrap_err().step, "identity");
    }

    #[test]
    fn any_tag_identity_keeps_tinfoils_behaviour() {
        let c = claims("tinfoilsh/confidential-model-router", ".github/workflows/release.yml", "refs/tags/v0.0.179");
        assert!(check_claims(&c, "tinfoilsh/confidential-model-router", &ReleaseIdentity::ANY_TAG).is_ok());
        // A branch ref is still refused.
        let branch = claims("tinfoilsh/confidential-model-router", ".github/workflows/release.yml", "refs/heads/main");
        assert!(check_claims(&branch, "tinfoilsh/confidential-model-router", &ReleaseIdentity::ANY_TAG).is_err());
    }

    #[test]
    fn pae_matches_the_dsse_spec_example_shape() {
        assert_eq!(pae("a/b", b"xyz"), b"DSSEv1 3 a/b 3 xyz".to_vec());
    }

    #[test]
    fn rfc3339_reads_trusted_root_dates() {
        assert_eq!(rfc3339("1970-01-02T00:00:00Z"), Some(86_400));
        assert_eq!(rfc3339("2022-12-31T23:59:59.999Z"), Some(1_672_531_199));
    }
}

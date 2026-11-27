//! Reads Geometer's own evidence envelope, served by the Geometer sealed gateway at
//! `/.well-known/geometer-attestation`:
//! `{ "format": "https://geometer.dev/trust/predicate/sev-snp-guest/v1", "body": base64(gzip(report)), "certs": [...] }`.
//!
//! It is Tinfoil's envelope with a different `format` string, on purpose: the report is the same 1184-byte
//! SEV-SNP report and REPORT_DATA carries the same binding (SHA-256 of the TLS public key, then the X25519
//! HPKE public key), so the checker's signature, chain, policy and binding code is shared and only the
//! envelope's name, the release repository and the provenance predicate type differ per provider.
//! `certs` (the certificates the guest read from the host, optional) is ignored here: the checker takes
//! its certificates as separate, untrusted inputs and pins AMD's root itself, so nothing is gained by trusting these.
//!
//! As for Tinfoil, an unknown format is refused rather than parsed on a guess.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

/// The one envelope format this module reads.
pub const FORMAT_SNP_V1: &str = "https://geometer.dev/trust/predicate/sev-snp-guest/v1";
/// Predicate type of the release statement that holds `snp_measurement`; same string as the format on purpose
/// (one name for "the SEV-SNP guest of the Geometer gateway").
pub const RELEASE_PREDICATE: &str = "https://geometer.dev/trust/predicate/sev-snp-guest/v1";
/// Default release repository the SDK expects; the SDK's provider table is the authority (the core takes it as input).
///
/// This is the public geometer-verify repository, shared with the verifier (one folder per product); the gateway's
/// releases are told apart by their tags (`gateway-vX.Y.Z`) and by their workflow file, see [`RELEASE_IDENTITY`].
pub const DEFAULT_RELEASE_REPO: &str = "GeometerLabs/geometer-verify";
/// The only workflow and tags that may sign a gateway release.
pub const RELEASE_IDENTITY: crate::provenance::ReleaseIdentity = crate::provenance::ReleaseIdentity {
    workflow_file: Some(".github/workflows/gateway-release.yml"),
    ref_prefix: "refs/tags/gateway-v",
};

#[derive(Deserialize)]
struct Envelope {
    format: String,
    body: String,
}

/// Returns the bare report bytes from an envelope, or a plain-words reason.
pub fn decode(evidence: &[u8]) -> Result<Vec<u8>, String> {
    let env: Envelope = serde_json::from_slice(evidence)
        .map_err(|_| "the evidence is not a JSON object with `format` and `body`".to_string())?;
    if env.format != FORMAT_SNP_V1 {
        return Err(format!("unknown evidence format `{}`; for the geometer provider this checker only reads `{FORMAT_SNP_V1}`", env.format));
    }
    let compressed = STANDARD
        .decode(env.body.trim())
        .map_err(|_| "the evidence body is not valid base64".to_string())?;
    crate::tinfoil::gunzip(&compressed)
}

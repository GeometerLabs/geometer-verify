// Purpose: Geometer Memory offline verification wrapper delegating all Ed25519, action receipt, Merkle snapshot, erasure probe, zero-PII, and hash-chain verification to `geometerdb-verify` under the strict Geometer Memory privacy-mode policy (`standard-vpc`, `trust-vault`, `trust-sealed`).
// Architectural layer: crates/memory-verify, standalone zero-dependency offline verifier, Apache-2.0.

pub use geometerdb_verify::verify::{
    receipt_chain_hash, receipt_chain_hash_from_value, signing_preimage,
    signing_preimage_from_value, verify_snapshot_manifest_json,
    verify_terms_acceptance_receipt_json,
};

use geometerdb_verify::{is_sha256_hex, PrivacyModePolicy};

use crate::types::{
    ActionReceipt, ContextReceipt, VerificationReport, VerificationResult,
    PRIVACY_MODE_STANDARD_VPC, PRIVACY_MODE_TRUST_SEALED, PRIVACY_MODE_TRUST_VAULT,
};

/// Geometer Memory privacy-mode policy enforcing strict `standard-vpc`, `trust-vault` (`gtv1`),
/// and `trust-sealed` attestation invariants on top of `geometerdb-verify`.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnterprisePrivacyModePolicy;

impl PrivacyModePolicy for EnterprisePrivacyModePolicy {
    fn check_receipt_privacy(
        &self,
        privacy_mode: &str,
        privacy_note: Option<&str>,
        sealed_attestation_digest: Option<&str>,
        checked_claims: &mut Vec<String>,
        failures: &mut Vec<String>,
        untested_boundaries: &mut Vec<String>,
    ) {
        match privacy_mode {
            PRIVACY_MODE_STANDARD_VPC => {
                checked_claims.push("privacy_mode_valid(standard-vpc)".to_string());
                if sealed_attestation_digest.is_some() {
                    failures.push(
                        "standard-vpc receipt must not carry sealed_attestation_digest".to_string(),
                    );
                }
            }
            PRIVACY_MODE_TRUST_VAULT => {
                checked_claims.push("privacy_mode_valid(trust-vault)".to_string());
                match privacy_note {
                    Some(note) if !note.trim().is_empty() && note.contains("gtv1") => {
                        checked_claims.push("trust_vault_privacy_note_present".to_string());
                    }
                    _ => {
                        failures.push(
                            "trust-vault receipt requires non-empty privacy_note referencing 'gtv1'"
                                .to_string(),
                        );
                    }
                }
                if sealed_attestation_digest.is_some() {
                    failures.push(
                        "trust-vault receipt must not carry sealed_attestation_digest".to_string(),
                    );
                } else {
                    checked_claims.push("trust_vault_sealed_attestation_digest_absent".to_string());
                }
            }
            PRIVACY_MODE_TRUST_SEALED => {
                checked_claims.push("privacy_mode_valid(trust-sealed)".to_string());
                match sealed_attestation_digest {
                    Some(h) if is_sha256_hex(h) => {
                        checked_claims
                            .push("trust_sealed_attestation_digest_valid_sha256_hex".to_string());
                    }
                    _ => {
                        failures.push(
                            "trust-sealed receipt requires valid 64-char lowercase hex SHA-256 sealed_attestation_digest"
                                .to_string(),
                        );
                    }
                }
                untested_boundaries
                    .push("sealed_hardware_attestation_evidence_requires_trust_verify".to_string());
            }
            other => {
                failures.push(format!(
                    "invalid privacy_mode '{other}' (expected 'standard-vpc', 'trust-vault', or 'trust-sealed')"
                ));
            }
        }
    }

    fn check_action_privacy(
        &self,
        privacy_mode: &str,
        checked_claims: &mut Vec<String>,
        failures: &mut Vec<String>,
        untested_boundaries: &mut Vec<String>,
    ) {
        match privacy_mode {
            PRIVACY_MODE_STANDARD_VPC => {
                checked_claims.push("privacy_mode_valid(standard-vpc)".to_string());
            }
            PRIVACY_MODE_TRUST_VAULT => {
                checked_claims.push("privacy_mode_valid(trust-vault)".to_string());
            }
            PRIVACY_MODE_TRUST_SEALED => {
                checked_claims.push("privacy_mode_valid(trust-sealed)".to_string());
                untested_boundaries
                    .push("sealed_hardware_attestation_evidence_requires_trust_verify".to_string());
            }
            other => {
                failures.push(format!(
                    "invalid privacy_mode '{other}' (expected 'standard-vpc', 'trust-vault', or 'trust-sealed')"
                ));
            }
        }
    }
}

/// Verify an Ed25519-signed `ContextReceipt` JSON document offline.
pub fn verify_context_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    geometerdb_verify::verify_context_receipt_json_with_policy(
        json_str,
        expected_pubkey_hex,
        &EnterprisePrivacyModePolicy,
    )
}

/// Verify a typed Ed25519-signed `ActionReceipt` offline, optionally cross-checking
/// its envelope hash and scope bindings against the paired `ContextReceipt`.
pub fn verify_action_receipt(
    receipt: &ActionReceipt,
    expected_context_receipt: Option<&ContextReceipt>,
) -> VerificationReport {
    verify_action_receipt_with_pubkey(receipt, expected_context_receipt, None)
}

/// Verify a typed Ed25519-signed `ActionReceipt` offline with an optional pinned
/// signer public key and optional paired `ContextReceipt`.
pub fn verify_action_receipt_with_pubkey(
    receipt: &ActionReceipt,
    expected_context_receipt: Option<&ContextReceipt>,
    expected_pubkey_hex: Option<&str>,
) -> VerificationReport {
    geometerdb_verify::verify_action_receipt_with_pubkey_and_policy(
        receipt,
        expected_context_receipt,
        expected_pubkey_hex,
        &EnterprisePrivacyModePolicy,
    )
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document offline.
pub fn verify_action_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationReport {
    verify_action_receipt_with_context_json(json_str, None, expected_pubkey_hex)
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document offline, optionally
/// cross-checking against a paired `ContextReceipt` JSON document.
pub fn verify_action_receipt_with_context_json(
    action_json_str: &str,
    context_json_str: Option<&str>,
    expected_pubkey_hex: Option<&str>,
) -> VerificationReport {
    geometerdb_verify::verify_action_receipt_with_context_json_with_policy(
        action_json_str,
        context_json_str,
        expected_pubkey_hex,
        &EnterprisePrivacyModePolicy,
    )
}

/// Verify an Ed25519-signed `ErasureReceipt` JSON document offline,
/// including all four zero-recall probes and compaction completion.
pub fn verify_erasure_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    geometerdb_verify::verify_erasure_receipt_json_with_policy(
        json_str,
        expected_pubkey_hex,
        &EnterprisePrivacyModePolicy,
    )
}

/// Verify a JSON array of chained receipts offline.
pub fn verify_chain_json(
    json_array_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    geometerdb_verify::verify_chain_json_with_policy(
        json_array_str,
        expected_pubkey_hex,
        &EnterprisePrivacyModePolicy,
    )
}

/// Auto-dispatch verification based on JSON structure.
pub fn verify_any_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    geometerdb_verify::verify_any_json_with_policy(
        json_str,
        expected_pubkey_hex,
        &EnterprisePrivacyModePolicy,
    )
}

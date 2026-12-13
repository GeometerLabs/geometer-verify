// Purpose: WebAssembly (`wasm-bindgen`) entry points for browser/edge offline receipt verification.
// Architectural layer: crates/memory-verify, standalone zero-dependency offline verifier, Apache-2.0.

use geometerdb_verify::format_verification_result_json;
use wasm_bindgen::prelude::*;

use crate::verify::{
    verify_action_receipt_with_context_json, verify_any_json, verify_chain_json,
    verify_erasure_receipt_json, verify_snapshot_manifest_json,
};

/// Verify any Geometer Memory attestation JSON (`context_receipt`, `action_receipt`,
/// `snapshot_manifest`, `erasure_receipt`, `terms_acceptance`, or receipt chain)
/// and return a JSON-serialized `VerificationResult`.
#[wasm_bindgen]
pub fn verify_receipt_wasm(json: &str, expected_pubkey_hex: Option<String>) -> String {
    format_verification_result_json(&verify_any_json(json, expected_pubkey_hex.as_deref()))
}

/// Verify an `ActionReceipt` JSON document (optionally cross-checking against a paired
/// `ContextReceipt` JSON document) and return a JSON-serialized `VerificationResult`.
#[wasm_bindgen]
pub fn verify_action_wasm(
    action_json: &str,
    context_json: Option<String>,
    expected_pubkey_hex: Option<String>,
) -> String {
    format_verification_result_json(&verify_action_receipt_with_context_json(
        action_json,
        context_json.as_deref(),
        expected_pubkey_hex.as_deref(),
    ))
}

/// Verify a JSON array of chained Geometer Memory receipts and return a JSON-serialized
/// `VerificationResult`.
#[wasm_bindgen]
pub fn verify_chain_wasm(json: &str, expected_pubkey_hex: Option<String>) -> String {
    format_verification_result_json(&verify_chain_json(json, expected_pubkey_hex.as_deref()))
}

/// Verify a `SnapshotManifest` JSON document (including Merkle root recomputation) and return
/// a JSON-serialized `VerificationResult`.
#[wasm_bindgen]
pub fn verify_manifest_wasm(json: &str, expected_pubkey_hex: Option<String>) -> String {
    format_verification_result_json(&verify_snapshot_manifest_json(
        json,
        expected_pubkey_hex.as_deref(),
    ))
}

/// Verify an `ErasureReceipt` JSON document (including 4-path zero-recall probes) and return
/// a JSON-serialized `VerificationResult`.
#[wasm_bindgen]
pub fn verify_erasure_wasm(json: &str, expected_pubkey_hex: Option<String>) -> String {
    format_verification_result_json(&verify_erasure_receipt_json(
        json,
        expected_pubkey_hex.as_deref(),
    ))
}

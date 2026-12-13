// Purpose: Public library root for `memory-verify` re-exporting `geometerdb-verify`'s JCS/Merkle/types and wrapping its offline verifier with Geometer Memory privacy-mode enforcement (`standard-vpc`, `trust-vault`, `trust-sealed`), plus CLI & optional WASM bindings.
// Architectural layer: crates/memory-verify, standalone zero-dependency offline verifier, Apache-2.0.

pub use geometerdb_verify::jcs;
pub use geometerdb_verify::merkle;

pub mod types;
pub mod verify;

#[cfg(feature = "wasm")]
pub mod wasm;

pub use jcs::{serialize_to_jcs_bytes, to_jcs_bytes, to_jcs_string, JcsError};
pub use merkle::{compute_memory_snapshot_id, sha256_bytes, sha256_hex, LEAF_DOMAIN, NODE_DOMAIN};
pub use types::{
    ActionOutcome, ActionPrecondition, ActionReceipt, ActionReceiptPayload, ClockSource,
    ConditionalWriteSupport, ContextReceipt, ContextReceiptPayload, ErasureReceipt,
    ErasureReceiptPayload, ReceiptFactEntry, SnapshotManifest, SnapshotManifestPayload,
    TermsAcceptancePayload, TermsAcceptanceReceipt, ValidityScope, VerificationReport,
    VerificationResult, VerifyStatus, ATTEST_DOMAIN_PREFIX, INFINITY_TS, KIND_ACTION_RECEIPT,
    KIND_CONTEXT_RECEIPT, KIND_ERASURE_RECEIPT, KIND_RECEIPT_CHAIN, KIND_SNAPSHOT_MANIFEST,
    KIND_TERMS_ACCEPTANCE, PRIVACY_MODE_STANDARD_VPC, PRIVACY_MODE_TRUST_SEALED,
    PRIVACY_MODE_TRUST_VAULT, SCHEMA_VERSION, TRUST_VAULT_RECEIPT_NOTE,
};
pub use verify::{
    receipt_chain_hash, receipt_chain_hash_from_value, signing_preimage,
    signing_preimage_from_value, verify_action_receipt, verify_action_receipt_json,
    verify_action_receipt_with_context_json, verify_action_receipt_with_pubkey, verify_any_json,
    verify_chain_json, verify_context_receipt_json, verify_erasure_receipt_json,
    verify_snapshot_manifest_json, verify_terms_acceptance_receipt_json,
    EnterprisePrivacyModePolicy,
};

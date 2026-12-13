// Purpose: Schema types for `memory-verify`, re-exporting `geometerdb-verify::types` and adding Geometer Memory's Trust privacy-mode identifiers (`trust-vault`, `trust-sealed`).
// Architectural layer: crates/memory-verify, standalone zero-dependency offline verifier, Apache-2.0.

pub use geometerdb_verify::types::*;

/// Geometer Trust client-encrypted vault privacy mode (`gtv1`).
pub const PRIVACY_MODE_TRUST_VAULT: &str = "trust-vault";

/// Geometer Trust hardware-sealed confidential computing privacy mode.
pub const PRIVACY_MODE_TRUST_SEALED: &str = "trust-sealed";

/// Exact receipt note required on every `trust-vault` receipt.
pub const TRUST_VAULT_RECEIPT_NOTE: &str = "client-encrypted (gtv1); server verified structure, authority, window and receipt chain only; plaintext not inspected on server";

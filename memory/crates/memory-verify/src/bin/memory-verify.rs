// Purpose: Standalone offline CLI binary (`memory-verify`) for verifying Geometer Memory context receipts, action receipts, manifests, erasure attestations, and chains.
// Architectural layer: crates/memory-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::process::ExitCode;

use geometerdb_verify::run_cli_with_policy;
use memory_verify::EnterprisePrivacyModePolicy;

fn main() -> ExitCode {
    run_cli_with_policy(
        "memory-verify",
        "Standalone offline verifier for Geometer Memory signed context receipts, action receipts, snapshot manifests, and erasure attestations.",
        &EnterprisePrivacyModePolicy,
    )
}

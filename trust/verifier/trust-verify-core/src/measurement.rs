//! Compares the report's launch measurement with the one the caller expects.
//!
//! The measurement is SHA-384 of the code and boot data loaded into the guest.
//! "Expected" comes from the provider's published release (Sigstore), supplied
//! by the caller; this crate never fetches it.

/// Length of an SEV-SNP launch measurement (SHA-384).
pub const LEN: usize = 48;

pub fn check(actual: &[u8; LEN], expected: &[u8]) -> Result<(), String> {
    if expected.len() != LEN {
        return Err(format!("the expected measurement must be {LEN} bytes ({} hex characters)", LEN * 2));
    }
    if actual != expected {
        return Err("the running code is not the code you expected (measurement differs)".into());
    }
    Ok(())
}

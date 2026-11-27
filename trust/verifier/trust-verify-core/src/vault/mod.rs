//! The Vault reader: a second, independent implementation of the Vault formats in Rust
//! (ADR 0003 section 11, ADR 0004; Deferred D64).
//!
//! The TypeScript Vault in `sdk/src/vault` writes these formats on the user's device. This module reads
//! them again from the ADR text alone, so two languages and two code bases must agree before the formats
//! freeze. It is written from the ADRs, not ported from the TypeScript or from `vectors/reference/check.mjs`.
//!
//! What it covers:
//! - [`record`]: the `gtv1.` stored value (ADR 0003): strict decoding in the ADR's step order, context
//!   and HKDF `info` construction, AES-256-GCM open and seal, the check value.
//! - [`keyfile`]: the key file (ADR 0004 sections 4, 5, 8, 10): canonical strict decode, every refusal,
//!   slot unwrap for a passphrase (Argon2id), a recovery code and a passkey PRF output, the MAC,
//!   the previous-key ring and the pending recovery code.
//! - [`recovery`]: the recovery-code text format (ADR 0004 section 8).
//! - [`search`]: `gts1.` search keys (ADR 0004 section 12).
//! - [`note`]: the device-note acceptance rule (ADR 0004 section 9) as a pure function.
//! - [`passphrase`]: the passphrase rules for setting one (ADR 0004 section 7).
//! - [`vectors`]: the runner for `vectors/vault/*.json`, used by `trust-verify vault-vectors` and by
//!   `tests/vault_vectors.rs`.
//!
//! What it does not do: make keys, read the operating system's random source, talk to a key store, or
//! keep any state between calls (no session, no re-load rules of ADR 0004 section 11). It never writes
//! a Vault. [`record::seal`] exists only so that the vectors can be reproduced byte for byte with a fixed
//! random value.
//!
//! Pure Rust, no files, no clock: the runner takes file text as a parameter like the rest of this crate.
//! The module sits behind the `vault` cargo feature, which the WebAssembly build leaves out.

pub mod error;
pub mod keyfile;
pub mod kdf;
pub mod note;
pub mod passphrase;
pub mod recovery;
pub mod record;
pub mod search;
pub mod vectors;

pub use error::{Code, VaultError};

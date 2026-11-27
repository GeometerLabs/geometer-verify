//! Error codes of the Vault (ADR 0003 section 5, ADR 0004). The strings are the TypeScript package's
//! `vault/...` codes, so a vector that names `vault/wrong-context` is checked against `Code::WrongContext`.

use std::fmt;

/// The `vault/...` error codes this reader can raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    NotEncrypted,
    ChangedData,
    UnknownVersion,
    WrongType,
    RetiredKey,
    WrongKey,
    WrongContext,
    BadInput,
    TooLarge,
    KeyFileDamaged,
    WrongPassphrase,
    BadRecoveryCode,
    WeakPassphrase,
    KeyFileRolledBack,
    /// Not an ADR code: ADR 0004 section 6 says to use "the slot whose credential equals the returned
    /// id" and is silent on a credential with no slot, or a PRF output that does not open its slot.
    /// This reader names those two cases itself (reported as an ADR gap).
    PasskeyUnwrapFailed,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::NotEncrypted => "vault/not-encrypted",
            Code::ChangedData => "vault/changed-data",
            Code::UnknownVersion => "vault/unknown-version",
            Code::WrongType => "vault/wrong-type",
            Code::RetiredKey => "vault/retired-key",
            Code::WrongKey => "vault/wrong-key",
            Code::WrongContext => "vault/wrong-context",
            Code::BadInput => "vault/bad-input",
            Code::TooLarge => "vault/too-large",
            Code::KeyFileDamaged => "vault/key-file-damaged",
            Code::WrongPassphrase => "vault/wrong-passphrase",
            Code::BadRecoveryCode => "vault/bad-recovery-code",
            Code::WeakPassphrase => "vault/weak-passphrase",
            Code::KeyFileRolledBack => "vault/key-file-rolled-back",
            Code::PasskeyUnwrapFailed => "vault/passkey-unwrap-failed",
        }
    }
}

/// A refusal: the code, which kind of message goes with it where one code has two (ADR 0004 section 8:
/// "typo" and "other-vault" are both `vault/bad-recovery-code`), and a note for people reading a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultError {
    pub code: Code,
    pub message_kind: Option<&'static str>,
    pub detail: String,
}

impl VaultError {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        VaultError { code, message_kind: None, detail: detail.into() }
    }
    pub fn with_kind(code: Code, kind: &'static str, detail: impl Into<String>) -> Self {
        VaultError { code, message_kind: Some(kind), detail: detail.into() }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for VaultError {}

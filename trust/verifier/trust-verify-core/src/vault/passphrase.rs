//! The rules for setting a passphrase (ADR 0004 section 7, review F11 and delta review D8).
//!
//! These apply only when a passphrase is set (first setup, `setPassphrase`, rotation); unlocking only
//! normalises to NFC and derives the key (`keyfile::passphrase_wrap_key`), so a change of rule never locks
//! anyone out. The reader has no use for them in normal work: they are here because the shared vectors in
//! `vectors/vault/passphrase-v1.json` test them and "two languages agree" includes the words people see.
//!
//! In order: (1) well-formed UTF-16 (a Rust `&str` always is: the lone-surrogate cases are JavaScript-only),
//! (2) NFC, (3) at least 15 code points and at most 1,024 UTF-8 bytes, (4) the blocklist, lower-cased,
//! (5) the app name and the user id as context words (only when 4 or more characters), (6) runs of 6 or
//! more identical or sequential code points; then the unassigned-code-point check (`vault/bad-input`).

use super::error::{Code, VaultError};
use std::collections::HashSet;
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

fn weak(why: &str) -> VaultError {
    VaultError::new(Code::WeakPassphrase, why)
}

fn nfc_lower(s: &str) -> String {
    s.nfc().collect::<String>().to_lowercase()
}

/// Reads the blocklist from a text file (`scripts/gen-blocklist.mjs --text`): one entry a line, entries of 15 or more characters
/// kept, normalised and lower-cased the same way as a passphrase. The list is not bundled in this crate
/// (its own terms are open, ADR 0004 section 7); the caller supplies the file.
pub fn parse_blocklist(text: &str) -> HashSet<String> {
    text.lines().map(|l| nfc_lower(l.trim_end_matches('\r'))).filter(|l| l.chars().count() >= 15).collect()
}

/// Applies the rules for setting a passphrase. `blocklist` is `None` when no list is available: step 4 is
/// then not run, and the result must not be read as "not on the list".
pub fn check_set(passphrase: &str, app: &str, user: &str, blocklist: Option<&HashSet<String>>) -> Result<(), VaultError> {
    let nfc: String = passphrase.nfc().collect();
    // 3. Code points, not UTF-16 units or bytes; and a byte ceiling.
    if nfc.chars().count() < 15 {
        return Err(weak("fewer than 15 characters"));
    }
    if nfc.len() > 1024 {
        return Err(weak("more than 1,024 bytes"));
    }
    let lower = nfc.to_lowercase();
    // 4. The bundled blocklist, compared in lower case.
    if let Some(b) = blocklist {
        if b.contains(&lower) {
            return Err(weak("this passphrase is on the list of common passwords"));
        }
    }
    // 5. Context words: the app name and the user id, when they have 4 or more characters.
    for word in [nfc_lower(app), nfc_lower(user)] {
        if word.chars().count() >= 4 && lower.contains(&word) {
            return Err(weak("it contains the app name or the user id"));
        }
    }
    // 6. Runs of 6 or more identical code points, or each rising by one, or each falling by one.
    let cps: Vec<i64> = lower.chars().map(|c| c as i64).collect();
    let longest = |step: Option<i64>| -> usize {
        let (mut best, mut run) = (1usize, 1usize);
        for w in cps.windows(2) {
            let ok = match step {
                None => w[1] == w[0],
                Some(s) => w[1] - w[0] == s,
            };
            run = if ok { run + 1 } else { 1 };
            best = best.max(run);
        }
        best
    };
    if longest(None) >= 6 || longest(Some(1)) >= 6 || longest(Some(-1)) >= 6 {
        return Err(weak("a run of 6 or more identical or sequential characters"));
    }
    // When setting: no unassigned code point, because NFC of one can differ between Unicode versions.
    if nfc.chars().any(|c| c.general_category() == GeneralCategory::Unassigned) {
        return Err(VaultError::new(Code::BadInput, "the passphrase contains an unassigned code point"));
    }
    Ok(())
}

//! The device-note rule of ADR 0004 section 9, as a pure function.
//!
//! The note is a small, non-secret record a device keeps (in IndexedDB, in the SDK) with one state per
//! lineage (`vault_id`). Given the note and a decoded key file, [`check`] says whether the device accepts
//! the file or refuses it as rolled back, and what the note becomes after an accepted unlock.
//!
//! This is the rule alone. It does not include the flow checks of the SDK: `vault/key-file-replaced` (the
//! note knows another lineage and this one is new), `acceptStartOverVault`, abandoned lineages, and the
//! `unanchored`/`behind` marks of section 11 (the vectors' notes carry none of them). So "accept" here
//! means "accepted by the device-note rule" (test-vectors.md section 3.4, note after the device notes).

use super::error::{Code, VaultError};
use super::keyfile::KeyFile;
use super::kdf::lp;
use std::collections::BTreeMap;

/// What the device remembers about one lineage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageState {
    pub epoch: u64,
    pub revision: u64,
    pub kid: [u8; 16],
    pub superseded: Vec<[u8; 16]>,
    pub retired: Vec<[u8; 16]>,
}

/// The note: one state per lineage, keyed by the `vault_id`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceNote {
    pub lineages: BTreeMap<[u8; 16], LineageState>,
}

/// The note's database key: `lp(app) || lp(user)` (the SDK writes it as lower-case hex; ADR 0004 section 9).
pub fn note_key(app: &str, user: &str) -> Vec<u8> {
    let mut v = lp(app.as_bytes());
    v.extend_from_slice(&lp(user.as_bytes()));
    v
}

fn rolled_back(why: &str) -> VaultError {
    VaultError::new(Code::KeyFileRolledBack, why)
}

/// Accepts or refuses `file` against `note` (`None` = this device has no note at all). On acceptance it
/// returns the note as it stands after an accepted unlock, which only ever moves forward.
pub fn check(note: Option<&DeviceNote>, file: &KeyFile) -> Result<DeviceNote, VaultError> {
    let mut after = note.cloned().unwrap_or_default();
    let new_state = |file: &KeyFile| LineageState {
        epoch: file.epoch,
        revision: file.revision,
        kid: file.kid,
        superseded: Vec::new(),
        retired: file.retired.clone(),
    };
    let Some(s) = after.lineages.get(&file.vault_id).cloned() else {
        // No state for this lineage: accept, and create it after the unlock.
        after.lineages.insert(file.vault_id, new_state(file));
        return Ok(after);
    };
    // Otherwise accept only if all of these hold.
    if file.epoch < s.epoch || file.revision < s.revision {
        return Err(rolled_back("the key file's epoch or revision is lower than this device has seen"));
    }
    if file.epoch == s.epoch && file.kid != s.kid {
        return Err(rolled_back("same epoch, another key id"));
    }
    if s.superseded.contains(&file.kid) || s.retired.contains(&file.kid) {
        return Err(rolled_back("the key id was superseded or retired"));
    }
    if file.previous.iter().any(|p| s.retired.contains(&p.kid)) {
        return Err(rolled_back("a retired key id is back in the previous list"));
    }
    // Move forward: take the file's epoch, revision and kid; a higher epoch moves the old kid into
    // `superseded`; `retired` takes the union with the file's `retired`. Neither list ever shrinks.
    let mut n = s.clone();
    if file.epoch > s.epoch && !n.superseded.contains(&s.kid) {
        n.superseded.push(s.kid);
    }
    for k in &file.retired {
        if !n.retired.contains(k) {
            n.retired.push(*k);
        }
    }
    n.epoch = file.epoch;
    n.revision = file.revision;
    n.kid = file.kid;
    after.lineages.insert(file.vault_id, n);
    Ok(after)
}

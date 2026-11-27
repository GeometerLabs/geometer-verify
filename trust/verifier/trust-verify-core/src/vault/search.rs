//! Search keys, the blind index of ADR 0004 section 12:
//!
//! ```text
//! SK  = HKDF(M, empty, label(search-key), 32)
//! msg = label(search) || lp(app) || lp(user) || lp(table) || lp(field) || lp(value)
//! key = "gts1." || base64url(HMAC-SHA-256(SK, msg)[0..16))
//! ```
//! `table` and `field` follow ADR 0003 section 2 in the same order as the record context. There is no
//! normalisation here: the caller normalises, the same way every time.

use super::error::{Code, VaultError};
use super::kdf::{self, labels, lp};
use super::record::{base64url_encode, check_app_user, check_len};

/// A search key with the values it was made from, so the vectors can check each step.
#[derive(Clone, Debug)]
pub struct SearchTrace {
    pub sk: [u8; 32],
    pub msg: Vec<u8>,
    pub hmac: [u8; 32],
    pub key: String,
}

pub fn search_key(master: &[u8; 32], app: &str, user: &str, table: &str, field: &str, value: &str) -> Result<SearchTrace, VaultError> {
    check_app_user(app, user)?;
    check_len("table", table, 512)?;
    check_len("field", field, 128)?;
    // `value` is a well-formed string of 1 to 65,536 UTF-8 bytes.
    if value.is_empty() || value.len() > 65_536 {
        return Err(VaultError::new(Code::BadInput, format!("value must be 1 to 65,536 bytes, got {}", value.len())));
    }
    let sk = kdf::derive32(master, labels::SEARCH_KEY);
    let mut msg = kdf::label(labels::SEARCH);
    for s in [app, user, table, field, value] {
        msg.extend_from_slice(&lp(s.as_bytes()));
    }
    let hmac = kdf::hmac_sha256(&sk, &msg);
    let key = format!("gts1.{}", base64url_encode(&hmac[..16]));
    Ok(SearchTrace { sk, msg, hmac, key })
}

//! API keys and metering.
//!
//! Keys: a caller sends `Authorization: Bearer <key>`; the gateway compares SHA-256(key) with the hashes in the config
//! in constant time. The config holds only hashes, so the measured image carries nothing that can be used as a key.
//!
//! Metering: per key and calendar month (UTC), the gateway counts tokens and cost from the model server's own `usage`
//! (never from the text) and refuses a call once a cap is reached. Money is integer micro-USD (1 USD = 1,000,000);
//! a model's price is micro-USD per million tokens, and a call's cost is rounded UP to a whole micro-USD, so the
//! total is never below the true cost (the same arithmetic as the monorepo's model gateway). A call is checked
//! BEFORE it runs (counter already at or over the cap: refuse) and added AFTER; one call can therefore overshoot a
//! cap by its own size, which the README states. Counters live in memory and, when `state_dir` is set, in
//! `usage.json` there (written atomically after every call). The file holds key ids, a period and two integers.

use crate::config::{KeyConfig, ModelPrice};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub id: String,
    hash: [u8; 32],
    pub token_cap: Option<u64>,
    pub micro_usd_cap: Option<u64>,
}

pub struct Keys(Vec<KeyEntry>);

impl Keys {
    pub fn new(configured: &[KeyConfig]) -> Keys {
        Keys(
            configured
                .iter()
                .map(|k| KeyEntry {
                    id: k.id.clone(),
                    hash: hex::decode(&k.sha256).ok().and_then(|b| b.try_into().ok()).expect("validated by Config"),
                    token_cap: k.monthly_token_cap,
                    micro_usd_cap: k.monthly_cap_micro_usd,
                })
                .collect(),
        )
    }

    /// The key entry for a bearer token. Every entry is compared (no early exit) so timing does not show which one matched.
    pub fn authenticate(&self, bearer: &str) -> Option<&KeyEntry> {
        let h: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
        let mut found = None;
        for e in &self.0 {
            if bool::from(e.hash.ct_eq(&h)) {
                found = Some(e);
            }
        }
        found
    }
}

/// `Authorization: Bearer <token>` -> the token.
pub fn bearer(header: Option<&str>) -> Option<&str> {
    let v = header?.trim();
    let (scheme, token) = v.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Counter {
    period: String,
    tokens: u64,
    micro_usd: u64,
}

/// Why a call was refused before it ran.
#[derive(Debug, PartialEq, Eq)]
pub enum CapReached {
    Tokens,
    Money,
}

/// What one call cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_micro_usd: u64,
}

pub struct Meter {
    prices: HashMap<String, (u64, u64)>,
    counters: Mutex<HashMap<String, Counter>>,
    file: Option<PathBuf>,
    now: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl Meter {
    pub fn new(prices: &[ModelPrice], state_dir: Option<PathBuf>) -> Result<Meter, String> {
        Meter::with_clock(prices, state_dir, Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)))
    }

    pub fn with_clock(prices: &[ModelPrice], state_dir: Option<PathBuf>, now: Box<dyn Fn() -> i64 + Send + Sync>) -> Result<Meter, String> {
        let file = state_dir.map(|d| d.join("usage.json"));
        let mut counters = HashMap::new();
        if let Some(f) = &file {
            if let Some(dir) = f.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("cannot create the state directory {}: {e}", dir.display()))?;
            }
            match std::fs::read(f) {
                Ok(b) => counters = serde_json::from_slice(&b).map_err(|e| format!("{} is not a usage file: {e}", f.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot read {}: {e}", f.display())),
            }
        }
        Ok(Meter {
            prices: prices.iter().map(|p| (p.name.clone(), (p.input_micro_usd_per_mtok, p.output_micro_usd_per_mtok))).collect(),
            counters: Mutex::new(counters),
            file,
            now,
        })
    }

    /// "YYYY-MM" (UTC) for the current time.
    fn period(&self) -> String {
        period_of((self.now)())
    }

    /// Refuses when this key's counter for the current month is already at or over a cap.
    pub fn check(&self, key: &KeyEntry) -> Result<(), CapReached> {
        let counters = self.counters.lock().unwrap();
        let Some(c) = counters.get(&key.id).filter(|c| c.period == self.period()) else { return Ok(()) };
        if key.token_cap.is_some_and(|cap| c.tokens >= cap) {
            return Err(CapReached::Tokens);
        }
        if key.micro_usd_cap.is_some_and(|cap| c.micro_usd >= cap) {
            return Err(CapReached::Money);
        }
        Ok(())
    }

    /// Cost of a call, rounded up to a whole micro-USD. A model with no listed price costs 0.
    pub fn cost(&self, model: &str, prompt: u64, completion: u64) -> u64 {
        let (pin, pout) = self.prices.get(model).copied().unwrap_or((0, 0));
        let micro = prompt as u128 * pin as u128 + completion as u128 * pout as u128;
        micro.div_ceil(1_000_000).min(u64::MAX as u128) as u64
    }

    /// Adds a finished call to the key's counters (a new month starts a fresh counter) and saves the file.
    pub fn record(&self, key: &KeyEntry, model: &str, prompt: u64, completion: u64) -> Usage {
        let cost = self.cost(model, prompt, completion);
        let period = self.period();
        let snapshot = {
            let mut counters = self.counters.lock().unwrap();
            let c = counters.entry(key.id.clone()).or_default();
            if c.period != period {
                *c = Counter { period, ..Counter::default() };
            }
            c.tokens = c.tokens.saturating_add(prompt).saturating_add(completion);
            c.micro_usd = c.micro_usd.saturating_add(cost);
            self.file.as_ref().map(|_| serde_json::to_vec(&*counters).expect("counters serialise"))
        };
        if let (Some(f), Some(bytes)) = (&self.file, snapshot) {
            // Atomic replace: write a temp file next to it, then rename, so a crash never leaves half a file.
            let tmp = f.with_extension("json.tmp");
            if std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, f)).is_err() {
                // The counters stay correct in memory; the caller's log line still records the call. Not fatal.
            }
        }
        Usage { prompt_tokens: prompt, completion_tokens: completion, cost_micro_usd: cost }
    }

    /// This key's counters for the current month: (tokens, micro-USD). For tests and status.
    pub fn used(&self, key_id: &str) -> (u64, u64) {
        let counters = self.counters.lock().unwrap();
        counters.get(key_id).filter(|c| c.period == self.period()).map(|c| (c.tokens, c.micro_usd)).unwrap_or((0, 0))
    }
}

/// "YYYY-MM" for unix seconds (civil-from-days, proleptic Gregorian, UTC).
pub fn period_of(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;

    fn key(id: &str, secret: &str, tokens: Option<u64>, micro: Option<u64>) -> KeyConfig {
        KeyConfig { id: id.into(), sha256: hex::encode(Sha256::digest(secret.as_bytes())), monthly_token_cap: tokens, monthly_cap_micro_usd: micro }
    }
    fn price() -> ModelPrice {
        ModelPrice { name: "m".into(), input_micro_usd_per_mtok: 1_500_000, output_micro_usd_per_mtok: 6_000_000 }
    }

    #[test]
    fn keys_authenticate_by_hash_and_bearer_parsing_is_strict() {
        let keys = Keys::new(&[key("a", "secret-a", None, None), key("b", "secret-b", None, None)]);
        assert_eq!(keys.authenticate("secret-b").map(|k| k.id.as_str()), Some("b"));
        assert!(keys.authenticate("secret-c").is_none() && keys.authenticate("").is_none());
        assert_eq!(bearer(Some("Bearer  tok ")), Some("tok"));
        assert_eq!(bearer(Some("bearer tok")), Some("tok"));
        assert_eq!((bearer(Some("Basic tok")), bearer(Some("Bearer ")), bearer(None)), (None, None, None));
    }

    #[test]
    fn cost_is_integer_and_rounds_up() {
        let m = Meter::new(&[price()], None).unwrap();
        // 1000 in at 1.5 USD/Mtok = 1500 micro-USD; 1000 out at 6 USD/Mtok = 6000.
        assert_eq!(m.cost("m", 1000, 1000), 7500);
        assert_eq!(m.cost("m", 1, 0), 2, "1.5 micro-USD rounds up to 2, never down");
        assert_eq!(m.cost("m", 0, 0), 0);
        assert_eq!(m.cost("unlisted", 1_000_000, 1_000_000), 0);
        assert_eq!(m.cost("m", u64::MAX, u64::MAX), u64::MAX, "saturates instead of overflowing");
    }

    #[test]
    fn caps_stop_the_next_call_and_a_new_month_resets() {
        let t = Arc::new(AtomicI64::new(1_795_780_800)); // 27 Nov 2026
        let t2 = t.clone();
        let m = Meter::with_clock(&[price()], None, Box::new(move || t2.load(Ordering::Relaxed))).unwrap();
        let cfg = key("a", "s", Some(2500), Some(10_000));
        let k = Keys::new(&[cfg]).authenticate("s").unwrap().clone();
        assert_eq!(m.check(&k), Ok(()));
        m.record(&k, "m", 1000, 1000); // 2000 tokens, 7500 micro-USD
        assert_eq!(m.check(&k), Ok(()));
        m.record(&k, "m", 500, 0); // 2500 tokens: at the token cap
        assert_eq!(m.check(&k), Err(CapReached::Tokens));
        assert_eq!(m.used("a").0, 2500);
        t.store(1_795_780_800 + 2 * 86_400, Ordering::Relaxed); // 29 Nov 2026
        assert_eq!(m.check(&k), Err(CapReached::Tokens), "still November");
        t.store(1_795_780_800 + 4 * 86_400, Ordering::Relaxed); // 1 Dec
        assert_eq!(m.check(&k), Ok(()), "a new month starts a fresh counter");
        assert_eq!(m.used("a"), (0, 0));
    }

    #[test]
    fn money_cap_applies_too() {
        let m = Meter::new(&[price()], None).unwrap();
        let k = Keys::new(&[key("a", "s", None, Some(7500))]).authenticate("s").unwrap().clone();
        m.record(&k, "m", 1000, 1000);
        assert_eq!(m.check(&k), Err(CapReached::Money));
    }

    #[test]
    fn counters_survive_a_restart_through_the_state_file_and_hold_no_content() {
        let dir = tempfile::tempdir().unwrap();
        let k = Keys::new(&[key("a", "s", None, None)]).authenticate("s").unwrap().clone();
        let m = Meter::new(&[price()], Some(dir.path().to_path_buf())).unwrap();
        m.record(&k, "m", 10, 20);
        let again = Meter::new(&[price()], Some(dir.path().to_path_buf())).unwrap();
        assert_eq!(again.used("a").0, 30);
        let text = std::fs::read_to_string(dir.path().join("usage.json")).unwrap();
        assert!(text.contains("\"a\"") && !text.contains("\"m\""), "key id, period and counts only: {text}");
    }

    #[test]
    fn periods_are_calendar_months_in_utc() {
        assert_eq!(period_of(0), "1970-01");
        assert_eq!(period_of(1_795_780_800), "2026-11");
        assert_eq!(period_of(1_796_083_199), "2026-11"); // 30 Nov 23:59:59
        assert_eq!(period_of(1_796_083_200), "2026-12");
        assert_eq!(period_of(1_709_164_800), "2024-02"); // leap year day
    }
}

//! Intel TDX evidence (Phala and NEAR AI), Deferred D20, ADR 0012. Feature `tdx`.
//!
//! The quote itself is verified by `dcap-qvl` (MIT, Phala-Network/dcap-qvl) with its pure-RustCrypto
//! backend: signature chain QE report -> attestation key -> TD report, the PCK certificate chain to
//! Intel's SGX Root CA (pinned inside dcap-qvl), the PCK and root CRLs, Intel's signed TCB Info and QE
//! Identity, validity dates, and the TCB level match. Everything Intel publishes is an INPUT
//! (`collateral`, dcap-qvl's `QuoteCollateralV3` JSON, fetched from Intel PCS by the caller); this
//! module reads no clock, file or network.
//!
//! What this module adds around dcap-qvl, each as a named check:
//!  - the provider's evidence is read into one quote (Phala: `attestation.evidence.quote`; NEAR AI:
//!    `gateway_attestation.intel_quote` or `model_attestations[i].intel_quote`);
//!  - TD measurements (MRTD, RTMR0 to RTMR3, config and owner ids) are extracted and, when the caller
//!    gives expected values, compared;
//!  - the dstack event log is replayed into RTMR0 to RTMR3 and compared with the quote (TCG-style extend:
//!    `rtmr = SHA384(rtmr || event digest)`, each starting at 48 zero bytes);
//!  - REPORT_DATA is checked by a PROVIDER-SPECIFIC rule, and only where the provider documents one
//!    (see [`phala_binding`] and [`near_binding`]); anything undocumented stays `not-checked` with the reason.
//!
//! TDX does not give a key hash like SEV-SNP's REPORT_DATA split, so `hpke_public_key` and `tls_key_sha256`
//! are never set for TDX; what the quote binds is returned in `tdx.bound_keys`, only when `verified`.

use crate::result::{Check, Outcome, TdxInfo, Verdict, VerifyResult};
use dcap_qvl::configs::RustCryptoConfig;
use dcap_qvl::policy::QuotePolicy;
use dcap_qvl::quote::{Quote, Report};
use dcap_qvl::verify::QuoteVerifier;
use dcap_qvl::QuoteCollateralV3;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

/// The TDX providers this checker reads evidence for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TdxProvider {
    /// Phala (RedPill, dstack): an "ACI" attestation document, spec in Dstack-TEE/private-ai-gateway spec/aci.md.
    Phala,
    /// NEAR AI Cloud: an attestation report with a gateway quote and one quote per model server.
    NearAi,
}

impl TdxProvider {
    pub fn name(self) -> &'static str {
        match self {
            TdxProvider::Phala => "phala",
            TdxProvider::NearAi => "near-ai",
        }
    }
    pub fn parse(s: &str) -> Option<TdxProvider> {
        match s {
            "phala" => Some(TdxProvider::Phala),
            "near-ai" => Some(TdxProvider::NearAi),
            _ => None,
        }
    }
}

/// Which quote of the evidence to verify. NEAR AI's report has several; one run verifies one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// The provider's only quote (Phala), or the default for NEAR AI: the first model server's quote.
    Default,
    /// NEAR AI: the gateway's quote.
    Gateway,
    /// NEAR AI: the quote of `model_attestations[n]`.
    Model(usize),
}

/// Expected measurements, each optional. All given values must equal the quote's.
#[derive(Clone, Debug, Default)]
pub struct Expected {
    pub mrtd: Option<Vec<u8>>,
    pub rtmr: [Option<Vec<u8>>; 4],
}

/// Everything a TDX check needs. A missing optional input makes the matching check `not-checked`.
#[derive(Clone, Debug)]
pub struct TdxInputs {
    pub provider: TdxProvider,
    /// The provider's evidence document exactly as served (JSON).
    pub evidence: Vec<u8>,
    pub target: Target,
    /// Intel collateral for this quote's FMSPC: dcap-qvl's `QuoteCollateralV3` as JSON.
    pub collateral: Option<Vec<u8>>,
    pub now_unix: Option<i64>,
    /// The 32-byte freshness nonce YOU sent (hex, 64 characters), if the provider's request takes one.
    /// Without it the freshness of the quote is `not-checked`.
    pub nonce: Option<String>,
    pub expected: Expected,
    /// Intel TCB statuses to accept besides `UpToDate` (for example `SWHardeningNeeded`). Default: none.
    /// `Revoked` is never accepted.
    pub accept_tcb_status: Vec<String>,
}

/// What the provider's evidence says, extracted before any cryptography.
struct Located {
    quote: Vec<u8>,
    /// Which part: `gateway`, `model` or `workload`.
    target: &'static str,
    event_log: Option<Vec<Value>>,
    /// The provider-specific data its binding rule needs.
    doc: Value,
    /// Phala: the keyset and its digest sit at the top of the document; NEAR: the quote's own object.
    scope: Value,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).ok()
}

/// Finds the quote in the provider's JSON. The error is plain words for the `evidence-format` check.
fn locate(i: &TdxInputs) -> Result<Located, String> {
    let doc: Value = serde_json::from_slice(&i.evidence).map_err(|e| format!("the evidence is not JSON: {e}"))?;
    let events = |v: &Value| -> Option<Vec<Value>> {
        match v {
            Value::Array(a) => Some(a.clone()),
            Value::String(s) => serde_json::from_str::<Value>(s).ok().and_then(|x| x.as_array().cloned()),
            _ => None,
        }
    };
    match i.provider {
        TdxProvider::Phala => {
            if i.target != Target::Default {
                return Err("Phala's attestation has one quote; leave the target at its default".into());
            }
            let a = &doc["attestation"];
            let q = a["evidence"]["quote"].as_str().ok_or("no attestation.evidence.quote in the Phala attestation")?;
            let quote = unhex(q).ok_or("attestation.evidence.quote is not hex")?;
            Ok(Located { quote, target: "workload", event_log: events(&a["evidence"]["event_log"]), scope: a.clone(), doc })
        }
        TdxProvider::NearAi => {
            let (obj, target, label) = match i.target {
                Target::Gateway => (doc["gateway_attestation"].clone(), "gateway", "gateway_attestation".to_string()),
                Target::Default => (doc["model_attestations"][0].clone(), "model", "model_attestations[0]".to_string()),
                Target::Model(n) => (doc["model_attestations"][n].clone(), "model", format!("model_attestations[{n}]")),
            };
            let q = obj["intel_quote"].as_str().ok_or_else(|| format!("no intel_quote in {label} of the NEAR AI report"))?;
            let quote = unhex(q).ok_or_else(|| format!("{label}.intel_quote is not hex"))?;
            Ok(Located { quote, target, event_log: events(&obj["event_log"]), scope: obj, doc })
        }
    }
}

/// The TD report body of a parsed quote (TDX 1.0, 1.5 and 1.5ex all start with the 1.0 body).
fn td_report(q: &Quote) -> Option<&dcap_qvl::quote::TDReport10> {
    match &q.report {
        Report::SgxEnclave(_) => None,
        other => other.as_td10(),
    }
}

/// `bit` of the TD attributes (little-endian u64, TDX Module ABI spec): bit 0 is DEBUG.
const TD_ATTR_DEBUG: u8 = 0x01;

/// Runs every check and builds the result. Never panics on bad input.
pub fn verify(i: &TdxInputs) -> VerifyResult {
    let mut checks: Vec<Check> = Vec::new();
    let mut info = TdxInfo::default();

    // 1. Evidence and quote shape.
    let located = locate(i);
    match &located {
        Ok(l) => checks.push(Check::pass("evidence-format", true, format!("{} evidence, {} quote of {} bytes", i.provider.name(), l.target, l.quote.len()))),
        Err(e) => checks.push(Check::fail("evidence-format", e.clone())),
    }
    let parsed = located.as_ref().ok().map(|l| Quote::parse(&l.quote));
    let quote: Option<Quote> = match parsed {
        Some(Ok(q)) => Some(q),
        Some(Err(e)) => {
            checks.push(Check::fail("quote-format", format!("the quote cannot be read: {e:#}")));
            None
        }
        None => {
            checks.push(Check::not_checked("quote-format", true, "no readable quote to check"));
            None
        }
    };
    let td = quote.as_ref().and_then(td_report);
    if let Some(q) = &quote {
        if td.is_some() && q.header.tee_type == 0x81 {
            checks.push(Check::pass("quote-format", true, format!("Intel TDX quote version {}", q.header.version)));
        } else if located.is_ok() {
            checks.push(Check::fail("quote-format", "this is not a TDX quote (the TEE type is not 0x81)"));
        }
    }
    if let (Some(q), Some(t)) = (&quote, td) {
        info = TdxInfo {
            quote_version: q.header.version,
            mrtd: hex::encode(t.mr_td),
            rtmr: [t.rt_mr0, t.rt_mr1, t.rt_mr2, t.rt_mr3].iter().map(hex::encode).collect(),
            mr_config_id: hex::encode(t.mr_config_id),
            mr_owner: hex::encode(t.mr_owner),
            mr_owner_config: hex::encode(t.mr_owner_config),
            mr_seam: hex::encode(t.mr_seam),
            mr_signer_seam: hex::encode(t.mr_signer_seam),
            td_attributes: hex::encode(t.td_attributes),
            xfam: hex::encode(t.xfam),
            tee_tcb_svn: hex::encode(t.tee_tcb_svn),
            report_data: hex::encode(t.report_data),
            ..Default::default()
        };
    }
    if let Ok(l) = &located {
        info.target = l.target.to_string();
    }
    let no_quote = "no readable quote to check";

    // 2. Intel's verification of the quote (signatures, chain, CRLs, TCB info, QE identity, dates).
    let mut claims = None;
    checks.push(match (&located, &quote, &i.collateral, i.now_unix) {
        (Ok(l), Some(_), Some(c), Some(now)) => match serde_json::from_slice::<QuoteCollateralV3>(c) {
            Err(e) => Check::fail("intel-quote", format!("the Intel collateral is not readable: {e}")),
            Ok(col) => {
                let now = now.max(0) as u64;
                let v = QuoteVerifier::<RustCryptoConfig>::new_prod();
                match v.verify_with_policy(&l.quote, &col, now, &QuotePolicy::claims_only(now)) {
                    Ok(cl) => {
                        claims = Some(cl);
                        Check::pass("intel-quote", true, "the quote is signed by the platform's attestation key, its PCK certificate chains to Intel's SGX root, and Intel's signed TCB info, QE identity and revocation lists agree with it")
                    }
                    Err(e) => Check::fail("intel-quote", format!("the quote does not verify against Intel's collateral: {e:#}")),
                }
            }
        },
        (_, None, _, _) => Check::not_checked("intel-quote", true, no_quote),
        (_, _, None, _) => Check::not_checked("intel-quote", true, "Intel's collateral (TCB info, QE identity, CRLs) was not supplied"),
        (_, _, _, None) => Check::not_checked("intel-quote", true, "no current time was supplied"),
        _ => Check::not_checked("intel-quote", true, no_quote),
    });
    if let Some(c) = &claims {
        info.fmspc = Some(hex::encode(c.platform.pck.fmspc));
        info.tcb_status = Some(c.tcb.status.to_string());
        info.advisory_ids = c.tcb.advisory_ids.clone();
        info.collateral_expires = Some(c.earliest_expiration_date as i64);
    }

    // 3. TCB status: Intel's verdict on how current the platform firmware is.
    checks.push(match &claims {
        Some(c) => {
            let s = c.tcb.status.to_string();
            let advisories = if c.tcb.advisory_ids.is_empty() { String::new() } else { format!(" (advisories: {})", c.tcb.advisory_ids.join(", ")) };
            if s == "UpToDate" {
                Check::pass("tcb-status", true, "Intel reports the platform's firmware as up to date")
            } else if s != "Revoked" && i.accept_tcb_status.iter().any(|a| *a == s) {
                Check::pass("tcb-status", true, format!("Intel reports the platform as {s}{advisories}; you chose to accept that status"))
            } else {
                Check::fail("tcb-status", format!("Intel reports the platform as {s}{advisories}, which is not accepted (only UpToDate is, unless you list others)"))
            }
        }
        None => Check::not_checked("tcb-status", true, "the quote was not verified against Intel's collateral"),
    });

    // 4. Collateral freshness: the earliest date any piece of Intel's collateral expires.
    checks.push(match (&claims, i.now_unix) {
        (Some(c), Some(now)) if now <= c.earliest_expiration_date as i64 => Check::pass("collateral-freshness", true, "Intel's collateral is inside its validity window"),
        (Some(_), Some(_)) => Check::fail("collateral-freshness", "part of Intel's collateral has passed its next-update date at the supplied time"),
        _ => Check::not_checked("collateral-freshness", true, "the quote was not verified against Intel's collateral"),
    });

    // 5. Guest policy readable without Intel: debug must be off (a debug TD can be read by the host).
    checks.push(match td {
        Some(t) if t.td_attributes[0] & TD_ATTR_DEBUG != 0 => Check::fail("td-policy", "the trust domain was launched in debug mode, so the host could read its memory"),
        Some(_) => Check::pass("td-policy", true, "debug mode is off for this trust domain"),
        None => Check::not_checked("td-policy", true, no_quote),
    });

    // 6. Measurements against what the caller expects.
    checks.push(match td {
        None => Check::not_checked("measurement", true, no_quote),
        Some(t) => measurement_check(t, &i.expected),
    });

    // 7. The dstack event log against the runtime registers.
    checks.push(match (td, located.as_ref().ok().and_then(|l| l.event_log.as_ref())) {
        (Some(t), Some(log)) => match replay(log) {
            Ok(r) => {
                let quoted = [t.rt_mr0, t.rt_mr1, t.rt_mr2, t.rt_mr3];
                match (0..4).find(|n| r[*n] != quoted[*n]) {
                    None => Check::pass("event-log-replay", false, format!("the event log ({} events) replays to exactly the quote's RTMR0 to RTMR3", log.len())),
                    Some(n) => Check::fail("event-log-replay", format!("the event log does not replay to the quote's RTMR{n}, so it is not the log of this boot")),
                }
            }
            Err(e) => Check::fail("event-log-replay", e),
        },
        (Some(_), None) => Check::not_checked("event-log-replay", false, "the evidence carries no readable event log"),
        (None, _) => Check::not_checked("event-log-replay", false, no_quote),
    });

    // 8. REPORT_DATA, by the provider's own documented rule, and the keyset's expiry where one exists.
    let mut bound: Option<Value> = None;
    match (td, located.as_ref().ok()) {
        (Some(t), Some(l)) => {
            let (binding, freshness, expiry, keys) = match i.provider {
                TdxProvider::Phala => phala_binding(l, &t.report_data, i.nonce.as_deref(), i.now_unix),
                TdxProvider::NearAi => near_binding(l, &t.report_data, i.nonce.as_deref()),
            };
            checks.push(binding);
            checks.push(freshness);
            if let Some(e) = expiry {
                checks.push(e);
            }
            bound = keys;
        }
        _ => {
            checks.push(Check::not_checked("report-data-binding", true, no_quote));
            checks.push(Check::not_checked("freshness", false, no_quote));
        }
    }

    let verdict = VerifyResult::verdict_of(&checks);
    if verdict == Verdict::Verified {
        info.bound_keys = bound;
    }
    let mut not_checked = vec![
        "gpu: the GPU's own evidence (NVIDIA) is not checked by this device".to_string(),
        "code-behaviour: the measurements show which code runs, not that the code is safe or does what its authors say".to_string(),
        "provenance: the measurements are not tied to published source code (no signed release statement is checked for this provider)".to_string(),
        "tcb-currency: Intel's TCB status is reported; a newer security notice than the collateral you supplied is not known to this device".to_string(),
    ];
    for c in &checks {
        if c.result == Outcome::NotChecked {
            not_checked.push(format!("{}: {}", c.name, c.detail));
        }
    }
    VerifyResult {
        chip: "intel-tdx",
        provider: i.provider.name().to_string(),
        verdict,
        measurement: td.map(|t| hex::encode(t.mr_td)),
        hpke_public_key: None,
        tls_key_sha256: None,
        tcb: None,
        provenance: None,
        checks,
        not_checked,
        tdx: quote.as_ref().and(td).map(|_| info),
    }
}

/// A result for a request that could not be read (TDX flavour: the chip and provider are TDX's).
pub fn bad_request(provider: &str, why: &str) -> VerifyResult {
    VerifyResult {
        chip: "intel-tdx",
        provider: provider.to_string(),
        verdict: Verdict::Unverifiable,
        measurement: None,
        hpke_public_key: None,
        tls_key_sha256: None,
        tcb: None,
        provenance: None,
        checks: vec![Check::not_checked("inputs", true, why)],
        not_checked: vec!["everything: the request could not be read, so no evidence was examined".into()],
        tdx: None,
    }
}

/// Compares the quote's MRTD and RTMRs with the expected values the caller gave.
fn measurement_check(t: &dcap_qvl::quote::TDReport10, e: &Expected) -> Check {
    let actual: [(&str, &[u8; 48]); 5] = [("MRTD", &t.mr_td), ("RTMR0", &t.rt_mr0), ("RTMR1", &t.rt_mr1), ("RTMR2", &t.rt_mr2), ("RTMR3", &t.rt_mr3)];
    let want: [Option<&Vec<u8>>; 5] = [e.mrtd.as_ref(), e.rtmr[0].as_ref(), e.rtmr[1].as_ref(), e.rtmr[2].as_ref(), e.rtmr[3].as_ref()];
    if want.iter().all(|w| w.is_none()) {
        return Check::not_checked("measurement", true, "no expected MRTD or RTMR value was supplied");
    }
    let mut compared = Vec::new();
    for ((name, got), w) in actual.iter().zip(want) {
        let Some(w) = w else { continue };
        if w.len() != 48 {
            return Check::not_checked("measurement", true, format!("the expected {name} must be 48 bytes (96 hex characters)"));
        }
        if w.as_slice() != got.as_slice() {
            return Check::fail("measurement", format!("the running code is not the expected code ({name} differs)"));
        }
        compared.push(*name);
    }
    Check::pass("measurement", true, format!("{} equal what you expected", compared.join(", ")))
}

/// Replays dstack's event log into RTMR0 to RTMR3: `rtmr[imr] = SHA384(rtmr[imr] || digest)`, from 48 zero
/// bytes, in log order (the TCG PCR-extend rule). Events for another register are ignored.
///
/// Boot events (imr 0 to 2) carry their SHA-384 digest. Runtime events (imr 3) may carry an EMPTY digest (NEAR
/// AI's reports do); dstack's rule for those is `SHA384(event_type as 4 little-endian bytes || ":" || event
/// name || ":" || payload bytes)`. We compute it, and when a digest is also given it must equal the computed
/// one. This rule reproduces RTMR3 exactly on the Phala sample and both NEAR AI quotes (tests/tdx.rs); it is
/// dstack's own measurement model, which this repository has not read in source, so a log that does not replay
/// is a failure of this OPTIONAL check, not a claim about the quote.
fn replay(log: &[Value]) -> Result<[[u8; 48]; 4], String> {
    let mut r = [[0u8; 48]; 4];
    for e in log {
        let Some(imr) = e["imr"].as_u64() else { return Err("an event in the log has no register number".into()) };
        if imr > 3 {
            continue;
        }
        let given = e["digest"].as_str().and_then(unhex).ok_or("an event digest in the log is not hex")?;
        let d: Vec<u8> = if imr == 3 {
            let (Some(ty), Some(name), Some(payload)) = (e["event_type"].as_u64(), e["event"].as_str(), e["event_payload"].as_str().and_then(unhex)) else {
                return Err("a runtime event in the log has no type, name or payload".into());
            };
            let mut h = Sha384::new();
            h.update((ty as u32).to_le_bytes());
            h.update(b":");
            h.update(name.as_bytes());
            h.update(b":");
            h.update(&payload);
            let computed: Vec<u8> = h.finalize().to_vec();
            if !given.is_empty() && given != computed {
                return Err("a runtime event's digest is not the hash of its own fields".into());
            }
            computed
        } else if given.len() == 48 {
            given
        } else {
            return Err("a boot event digest in the log is not 48 bytes".into());
        };
        let mut h = Sha384::new();
        h.update(r[imr as usize]);
        h.update(&d);
        r[imr as usize] = h.finalize().into();
    }
    Ok(r)
}

type Binding = (Check, Check, Option<Check>, Option<Value>);

/// Phala's binding, ACI specification section 3.2 "Attestation binding" (Dstack-TEE/private-ai-gateway,
/// spec/aci.md, Apache-2.0, read 2026-11-27):
///   keyset_digest = "sha256:" + hex(SHA-256(JCS(workload_keyset)))        (section 3.1)
///   statement     = {"keyset_digest":"<digest>","nonce":<"<nonce>" | null>,"purpose":"aci.report_data.v1"}
///   report_data   = SHA-256(statement) in bytes 0..32, zero in bytes 32..64
/// The nonce is the value the client sent as `?nonce=` (64 lowercase hex characters); with none, the
/// statement carries JSON `null` and "proves no freshness" (section 3.2), which is why `freshness` stays
/// `not-checked` then. We recompute the keyset digest ourselves, so keys beside the quote that are not
/// bound through this calculation are never returned. The keyset's `not_after` is checked against `now`
/// (section 9.1 step 3).
fn phala_binding(l: &Located, report_data: &[u8; 64], nonce: Option<&str>, now: Option<i64>) -> Binding {
    let name = "report-data-binding";
    let fail = |why: String| (Check::fail(name, why), Check::not_checked("freshness", false, "the binding failed"), None, None);
    let keyset = &l.scope["workload_keyset"];
    if keyset.is_null() {
        return fail("the Phala attestation has no workload_keyset to bind".into());
    }
    let Some(claimed) = l.doc["workload_keyset_digest"].as_str().or(l.scope["workload_keyset_digest"].as_str()) else {
        return fail("the Phala attestation has no workload_keyset_digest".into());
    };
    let canonical = match jcs(keyset) {
        Ok(c) => c,
        Err(e) => return fail(format!("the keyset cannot be put in canonical form: {e}")),
    };
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(canonical.as_bytes())));
    if digest != claimed {
        return fail("the keyset is not the one its digest names (SHA-256 of its canonical form differs)".into());
    }
    if let Some(n) = nonce {
        if n.len() != 64 || !n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return fail("the nonce you gave must be 64 lowercase hex characters".into());
        }
    }
    let statement = |n: Option<&str>| match n {
        Some(n) => format!(r#"{{"keyset_digest":"{digest}","nonce":"{n}","purpose":"aci.report_data.v1"}}"#),
        None => format!(r#"{{"keyset_digest":"{digest}","nonce":null,"purpose":"aci.report_data.v1"}}"#),
    };
    let expect = Sha256::digest(statement(nonce).as_bytes());
    let padded_ok = report_data[32..].iter().all(|b| *b == 0);
    let bound = report_data[..32] == expect[..] && padded_ok;
    let unchallenged = Sha256::digest(statement(None).as_bytes());
    if !bound {
        let why = if nonce.is_some() && report_data[..32] == unchallenged[..] && padded_ok {
            "the quote binds the keyset with no nonce, not the nonce you sent, so it may be an old quote"
        } else {
            "the quote's REPORT_DATA is not the hash of the keyset statement"
        };
        return fail(why.into());
    }
    let binding = Check::pass(name, true, "REPORT_DATA is the hash of the keyset statement (ACI section 3.2): the keyset's receipt, encryption and TLS keys come from inside the attested workload");
    let freshness = if nonce.is_some() {
        Check::pass("freshness", false, "the quote binds the nonce you sent, so it was made after your request")
    } else {
        Check::not_checked("freshness", false, "no nonce was supplied: the quote binds the keyset with a null nonce, which proves no freshness (ACI section 3.2)")
    };
    let expiry = match (keyset["not_after"].as_i64(), now) {
        (Some(na), Some(now)) if now < na => Check::pass("keyset-expiry", true, "the attested keyset has not expired"),
        (Some(_), Some(_)) => Check::fail("keyset-expiry", "the attested keyset has expired at the supplied time"),
        (None, _) => Check::fail("keyset-expiry", "the keyset has no not_after date"),
        (_, None) => Check::not_checked("keyset-expiry", true, "no current time was supplied"),
    };
    (binding, freshness, Some(expiry), Some(keyset.clone()))
}

/// NEAR AI's binding, from the MIT-licensed `nearai/nearai-cloud-verifier`, `py/model_verifier.py`
/// `check_report_data` (read 2026-11-27): in the standard mode, REPORT_DATA[0..32] is the signing address
/// (for ed25519, the 32-byte public key) and REPORT_DATA[32..64] is the raw 32-byte request nonce. When the
/// report carries `tls_cert_fingerprint`, bytes 0..32 are SHA-256(signing address || fingerprint) instead.
/// The `ecdsa` algorithm pads a 20-byte Ethereum address; this checker does not implement that padding, so it
/// is `not-checked` rather than guessed.
fn near_binding(l: &Located, report_data: &[u8; 64], nonce: Option<&str>) -> Binding {
    let name = "report-data-binding";
    let o = &l.scope;
    let algo = o["signing_algo"].as_str().unwrap_or("").to_lowercase();
    if algo != "ed25519" {
        return (
            Check::not_checked(name, true, format!("the signing algorithm `{algo}` is not ed25519; NEAR AI's padding rule for its address is not implemented here, so the binding was not judged")),
            Check::not_checked("freshness", false, "the binding was not judged"),
            None,
            None,
        );
    }
    let fail = |why: String| (Check::fail(name, why), Check::not_checked("freshness", false, "the binding failed"), None, None);
    let Some(addr) = o["signing_address"].as_str().and_then(unhex).filter(|a| a.len() == 32) else {
        return fail("the report has no 32-byte ed25519 signing address".into());
    };
    let first: Vec<u8> = match o["tls_cert_fingerprint"].as_str() {
        Some(fp) => {
            let Some(fp) = unhex(fp) else { return fail("tls_cert_fingerprint is not hex".into()) };
            let mut h = Sha256::new();
            h.update(&addr);
            h.update(&fp);
            h.finalize().to_vec()
        }
        None => addr.clone(),
    };
    if report_data[..32] != first[..] {
        return fail("the quote's REPORT_DATA does not hold the signing address, so the signing key is not vouched for by this hardware".into());
    }
    let Some(echoed) = o["request_nonce"].as_str().and_then(unhex).filter(|n| n.len() == 32) else {
        return fail("the report has no 32-byte request_nonce".into());
    };
    if report_data[32..] != echoed[..] {
        return fail("the quote's REPORT_DATA does not hold the nonce the report says it answers".into());
    }
    let binding = Check::pass(name, true, "REPORT_DATA holds the signing key and the request nonce (nearai-cloud-verifier rule): the signing key comes from inside the attested server");
    let freshness = match nonce {
        None => Check::not_checked("freshness", false, "no nonce of yours was supplied; the report's own request_nonce is only what the server echoed"),
        Some(n) if unhex(n).as_deref() == Some(&echoed[..]) => Check::pass("freshness", false, "the quote carries the nonce you sent, so it was made after your request"),
        Some(_) => Check::fail("freshness", "the quote carries a different nonce from the one you sent, so it may be an old quote"),
    };
    let keys = serde_json::json!({ "signing_algo": algo, "signing_address": hex::encode(&addr) });
    (binding, freshness, None, Some(keys))
}

/// RFC 8785 JSON Canonicalization Scheme for the values a keyset holds: objects with keys sorted by UTF-16
/// code units, no whitespace, strings escaped minimally, integers in plain decimal. Floating-point numbers are
/// refused (their canonical form needs ECMAScript number formatting, which keysets do not use).
pub fn jcs(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    jcs_into(v, &mut out)?;
    Ok(out)
}

fn jcs_into(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err("a floating-point number".into());
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?),
        Value::Array(a) => {
            out.push('[');
            for (n, x) in a.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                jcs_into(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (n, k) in keys.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
                out.push(':');
                jcs_into(&m[k.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

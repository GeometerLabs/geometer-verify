//! The structured result of one check run. This shape is a contract: the
//! TypeScript SDK and receipts depend on it, so fields are only ever added.
//! It is documented in verifier/README.md.

use serde::Serialize;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Every required check passed.
    Verified,
    /// At least one check failed: the evidence is wrong or has been altered.
    Invalid,
    /// Nothing wrong was found, but an input was missing, so nothing is claimed.
    Unverifiable,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Pass,
    Fail,
    NotChecked,
}

#[derive(Serialize, Clone, Debug)]
pub struct Check {
    pub name: &'static str,
    pub result: Outcome,
    /// One sentence in plain words, safe to show to a person.
    pub detail: String,
    /// Whether `verified` needs this check to pass. Not part of the output.
    #[serde(skip)]
    pub required: bool,
}

impl Check {
    pub fn pass(name: &'static str, required: bool, detail: impl Into<String>) -> Self {
        Check { name, result: Outcome::Pass, detail: detail.into(), required }
    }
    pub fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Check { name, result: Outcome::Fail, detail: detail.into(), required: true }
    }
    pub fn not_checked(name: &'static str, required: bool, detail: impl Into<String>) -> Self {
        Check { name, result: Outcome::NotChecked, detail: detail.into(), required }
    }
    /// A check that either passed or failed with a reason.
    pub fn from(name: &'static str, required: bool, r: Result<String, String>) -> Self {
        match r {
            Ok(d) => Self::pass(name, required, d),
            Err(e) => Self::fail(name, e),
        }
    }
}

/// One TCB (trusted computing base) version, split into AMD's named parts.
#[derive(Serialize, Clone, Debug)]
pub struct TcbVersion {
    /// The 8 bytes as stored in the report, hex.
    pub raw: String,
    pub fmc: Option<u8>,
    pub boot_loader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

#[derive(Serialize, Clone, Debug)]
pub struct Tcb {
    pub report_version: u32,
    /// Product line whose pinned AMD root vouched for the chain, when it passed.
    pub product: Option<String>,
    pub current: TcbVersion,
    pub reported: TcbVersion,
    pub committed: TcbVersion,
    pub launch: TcbVersion,
}

#[derive(Serialize, Clone, Debug)]
pub struct VerifyResult {
    pub chip: &'static str,
    pub provider: String,
    pub verdict: Verdict,
    /// Launch measurement, hex, when a report could be read.
    pub measurement: Option<String>,
    /// Server HPKE public key, hex. Present ONLY when the verdict is `verified`.
    pub hpke_public_key: Option<String>,
    /// SHA-256 of the server TLS public key, hex. Present ONLY when `verified`.
    pub tls_key_sha256: Option<String>,
    pub tcb: Option<Tcb>,
    /// What the verified release bundle proves; present only when `release-provenance` passed.
    pub provenance: Option<crate::provenance::Provenance>,
    pub checks: Vec<Check>,
    pub not_checked: Vec<String>,
    /// Intel TDX details (`chip` is `intel-tdx`); absent for AMD results, so their JSON is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxInfo>,
}

/// What a TDX quote says about the trust domain (the guest VM), plus the verdict's TDX-specific facts.
/// Hex strings are lowercase. Measurements are SHA-384 values (48 bytes, 96 characters).
#[derive(Serialize, Clone, Debug, Default)]
pub struct TdxInfo {
    pub quote_version: u16,
    /// Initial TD measurement (MRTD): the virtual firmware and initial memory, fixed at launch.
    pub mrtd: String,
    /// Runtime measurement registers RTMR0 to RTMR3 (firmware config, OS and boot loader, kernel, runtime events).
    pub rtmr: Vec<String>,
    pub mr_config_id: String,
    pub mr_owner: String,
    pub mr_owner_config: String,
    pub mr_seam: String,
    pub mr_signer_seam: String,
    pub td_attributes: String,
    pub xfam: String,
    pub tee_tcb_svn: String,
    /// The 64 bytes the TD put in the quote.
    pub report_data: String,
    /// Intel platform family id from the PCK certificate, when the quote verified.
    pub fmspc: Option<String>,
    /// Intel's TCB status for the platform (for example `UpToDate`), when the quote verified.
    pub tcb_status: Option<String>,
    pub advisory_ids: Vec<String>,
    /// Earliest expiry (unix seconds) across the collateral, when the quote verified.
    pub collateral_expires: Option<i64>,
    /// Which part of the provider's evidence this quote came from (`gateway`, `model`, or `workload`).
    pub target: String,
    /// What the quote's REPORT_DATA binds, as the provider documents it. Present ONLY when the verdict is `verified`.
    pub bound_keys: Option<serde_json::Value>,
}

impl VerifyResult {
    /// `invalid` if any check failed, else `unverifiable` if a required check
    /// did not run, else `verified`.
    pub fn verdict_of(checks: &[Check]) -> Verdict {
        if checks.iter().any(|c| c.result == Outcome::Fail) {
            Verdict::Invalid
        } else if checks.iter().any(|c| c.required && c.result == Outcome::NotChecked) {
            Verdict::Unverifiable
        } else {
            Verdict::Verified
        }
    }

    /// Stable JSON text (field order is the struct order).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("the result is plain data and always serializes")
    }

    /// A result for a request that could not even be read.
    pub fn bad_request(provider: &str, why: &str) -> Self {
        VerifyResult {
            chip: "amd-sev-snp",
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
}

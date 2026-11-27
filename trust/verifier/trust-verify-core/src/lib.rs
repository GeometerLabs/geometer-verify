//! Geometer Trust evidence checker (core): decides, offline, whether a server's
//! AMD SEV-SNP evidence proves it runs the code you expect and owns the keys
//! it claims. Pure function of its inputs: no files, no network, no clock.
//!
//! Front ends: the `trust-verify` command line and the `trust-verify-wasm`
//! module both build an [`Inputs`] and call [`verify`]; they differ only in
//! how they read their inputs, never in what they decide.

pub mod amd_chain;
pub mod binding;
pub mod der;
pub mod geometer;
pub mod measurement;
pub mod pem;
pub mod policy;
pub mod provenance;
// Gated: this module is the only user of geo-verify; see the `receipts` feature in Cargo.toml.
#[cfg(feature = "receipts")]
pub mod receipts;
pub mod request;
pub mod result;
pub mod snp;
pub mod tinfoil;
mod x509;

use result::{Check, Outcome, Tcb, TcbVersion, VerifyResult, Verdict};

/// Evidence providers this checker understands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Provider {
    Tinfoil,
    /// Geometer's own sealed gateway (gateway/ in this repository). Same report and REPORT_DATA binding as Tinfoil.
    Geometer,
}

impl Provider {
    pub fn name(self) -> &'static str {
        match self {
            Provider::Tinfoil => "tinfoil",
            Provider::Geometer => "geometer",
        }
    }
    pub fn parse(s: &str) -> Option<Provider> {
        match s {
            "tinfoil" => Some(Provider::Tinfoil),
            "geometer" => Some(Provider::Geometer),
            _ => None,
        }
    }
    /// The evidence envelope `format` this provider's server uses. A provider never reads another's format.
    pub fn format(self) -> &'static str {
        match self {
            Provider::Tinfoil => tinfoil::FORMAT_SNP_V2,
            Provider::Geometer => geometer::FORMAT_SNP_V1,
        }
    }
    /// The in-toto predicate type that a release's signed statement must carry for this provider.
    pub fn release_predicate(self) -> &'static str {
        match self {
            Provider::Tinfoil => provenance::TINFOIL_PREDICATE,
            Provider::Geometer => geometer::RELEASE_PREDICATE,
        }
    }
    /// Which workflow and tags of the release repository may sign this provider's releases. Geometer's gateway shares
    /// `GeometerLabs/geometer-verify` with the verifier, so it is pinned to its own workflow file and `gateway-v*` tags.
    pub fn release_identity(self) -> provenance::ReleaseIdentity {
        match self {
            Provider::Tinfoil => provenance::ReleaseIdentity::ANY_TAG,
            Provider::Geometer => geometer::RELEASE_IDENTITY,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Provider::Tinfoil => "Tinfoil",
            Provider::Geometer => "Geometer",
        }
    }
}

/// Everything the check needs. A missing optional input makes the matching
/// check `not-checked`, never a pass.
#[derive(Clone, Debug)]
pub struct Inputs {
    pub provider: Provider,
    /// The evidence exactly as the provider served it.
    pub evidence: Vec<u8>,
    /// AMD's ASK (and usually ARK) certificates, DER each, from AMD KDS `cert_chain`.
    pub cert_chain: Option<Vec<Vec<u8>>>,
    /// The chip's VCEK certificate, DER, from AMD KDS.
    pub vcek: Option<Vec<u8>>,
    /// The launch measurement you expect (48 bytes). Optional when a release
    /// bundle is given; when both are given they must agree.
    pub expected_measurement: Option<Vec<u8>>,
    /// Tinfoil's Sigstore bundle for the release (JSON as published by GitHub
    /// attestations), and the GitHub repository (`owner/name`) it must come
    /// from. Together they replace a hard-coded expected measurement.
    pub bundle: Option<Vec<u8>>,
    pub expected_repo: Option<String>,
    /// SHA-256 of the TLS public key you are connected to (32 bytes), if you want it compared.
    pub tls_key_sha256: Option<Vec<u8>>,
    /// The server's `/.well-known/hpke-keys` bytes, if you want them compared.
    pub hpke_keys: Option<Vec<u8>>,
    /// Current time, unix seconds. Certificate dates cannot be judged without it.
    pub now_unix: Option<i64>,
}

/// Optional extra inputs, kept apart from [`Inputs`] so that adding one never breaks a caller that
/// builds `Inputs` field by field. `Extras::default()` is "nothing extra": [`verify`] uses it.
#[derive(Clone, Debug, Default)]
pub struct Extras {
    /// AMD's certificate revocation list for the chip's product line, DER, from KDS
    /// `https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/crl` (Deferred D15). Without it the
    /// `revocation` check is `not-checked`; a list past its next-update date is also `not-checked`.
    pub crl: Option<Vec<u8>>,
    /// Firmware and guest-policy floors (Deferred D17). Default: none.
    pub floors: policy::Floors,
}

/// Runs every check and builds the result. Never panics on bad input.
///
/// Why every check runs even after a failure: the result must name each thing
/// that is wrong, and one failure must never hide another.
pub fn verify(i: &Inputs) -> VerifyResult {
    verify_with(i, &Extras::default())
}

/// [`verify`] with the optional extra inputs: a revocation list and policy floors.
pub fn verify_with(i: &Inputs, x: &Extras) -> VerifyResult {
    let mut checks: Vec<Check> = Vec::new();
    let missing_report = "no readable report to check";

    // 1. The envelope and report.
    let raw = match i.provider {
        Provider::Tinfoil => tinfoil::decode(&i.evidence),
        Provider::Geometer => geometer::decode(&i.evidence),
    };
    match &raw {
        Ok(b) => checks.push(Check::pass("evidence-format", true, format!("{} SEV-SNP envelope, report of {} bytes", i.provider.label(), b.len()))),
        Err(e) => checks.push(Check::fail("evidence-format", e.clone())),
    }
    let report = raw.and_then(|b| snp::parse(&b));
    match (&report, checks[0].result) {
        (Ok(r), _) => checks.push(Check::pass("report-format", true, format!("SEV-SNP report version {}", r.version))),
        (Err(e), Outcome::Pass) => checks.push(Check::fail("report-format", e.clone())),
        (Err(_), _) => checks.push(Check::not_checked("report-format", true, missing_report)),
    }
    let report = report.ok();

    // 2. Signature and chain. Both need AMD's certificates, which are inputs.
    let certs_msg = "the AMD certificates were not supplied";
    let (sig, vmatch) = match (&report, &i.vcek) {
        (Some(r), Some(v)) => {
            let (s, m) = amd_chain::check_report(r, v);
            (Some(s), Some(m))
        }
        _ => (None, None),
    };
    let none_reason = |has_report: bool| if has_report { certs_msg } else { missing_report };
    checks.push(match sig {
        Some(r) => Check::from("report-signature", true, r.map(|_| "the report is signed by the VCEK key".into())),
        None => Check::not_checked("report-signature", true, none_reason(report.is_some())),
    });
    let mut product: Option<String> = None;
    let mut test_root = false;
    checks.push(match (&i.cert_chain, &i.vcek) {
        (Some(c), Some(v)) => match amd_chain::verify_chain(c, v) {
            Ok(chain) => {
                product = Some(chain.product.to_string());
                test_root = chain.test_root;
                if chain.test_root {
                    // Only a `test-roots` build can get here. Say so loudly: this is not AMD's root.
                    Check::pass("amd-chain", true, format!("VCEK chains through the ASK to the TEST root standing in for {} (NOT AMD's root; test build only)", chain.product))
                } else {
                    Check::pass("amd-chain", true, format!("VCEK chains through the ASK to AMD's pinned {} root", chain.product))
                }
            }
            Err(e) => Check::fail("amd-chain", e),
        },
        _ => Check::not_checked("amd-chain", true, certs_msg),
    });
    checks.push(match vmatch {
        Some(r) => Check::from("vcek-matches-report", true, r.map(|_| "the VCEK is for this chip and this firmware version".into())),
        None => Check::not_checked("vcek-matches-report", true, none_reason(report.is_some())),
    });
    checks.push(match (&i.cert_chain, &i.vcek, i.now_unix) {
        (Some(c), Some(v), Some(now)) => Check::from(
            "certificate-validity",
            true,
            amd_chain::check_validity(c, v, now).map(|_| "every certificate is inside its validity dates".into()),
        ),
        (Some(_), Some(_), None) => Check::not_checked("certificate-validity", true, "no current time was supplied"),
        _ => Check::not_checked("certificate-validity", true, certs_msg),
    });

    // 3. What the report says about the guest.
    checks.push(match &report {
        Some(r) => Check::from("policy", true, policy::check_with(r, &x.floors)),
        None => Check::not_checked("policy", true, missing_report),
    });
    // Release provenance first: it can supply the expected measurement.
    let prov_check_and_value: (Check, Option<provenance::Provenance>) = match (&i.bundle, &i.expected_repo) {
        (Some(b), Some(repo)) => match provenance::verify_bundle_for(b, repo, i.provider.release_predicate(), &i.provider.release_identity()) {
            Ok(p) => (
                Check::pass("release-provenance", true, format!("{repo} published this measurement in release {} (commit {}), logged in Rekor", p.source_ref, &p.source_commit[..12])),
                Some(p),
            ),
            Err(e) => (Check::fail("release-provenance", e.to_string()), None),
        },
        (Some(_), None) | (None, Some(_)) => (
            Check::not_checked("release-provenance", true, "give both the release bundle and the expected repository (owner/name), or neither"),
            None,
        ),
        (None, None) => (
            Check::not_checked(
                "release-provenance",
                false,
                "no release bundle was supplied, so where the expected measurement came from was not checked",
            ),
            None,
        ),
    };
    let attested: Option<Vec<u8>> = prov_check_and_value.1.as_ref().and_then(|p| hex::decode(&p.snp_measurement).ok());

    // Every expected value we hold must equal the report's measurement; the
    // attested value exists only if the bundle verified.
    checks.push(match &report {
        None => Check::not_checked("measurement", true, missing_report),
        Some(r) => {
            let raw = i.expected_measurement.as_deref();
            match (raw, attested.as_deref()) {
                (Some(e), _) if e.len() != measurement::LEN => Check::not_checked("measurement", true, "the expected measurement must be 48 bytes (96 hex characters)"),
                (None, None) => Check::not_checked("measurement", true, "no expected measurement and no verified release bundle was supplied"),
                (raw, att) => {
                    let mut result = Ok(());
                    for (label, v) in [("expected", raw), ("release-attested", att)] {
                        if let Some(v) = v {
                            if measurement::check(&r.measurement, v).is_err() {
                                result = Err(format!("the running code is not the {label} code (measurement differs)"));
                                break;
                            }
                        }
                    }
                    let source = match (raw.is_some(), att.is_some()) {
                        (true, true) => "the one you gave and the one the release attests",
                        (false, true) => "the one the verified release attests",
                        _ => "the one you gave",
                    };
                    Check::from("measurement", true, result.map(|_| format!("the running code is the code you expected: {source}")))
                }
            }
        }
    });

    // 4. The keys REPORT_DATA vouches for.
    let bind = report.as_ref().map(binding::split);
    checks.push(match &bind {
        Some(_) => Check::pass("report-data-binding", true, "REPORT_DATA holds a TLS key hash and an HPKE public key"),
        None => Check::not_checked("report-data-binding", true, missing_report),
    });
    checks.push(match (&bind, &i.tls_key_sha256) {
        (Some(b), Some(t)) if t.len() == 32 => Check::from("tls-key-binding", true, binding::check_tls(b, t).map(|_| "the TLS key matches the hardware-vouched hash".into())),
        (Some(_), Some(_)) => Check::not_checked("tls-key-binding", true, "the TLS key hash must be 32 bytes (64 hex characters)"),
        (Some(_), None) => Check::not_checked("tls-key-binding", false, "no TLS key hash was supplied, so the connection key was not compared"),
        (None, t) => Check::not_checked("tls-key-binding", t.is_some(), missing_report),
    });
    checks.push(match (&bind, &i.hpke_keys) {
        (Some(b), Some(k)) => Check::from("hpke-keys-match", true, binding::check_hpke_keys(b, k)),
        (Some(_), None) => Check::not_checked("hpke-keys-match", false, "no published HPKE key file was supplied, so it was not compared"),
        (None, k) => Check::not_checked("hpke-keys-match", k.is_some(), missing_report),
    });

    checks.push(prov_check_and_value.0);

    // 5. AMD's revocation list (D15). Appended after the older checks so their order is unchanged.
    // Not required: a caller that does not fetch the list keeps today's verdicts, with the gap named.
    checks.push(match (&x.crl, &i.cert_chain, &i.vcek) {
        (None, _, _) => Check::not_checked("revocation", false, "no revocation list was supplied, so AMD's list of revoked certificates was not consulted"),
        (Some(_), Some(c), Some(v)) => match amd_chain::check_revocation(c, v, x.crl.as_deref().unwrap_or_default(), i.now_unix) {
            crl::Finding::Clear(d) => Check::pass("revocation", false, d),
            crl::Finding::Fail(e) => Check::fail("revocation", e),
            crl::Finding::NotChecked(why) => Check::not_checked("revocation", false, why),
        },
        (Some(_), _, _) => Check::not_checked("revocation", false, certs_msg),
    });

    // 6. The two parts of the release bundle that older bundles may lack (D29). Failures of either make
    // `release-provenance` fail (the bundle is refused); these checks say what a passing bundle also proved.
    for (name, got, yes, no) in [
        (
            "log-inclusion",
            prov_check_and_value.1.as_ref().map(|p| p.log_inclusion),
            "Rekor's Merkle inclusion proof reaches a checkpoint signed by the Rekor key",
            "the bundle carries no inclusion proof, so only Rekor's signed entry timestamp vouches for the log entry",
        ),
        (
            "certificate-timestamp",
            prov_check_and_value.1.as_ref().map(|p| p.certificate_timestamp),
            "the signing certificate's embedded CT timestamp verifies under the CT log key in the Sigstore root",
            "the signing certificate carries no embedded CT timestamp",
        ),
    ] {
        checks.push(match got {
            Some("verified") => Check::pass(name, false, yes),
            Some(_) => Check::not_checked(name, false, no),
            None => Check::not_checked(name, false, "no verified release bundle, so this was not examined"),
        });
    }

    let verdict = VerifyResult::verdict_of(&checks);
    let verified = verdict == Verdict::Verified;
    let tcb = report.as_ref().map(|r| {
        let turin = r.is_turin_layout();
        let v = |raw: u64| {
            let (fmc, bl, tee, snp, ucode) = snp::tcb_parts(raw, turin);
            TcbVersion { raw: hex::encode(raw.to_le_bytes()), fmc, boot_loader: bl, tee, snp, microcode: ucode }
        };
        Tcb {
            report_version: r.version,
            product: product.clone(),
            current: v(r.current_tcb),
            reported: v(r.reported_tcb),
            committed: v(r.committed_tcb),
            launch: v(r.launch_tcb),
        }
    });

    let mut not_checked = vec![
        "gpu: the GPU is checked by the provider at boot, not by this device".to_string(),
        "freshness: this report was not tied to a fresh random value from this device, so an older genuine report could be replayed".to_string(),
        "tcb-currency: the firmware version is reported but not compared with AMD's latest security notices".to_string(),
        "code-behaviour: the measurement shows which code runs, not that the code is safe or does what its authors say".to_string(),
        "release-currency: a release bundle proves who published a measurement, not that it is the newest release; older signed releases stay valid".to_string(),
    ];
    if test_root {
        not_checked.push("amd-root: a TEST root was used, not AMD's; this result proves nothing about real hardware".to_string());
    }
    for c in &checks {
        if c.result == Outcome::NotChecked {
            not_checked.push(format!("{}: {}", c.name, c.detail));
        }
    }

    VerifyResult {
        chip: "amd-sev-snp",
        provider: i.provider.name().to_string(),
        verdict,
        measurement: report.as_ref().map(|r| hex::encode(r.measurement)),
        // Keys leave this function only when everything required passed.
        hpke_public_key: bind.filter(|_| verified).map(|b| hex::encode(b.hpke_public_key)),
        tls_key_sha256: bind.filter(|_| verified).map(|b| hex::encode(b.tls_key_sha256)),
        tcb,
        provenance: prov_check_and_value.1,
        checks,
        not_checked,
        tdx: None,
    }
}

// Declared last on purpose: every line above keeps its number, because panic locations are baked into the
// WebAssembly module and `scripts/build-checker-wasm.mjs --check` compares its bytes. A feature-gated module
// declared higher up shifted them by three lines and changed the module's hash.
// Gated: the Vault reader (ADR 0003, 0004); see the `vault` feature in Cargo.toml.
#[cfg(feature = "vault")]
pub mod vault;

// Also declared last, for the same reason as `vault`: the revocation-list reader (Deferred D15).
pub mod crl;
// Gated: Intel TDX evidence for Phala and NEAR AI through dcap-qvl (ADR 0012, Deferred D20); see the `tdx` feature.
#[cfg(feature = "tdx")]
pub mod tdx;

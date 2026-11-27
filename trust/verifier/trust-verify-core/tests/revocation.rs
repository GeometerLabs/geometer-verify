//! Revocation (Deferred D15) and policy-floor (D17) tests on the real Tinfoil sample and the real
//! AMD revocation lists fetched 2026-11-27 14:39 UTC (tests/fixtures/README.md). Every failure
//! must name the check that caught it.

use trust_verify_core::policy::{Floors, ProductFloor};
use trust_verify_core::result::{Outcome, Verdict, VerifyResult};
use trust_verify_core::{Extras, Inputs, Provider, crl, pem, tinfoil, verify, verify_with};

/// 2026-11-27 12:00 UTC: inside the real list's window (issued 24 Nov, next update 9 Jan 2027).
const NOW: i64 = 1_795_780_800;
/// 2027-01-10 00:00 UTC: one day past the list's next-update date.
const AFTER_NEXT_UPDATE: i64 = 1_799_539_200;

fn fixture(p: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{p}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn good() -> Inputs {
    let report = tinfoil::decode(&fixture("tinfoil/attestation.json")).unwrap();
    let chain = pem::certificates(std::str::from_utf8(&fixture("genoa-certs/cert_chain.pem")).unwrap()).unwrap();
    Inputs {
        provider: Provider::Tinfoil,
        evidence: fixture("tinfoil/attestation.json"),
        cert_chain: Some(chain),
        vcek: Some(fixture("genoa-certs/vcek.der")),
        expected_measurement: Some(report[0x90..0xC0].to_vec()),
        tls_key_sha256: Some(report[0x50..0x70].to_vec()),
        hpke_keys: Some(fixture("tinfoil/hpke-keys.bin")),
        bundle: None,
        expected_repo: None,
        now_unix: Some(NOW),
    }
}

fn crl_extras(file: &str) -> Extras {
    Extras { crl: Some(fixture(file)), ..Default::default() }
}

fn check<'a>(r: &'a VerifyResult, name: &str) -> &'a trust_verify_core::result::Check {
    r.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}"))
}

#[test]
fn real_genoa_list_passes_and_the_verdict_stays_verified() {
    let r = verify_with(&good(), &crl_extras("amd/Genoa.crl.der"));
    let c = check(&r, "revocation");
    assert_eq!(c.result, Outcome::Pass, "{}", c.detail);
    assert!(c.detail.contains("does not name the ASK") && c.detail.contains("2026-11-24"), "{}", c.detail);
    assert_eq!(r.verdict, Verdict::Verified);
    // A passed revocation check removes the old blanket "revocation: ... not consulted" line.
    assert!(!r.not_checked.iter().any(|n| n.starts_with("revocation:")));
}

#[test]
fn no_list_is_not_checked_and_named_in_not_checked() {
    let r = verify(&good());
    assert_eq!(check(&r, "revocation").result, Outcome::NotChecked);
    assert_eq!(r.verdict, Verdict::Verified, "not required: today's verdicts hold");
    assert!(r.not_checked.iter().any(|n| n.starts_with("revocation:")));
}

#[test]
fn stale_list_is_not_checked_never_a_pass() {
    let mut i = good();
    i.now_unix = Some(AFTER_NEXT_UPDATE);
    let r = verify_with(&i, &crl_extras("amd/Genoa.crl.der"));
    let c = check(&r, "revocation");
    assert_eq!(c.result, Outcome::NotChecked);
    assert!(c.detail.contains("past its next-update"), "{}", c.detail);
    assert!(r.not_checked.iter().any(|n| n.starts_with("revocation:")));
    // No clock at all is the same: nothing is claimed.
    i.now_unix = None;
    assert_eq!(check(&verify_with(&i, &crl_extras("amd/Genoa.crl.der")), "revocation").result, Outcome::NotChecked);
}

#[test]
fn another_product_lines_list_fails() {
    for other in ["amd/Milan.crl.der", "amd/Turin.crl.der"] {
        let r = verify_with(&good(), &crl_extras(other));
        let c = check(&r, "revocation");
        assert_eq!(c.result, Outcome::Fail, "{other}");
        assert!(c.detail.contains("someone other than AMD's pinned root"), "{}", c.detail);
        assert_eq!(r.verdict, Verdict::Invalid);
    }
}

#[test]
fn every_byte_of_the_signed_part_matters() {
    let real = fixture("amd/Genoa.crl.der");
    // Flip one bit at each of a spread of offsets inside the signed part (before the signature) and in the signature itself.
    for at in (8..real.len()).step_by(13) {
        let mut bad = real.clone();
        bad[at] ^= 1;
        let r = verify_with(&good(), &Extras { crl: Some(bad), ..Default::default() });
        // A flipped byte must never pass. It may break the DER shape, the issuer name, the dates, or the signature.
        assert_ne!(check(&r, "revocation").result, Outcome::Pass, "offset {at}");
    }
}

#[test]
fn tampering_the_revoked_serial_breaks_the_signature() {
    let real = fixture("amd/Genoa.crl.der");
    let c = crl::Crl::parse(&real).unwrap();
    assert!(c.is_revoked(&[0x02, 0x00, 0x01]), "the real list names serial 020001");
    // Find the serial's bytes (INTEGER 02 03 02 00 01) and change one, as a forger hiding a revocation would.
    let pos = real.windows(5).position(|w| w == [0x02, 0x03, 0x02, 0x00, 0x01]).expect("serial present");
    let mut bad = real.clone();
    bad[pos + 4] = 0x09;
    let r = verify_with(&good(), &Extras { crl: Some(bad), ..Default::default() });
    let d = check(&r, "revocation");
    assert_eq!(d.result, Outcome::Fail);
    assert!(d.detail.contains("signature does not verify"), "{}", d.detail);
}

#[test]
fn garbage_and_truncated_lists_fail() {
    for bad in [b"not a list".to_vec(), fixture("amd/Genoa.crl.der")[..400].to_vec(), vec![]] {
        let r = verify_with(&good(), &Extras { crl: Some(bad), ..Default::default() });
        assert_eq!(check(&r, "revocation").result, Outcome::Fail);
    }
}

#[test]
fn list_without_certificates_is_not_checked() {
    let mut i = good();
    i.cert_chain = None;
    let r = verify_with(&i, &crl_extras("amd/Genoa.crl.der"));
    assert_eq!(check(&r, "revocation").result, Outcome::NotChecked);
}

// --- floors (D17) ----------------------------------------------------------------------------

fn floors(f: Floors) -> Extras {
    Extras { floors: f, ..Default::default() }
}

fn genoa_floor(f: impl FnOnce(&mut ProductFloor)) -> Floors {
    let mut p = ProductFloor { product: "Genoa".into(), ..Default::default() };
    f(&mut p);
    Floors { min_tcb: vec![p], ..Default::default() }
}

#[test]
fn no_floors_changes_nothing() {
    let a = verify(&good());
    let b = verify_with(&good(), &Extras::default());
    assert_eq!(a.to_json(), b.to_json());
    assert!(!check(&a, "policy").detail.contains("floor"));
}

#[test]
fn floors_that_the_real_report_meets_pass() {
    // The sample's Genoa chip reports boot loader 10, TEE 0, SNP 27, microcode 88, VMPL 0, SMT allowed.
    let f = Floors { require_vmpl: Some(0), ..genoa_floor(|p| (p.boot_loader, p.tee, p.snp, p.microcode) = (Some(10), Some(0), Some(27), Some(88))) };
    let r = verify_with(&good(), &floors(f));
    assert_eq!(check(&r, "policy").result, Outcome::Pass, "{}", check(&r, "policy").detail);
    assert!(check(&r, "policy").detail.contains("every floor you set was met"));
    assert_eq!(r.verdict, Verdict::Verified);
}

#[test]
fn each_failed_floor_is_named() {
    let cases: Vec<(Floors, &str)> = vec![
        (genoa_floor(|p| p.boot_loader = Some(11)), "floor min-tcb.boot-loader"),
        (genoa_floor(|p| p.tee = Some(1)), "floor min-tcb.tee"),
        (genoa_floor(|p| p.snp = Some(28)), "floor min-tcb.snp"),
        (genoa_floor(|p| p.microcode = Some(89)), "floor min-tcb.microcode"),
        (genoa_floor(|p| p.fmc = Some(1)), "floor min-tcb.fmc"),
        (Floors { require_vmpl: Some(1), ..Default::default() }, "floor require-vmpl"),
        (Floors { forbid_smt: true, ..Default::default() }, "floor forbid-smt"),
        (Floors { require_single_socket: true, ..Default::default() }, "floor require-single-socket"),
    ];
    for (f, name) in cases {
        let r = verify_with(&good(), &floors(f));
        let c = check(&r, "policy");
        assert_eq!(c.result, Outcome::Fail, "{name}");
        assert!(c.detail.starts_with(name), "{} vs {}", c.detail, name);
        assert_eq!(r.verdict, Verdict::Invalid);
    }
}

#[test]
fn floors_for_another_product_fail_closed() {
    let f = Floors { min_tcb: vec![ProductFloor { product: "Milan".into(), microcode: Some(1), ..Default::default() }], ..Default::default() };
    let r = verify_with(&good(), &floors(f));
    let c = check(&r, "policy");
    assert_eq!(c.result, Outcome::Fail);
    assert!(c.detail.contains("none for Genoa"), "{}", c.detail);
}

#[test]
fn the_sb_3019_microcode_preset_is_met_by_the_sample() {
    // Genoa floor 0x54 = 84; the sample reports 88.
    let r = verify_with(&good(), &floors(Floors::amd_sb_3019_microcode()));
    assert_eq!(check(&r, "policy").result, Outcome::Pass, "{}", check(&r, "policy").detail);
}

#[test]
fn the_json_request_carries_the_list_and_floors() {
    use base64::Engine;
    let g = good();
    let req = serde_json::json!({
        "provider": "tinfoil",
        "evidence": String::from_utf8(g.evidence.clone()).unwrap(),
        "cert_chain_pem": String::from_utf8(fixture("genoa-certs/cert_chain.pem")).unwrap(),
        "vcek_der_b64": base64::engine::general_purpose::STANDARD.encode(fixture("genoa-certs/vcek.der")),
        "expected_measurement": hex::encode(g.expected_measurement.as_ref().unwrap()),
        "now_unix": NOW,
        "crl_b64": base64::engine::general_purpose::STANDARD.encode(fixture("amd/Genoa.crl.der")),
        "floors": { "require_vmpl": 0, "forbid_smt": true, "min_tcb": [{ "product": "Genoa", "microcode": 88 }] },
    });
    let out: serde_json::Value = serde_json::from_slice(&trust_verify_core::request::run(req.to_string().as_bytes())).unwrap();
    let find = |n: &str| out["checks"].as_array().unwrap().iter().find(|c| c["name"] == n).unwrap().clone();
    assert_eq!(find("revocation")["result"], "pass");
    assert_eq!(find("policy")["result"], "fail");
    assert!(find("policy")["detail"].as_str().unwrap().starts_with("floor forbid-smt"));
    // A mistyped floor key is refused rather than ignored.
    let mut bad = req.clone();
    bad["floors"] = serde_json::json!({ "forbid_smtt": true });
    let out: serde_json::Value = serde_json::from_slice(&trust_verify_core::request::run(bad.to_string().as_bytes())).unwrap();
    assert_eq!(out["checks"][0]["name"], "inputs");
}

//! End-to-end tests of the checker on the real Tinfoil sample (fetched
//! 2026-11-27, see tests/fixtures/README.md) with the real AMD chain and VCEK,
//! plus tampered variants. Each tampered case must fail the check that names
//! the damage, and must never hand out a key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use trust_verify_core::result::{Outcome, Verdict, VerifyResult};
use trust_verify_core::{Inputs, Provider, amd_chain, pem, snp, tinfoil, verify};

/// 2026-11-27 12:00 UTC: after the VCEK was issued, long before any expiry.
const NOW: i64 = 1_795_780_800;

fn fixture(p: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{p}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The sample's bare report (envelope decoded).
fn sample_report() -> Vec<u8> {
    tinfoil::decode(&fixture("tinfoil/attestation.json")).expect("sample decodes")
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Wraps bytes as an uncompressed gzip file (a stored deflate block), so a
/// test can re-package an altered report in Tinfoil's envelope.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut g = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    g.push(1); // final stored block
    g.extend_from_slice(&(data.len() as u16).to_le_bytes());
    g.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    g.extend_from_slice(data);
    g.extend_from_slice(&crc32(data).to_le_bytes());
    g.extend_from_slice(&(data.len() as u32).to_le_bytes());
    g
}

fn envelope(format: &str, body_b64: &str) -> Vec<u8> {
    format!("{{\"format\":\"{format}\",\"body\":\"{body_b64}\"}}").into_bytes()
}

fn envelope_for(report: &[u8]) -> Vec<u8> {
    envelope(tinfoil::FORMAT_SNP_V2, &STANDARD.encode(gzip_stored(report)))
}

fn good() -> Inputs {
    let report = sample_report();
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

fn outcome(r: &VerifyResult, name: &str) -> Outcome {
    r.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}")).result
}

/// The result is invalid, the named checks failed, and no key was released.
fn assert_invalid(r: &VerifyResult, failed: &[&str]) {
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    for n in failed {
        assert_eq!(outcome(r, n), Outcome::Fail, "{n} should fail: {}", r.to_json());
    }
    assert!(r.hpke_public_key.is_none() && r.tls_key_sha256.is_none());
}

fn tampered_report(offset: usize, mask: u8) -> Inputs {
    let mut report = sample_report();
    report[offset] ^= mask;
    let mut i = good();
    i.evidence = envelope_for(&report);
    i
}

#[test]
fn genuine_sample_is_verified() {
    let r = verify(&good());
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    for n in [
        "evidence-format", "report-format", "report-signature", "amd-chain", "vcek-matches-report",
        "certificate-validity", "policy", "measurement", "report-data-binding", "tls-key-binding", "hpke-keys-match",
    ] {
        assert_eq!(outcome(&r, n), Outcome::Pass, "{n}: {}", r.to_json());
    }
    assert_eq!(outcome(&r, "release-provenance"), Outcome::NotChecked);
    let report = sample_report();
    assert_eq!(r.measurement.as_deref(), Some(hex::encode(&report[0x90..0xC0]).as_str()));
    assert_eq!(r.tls_key_sha256.as_deref(), Some(hex::encode(&report[0x50..0x70]).as_str()));
    // The HPKE key is the one in the provider's published key file too.
    assert_eq!(r.hpke_public_key.as_deref(), Some(hex::encode(&fixture("tinfoil/hpke-keys.bin")[3..35]).as_str()));
    let tcb = r.tcb.as_ref().unwrap();
    assert_eq!(tcb.product.as_deref(), Some("Genoa"));
    assert_eq!((tcb.reported.boot_loader, tcb.reported.tee, tcb.reported.snp, tcb.reported.microcode), (10, 0, 27, 88));
    assert!(r.not_checked.iter().any(|n| n.starts_with("gpu:")));
}

#[test]
fn wrong_expected_measurement_is_invalid() {
    let mut i = good();
    i.expected_measurement.as_mut().unwrap()[10] ^= 1;
    let r = verify(&i);
    assert_invalid(&r, &["measurement"]);
    assert_eq!(outcome(&r, "report-signature"), Outcome::Pass);
}

#[test]
fn missing_expected_measurement_is_unverifiable() {
    let mut i = good();
    i.expected_measurement = None;
    let r = verify(&i);
    assert_eq!(r.verdict, Verdict::Unverifiable);
    assert_eq!(outcome(&r, "measurement"), Outcome::NotChecked);
    assert!(r.hpke_public_key.is_none());
}

#[test]
fn missing_certificates_are_unverifiable() {
    let mut i = good();
    i.cert_chain = None;
    i.vcek = None;
    let r = verify(&i);
    assert_eq!(r.verdict, Verdict::Unverifiable);
    assert_eq!(outcome(&r, "amd-chain"), Outcome::NotChecked);
    assert_eq!(outcome(&r, "report-signature"), Outcome::NotChecked);
}

#[test]
fn missing_clock_is_unverifiable_and_bad_clock_is_invalid() {
    let mut i = good();
    i.now_unix = None;
    assert_eq!(verify(&i).verdict, Verdict::Unverifiable);
    i.now_unix = Some(4_102_444_800); // year 2100: the VCEK has expired
    assert_invalid(&verify(&i), &["certificate-validity"]);
    i.now_unix = Some(1_000_000_000); // year 2001: nothing was issued yet
    assert_invalid(&verify(&i), &["certificate-validity"]);
}

#[test]
fn flipped_measurement_bit_fails_signature_and_measurement() {
    let r = verify(&tampered_report(0x90 + 5, 0x01));
    assert_invalid(&r, &["report-signature", "measurement"]);
}

#[test]
fn flipped_report_data_bit_fails_signature() {
    // The altered key must not be released, and the TLS hash check also catches it.
    let r = verify(&tampered_report(0x50 + 40, 0x80));
    assert_invalid(&r, &["report-signature"]);
    let r = verify(&tampered_report(0x50 + 3, 0x01));
    assert_invalid(&r, &["report-signature", "tls-key-binding"]);
}

#[test]
fn flipped_policy_bit_fails_signature() {
    assert_invalid(&verify(&tampered_report(0x08 + 2, 0x10)), &["report-signature", "policy"]); // sets DEBUG (bit 20)
    assert_invalid(&verify(&tampered_report(0x08 + 2, 0x08)), &["report-signature", "policy"]); // sets MIGRATE_MA (bit 19)
}

#[test]
fn flipped_tcb_bit_fails_signature_and_vcek_match() {
    assert_invalid(&verify(&tampered_report(0x180 + 7, 0x01)), &["report-signature", "vcek-matches-report"]);
}

#[test]
fn flipped_signature_bit_fails_signature() {
    assert_invalid(&verify(&tampered_report(0x2A0 + 1, 0x01)), &["report-signature"]);
}

#[test]
fn report_for_another_chip_fails_vcek_match() {
    assert_invalid(&verify(&tampered_report(0x1A0 + 7, 0x01)), &["vcek-matches-report", "report-signature"]);
}

#[test]
fn vcek_of_another_chip_fails() {
    // Change one byte of the hardware ID inside the VCEK: it no longer names
    // this chip (and its own signature from the ASK no longer holds).
    let report = sample_report();
    let mut vcek = fixture("genoa-certs/vcek.der");
    let at = vcek.windows(64).position(|w| w == &report[0x1A0..0x1E0]).expect("hwid is in the VCEK");
    vcek[at + 10] ^= 1;
    let mut i = good();
    i.vcek = Some(vcek);
    assert_invalid(&verify(&i), &["vcek-matches-report", "amd-chain"]);
}

#[test]
fn ask_not_signed_by_pinned_ark_fails() {
    let mut i = good();
    let chain = i.cert_chain.as_mut().unwrap();
    let last = chain[0].len() - 1;
    chain[0][last] ^= 1; // the ASK's signature
    assert_invalid(&verify(&i), &["amd-chain"]);
}

#[test]
fn unpinned_root_is_refused() {
    let mut i = good();
    let chain = i.cert_chain.as_mut().unwrap();
    let last = chain[1].len() - 1;
    chain[1][last] ^= 1; // a root that is not AMD's pinned ARK
    assert_invalid(&verify(&i), &["amd-chain"]);
}

#[test]
fn chain_of_another_product_line_fails() {
    let milan = pem::certificates(std::str::from_utf8(&fixture("amd/Milan.cert_chain.pem")).unwrap()).unwrap();
    let mut i = good();
    i.cert_chain = Some(milan);
    assert_invalid(&verify(&i), &["amd-chain"]);
}

#[test]
fn unknown_format_is_refused() {
    let mut i = good();
    i.evidence = envelope("https://tinfoil.sh/predicate/sev-snp-guest/v3", "AAAA");
    let r = verify(&i);
    assert_invalid(&r, &["evidence-format"]);
    assert_eq!(outcome(&r, "report-signature"), Outcome::NotChecked);
}

#[test]
fn truncated_report_is_refused() {
    let report = sample_report();
    let mut i = good();
    i.evidence = envelope_for(&report[..1000]);
    assert_invalid(&verify(&i), &["report-format"]);
}

#[test]
fn gzip_garbage_is_refused() {
    let mut i = good();
    i.evidence = envelope(tinfoil::FORMAT_SNP_V2, &STANDARD.encode(b"this is not a gzip file at all, just text"));
    assert_invalid(&verify(&i), &["evidence-format"]);
    // Right header, damaged body.
    let mut g = gzip_stored(&sample_report());
    let mid = g.len() / 2;
    g[mid] ^= 0xff;
    i.evidence = envelope(tinfoil::FORMAT_SNP_V2, &STANDARD.encode(g));
    assert_invalid(&verify(&i), &["evidence-format"]);
    // Not base64, and not JSON.
    i.evidence = envelope(tinfoil::FORMAT_SNP_V2, "!!!not base64!!!");
    assert_invalid(&verify(&i), &["evidence-format"]);
    i.evidence = b"<html>".to_vec();
    assert_invalid(&verify(&i), &["evidence-format"]);
}

#[test]
fn wrong_tls_key_or_hpke_file_fails() {
    let mut i = good();
    i.tls_key_sha256.as_mut().unwrap()[0] ^= 1;
    assert_invalid(&verify(&i), &["tls-key-binding"]);
    let mut i = good();
    i.hpke_keys.as_mut().unwrap()[10] ^= 1;
    assert_invalid(&verify(&i), &["hpke-keys-match"]);
}

#[test]
fn badly_sized_inputs_claim_nothing() {
    let mut i = good();
    i.expected_measurement = Some(vec![0; 10]);
    assert_eq!(verify(&i).verdict, Verdict::Unverifiable);
    let mut i = good();
    i.tls_key_sha256 = Some(vec![0; 5]);
    assert_eq!(verify(&i).verdict, Verdict::Unverifiable);
}

#[test]
fn optional_inputs_missing_still_verifies_with_not_checked_notes() {
    let mut i = good();
    i.tls_key_sha256 = None;
    i.hpke_keys = None;
    let r = verify(&i);
    assert_eq!(r.verdict, Verdict::Verified);
    assert_eq!(outcome(&r, "tls-key-binding"), Outcome::NotChecked);
    assert!(r.not_checked.iter().any(|n| n.starts_with("tls-key-binding:")));
}

#[test]
fn policy_refuses_debug_and_migration_agent_directly() {
    let base = sample_report();
    assert!(trust_verify_core::policy::check(&snp::parse(&base).unwrap()).is_ok());
    for bit in [19u32, 20] {
        let mut b = base.clone();
        let p = u64::from_le_bytes(b[8..16].try_into().unwrap()) | (1 << bit);
        b[8..16].copy_from_slice(&p.to_le_bytes());
        assert!(trust_verify_core::policy::check(&snp::parse(&b).unwrap()).is_err(), "bit {bit}");
    }
}

#[test]
fn embedded_arks_match_what_amd_kds_served() {
    for (a, file) in amd_chain::ARKS.iter().zip(["amd/Milan.cert_chain.pem", "genoa-certs/cert_chain.pem", "amd/Turin.cert_chain.pem"]) {
        let chain = pem::certificates(std::str::from_utf8(&fixture(file)).unwrap()).unwrap();
        assert_eq!(chain.last().unwrap().as_slice(), a.der, "{}", a.product);
    }
}

#[test]
fn result_json_has_the_documented_shape() {
    let v: serde_json::Value = serde_json::from_str(&verify(&good()).to_json()).unwrap();
    for k in ["chip", "provider", "verdict", "measurement", "hpke_public_key", "tls_key_sha256", "tcb", "checks", "not_checked"] {
        assert!(v.get(k).is_some(), "missing {k}");
    }
    assert_eq!(v["verdict"], "verified");
    assert_eq!(v["chip"], "amd-sev-snp");
    assert_eq!(v["checks"][0]["result"], "pass");
    let mut i = good();
    i.expected_measurement = None;
    let v: serde_json::Value = serde_json::from_str(&verify(&i).to_json()).unwrap();
    assert_eq!(v["verdict"], "unverifiable");
    assert!(v["hpke_public_key"].is_null() && v["tls_key_sha256"].is_null());
    assert!(v["checks"].as_array().unwrap().iter().any(|c| c["result"] == "not-checked"));
}

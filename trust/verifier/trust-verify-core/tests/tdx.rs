//! Intel TDX checker tests (Deferred D20, ADR 0012) on the real Phala and NEAR AI samples (fetched 2026-11-27
//! 10:41 UTC) with Intel PCS collateral fetched the same day (tests/fixtures/README.md). Every tampered input
//! must fail the check that names the damage, and no key may be returned unless the verdict is `verified`.

use serde_json::{Value, json};
use trust_verify_core::result::{Outcome, Verdict, VerifyResult};
use trust_verify_core::tdx::{self, Expected, Target, TdxInputs, TdxProvider};

/// 2026-11-27 17:00 UTC: after the collateral was fetched (14:37 to 15:45 UTC), well before its next-update dates.
const NOW: i64 = 1_795_798_800;

fn fixture(p: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/tdx/{p}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn phala() -> TdxInputs {
    TdxInputs {
        provider: TdxProvider::Phala,
        evidence: fixture("phala.aci-attestation.json"),
        target: Target::Default,
        collateral: Some(fixture("phala.collateral.json")),
        now_unix: Some(NOW),
        nonce: None,
        expected: Expected::default(),
        accept_tcb_status: vec![],
    }
}

fn near(target: Target) -> TdxInputs {
    let collateral = if target == Target::Gateway { "near-gateway.collateral.json" } else { "near-model.collateral.json" };
    TdxInputs {
        provider: TdxProvider::NearAi,
        evidence: fixture("near-ai.attestation-report.json"),
        target,
        collateral: Some(fixture(collateral)),
        now_unix: Some(NOW),
        nonce: None,
        expected: Expected::default(),
        accept_tcb_status: vec![],
    }
}

fn check<'a>(r: &'a VerifyResult, n: &str) -> &'a trust_verify_core::result::Check {
    r.checks.iter().find(|c| c.name == n).unwrap_or_else(|| panic!("no check {n}: {}", r.to_json()))
}
fn outcome(r: &VerifyResult, n: &str) -> Outcome {
    check(r, n).result
}
fn doc(i: &TdxInputs) -> Value {
    serde_json::from_slice(&i.evidence).unwrap()
}
fn with_doc(mut i: TdxInputs, v: &Value) -> TdxInputs {
    i.evidence = serde_json::to_vec(v).unwrap();
    i
}
fn quote_hex_path(i: &TdxInputs) -> Vec<&'static str> {
    match (i.provider, i.target) {
        (TdxProvider::Phala, _) => vec!["attestation", "evidence", "quote"],
        (_, Target::Gateway) => vec!["gateway_attestation", "intel_quote"],
        _ => vec!["model_attestations", "0", "intel_quote"],
    }
}
fn edit_quote(i: TdxInputs, at: usize) -> TdxInputs {
    let mut d = doc(&i);
    let mut slot = &mut d;
    for k in quote_hex_path(&i) {
        slot = if let Ok(n) = k.parse::<usize>() { &mut slot[n] } else { &mut slot[k] };
    }
    let mut q = hex::decode(slot.as_str().unwrap()).unwrap();
    q[at] ^= 1;
    *slot = json!(hex::encode(q));
    with_doc(i, &d)
}

/// The measurements the quote itself reports, as the caller's "expected" values. A real caller takes them from
/// a source it trusts (a reproducible build, a pinned value); here they stand in for that source.
fn expecting_what_the_quote_says(mut i: TdxInputs) -> TdxInputs {
    let info = tdx::verify(&i).tdx.expect("quote readable");
    let h = |s: &str| Some(hex::decode(s).unwrap());
    i.expected = Expected { mrtd: h(&info.mrtd), rtmr: [h(&info.rtmr[0]), h(&info.rtmr[1]), h(&info.rtmr[2]), h(&info.rtmr[3])] };
    i
}

/// Offsets inside a TDX quote v4 (Intel TDX DCAP quoting library API, section A.3): header 48 bytes, then the TD
/// report body: tee_tcb_svn 16, mr_seam 48, mr_signer_seam 48, seam_attributes 8, td_attributes 8, xfam 8, mr_td 48, ...
const TD_ATTRIBUTES: usize = 48 + 16 + 48 + 48 + 8;
const MR_TD: usize = TD_ATTRIBUTES + 8 + 8;
const REPORT_DATA: usize = 48 + 584 - 64;
const QUOTE_SIGNATURE: usize = 48 + 584 + 4 + 5;

// --- the real samples ----------------------------------------------------------------------------

#[test]
fn phala_sample_verifies_against_intel_with_expected_measurements() {
    let r = tdx::verify(&expecting_what_the_quote_says(phala()));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(r.chip, "intel-tdx");
    assert_eq!(r.provider, "phala");
    for n in ["evidence-format", "quote-format", "intel-quote", "tcb-status", "collateral-freshness", "td-policy", "measurement", "event-log-replay", "report-data-binding", "keyset-expiry"] {
        assert_eq!(outcome(&r, n), Outcome::Pass, "{n}: {}", check(&r, n).detail);
    }
    // The unchallenged quote proves no freshness; the result says so rather than passing it.
    assert_eq!(outcome(&r, "freshness"), Outcome::NotChecked);
    assert!(r.not_checked.iter().any(|n| n.starts_with("freshness:")));
    let t = r.tdx.as_ref().unwrap();
    assert_eq!(t.quote_version, 4);
    assert_eq!(t.fmspc.as_deref(), Some("20a06f000000"));
    assert_eq!(t.tcb_status.as_deref(), Some("UpToDate"));
    assert_eq!(t.mrtd.len(), 96);
    assert_eq!(t.rtmr.len(), 4);
    assert_eq!(r.measurement.as_deref(), Some(t.mrtd.as_str()));
    // The keys leave the checker only now, and are exactly the keyset the quote bound.
    let keys = t.bound_keys.as_ref().expect("keyset returned when verified");
    assert_eq!(keys["receipt_signing_keys"].as_array().unwrap().len(), 1);
    assert_eq!(r.hpke_public_key, None);
    // The JSON carries the TDX object; an AMD result does not.
    let j: Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(j["chip"], "intel-tdx");
    assert!(j["tdx"]["mrtd"].is_string());
}

#[test]
fn without_expected_measurements_nothing_is_claimed_and_no_keys_leave() {
    let r = tdx::verify(&phala());
    assert_eq!(r.verdict, Verdict::Unverifiable);
    assert_eq!(outcome(&r, "measurement"), Outcome::NotChecked);
    assert!(r.tdx.as_ref().unwrap().bound_keys.is_none());
    assert!(r.not_checked.iter().any(|n| n.starts_with("measurement:")));
}

#[test]
fn near_ai_gateway_and_model_quotes_each_verify() {
    for (target, fmspc, binds) in [(Target::Gateway, "70a06d070000", "gateway"), (Target::Default, "90c06f000000", "model"), (Target::Model(0), "90c06f000000", "model")] {
        let r = tdx::verify(&expecting_what_the_quote_says(near(target)));
        assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
        assert_eq!(r.provider, "near-ai");
        assert_eq!(r.tdx.as_ref().unwrap().fmspc.as_deref(), Some(fmspc));
        assert_eq!(r.tdx.as_ref().unwrap().target, binds);
        assert_eq!(outcome(&r, "event-log-replay"), Outcome::Pass, "{}", check(&r, "event-log-replay").detail);
        assert_eq!(outcome(&r, "report-data-binding"), Outcome::Pass);
        assert_eq!(r.tdx.as_ref().unwrap().bound_keys.as_ref().unwrap()["signing_algo"], "ed25519");
    }
}

#[test]
fn near_nonce_is_freshness_only_when_it_is_yours() {
    let d = doc(&near(Target::Default));
    let echoed = d["model_attestations"][0]["request_nonce"].as_str().unwrap().to_string();
    let mut i = near(Target::Default);
    i.nonce = Some(echoed.clone());
    assert_eq!(outcome(&tdx::verify(&i), "freshness"), Outcome::Pass);
    i.nonce = Some("00".repeat(32));
    let r = tdx::verify(&i);
    assert_eq!(outcome(&r, "freshness"), Outcome::Fail);
    assert_eq!(r.verdict, Verdict::Invalid);
}

// --- tampering: each damaged piece fails the check that names it ----------------------------------

#[test]
fn a_changed_quote_byte_fails_the_intel_check_and_returns_no_keys() {
    for at in [MR_TD + 5, TD_ATTRIBUTES, REPORT_DATA + 3, QUOTE_SIGNATURE + 10] {
        let r = tdx::verify(&expecting_what_the_quote_says(edit_quote(phala(), at)));
        assert_eq!(outcome(&r, "intel-quote"), Outcome::Fail, "offset {at}");
        assert_eq!(r.verdict, Verdict::Invalid);
        assert!(r.tdx.unwrap().bound_keys.is_none());
    }
    // Flipping the debug attribute also trips the policy check on its own.
    let r = tdx::verify(&edit_quote(phala(), TD_ATTRIBUTES));
    assert_eq!(outcome(&r, "td-policy"), Outcome::Fail);
}

#[test]
fn a_changed_header_is_a_format_failure() {
    // Byte 4 is the TEE type: 0x81 becomes 0x80, which is not TDX.
    let r = tdx::verify(&edit_quote(phala(), 4));
    assert_eq!(outcome(&r, "quote-format"), Outcome::Fail);
    assert_eq!(r.verdict, Verdict::Invalid);
}

#[test]
fn a_changed_expected_measurement_fails_the_measurement_check() {
    for which in 0..5 {
        let mut i = expecting_what_the_quote_says(phala());
        let slot = if which == 0 { &mut i.expected.mrtd } else { &mut i.expected.rtmr[which - 1] };
        slot.as_mut().unwrap()[0] ^= 1;
        let r = tdx::verify(&i);
        assert_eq!(outcome(&r, "measurement"), Outcome::Fail, "register {which}");
        assert_eq!(r.verdict, Verdict::Invalid);
        assert!(r.tdx.unwrap().bound_keys.is_none());
    }
    let mut i = phala();
    i.expected.mrtd = Some(vec![0; 47]);
    assert_eq!(outcome(&tdx::verify(&i), "measurement"), Outcome::NotChecked);
}

#[test]
fn collateral_for_another_platform_or_missing_collateral_does_not_verify() {
    let mut i = phala();
    i.collateral = Some(fixture("near-model.collateral.json")); // a different FMSPC
    assert_eq!(outcome(&tdx::verify(&i), "intel-quote"), Outcome::Fail);
    i.collateral = Some(b"{}".to_vec());
    assert_eq!(outcome(&tdx::verify(&i), "intel-quote"), Outcome::Fail);
    i.collateral = None;
    let r = tdx::verify(&i);
    assert_eq!(outcome(&r, "intel-quote"), Outcome::NotChecked);
    assert_eq!(outcome(&r, "tcb-status"), Outcome::NotChecked);
    assert_eq!(r.verdict, Verdict::Unverifiable);
}

#[test]
fn a_tampered_collateral_signature_or_crl_fails() {
    let mut c: Value = serde_json::from_slice(&fixture("phala.collateral.json")).unwrap();
    let flip = |c: &mut Value, k: &str| {
        let mut b = hex::decode(c[k].as_str().unwrap()).unwrap();
        let n = b.len() - 5;
        b[n] ^= 1;
        c[k] = json!(hex::encode(b));
    };
    for field in ["tcb_info_signature", "qe_identity_signature", "pck_crl", "root_ca_crl"] {
        let mut t = c.clone();
        flip(&mut t, field);
        let mut i = phala();
        i.collateral = Some(serde_json::to_vec(&t).unwrap());
        assert_eq!(outcome(&tdx::verify(&i), "intel-quote"), Outcome::Fail, "{field}");
    }
    // A changed TCB info body breaks its signature too.
    let body = c["tcb_info"].as_str().unwrap().replace("\"UpToDate\"", "\"UpToDat3\"");
    c["tcb_info"] = json!(body);
    let mut i = phala();
    i.collateral = Some(serde_json::to_vec(&c).unwrap());
    assert_eq!(outcome(&tdx::verify(&i), "intel-quote"), Outcome::Fail);
}

#[test]
fn time_outside_the_collateral_never_passes() {
    let mut i = phala();
    i.now_unix = Some(1_799_000_000); // 2027-01-02: past the collateral's next-update dates (27 Dec 2026)
    let r = tdx::verify(&i);
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert!(outcome(&r, "intel-quote") == Outcome::Fail || outcome(&r, "collateral-freshness") == Outcome::Fail);
    i.now_unix = Some(1_700_000_000); // 2023, before the collateral was issued
    assert_eq!(tdx::verify(&i).verdict, Verdict::Invalid);
    i.now_unix = None;
    let r = tdx::verify(&i);
    assert_eq!(outcome(&r, "intel-quote"), Outcome::NotChecked);
    assert_eq!(r.verdict, Verdict::Unverifiable);
}

// --- provider-specific REPORT_DATA --------------------------------------------------------------

#[test]
fn phala_keyset_must_be_the_one_the_quote_binds() {
    // A different key in the keyset: its digest no longer matches.
    let mut d = doc(&phala());
    d["attestation"]["workload_keyset"]["tls_public_keys"][0]["spki_sha256"] = json!("00".repeat(32));
    let r = tdx::verify(&with_doc(phala(), &d));
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::Fail, "{}", check(&r, "report-data-binding").detail);
    assert_eq!(r.verdict, Verdict::Invalid);
    // A different digest string: the keyset is not the one it names.
    let mut d = doc(&phala());
    d["workload_keyset_digest"] = json!(format!("sha256:{}", "ab".repeat(32)));
    assert_eq!(outcome(&tdx::verify(&with_doc(phala(), &d)), "report-data-binding"), Outcome::Fail);
    // A missing keyset.
    let mut d = doc(&phala());
    d["attestation"].as_object_mut().unwrap().remove("workload_keyset");
    assert_eq!(outcome(&tdx::verify(&with_doc(phala(), &d)), "report-data-binding"), Outcome::Fail);
}

#[test]
fn phala_nonce_rules() {
    // The sample was fetched without a nonce, so asking for freshness fails: the quote binds a null nonce.
    let mut i = phala();
    i.nonce = Some("ab".repeat(32));
    let r = tdx::verify(&i);
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::Fail);
    assert!(check(&r, "report-data-binding").detail.contains("no nonce"), "{}", check(&r, "report-data-binding").detail);
    // A nonce that is not 64 lowercase hex characters is refused before any hashing.
    for bad in ["ab", &"AB".repeat(32), &"zz".repeat(32)] {
        i.nonce = Some(bad.to_string());
        assert_eq!(outcome(&tdx::verify(&i), "report-data-binding"), Outcome::Fail);
    }
}

#[test]
fn phala_expired_keyset_fails_its_own_check() {
    let mut i = phala();
    i.now_unix = Some(1_798_100_000); // after the keyset's not_after (1798096895)
    assert_eq!(outcome(&tdx::verify(&i), "keyset-expiry"), Outcome::Fail);
    i.now_unix = None;
    assert_eq!(outcome(&tdx::verify(&i), "keyset-expiry"), Outcome::NotChecked);
}

#[test]
fn near_binding_names_what_is_wrong() {
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut d = doc(&near(Target::Default));
        f(&mut d["model_attestations"][0]);
        tdx::verify(&with_doc(near(Target::Default), &d))
    };
    let r = edit(&|o| o["signing_address"] = json!("00".repeat(32)));
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::Fail);
    let r = edit(&|o| o["request_nonce"] = json!("11".repeat(32)));
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::Fail);
    let r = edit(&|o| { o.as_object_mut().unwrap().remove("signing_address"); });
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::Fail);
    // The ecdsa padding rule is not implemented: not judged, so the verdict is unverifiable, never a pass.
    let r = edit(&|o| o["signing_algo"] = json!("ecdsa"));
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::NotChecked);
    assert_eq!(r.verdict, Verdict::Unverifiable);
    // The TLS-fingerprint mode hashes the address with the fingerprint: this sample has none, so adding one must break the binding.
    let r = edit(&|o| o["tls_cert_fingerprint"] = json!("ab".repeat(32)));
    assert_eq!(outcome(&r, "report-data-binding"), Outcome::Fail);
}

// --- the event log ------------------------------------------------------------------------------

#[test]
fn a_changed_event_log_does_not_replay() {
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut d = doc(&phala());
        // The sample carries the log as a JSON string; edit it as the array it holds (the reader takes either form).
        let slot = &mut d["attestation"]["evidence"]["event_log"];
        if let Some(text) = slot.as_str() {
            *slot = serde_json::from_str(text).unwrap();
        }
        f(slot);
        tdx::verify(&with_doc(phala(), &d))
    };
    // A boot event's digest.
    let r = edit(&|l| l[0]["digest"] = json!("00".repeat(48)));
    assert_eq!(outcome(&r, "event-log-replay"), Outcome::Fail);
    assert_eq!(r.verdict, Verdict::Invalid);
    // A runtime event's payload (its digest is the hash of its fields).
    let r = edit(&|l| { let n = l.as_array().unwrap().len() - 1; l[n]["event_payload"] = json!("00"); });
    assert_eq!(outcome(&r, "event-log-replay"), Outcome::Fail);
    // A dropped event.
    let r = edit(&|l| { l.as_array_mut().unwrap().remove(5); });
    assert_eq!(outcome(&r, "event-log-replay"), Outcome::Fail);
    // No log at all: not checked (the log is evidence about a boot, not required for the verdict).
    let r = edit(&|l| *l = Value::Null);
    assert_eq!(outcome(&r, "event-log-replay"), Outcome::NotChecked);
}

// --- reading the evidence -----------------------------------------------------------------------

#[test]
fn unreadable_or_mismatched_evidence_is_a_format_failure() {
    let mut i = phala();
    i.evidence = b"not json".to_vec();
    let r = tdx::verify(&i);
    assert_eq!(outcome(&r, "evidence-format"), Outcome::Fail);
    assert_eq!(outcome(&r, "quote-format"), Outcome::NotChecked);
    assert_eq!(r.verdict, Verdict::Invalid);
    let mut i = phala();
    i.target = Target::Gateway; // Phala has one quote
    assert_eq!(outcome(&tdx::verify(&i), "evidence-format"), Outcome::Fail);
    let mut i = near(Target::Model(7)); // no such model
    i.collateral = None;
    assert_eq!(outcome(&tdx::verify(&i), "evidence-format"), Outcome::Fail);
    // NEAR evidence given to the Phala reader, and the reverse.
    let mut i = phala();
    i.evidence = fixture("near-ai.attestation-report.json");
    assert_eq!(outcome(&tdx::verify(&i), "evidence-format"), Outcome::Fail);
    // A quote that is not hex, or not a quote.
    let mut d = doc(&phala());
    d["attestation"]["evidence"]["quote"] = json!("zz");
    assert_eq!(outcome(&tdx::verify(&with_doc(phala(), &d)), "evidence-format"), Outcome::Fail);
    d["attestation"]["evidence"]["quote"] = json!("0400");
    assert_eq!(outcome(&tdx::verify(&with_doc(phala(), &d)), "quote-format"), Outcome::Fail);
}

// --- the JSON request (what the WebAssembly front end takes) -------------------------------------

#[test]
fn the_json_request_runs_the_tdx_checker_and_refuses_typos() {
    let i = expecting_what_the_quote_says(phala());
    let req = json!({
        "provider": "phala",
        "evidence": String::from_utf8(i.evidence.clone()).unwrap(),
        "collateral_json": String::from_utf8(i.collateral.clone().unwrap()).unwrap(),
        "now_unix": NOW,
        "expected_mrtd": hex::encode(i.expected.mrtd.as_ref().unwrap()),
        "expected_rtmr0": hex::encode(i.expected.rtmr[0].as_ref().unwrap()),
    });
    let out: Value = serde_json::from_slice(&trust_verify_core::request::run(req.to_string().as_bytes())).unwrap();
    assert_eq!(out["chip"], "intel-tdx");
    assert_eq!(out["verdict"], "verified");
    assert!(out["tdx"]["bound_keys"]["receipt_signing_keys"].is_array());
    let mut bad = req.clone();
    bad["colateral_json"] = json!("x");
    let out: Value = serde_json::from_slice(&trust_verify_core::request::run(bad.to_string().as_bytes())).unwrap();
    assert_eq!(out["chip"], "intel-tdx");
    assert_eq!(out["verdict"], "unverifiable");
    assert_eq!(out["checks"][0]["name"], "inputs");
    let mut bad = req.clone();
    bad["expected_mrtd"] = json!("zz");
    let out: Value = serde_json::from_slice(&trust_verify_core::request::run(bad.to_string().as_bytes())).unwrap();
    assert_eq!(out["checks"][0]["name"], "inputs");
    // The AMD path is untouched: a Tinfoil request still answers as AMD.
    let out: Value = serde_json::from_slice(&trust_verify_core::request::run(br#"{"provider":"tinfoil","evidence":"x"}"#)).unwrap();
    assert_eq!(out["chip"], "amd-sev-snp");
    assert!(out.get("tdx").is_none());
}

// --- canonical JSON (RFC 8785) ------------------------------------------------------------------

#[test]
fn jcs_sorts_by_utf16_and_escapes_minimally_and_refuses_floats() {
    let v = json!({"b": 1, "a": [true, null, "x\"y\n"], "\u{20ac}": "\u{e9}", "\u{1f600}": 2, "\u{ff5e}": 3});
    // UTF-16 order: "a" "b" then U+20AC, U+FF5E (BMP) before U+1F600 (surrogates D83D DE00 sort before U+FF5E? no: D83D < FF5E).
    assert_eq!(tdx::jcs(&v).unwrap(), "{\"a\":[true,null,\"x\\\"y\\n\"],\"b\":1,\"\u{20ac}\":\"\u{e9}\",\"\u{1f600}\":2,\"\u{ff5e}\":3}");
    assert!(tdx::jcs(&json!({"n": 1.5})).is_err());
    assert_eq!(tdx::jcs(&json!({"n": -7, "m": 18446744073709551615u64})).unwrap(), "{\"m\":18446744073709551615,\"n\":-7}");
}

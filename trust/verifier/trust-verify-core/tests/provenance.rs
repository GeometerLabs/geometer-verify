//! Release-provenance tests on the real Tinfoil bundle (confidential-model-router
//! v0.0.179, fetched 2026-11-27, see tests/fixtures/README.md) and the Sigstore
//! public-good trusted root. Tampered variants must fail with the step named.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use trust_verify_core::provenance::{self, TRUSTED_ROOT, verify_bundle, verify_bundle_with_root};
use trust_verify_core::result::{Outcome, Verdict, VerifyResult};
use trust_verify_core::{Inputs, Provider, pem, tinfoil, verify};

const REPO: &str = "tinfoilsh/confidential-model-router";
const NOW: i64 = 1_795_780_800;

fn fixture(p: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{p}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}
fn bundle() -> Value {
    serde_json::from_slice(&fixture("sigstore/bundle.json")).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn step_of(r: Result<provenance::Provenance, provenance::ProvError>) -> &'static str {
    r.expect_err("must fail").step
}

#[test]
fn real_bundle_verifies_and_gives_the_measurement() {
    let p = verify_bundle(&bytes(&bundle()), REPO).expect("real bundle verifies");
    assert_eq!(p.repository, REPO);
    assert_eq!(p.source_ref, "refs/tags/v0.0.179");
    assert_eq!(p.source_commit, "0f1270114bd6066772a83540b8a491c0450b6e0d");
    assert_eq!(p.predicate_type, provenance::TINFOIL_PREDICATE);
    assert_eq!(p.signed_at, 1_795_036_195);
    // The measurement equals the one in the published tinfoil-deployment.json and in the live report.
    let report = tinfoil::decode(&fixture("tinfoil/attestation.json")).unwrap();
    assert_eq!(p.snp_measurement, hex::encode(&report[0x90..0xC0]));
    let dep: Value = serde_json::from_slice(&fixture("sigstore/tinfoil-deployment.json")).unwrap();
    assert_eq!(p.snp_measurement, dep["snp_measurement"].as_str().unwrap());
}

#[test]
fn embedded_trusted_root_matches_its_pin() {
    use sha2::{Digest, Sha256};
    assert_eq!(hex::encode(Sha256::digest(TRUSTED_ROOT)), provenance::TRUSTED_ROOT_SHA256);
    assert_eq!(TRUSTED_ROOT, fixture("sigstore/trusted_root.json").as_slice());
}

#[test]
fn tampered_payload_fails() {
    let mut b = bundle();
    let mut st: Value = serde_json::from_slice(&STANDARD.decode(b["dsseEnvelope"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    st["predicate"]["snp_measurement"] = json!("00".repeat(48));
    b["dsseEnvelope"]["payload"] = json!(STANDARD.encode(serde_json::to_vec(&st).unwrap()));
    // Caught first by the log: the logged payload hash no longer matches.
    assert_eq!(step_of(verify_bundle(&bytes(&b), REPO)), "transparency-log");
}

#[test]
fn tampered_envelope_signature_fails() {
    let mut b = bundle();
    let mut sig = STANDARD.decode(b["dsseEnvelope"]["signatures"][0]["sig"].as_str().unwrap()).unwrap();
    let n = sig.len() - 2;
    sig[n] ^= 1;
    b["dsseEnvelope"]["signatures"][0]["sig"] = json!(STANDARD.encode(sig));
    assert_eq!(step_of(verify_bundle(&bytes(&b), REPO)), "transparency-log");
}

#[test]
fn wrong_repository_fails_on_identity() {
    assert_eq!(step_of(verify_bundle(&bytes(&bundle()), "tinfoilsh/other-repo")), "identity");
    assert_eq!(step_of(verify_bundle(&bytes(&bundle()), "evil/confidential-model-router")), "identity");
    assert_eq!(step_of(verify_bundle(&bytes(&bundle()), "not-a-repo")), "identity");
}

#[test]
fn leaf_from_another_root_fails() {
    // A trusted root whose only CA is not Fulcio's (AMD's roots stand in): the leaf cannot chain to it.
    let mut root: Value = serde_json::from_slice(TRUSTED_ROOT).unwrap();
    let ark = |f: &str| STANDARD.encode(fixture(f));
    root["certificateAuthorities"] = json!([{
        "validFor": {"start": "2022-04-13T20:06:15Z"},
        "certChain": {"certificates": [
            {"rawBytes": ark("../../src/ark/Genoa.der")},
            {"rawBytes": ark("../../src/ark/Milan.der")}
        ]}
    }]);
    assert_eq!(step_of(verify_bundle_with_root(&bytes(&bundle()), REPO, &bytes(&root))), "certificate-chain");
}

#[test]
fn no_authority_valid_at_signing_time_fails() {
    let mut root: Value = serde_json::from_slice(TRUSTED_ROOT).unwrap();
    // Keep only the 2021-2022 CA; the bundle was signed in 2026.
    let first = root["certificateAuthorities"][0].clone();
    root["certificateAuthorities"] = json!([first]);
    assert_eq!(step_of(verify_bundle_with_root(&bytes(&bundle()), REPO, &bytes(&root))), "certificate-chain");
}

#[test]
fn broken_signed_entry_timestamp_fails() {
    let mut b = bundle();
    let tl = &mut b["verificationMaterial"]["tlogEntries"][0];
    let mut set = STANDARD.decode(tl["inclusionPromise"]["signedEntryTimestamp"].as_str().unwrap()).unwrap();
    let n = set.len() - 3;
    set[n] ^= 1;
    tl["inclusionPromise"]["signedEntryTimestamp"] = json!(STANDARD.encode(set));
    assert_eq!(step_of(verify_bundle(&bytes(&b), REPO)), "transparency-log");
}

#[test]
fn changed_log_time_or_missing_promise_fails() {
    let mut b = bundle();
    b["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = json!("1795036196");
    assert_eq!(step_of(verify_bundle(&bytes(&b), REPO)), "transparency-log");
    let mut b = bundle();
    b["verificationMaterial"]["tlogEntries"][0].as_object_mut().unwrap().remove("inclusionPromise");
    assert_eq!(step_of(verify_bundle(&bytes(&b), REPO)), "transparency-log");
}

#[test]
fn unknown_log_and_garbage_fail() {
    let mut b = bundle();
    b["verificationMaterial"]["tlogEntries"][0]["logId"]["keyId"] = json!(STANDARD.encode([7u8; 32]));
    assert_eq!(step_of(verify_bundle(&bytes(&b), REPO)), "transparency-log");
    assert_eq!(step_of(verify_bundle(b"{}", REPO)), "bundle");
    assert_eq!(step_of(verify_bundle(b"nope", REPO)), "bundle");
}

// --- wired into the whole check ---------------------------------------------

fn full(measurement: Option<Vec<u8>>, bundle_bytes: Option<Vec<u8>>, repo: Option<&str>) -> VerifyResult {
    let chain = pem::certificates(std::str::from_utf8(&fixture("genoa-certs/cert_chain.pem")).unwrap()).unwrap();
    verify(&Inputs {
        provider: Provider::Tinfoil,
        evidence: fixture("tinfoil/attestation.json"),
        cert_chain: Some(chain),
        vcek: Some(fixture("genoa-certs/vcek.der")),
        expected_measurement: measurement,
        bundle: bundle_bytes,
        expected_repo: repo.map(String::from),
        tls_key_sha256: None,
        hpke_keys: None,
        now_unix: Some(NOW),
    })
}
fn outcome(r: &VerifyResult, n: &str) -> Outcome {
    r.checks.iter().find(|c| c.name == n).unwrap().result
}

#[test]
fn bundle_replaces_a_hard_coded_measurement() {
    let r = full(None, Some(fixture("sigstore/bundle.json")), Some(REPO));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(outcome(&r, "release-provenance"), Outcome::Pass);
    assert_eq!(outcome(&r, "measurement"), Outcome::Pass);
    let p = r.provenance.as_ref().unwrap();
    assert_eq!(p.repository, REPO);
    assert!(r.hpke_public_key.is_some());
}

#[test]
fn raw_measurement_alone_leaves_provenance_not_checked() {
    let m = tinfoil::decode(&fixture("tinfoil/attestation.json")).unwrap()[0x90..0xC0].to_vec();
    let r = full(Some(m), None, None);
    assert_eq!(r.verdict, Verdict::Verified);
    assert_eq!(outcome(&r, "release-provenance"), Outcome::NotChecked);
    assert!(r.provenance.is_none());
}

#[test]
fn wrong_repo_makes_the_whole_result_invalid() {
    let r = full(None, Some(fixture("sigstore/bundle.json")), Some("tinfoilsh/other"));
    assert_eq!(r.verdict, Verdict::Invalid);
    assert_eq!(outcome(&r, "release-provenance"), Outcome::Fail);
    assert_eq!(outcome(&r, "measurement"), Outcome::NotChecked);
    assert!(r.hpke_public_key.is_none() && r.provenance.is_none());
}

#[test]
fn bundle_without_repo_is_unverifiable() {
    let r = full(None, Some(fixture("sigstore/bundle.json")), None);
    assert_eq!(r.verdict, Verdict::Unverifiable);
}

#[test]
fn raw_and_attested_measurements_must_agree() {
    let mut m = tinfoil::decode(&fixture("tinfoil/attestation.json")).unwrap()[0x90..0xC0].to_vec();
    m[0] ^= 1;
    let r = full(Some(m), Some(fixture("sigstore/bundle.json")), Some(REPO));
    assert_eq!(r.verdict, Verdict::Invalid);
    assert_eq!(outcome(&r, "measurement"), Outcome::Fail);
}

#[test]
fn bundle_for_other_code_does_not_match_this_server() {
    // A genuine bundle whose measurement is not the report's: build it by
    // pointing at a report with another measurement is impossible without
    // re-signing, so check the converse: the real bundle against a report
    // whose measurement differs fails `measurement` (signature also fails).
    let mut report = tinfoil::decode(&fixture("tinfoil/attestation.json")).unwrap();
    report[0x90] ^= 1;
    let mut g = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    g.extend_from_slice(&(report.len() as u16).to_le_bytes());
    g.extend_from_slice(&(!(report.len() as u16)).to_le_bytes());
    g.extend_from_slice(&report);
    let crc = {
        let mut c = !0u32;
        for &b in &report {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        !c
    };
    g.extend_from_slice(&crc.to_le_bytes());
    g.extend_from_slice(&(report.len() as u32).to_le_bytes());
    let ev = format!("{{\"format\":\"{}\",\"body\":\"{}\"}}", tinfoil::FORMAT_SNP_V2, STANDARD.encode(g));
    let chain = pem::certificates(std::str::from_utf8(&fixture("genoa-certs/cert_chain.pem")).unwrap()).unwrap();
    let r = verify(&Inputs {
        provider: Provider::Tinfoil,
        evidence: ev.into_bytes(),
        cert_chain: Some(chain),
        vcek: Some(fixture("genoa-certs/vcek.der")),
        expected_measurement: None,
        bundle: Some(fixture("sigstore/bundle.json")),
        expected_repo: Some(REPO.into()),
        tls_key_sha256: None,
        hpke_keys: None,
        now_unix: Some(NOW),
    });
    assert_eq!(r.verdict, Verdict::Invalid);
    assert_eq!(outcome(&r, "measurement"), Outcome::Fail);
    assert_eq!(outcome(&r, "release-provenance"), Outcome::Pass);
}

// --- Rekor inclusion proof, checkpoint and embedded CT timestamp (Deferred D29) ------------------

fn tlog(b: &mut Value) -> &mut Value {
    &mut b["verificationMaterial"]["tlogEntries"][0]
}

#[test]
fn real_bundle_proves_inclusion_and_the_certificate_timestamp() {
    let p = verify_bundle(&bytes(&bundle()), REPO).unwrap();
    assert_eq!(p.log_inclusion, "verified");
    assert_eq!(p.certificate_timestamp, "verified");
    let r = full(None, Some(fixture("sigstore/bundle.json")), Some(REPO));
    assert_eq!(outcome(&r, "log-inclusion"), Outcome::Pass);
    assert_eq!(outcome(&r, "certificate-timestamp"), Outcome::Pass);
    assert!(!r.not_checked.iter().any(|n| n.starts_with("log-proof")));
}

#[test]
fn a_bundle_without_a_proof_is_still_verified_but_says_absent() {
    let mut b = bundle();
    tlog(&mut b).as_object_mut().unwrap().remove("inclusionProof");
    let p = verify_bundle(&bytes(&b), REPO).unwrap();
    assert_eq!(p.log_inclusion, "absent");
    let r = full(None, Some(bytes(&b)), Some(REPO));
    assert_eq!(outcome(&r, "log-inclusion"), Outcome::NotChecked);
    assert!(r.not_checked.iter().any(|n| n.starts_with("log-inclusion:")));
}

#[test]
fn each_tampered_proof_field_fails_the_log_step() {
    type Edit = Box<dyn Fn(&mut Value)>;
    let flip = |v: &Value| {
        let mut raw = STANDARD.decode(v.as_str().unwrap()).unwrap();
        raw[0] ^= 1;
        json!(STANDARD.encode(raw))
    };
    let cases: Vec<(&str, Edit)> = vec![
        ("a path hash", Box::new(move |b| { let h = &mut tlog(b)["inclusionProof"]["hashes"][3]; *h = flip(h); })),
        ("the last path hash", Box::new(move |b| { let h = &mut tlog(b)["inclusionProof"]["hashes"][24]; *h = flip(h); })),
        ("the root hash", Box::new(move |b| { let h = &mut tlog(b)["inclusionProof"]["rootHash"]; *h = flip(h); })),
        ("the proof's leaf index", Box::new(|b| tlog(b)["inclusionProof"]["logIndex"] = json!("3856505851"))),
        ("the proof's tree size", Box::new(|b| tlog(b)["inclusionProof"]["treeSize"] = json!("3856505858"))),
        ("a dropped path hash", Box::new(|b| { tlog(b)["inclusionProof"]["hashes"].as_array_mut().unwrap().pop(); })),
        ("an extra path hash", Box::new(|b| { let h = tlog(b)["inclusionProof"]["hashes"][0].clone(); tlog(b)["inclusionProof"]["hashes"].as_array_mut().unwrap().push(h); })),
        ("the checkpoint size line", Box::new(|b| { let e = tlog(b)["inclusionProof"]["checkpoint"]["envelope"].as_str().unwrap().replacen("3856505857", "3856505858", 1); tlog(b)["inclusionProof"]["checkpoint"]["envelope"] = json!(e); })),
        ("the checkpoint origin", Box::new(|b| { let e = tlog(b)["inclusionProof"]["checkpoint"]["envelope"].as_str().unwrap().replacen("rekor.sigstore.dev - ", "rekor.example.dev - ", 1); tlog(b)["inclusionProof"]["checkpoint"]["envelope"] = json!(e); })),
        ("the checkpoint signature", Box::new(|b| { let e = tlog(b)["inclusionProof"]["checkpoint"]["envelope"].as_str().unwrap().replacen("wNI9ajBFAiAX", "wNI9ajBFAiAY", 1); tlog(b)["inclusionProof"]["checkpoint"]["envelope"] = json!(e); })),
        ("a missing checkpoint", Box::new(|b| { tlog(b)["inclusionProof"].as_object_mut().unwrap().remove("checkpoint"); })),
        ("a checkpoint with no signature", Box::new(|b| { let e = tlog(b)["inclusionProof"]["checkpoint"]["envelope"].as_str().unwrap().split("\n\n").next().unwrap().to_string() + "\n\n"; tlog(b)["inclusionProof"]["checkpoint"]["envelope"] = json!(e); })),
    ];
    for (what, edit) in cases {
        let mut b = bundle();
        edit(&mut b);
        let e = verify_bundle(&bytes(&b), REPO).expect_err(what);
        assert_eq!(e.step, "transparency-log", "{what}: {}", e.why);
    }
}

#[test]
fn a_different_entry_body_is_not_in_the_tree() {
    // The signed entry timestamp covers the body, so change body and SET together is impossible; instead change
    // only the proof's index so the leaf hashes to a different position: covered above. Here the body's own hash
    // path is checked on its own with the pure function.
    let leaf = |b: &[u8]| { use sha2::{Digest, Sha256}; let mut h = Sha256::new(); h.update([0u8]); h.update(b); h.finalize().into() };
    let node = |l: &[u8], r: &[u8]| -> [u8; 32] { use sha2::{Digest, Sha256}; let mut h = Sha256::new(); h.update([1u8]); h.update(l); h.update(r); h.finalize().into() };
    // RFC 6962 MTH for n leaves: split at the largest power of two below n.
    fn mth(leaves: &[[u8; 32]], node: &dyn Fn(&[u8], &[u8]) -> [u8; 32]) -> [u8; 32] {
        if leaves.len() == 1 { return leaves[0]; }
        let k = leaves.len().next_power_of_two() / 2; // largest power of two below n
        node(&mth(&leaves[..k], node), &mth(&leaves[k..], node))
    }
    // The audit path of RFC 6962 section 2.1.1.
    fn path(m: usize, leaves: &[[u8; 32]], node: &dyn Fn(&[u8], &[u8]) -> [u8; 32]) -> Vec<[u8; 32]> {
        if leaves.len() == 1 { return vec![]; }
        let k = leaves.len().next_power_of_two() / 2; // largest power of two below n
        if m < k {
            let mut p = path(m, &leaves[..k], node);
            p.push(mth(&leaves[k..], node));
            p
        } else {
            let mut p = path(m - k, &leaves[k..], node);
            p.push(mth(&leaves[..k], node));
            p
        }
    }
    for n in 1..=21usize {
        let leaves: Vec<[u8; 32]> = (0..n).map(|i| leaf(format!("entry {i}").as_bytes())).collect();
        let root = mth(&leaves, &node);
        for m in 0..n {
            let p = path(m, &leaves, &node);
            assert_eq!(provenance::root_from_inclusion_proof(m as u64, n as u64, leaves[m], &p), Some(root), "n={n} m={m}");
            // A wrong leaf, a wrong index or a wrong length never reaches the root.
            assert_ne!(provenance::root_from_inclusion_proof(m as u64, n as u64, leaf(b"other"), &p), Some(root));
            if n > 1 {
                assert_ne!(provenance::root_from_inclusion_proof(((m + 1) % n) as u64, n as u64, leaves[m], &p), Some(root), "n={n} m={m}");
            }
            let mut longer = p.clone();
            longer.push([0; 32]);
            assert_eq!(provenance::root_from_inclusion_proof(m as u64, n as u64, leaves[m], &longer), None);
            if !p.is_empty() {
                assert_eq!(provenance::root_from_inclusion_proof(m as u64, n as u64, leaves[m], &p[..p.len() - 1]), None);
            }
        }
        assert_eq!(provenance::root_from_inclusion_proof(n as u64, n as u64, leaves[0], &[]), None);
    }
}

#[test]
fn the_certificate_timestamp_needs_the_right_ct_log_key() {
    // Swap the CT log's key for the Rekor key: the embedded SCT no longer verifies.
    let mut root: Value = serde_json::from_slice(TRUSTED_ROOT).unwrap();
    let rekor_key = root["tlogs"][0]["publicKey"]["rawBytes"].clone();
    for l in root["ctlogs"].as_array_mut().unwrap() {
        l["publicKey"]["rawBytes"] = rekor_key.clone();
    }
    let e = verify_bundle_with_root(&bytes(&bundle()), REPO, &bytes(&root)).unwrap_err();
    assert_eq!(e.step, "certificate-timestamp");
    assert!(e.why.contains("does not verify"), "{}", e.why);
    // No CT log listed at all: the timestamp cannot vouch.
    root["ctlogs"] = json!([]);
    let e = verify_bundle_with_root(&bytes(&bundle()), REPO, &bytes(&root)).unwrap_err();
    assert_eq!(e.step, "certificate-timestamp");
}

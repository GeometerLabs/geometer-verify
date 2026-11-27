//! Receipt file checks: the security stream's reference pack (vectors/receipts),
//! the tamper cases, and a committed export (tests/fixtures/receipts/export.json,
//! made by make.mts with the published test key) whose Sealed AI receipt carries
//! the real Tinfoil sample and AMD certificates, so the hardware evidence is
//! re-checked from the file alone.

use geo_contracts::json::{Json, parse, to_canonical};
use trust_verify_core::receipts::{self, Options, ReceiptsResult};
use trust_verify_core::result::{Outcome, Verdict};

fn vector(name: &str) -> Vec<u8> {
    let path = format!("{}/../../vectors/receipts/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn export() -> Vec<u8> {
    let path = format!("{}/tests/fixtures/receipts/export.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Wraps a pack and anchor as the receipt file the SDK exports (no blobs).
fn wrap(pack: &[u8], anchor: &[u8]) -> Vec<u8> {
    let pack: serde_json::Value = serde_json::from_slice(pack).unwrap();
    let anchor: serde_json::Value = serde_json::from_slice(anchor).unwrap();
    serde_json::json!({"format": "geometer.trust-receipts", "v": 1, "pack": pack, "anchor": anchor, "blobs": []}).to_string().into_bytes()
}

fn run(file: &[u8]) -> ReceiptsResult {
    receipts::check(file, &Options::default())
}

fn outcome(r: &ReceiptsResult, name: &str) -> Outcome {
    r.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}: {}", r.to_json())).result
}

fn evidence_outcome(r: &ReceiptsResult, seq: u64) -> Outcome {
    r.receipts.iter().find(|x| x.seq == seq).unwrap().checks.iter().find(|c| c.name == "evidence").unwrap().result
}

/// The export file as a JSON value, for editing a copy.
fn export_value() -> serde_json::Value {
    serde_json::from_slice(&export()).unwrap()
}

// ---------------------------------------------------------------- the reference vectors

#[test]
fn reference_pack_and_anchor_are_verified() {
    let r = run(&wrap(&vector("pack.json"), &vector("anchor.json")));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(r.integrity.as_ref().unwrap().state, "verified_against_checkpoint");
    assert_eq!(r.receipts.len(), 2);
    assert!(r.receipts.iter().all(|x| x.verdict == Verdict::Verified));
    assert_eq!(r.tenant.as_deref(), Some("gtr:22e2a5970d80b3142ac84a6b16f4aa5f8e91a87bd82b35dfff1697ddbb33aa4a"));
}

#[test]
fn reference_file_says_it_is_signed_with_the_test_key_and_does_not_claim_the_evidence() {
    let r = run(&wrap(&vector("pack.json"), &vector("anchor.json")));
    assert!(r.notes.iter().any(|n| n.starts_with("TEST KEY")));
    // The sealed receipt cites evidence the file does not carry: reported as not checked, never as a pass.
    assert_eq!(evidence_outcome(&r, 2), Outcome::NotChecked);
    assert_eq!((r.evidence_rechecked.rechecked, r.evidence_rechecked.not_rechecked), (0, 1));
    assert!(r.not_checked.iter().any(|n| n.contains("signer-identity")));
}

#[test]
fn a_changed_receipt_body_is_invalid() {
    let r = run(&wrap(&vector("pack-tampered.json"), &vector("anchor.json")));
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(outcome(&r, "pack-integrity"), Outcome::Fail);
    assert!(r.checks.iter().any(|c| c.detail.contains("entry 2")), "{}", r.to_json());
}

#[test]
fn a_pruned_pack_is_still_verified() {
    let r = run(&wrap(&vector("pack-pruned.json"), &vector("anchor.json")));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(r.receipts.len(), 1);
    assert_eq!(r.receipts[0].seq, 2);
}

#[test]
fn without_a_matching_anchor_nothing_is_claimed() {
    // An anchor for another ledger cannot vouch for this pack.
    let mut anchor: serde_json::Value = serde_json::from_slice(&vector("anchor.json")).unwrap();
    anchor["checkpoint"]["head"] = serde_json::json!(format!("sha256:{}", "0".repeat(64)));
    let r = run(&wrap(&vector("pack.json"), anchor.to_string().as_bytes()));
    assert_ne!(r.verdict, Verdict::Verified, "{}", r.to_json());
}

#[test]
fn an_older_anchor_does_not_vouch_for_later_entries() {
    // The anchor of checkpoint 2 with the pack of all three entries: geo-verify calls the first two verified
    // and the third an unanchored tail. A receipt file must be covered end to end, so nothing is claimed.
    let f = export_value();
    let anchor = serde_json::json!({
        "v": 1,
        "checkpoint": f["pack"]["checkpoints"][1].clone(),
        "public_key": f["anchor"]["public_key"].clone(),
        "key_log_head": f["anchor"]["key_log_head"].clone(),
        "note": "an older anchor",
    });
    let file = serde_json::json!({"format": "geometer.trust-receipts", "v": 1, "pack": f["pack"].clone(), "anchor": anchor, "blobs": []});
    let r = run(file.to_string().as_bytes());
    assert_eq!(r.verdict, Verdict::Unverifiable, "{}", r.to_json());
    assert_eq!(outcome(&r, "pack-integrity"), Outcome::NotChecked);
    assert!(r.checks.iter().any(|c| c.detail.contains("3 to 3")), "{}", r.to_json());
}

// ---------------------------------------------------------------- the fixed words and rules

fn body(i: usize) -> String {
    let pack: serde_json::Value = serde_json::from_slice(&vector("pack.json")).unwrap();
    pack["entries"][i]["body"].as_str().unwrap().to_string()
}

#[test]
fn the_reference_bodies_are_accepted() {
    receipts::validate_body(&body(0)).unwrap();
    receipts::validate_body(&body(1)).unwrap();
}

#[test]
fn a_vault_receipt_for_retiring_a_key_is_accepted_and_an_unknown_event_is_refused() {
    let first = body(0);
    assert!(first.contains("\"vault\""), "entry 0 is the Vault receipt");
    let event = first.split("\"event\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let retired = first.replace(&format!("\"event\":\"{event}\""), "\"event\":\"key-retired\"");
    receipts::validate_body(&retired).unwrap();
    let unknown = first.replace(&format!("\"event\":\"{event}\""), "\"event\":\"started-over\"");
    assert!(receipts::validate_body(&unknown).unwrap_err().contains("event"));
}

#[test]
fn a_statement_that_is_not_the_fixed_text_is_refused() {
    let edited = body(1).replace("encrypted the chat to that server only", "encrypted the chat to nobody");
    assert!(receipts::validate_body(&edited).unwrap_err().contains("statement"));
}

#[test]
fn a_sealed_receipt_without_the_gpu_not_checked_id_is_refused() {
    let edited = body(1).replace(",\"chip-makers\",\"gpu\"]", ",\"chip-makers\"]");
    assert!(receipts::validate_body(&edited).unwrap_err().contains("gpu"));
}

#[test]
fn a_masked_receipt_carrying_a_sealed_ai_object_is_refused() {
    let file = export_value();
    let pack = &file["pack"]["entries"][2]["body"];
    let Json::Obj(mut m) = parse(pack.as_str().unwrap().as_bytes()).unwrap() else { panic!() };
    m.insert("sealed_ai".into(), Json::Obj(Default::default()));
    let edited = String::from_utf8(to_canonical(&Json::Obj(m))).unwrap();
    assert!(receipts::validate_body(&edited).unwrap_err().contains("sealed_ai"));
}

#[test]
fn a_gemini_masked_receipt_is_accepted_and_an_unknown_provider_is_refused() {
    let masked = export_value()["pack"]["entries"][2]["body"].as_str().unwrap().to_string();
    assert!(masked.contains("\"provider\":\"openai-compatible\""));
    receipts::validate_body(&masked.replace("\"provider\":\"openai-compatible\"", "\"provider\":\"gemini\"")).unwrap();
    assert!(receipts::validate_body(&masked.replace("\"provider\":\"openai-compatible\"", "\"provider\":\"vertex\"")).unwrap_err().contains("provider"));
}

#[test]
fn a_body_that_is_not_canonical_or_has_unknown_fields_is_refused() {
    assert!(receipts::validate_body(&format!(" {}", body(0))).unwrap_err().contains("canonical"));
    let edited = body(0).replacen("{\"app\"", "{\"extra\":1,\"app\"", 1);
    assert!(receipts::validate_body(&edited).is_err());
    assert!(receipts::validate_body("{").is_err());
}

// ---------------------------------------------------------------- hardware evidence from the file

#[test]
fn the_export_is_verified_and_its_evidence_is_rechecked_at_the_receipts_time() {
    let r = run(&export());
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(r.receipts.len(), 3);
    assert_eq!(evidence_outcome(&r, 2), Outcome::Pass);
    assert_eq!((r.evidence_rechecked.rechecked, r.evidence_rechecked.not_rechecked), (1, 0));
    let evidence = r.receipts[1].evidence.as_ref().unwrap();
    assert!(evidence.hpke_public_key.is_some());
    // sealedFetch's receipt cites the real release bundle: the measurement was approved by the signed release, re-checked here.
    assert_eq!(evidence.provenance.as_ref().unwrap().source_ref, "refs/tags/v0.0.179");
    assert!(r.receipts[1].notes.is_empty(), "{:?}", r.receipts[1].notes);
}

#[test]
fn at_overrides_the_time_the_evidence_is_judged_at() {
    // 2025-11-27: before the chip's certificate was issued.
    let r = receipts::check(&export(), &Options { at_ms: Some(1_764_201_600_000), ..Default::default() });
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(evidence_outcome(&r, 2), Outcome::Fail);
}

#[test]
fn swapped_evidence_bytes_are_invalid() {
    let mut f = export_value();
    let blobs = f["blobs"].as_array_mut().unwrap();
    let i = blobs.iter().position(|b| b["media_type"] == "application/vnd.geometer.tinfoil-attestation+json").unwrap();
    // The digest stays, the bytes change: the file is not what the device wrote.
    blobs[i]["data"] = serde_json::json!("e30=");
    let r = run(f.to_string().as_bytes());
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(outcome(&r, "blobs"), Outcome::Fail);
}

#[test]
fn a_cited_release_bundle_missing_from_the_file_is_invalid() {
    let mut f = export_value();
    f["blobs"].as_array_mut().unwrap().retain(|b| b["media_type"] != "application/vnd.sigstore.bundle+json");
    let r = run(f.to_string().as_bytes());
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(evidence_outcome(&r, 2), Outcome::Fail);
}

#[test]
fn evidence_replaced_by_another_document_with_its_own_digest_is_invalid() {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let mut f = export_value();
    let other = b"{}".to_vec();
    let blobs = f["blobs"].as_array_mut().unwrap();
    let i = blobs.iter().position(|b| b["media_type"] == "application/vnd.geometer.tinfoil-attestation+json").unwrap();
    blobs[i]["data"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode(&other));
    blobs[i]["digest"] = serde_json::json!(format!("sha256:{}", hex::encode(Sha256::digest(&other))));
    // The receipt still cites the original digest, which the file no longer holds.
    let r = run(f.to_string().as_bytes());
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(evidence_outcome(&r, 2), Outcome::Fail);
}

#[test]
fn a_changed_measurement_claim_cannot_pass() {
    // Evidence the hardware vouches for must match the measurement the receipt names: edit the pack, not the blobs.
    let mut f = export_value();
    let body = f["pack"]["entries"][1]["body"].as_str().unwrap().to_string();
    f["pack"]["entries"][1]["body"] = serde_json::json!(body.replace("\"measurement\":\"eb59", "\"measurement\":\"ab59"));
    let r = run(f.to_string().as_bytes());
    // The pack no longer matches its hashes, so the integrity check already refuses it.
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
}

// ---------------------------------------------------------------- the file itself

#[test]
fn a_file_that_is_not_a_receipt_file_claims_nothing() {
    for bad in [&b"not json"[..], b"{}", b"{\"format\":\"other\",\"v\":1,\"pack\":{},\"anchor\":{},\"blobs\":[]}"] {
        let r = run(bad);
        assert_eq!(r.verdict, Verdict::Unverifiable, "{}", r.to_json());
    }
    let mut f = export_value();
    f["surprise"] = serde_json::json!(1);
    assert_eq!(run(f.to_string().as_bytes()).verdict, Verdict::Unverifiable);
}

#[test]
fn the_expected_device_key_is_compared() {
    let key = run(&export()).device_key.unwrap();
    let ok = receipts::check(&export(), &Options { expect_device_key: Some(key), ..Default::default() });
    assert_eq!(ok.verdict, Verdict::Verified);
    let wrong = receipts::check(&export(), &Options { expect_device_key: Some(format!("key:{}", "0".repeat(64))), ..Default::default() });
    assert_eq!(wrong.verdict, Verdict::Invalid);
    assert_eq!(outcome(&wrong, "device-key"), Outcome::Fail);
}

#[test]
fn unpacked_files_pass_the_public_geo_verify_code() {
    let (pack, anchor) = receipts::unpack(&export()).unwrap();
    let report = geo_verify::verify_bytes(&pack, &[anchor]).unwrap();
    assert_eq!(report.exit_code(), 0, "{}", report.text());
    // The reference pack unpacks to the exact bytes the security stream wrote.
    let (p, a) = receipts::unpack(&wrap(&vector("pack.json"), &vector("anchor.json"))).unwrap();
    assert_eq!(p, vector("pack.json"));
    assert_eq!(a, vector("anchor.json"));
}

// ---------------------------------------------------------------- files made by the SDK (make.mts): rollout, gemini, openings, pruning

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/receipts/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn json_of(name: &str) -> serde_json::Value {
    serde_json::from_slice(&fixture(name)).unwrap()
}

/// The receipt bodies of a file, parsed.
fn bodies(file: &serde_json::Value) -> Vec<serde_json::Value> {
    file["pack"]["entries"].as_array().unwrap().iter().map(|e| serde_json::from_str(e["body"].as_str().unwrap()).unwrap()).collect()
}

#[test]
fn a_rollout_receipt_with_previous_release_true_is_accepted_and_without_blobs_its_evidence_is_not_checked() {
    let file = json_of("export-extras.json");
    let b = bodies(&file);
    assert_eq!(b[0]["sealed_ai"]["previous_release"], true, "the fixture's first receipt is the rollout one");
    assert_eq!(b[0]["sealed_ai"]["measurement_ref"], "tinfoilsh/confidential-model-router@v0.0.199");
    let r = run(&fixture("export-extras.json"));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(evidence_outcome(&r, 1), Outcome::NotChecked);
    // `previous_release` must stay a boolean: the reader refuses anything else.
    let edited = file["pack"]["entries"][0]["body"].as_str().unwrap().replace("\"previous_release\":true", "\"previous_release\":\"yes\"");
    assert!(receipts::validate_body(&edited).is_err());
}

#[test]
fn a_gemini_receipt_made_by_the_sdk_is_accepted_and_named_gemini() {
    let file = json_of("export-extras.json");
    let b = bodies(&file);
    assert_eq!(b[1]["masked_ai"]["provider"], "gemini");
    assert_eq!(b[1]["masked_ai"]["endpoint"], "generativelanguage.googleapis.com");
    let r = run(&fixture("export-extras.json"));
    assert_eq!(r.receipts[1].verdict, Verdict::Verified, "{}", r.to_json());
}

// --- --openings (D44)

/// The bytes in plaintext-extras/, keyed by file name as `--plaintext-dir` would.
fn plaintext() -> std::collections::BTreeMap<String, Vec<u8>> {
    let dir = format!("{}/tests/fixtures/receipts/plaintext-extras", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()).map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap())).collect()
}

fn with_openings(supplied: std::collections::BTreeMap<String, Vec<u8>>) -> Options {
    Options { openings: Some(supplied), ..Default::default() }
}

fn statuses(r: &ReceiptsResult) -> Vec<(u64, &'static str, &'static str)> {
    r.fingerprints.as_ref().unwrap().iter().map(|f| (f.seq, f.which, f.status)).collect()
}

#[test]
fn supplied_text_matches_its_fingerprints_and_a_missing_one_is_reported_not_supplied() {
    let r = receipts::check(&fixture("export-extras.json"), &with_openings(plaintext()));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(
        statuses(&r),
        vec![(1, "request", "match"), (1, "response", "match"), (2, "request", "match"), (2, "response", "match"), (3, "request", "match"), (3, "response", "not-supplied")]
    );
    assert_eq!(outcome(&r, "fingerprints"), Outcome::Pass);
    assert!(r.not_checked.iter().any(|n| n.starts_with("fingerprints: 1 of 6 were not compared")), "{:?}", r.not_checked);
}

#[test]
fn the_fingerprint_check_never_prints_the_text() {
    let r = receipts::check(&fixture("export-extras.json"), &with_openings(plaintext()));
    let out = r.to_json();
    for secret in ["rollout question", "gemini masked request", "other masked request"] {
        assert!(!out.contains(secret), "the result must not echo supplied text");
    }
}

#[test]
fn text_that_is_not_what_the_receipt_covers_is_a_mismatch_and_makes_the_file_invalid() {
    let mut supplied = plaintext();
    let key = supplied.keys().find(|k| k.ends_with(".request")).cloned().unwrap();
    supplied.insert(key, b"something else".to_vec());
    let r = receipts::check(&fixture("export-extras.json"), &with_openings(supplied));
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(outcome(&r, "fingerprints"), Outcome::Fail);
    assert_eq!(statuses(&r).iter().filter(|s| s.2 == "mismatch").count(), 1);
}

#[test]
fn a_changed_salt_in_the_file_is_a_mismatch() {
    let mut file = json_of("export-extras.json");
    file["openings"][1]["request_salt"] = serde_json::json!("00".repeat(32));
    let r = receipts::check(file.to_string().as_bytes(), &with_openings(plaintext()));
    assert_eq!(outcome(&r, "fingerprints"), Outcome::Fail);
    assert_eq!(r.verdict, Verdict::Invalid);
}

#[test]
fn with_openings_but_no_text_nothing_is_compared_and_the_verdict_is_unchanged() {
    let r = receipts::check(&fixture("export-extras.json"), &with_openings(Default::default()));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert!(statuses(&r).iter().all(|s| s.2 == "not-supplied"));
    assert!(r.checks.iter().all(|c| c.name != "fingerprints"));
    assert!(r.notes.iter().any(|n| n.contains("nothing was compared")));
}

#[test]
fn a_file_without_salts_reports_no_opening_for_every_fingerprint() {
    let r = receipts::check(&export(), &with_openings(plaintext()));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert!(statuses(&r).iter().all(|s| s.2 == "no-opening"));
}

#[test]
fn text_named_for_nothing_in_the_file_is_noted_not_used() {
    let mut supplied = plaintext();
    supplied.insert("AAAAAAAAAAAAAAAAAAAAAA.request".into(), b"x".to_vec());
    let r = receipts::check(&fixture("export-extras.json"), &with_openings(supplied));
    assert!(r.notes.iter().any(|n| n.contains("AAAAAAAAAAAAAAAAAAAAAA.request")));
}

#[test]
fn without_the_flag_fingerprints_are_left_alone() {
    let r = run(&fixture("export-extras.json"));
    assert!(r.fingerprints.is_none());
    assert!(r.not_checked.iter().any(|n| n.starts_with("fingerprints:")));
}

#[test]
fn a_malformed_openings_list_is_refused_as_a_file_format_problem() {
    let mut file = json_of("export-extras.json");
    file["openings"][0]["request_salt"] = serde_json::json!("nothex");
    assert_eq!(run(file.to_string().as_bytes()).verdict, Verdict::Unverifiable);
    let mut file = json_of("export-extras.json");
    file["openings"][0]["extra"] = serde_json::json!(1);
    assert_eq!(run(file.to_string().as_bytes()).verdict, Verdict::Unverifiable);
}

#[test]
fn the_text_map_reads_strings_and_base64() {
    let m = receipts::plaintext_from_json(&serde_json::json!({"a.request": "hi", "a.response": {"base64": "AAEC"}})).unwrap();
    assert_eq!(m["a.request"], b"hi");
    assert_eq!(m["a.response"], vec![0, 1, 2]);
    assert!(receipts::plaintext_from_json(&serde_json::json!({"a.request": 5})).is_err());
    assert!(receipts::plaintext_from_json(&serde_json::json!([])).is_err());
}

// --- a pruned export still verifies (D46)

#[test]
fn an_export_after_delete_receipts_still_verifies_with_the_same_anchor_and_key_log() {
    let (before, after) = (json_of("export-before-prune.json"), json_of("export-pruned.json"));
    assert_eq!(after["pack"]["from_seq"], "4");
    assert_eq!(after["pack"]["base_prev"], before["pack"]["entries"][2]["hash"]);
    assert_eq!(after["anchor"], before["anchor"]);
    assert_eq!(after["pack"]["key_log"], before["pack"]["key_log"]);
    assert!(after["pack"]["notes"][0].as_str().unwrap().starts_with("pruned:"));
    assert_eq!(run(&fixture("export-before-prune.json")).verdict, Verdict::Verified);
    let r = run(&fixture("export-pruned.json"));
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(r.receipts.iter().map(|x| x.seq).collect::<Vec<_>>(), vec![4, 5]);
    assert_eq!(r.integrity.as_ref().unwrap().state, "verified_against_checkpoint");
}

#[test]
fn a_pruned_file_whose_base_prev_is_changed_or_dropped_is_not_verified() {
    let mut file = json_of("export-pruned.json");
    file["pack"]["base_prev"] = serde_json::json!(format!("sha256:{}", "1".repeat(64)));
    assert_ne!(run(file.to_string().as_bytes()).verdict, Verdict::Verified);
    let mut file = json_of("export-pruned.json");
    file["pack"].as_object_mut().unwrap().remove("base_prev");
    assert_ne!(run(file.to_string().as_bytes()).verdict, Verdict::Verified);
}

#[test]
fn deleting_a_middle_receipt_instead_of_the_oldest_breaks_the_chain() {
    // Only a prefix may go: cutting entry 2 out of the unpruned file is caught.
    let mut file = json_of("export-before-prune.json");
    file["pack"]["entries"].as_array_mut().unwrap().remove(1);
    file["pack"]["checkpoints"].as_array_mut().unwrap().remove(1);
    assert_ne!(run(file.to_string().as_bytes()).verdict, Verdict::Verified);
}

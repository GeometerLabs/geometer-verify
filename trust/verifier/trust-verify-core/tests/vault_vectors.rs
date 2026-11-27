//! The second, independent reader of the Vault formats against the shared vectors (Deferred D64, the Phase 1
//! exit check): every file in `vectors/vault/` is run through `trust_verify_core::vault::vectors`, the same
//! runner `trust-verify vault-vectors` uses. Every accepted case must reproduce byte for byte and every
//! refused case must give the named error at the named stage.
//!
//! Also here: the RFC 9106 section 5.3 Argon2id vector, which needs both the secret and the associated data
//! and so checks that the crate takes them (the Vault itself uses neither).

use std::collections::BTreeMap;
use trust_verify_core::vault::kdf::{argon2id_full, argon2id_slot};
use trust_verify_core::vault::vectors::{CaseResult, Options, Status, run_all, tally};

fn load() -> BTreeMap<String, String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/vault");
    let mut files = BTreeMap::new();
    for e in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display())) {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            files.insert(p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&p).unwrap());
        }
    }
    files
}

fn run() -> Vec<CaseResult> {
    run_all(&load(), &Options::default())
}

#[test]
fn every_vault_vector_case_passes() {
    let results = run();
    let failures: Vec<String> = results.iter().filter_map(|r| if let Status::Fail(w) = &r.status { Some(format!("{} [{}] {}: {w}", r.file, r.section, r.name)) } else { None }).collect();
    assert!(failures.is_empty(), "{} case(s) disagree with the vectors:\n{}", failures.len(), failures.join("\n"));
}

/// The case counts are asserted, so a vector file that gains or loses a case, or a runner that silently
/// skips one, fails here. Format: (file, section) -> (passed, failed, not run).
#[test]
fn the_runner_covers_every_case_and_says_what_it_skipped() {
    let t = tally(&run());
    let want: &[((&str, &str), (usize, usize, usize))] = &[
        // record: 5 accepted, 28 refused; rules: 4 built in Rust + 1 boundary control passed, 7 JavaScript-only.
        (("record-v1.json", "case"), (5, 0, 0)),
        (("record-v1.json", "refused"), (28, 0, 0)),
        (("record-v1.json", "rule"), (5, 0, 7)),
        (("search-v1.json", "case"), (6, 0, 0)),
        (("search-v1.json", "refused"), (1, 0, 0)),
        (("search-v1.json", "rule"), (0, 0, 1)),
        (("recovery-code-v1.json", "case"), (8, 0, 0)),
        (("recovery-code-v1.json", "refused"), (8, 0, 0)),
        // passphrase: the blocklist case needs the SecLists file, which this test does not have.
        (("passphrase-v1.json", "case"), (6, 0, 0)),
        (("passphrase-v1.json", "refused"), (10, 0, 1)),
        (("passphrase-v1.json", "rule"), (1, 0, 1)),
        (("key-file-v1.json", "case"), (4, 0, 0)),
        (("key-file-v1.json", "refused"), (27, 0, 0)),
        (("key-file-v1.json", "rule"), (3, 0, 0)),
        (("key-file-v1.json", "device-note"), (9, 0, 0)),
    ];
    let got: BTreeMap<(String, &str), (usize, usize, usize)> = t.into_iter().collect();
    let want: BTreeMap<(String, &str), (usize, usize, usize)> = want.iter().map(|((f, s), v)| ((f.to_string(), *s), *v)).collect();
    assert_eq!(got, want);
}

/// RFC 9106 section 5.3: Argon2id, 32 KiB, 3 passes, 4 lanes, 32-byte tag, with a secret and associated data.
#[test]
fn rfc_9106_section_5_3_argon2id() {
    let tag = argon2id_full(&[1; 32], &[2; 16], &[3; 8], &[4; 12], 32, 3, 4, 32).unwrap();
    assert_eq!(hex::encode(tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
}

/// Trust's own parameters (test-vectors.md section 2.2) and two of the Argon2 reference implementation's.
#[test]
fn argon2id_trust_parameters_and_reference_vectors() {
    assert_eq!(hex::encode(argon2id_slot(b"correct horse battery staple", &[0x22; 16], 65_536, 3, 4).unwrap()), "a24fe17dee0b9c0db616a8c4fdeb64483cca4fb7debcd42f9f6fdaca60f063e4");
    // phc-winner-argon2 src/test.c: t=2, m=256 KiB, p=1 and p=2, "password" / "somesalt".
    let r = |t, m, p| hex::encode(argon2id_full(b"password", b"somesalt", &[], &[], m, t, p, 32).unwrap());
    assert_eq!(r(2, 256, 1), "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe");
    assert_eq!(r(2, 256, 2), "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037");
    assert_eq!(r(2, 65_536, 1), "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
}

/// A strictness check on the runner itself: a vector key it does not know must fail, never pass silently.
#[test]
fn an_unknown_vector_key_or_file_is_a_failure() {
    let mut files = load();
    let text = files.get("search-v1.json").unwrap().replace("\"suite\"", "\"suite\"").replacen("\"value\": \"shopping list\"", "\"value\": \"shopping list\", \"surprise\": 1", 1);
    assert_ne!(text, files["search-v1.json"], "the edit must change the file");
    files.insert("search-v1.json".into(), text);
    files.insert("extra-v1.json".into(), "{}".into());
    let results = run_all(&files, &Options::default());
    assert!(results.iter().any(|r| r.file == "search-v1.json" && matches!(&r.status, Status::Fail(w) if w.contains("surprise"))));
    assert!(results.iter().any(|r| r.file == "extra-v1.json" && matches!(r.status, Status::Fail(_))));
}

/// Step 12 for JSON values means "what `JSON.parse` accepts" (see Explanation 7.7, item 3): no nesting limit, a
/// lone surrogate escape allowed, the usual grammar otherwise. No vector covers this; the Rust reader's own
/// small grammar check is tested here.
#[test]
fn json_text_check_matches_json_parse() {
    use trust_verify_core::vault::record::json_text_is_valid as ok;
    for good in ["1", " [1, {\"a\":[]}, null, true, \"\\ud800\"] ", "{}", "[[[[]]]]", "-0.5e+3", "\"x\"", "{\"a\":{\"b\":1},\"c\":2}", "[]", "[ ]", "{ }"] {
        assert!(ok(good), "{good}");
    }
    for bad in ["", "01", "[1,]", "{\"a\":1,}", "{a:1}", "[1 2]", "1 2", "\"\\x\"", "tru", "{\"a\"}", "[", "{\"a\":1", "\"\t\"", ".5", "1.", "[}", "{\"a\":1]"] {
        assert!(!ok(bad), "{bad}");
    }
    let deep = "[".repeat(100_000) + &"]".repeat(100_000);
    assert!(ok(&deep), "no nesting limit, like JSON.parse");
}

/// ADR 0003 section 5 step 5 (exact rule 7): one stored value has exactly one valid spelling.
#[test]
fn base64url_is_strict() {
    use trust_verify_core::vault::record::{base64url_decode_strict as dec, base64url_encode as enc};
    assert_eq!(dec("AQ"), Some(vec![1]));
    assert_eq!(dec("AR"), None, "non-zero unused bits");
    assert_eq!(dec("A"), None, "length mod 4 is 1");
    assert_eq!(dec("AQ=="), None, "padding");
    assert_eq!(dec("+/"), None, "standard alphabet");
    assert_eq!(dec("AQ A"), None, "a space");
    assert_eq!(enc(&[1]), "AQ");
    assert_eq!(enc(&[255, 254, 253, 252]), "__79_A");
    assert_eq!(dec("__79_A"), Some(vec![255, 254, 253, 252]));
}

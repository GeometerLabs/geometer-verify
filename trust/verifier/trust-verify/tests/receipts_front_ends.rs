//! `trust-verify receipts` and the WebAssembly `receipts` operation must give the
//! same JSON for the same file, because both only call the core. Also checks the
//! CLI's exit codes and that `unpack` writes files the public geo-verify accepts.

use std::process::Command;

fn fixture() -> String {
    format!("{}/../trust-verify-core/tests/fixtures/receipts/export.json", env!("CARGO_MANIFEST_DIR"))
}

fn cli(args: &[&str]) -> (i32, Vec<u8>) {
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify")).args(args).output().unwrap();
    (out.status.code().unwrap(), out.stdout)
}

/// Calls the exported C ABI as a host would: allocate, write, run, read, free.
fn wasm_abi(input: &[u8]) -> serde_json::Value {
    unsafe {
        let p = trust_verify_wasm::allocate(input.len());
        std::ptr::copy_nonoverlapping(input.as_ptr(), p, input.len());
        let out = trust_verify_wasm::run(p, input.len());
        let n = u32::from_le_bytes(std::slice::from_raw_parts(out, 4).try_into().unwrap()) as usize;
        let v = serde_json::from_slice(std::slice::from_raw_parts(out.add(4), n)).unwrap();
        trust_verify_wasm::deallocate(out, n + 4);
        trust_verify_wasm::deallocate(p, input.len());
        v
    }
}

#[test]
fn cli_and_wasm_give_the_same_receipts_result() {
    let (code, stdout) = cli(&["receipts", &fixture(), "--json"]);
    assert_eq!(code, 0);
    let from_cli: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let request = serde_json::json!({"operation": "receipts", "file": std::fs::read_to_string(fixture()).unwrap()});
    assert_eq!(wasm_abi(request.to_string().as_bytes()), from_cli);
    assert_eq!(from_cli["verdict"], "verified");

    // The same with a time override that makes the certificate not yet valid.
    let (code, stdout) = cli(&["receipts", &fixture(), "--at", "1764201600000", "--json"]);
    assert_eq!(code, 1);
    let request = serde_json::json!({"operation": "receipts", "file": std::fs::read_to_string(fixture()).unwrap(), "at_ms": 1764201600000u64});
    assert_eq!(wasm_abi(request.to_string().as_bytes()), serde_json::from_slice::<serde_json::Value>(&stdout).unwrap());
}

#[test]
fn wasm_reads_a_bad_receipts_request_as_unverifiable_and_keeps_the_evidence_operation_default() {
    let v = wasm_abi(br#"{"operation":"receipts","nonsense":1}"#);
    assert_eq!(v["verdict"], "unverifiable");
    let v = wasm_abi(br#"{"operation":"other"}"#);
    assert_eq!(v["verdict"], "unverifiable");
}

#[test]
fn cli_exit_codes() {
    assert_eq!(cli(&["receipts", &fixture()]).0, 0);
    // Unreadable file: usage error.
    assert_eq!(cli(&["receipts", "/no/such/file"]).0, 64);
    // A file that is not a receipt file: nothing claimed.
    let dir = std::env::temp_dir().join(format!("tv-receipts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.json");
    std::fs::write(&bad, b"not json").unwrap();
    assert_eq!(cli(&["receipts", bad.to_str().unwrap()]).0, 3);
    assert_eq!(cli(&["receipts", &fixture(), "--expect-device-key", "key:00"]).0, 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn unpack_writes_the_two_files_the_public_geo_verify_reads() {
    let dir = std::env::temp_dir().join(format!("tv-unpack-{}", std::process::id()));
    let (code, _) = cli(&["unpack", &fixture(), "--out", dir.to_str().unwrap()]);
    assert_eq!(code, 0);
    let pack = std::fs::read(dir.join("pack.json")).unwrap();
    let anchor = std::fs::read(dir.join("anchor.json")).unwrap();
    let report = trust_verify_core::receipts::unpack(&std::fs::read(fixture()).unwrap()).unwrap();
    assert_eq!((pack, anchor), report);
    std::fs::remove_dir_all(&dir).ok();
}

// --- --openings

fn extras() -> String {
    format!("{}/../trust-verify-core/tests/fixtures/receipts/export-extras.json", env!("CARGO_MANIFEST_DIR"))
}
fn plaintext_dir() -> String {
    format!("{}/../trust-verify-core/tests/fixtures/receipts/plaintext-extras", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn cli_openings_with_a_plaintext_dir_reports_matches_and_never_prints_the_text() {
    let (code, stdout) = cli(&["receipts", &extras(), "--openings", "--plaintext-dir", &plaintext_dir()]);
    assert_eq!(code, 0);
    let out = String::from_utf8(stdout).unwrap();
    assert!(out.contains("MATCH"), "{out}");
    assert!(out.contains("NOT-SUPPLIED"), "{out}");
    assert!(!out.contains("rollout question") && !out.contains("gemini masked request"), "the text must not be printed");
    // --plaintext-dir alone implies --openings; --openings alone compares nothing but still exits 0.
    assert_eq!(cli(&["receipts", &extras(), "--plaintext-dir", &plaintext_dir()]).0, 0);
    let (code, stdout) = cli(&["receipts", &extras(), "--openings"]);
    assert_eq!(code, 0);
    assert!(String::from_utf8(stdout).unwrap().contains("NOT-SUPPLIED"));
}

#[test]
fn cli_openings_mismatch_exits_1_and_json_map_and_wasm_agree_with_the_cli() {
    let dir = std::env::temp_dir().join(format!("tv-openings-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rid = std::fs::read_dir(plaintext_dir()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).find(|n| n.ends_with(".request")).unwrap();
    let map = dir.join("map.json");
    std::fs::write(&map, serde_json::json!({ rid.clone(): "wrong text" }).to_string()).unwrap();
    let (code, stdout) = cli(&["receipts", &extras(), "--plaintext-json", map.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1);
    let from_cli: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert!(from_cli["fingerprints"].as_array().unwrap().iter().any(|f| f["status"] == "mismatch"));
    let request = serde_json::json!({"operation": "receipts", "file": std::fs::read_to_string(extras()).unwrap(), "plaintext": { rid: "wrong text" }});
    assert_eq!(wasm_abi(request.to_string().as_bytes()), from_cli);
    // An unusable text map is a usage error, and so is a missing directory.
    std::fs::write(&map, b"[]").unwrap();
    assert_eq!(cli(&["receipts", &extras(), "--plaintext-json", map.to_str().unwrap()]).0, 64);
    assert_eq!(cli(&["receipts", &extras(), "--plaintext-dir", "/no/such/dir"]).0, 64);
    std::fs::remove_dir_all(&dir).ok();
}

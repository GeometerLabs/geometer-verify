//! The command line and the WebAssembly `run` must give the same JSON for the
//! same input, because both only call the core. Also checks the CLI exit codes.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::process::Command;

/// 2026-11-27 12:00 UTC, fixed so both front ends judge certificate dates alike.
const NOW: &str = "1795780800";

fn fx(p: &str) -> String {
    format!("{}/../trust-verify-core/tests/fixtures/{p}", env!("CARGO_MANIFEST_DIR"))
}
fn read(p: &str) -> Vec<u8> {
    std::fs::read(fx(p)).unwrap()
}
/// The sample report's own measurement, used as the expected value.
fn measurement_hex() -> String {
    let report = trust_verify_core::tinfoil::decode(&read("tinfoil/attestation.json")).unwrap();
    hex::encode(&report[0x90..0xC0])
}

fn cli(measurement: &str, certs: &str) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
        .args(["evidence", "--provider", "tinfoil", "--evidence", &fx("tinfoil/attestation.json"), "--certs", certs])
        .args(["--expected-measurement", measurement, "--hpke-keys", &fx("tinfoil/hpke-keys.bin"), "--now", NOW, "--json"])
        .output()
        .unwrap();
    let code = out.status.code().unwrap();
    (code, serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr))))
}

fn request(measurement: &str) -> Vec<u8> {
    serde_json::json!({
        "provider": "tinfoil",
        "evidence": String::from_utf8(read("tinfoil/attestation.json")).unwrap(),
        "cert_chain_pem": String::from_utf8(read("genoa-certs/cert_chain.pem")).unwrap(),
        "vcek_der_b64": STANDARD.encode(read("genoa-certs/vcek.der")),
        "expected_measurement": measurement,
        "hpke_keys_b64": STANDARD.encode(read("tinfoil/hpke-keys.bin")),
        "now_unix": NOW.parse::<i64>().unwrap(),
    })
    .to_string()
    .into_bytes()
}

/// Calls the exported C ABI exactly as a host would: allocate, write, run, read, free.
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
fn cli_and_wasm_give_the_same_json() {
    let m = measurement_hex();
    let (code, from_cli) = cli(&m, &fx("genoa-certs"));
    assert_eq!(code, 0, "{from_cli}");
    assert_eq!(from_cli["verdict"], "verified");
    assert_eq!(wasm_abi(&request(&m)), from_cli);
    let v: serde_json::Value = serde_json::from_slice(&trust_verify_wasm::run_bytes(&request(&m))).unwrap();
    assert_eq!(v, from_cli);
}

#[test]
fn same_json_for_an_invalid_result() {
    let mut m = measurement_hex();
    let first = if &m[0..2] == "00" { "01" } else { "00" };
    m.replace_range(0..2, first);
    let (code, from_cli) = cli(&m, &fx("genoa-certs"));
    assert_eq!(code, 1);
    assert_eq!(from_cli["verdict"], "invalid");
    assert_eq!(wasm_abi(&request(&m)), from_cli);
}

#[test]
fn missing_certificates_exit_3_and_unreadable_request_is_a_result() {
    let empty = std::env::temp_dir().join("trust-verify-empty-certs");
    std::fs::create_dir_all(&empty).unwrap();
    let (code, v) = cli(&measurement_hex(), empty.to_str().unwrap());
    assert_eq!(code, 3);
    assert_eq!(v["verdict"], "unverifiable");
    let v = wasm_abi(b"{not json");
    assert_eq!(v["verdict"], "unverifiable");
    assert_eq!(v["checks"][0]["name"], "inputs");
}

#[test]
fn usage_errors_exit_64() {
    let status = Command::new(env!("CARGO_BIN_EXE_trust-verify")).args(["evidence", "--provider", "nope"]).output().unwrap().status;
    assert_eq!(status.code(), Some(64));
}

/// With a Sigstore bundle instead of a raw measurement, both front ends still agree.
#[test]
fn cli_and_wasm_agree_with_a_release_bundle() {
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
        .args(["evidence", "--provider", "tinfoil", "--evidence", &fx("tinfoil/attestation.json"), "--certs", &fx("genoa-certs")])
        .args(["--bundle", &fx("sigstore/bundle.json"), "--expected-repo", "tinfoilsh/confidential-model-router", "--now", NOW, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    let from_cli: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(from_cli["provenance"]["source_ref"], "refs/tags/v0.0.179");
    let mut req: serde_json::Value = serde_json::from_slice(&request(&measurement_hex())).unwrap();
    req.as_object_mut().unwrap().remove("expected_measurement");
    req["bundle_json"] = serde_json::Value::String(String::from_utf8(read("sigstore/bundle.json")).unwrap());
    req["expected_repo"] = "tinfoilsh/confidential-model-router".into();
    // The CLI above gave no TLS or HPKE files; drop the key file here too so the inputs match.
    req.as_object_mut().unwrap().remove("hpke_keys_b64");
    assert_eq!(wasm_abi(req.to_string().as_bytes()), from_cli);
}

#[test]
fn cli_exit_1_for_wrong_repository() {
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
        .args(["evidence", "--provider", "tinfoil", "--evidence", &fx("tinfoil/attestation.json"), "--certs", &fx("genoa-certs")])
        .args(["--bundle", &fx("sigstore/bundle.json"), "--expected-repo", "tinfoilsh/other", "--now", NOW, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

// --- revocation list, floors and Intel TDX (ADR 0012) ----------------------------------------------

#[test]
fn cli_crl_and_floor_options_reach_the_core() {
    let m = measurement_hex();
    let run = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
            .args(["evidence", "--provider", "tinfoil", "--evidence", &fx("tinfoil/attestation.json"), "--certs", &fx("genoa-certs")])
            .args(["--expected-measurement", &m, "--hpke-keys", &fx("tinfoil/hpke-keys.bin"), "--now", NOW, "--json"])
            .args(extra)
            .output()
            .unwrap();
        (out.status.code().unwrap(), serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr))))
    };
    let find = |v: &serde_json::Value, n: &str| v["checks"].as_array().unwrap().iter().find(|c| c["name"] == n).unwrap().clone();
    let (code, v) = run(&["--crl", &fx("amd/Genoa.crl.der")]);
    assert_eq!(code, 0);
    assert_eq!(find(&v, "revocation")["result"], "pass");
    let (code, v) = run(&["--crl", &fx("amd/Milan.crl.der")]);
    assert_eq!(code, 1);
    assert_eq!(find(&v, "revocation")["result"], "fail");
    let (code, v) = run(&["--forbid-smt"]);
    assert_eq!(code, 1);
    assert!(find(&v, "policy")["detail"].as_str().unwrap().starts_with("floor forbid-smt"));
    let (code, _) = run(&["--min-tcb", "Genoa:bl=10,tee=0,snp=27,ucode=88", "--require-vmpl", "0", "--floors-preset", "amd-sb-3019-microcode"]);
    assert_eq!(code, 0);
    let (code, v) = run(&["--min-tcb", "Genoa:ucode=89"]);
    assert_eq!(code, 1);
    assert!(find(&v, "policy")["detail"].as_str().unwrap().starts_with("floor min-tcb.microcode"));
    // An option for the other chip is a usage error, never silently ignored.
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
        .args(["evidence", "--provider", "tinfoil", "--evidence", &fx("tinfoil/attestation.json"), "--certs", &fx("genoa-certs"), "--collateral", "x"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(64));
}

#[test]
fn cli_and_wasm_give_the_same_tdx_json() {
    let now = "1795798800"; // 2026-11-27 17:00 UTC
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
        .args(["evidence", "--provider", "phala", "--evidence", &fx("tdx/phala.aci-attestation.json"), "--collateral", &fx("tdx/phala.collateral.json")])
        .args(["--now", now, "--json"])
        .output()
        .unwrap();
    // No expected measurement: nothing is claimed (3), but every other check ran.
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    let from_cli: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(from_cli["chip"], "intel-tdx");
    let req = serde_json::json!({
        "provider": "phala",
        "evidence": String::from_utf8(read("tdx/phala.aci-attestation.json")).unwrap(),
        "collateral_json": String::from_utf8(read("tdx/phala.collateral.json")).unwrap(),
        "now_unix": now.parse::<i64>().unwrap(),
    })
    .to_string()
    .into_bytes();
    assert_eq!(wasm_abi(&req), from_cli);
    // NEAR AI: the gateway quote through --target.
    let out = Command::new(env!("CARGO_BIN_EXE_trust-verify"))
        .args(["evidence", "--provider", "near-ai", "--target", "gateway", "--evidence", &fx("tdx/near-ai.attestation-report.json"), "--collateral", &fx("tdx/near-gateway.collateral.json")])
        .args(["--now", now, "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["tdx"]["target"], "gateway");
    assert_eq!(v["tdx"]["fmspc"], "70a06d070000");
}

//! The `geometer` provider (Geometer's own sealed gateway), checked with a fake report that this test builds
//! itself from the layout in the AMD SEV-SNP ABI spec (publication 56860) and signs with the TEST VCEK key from
//! gateway/testpki. The gateway's own fake TSM builds the same layout separately, so two implementations agree.
//!
//! The keystone pair: the evidence verifies in a `test-roots` build, and the very same bytes fail the
//! `amd-chain` check in a normal build. Run the first with `cargo test -p trust-verify-core --features test-roots`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p384::ecdsa::{SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use trust_verify_core::result::{Outcome, Verdict, VerifyResult};
use trust_verify_core::{Inputs, Provider, geometer, pem, tinfoil, verify};

/// 2026-11-27 12:00 UTC: inside the test certificates' fixed dates (1 Jan 2026 to 31 Dec 2125).
const NOW: i64 = 1_795_780_800;
const MEASUREMENT: [u8; 48] = [0xab; 48];

fn testpki(name: &str) -> Vec<u8> {
    let path = format!("{}/../../gateway/testpki/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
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

/// An uncompressed gzip file (one stored deflate block).
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut g = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    g.extend_from_slice(&(data.len() as u16).to_le_bytes());
    g.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    g.extend_from_slice(data);
    g.extend_from_slice(&crc32(data).to_le_bytes());
    g.extend_from_slice(&(data.len() as u32).to_le_bytes());
    g
}

/// A signed, correctly laid out report whose REPORT_DATA is SHA-256(`tls_spki`) then `hpke`.
fn report(tls_spki: &[u8], hpke: &[u8; 32]) -> Vec<u8> {
    let mut r = vec![0u8; 0x4A0];
    r[0..4].copy_from_slice(&5u32.to_le_bytes()); // version
    r[0x08..0x10].copy_from_slice(&(1u64 << 16).to_le_bytes()); // policy: reserved bit 16 set; debug and migration off
    r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes()); // signature algorithm: ECDSA P-384 SHA-384
    // FLAGS at 0x48 stay 0: signed by the VCEK, chip id not masked.
    r[0x50..0x70].copy_from_slice(&Sha256::digest(tls_spki));
    r[0x70..0x90].copy_from_slice(hpke);
    r[0x90..0xC0].copy_from_slice(&MEASUREMENT);
    let tcb = [10u8, 0, 0, 0, 0, 0, 27, 88]; // boot loader 10, tee 0, snp 27, microcode 88: the test VCEK's SPLs
    for at in [0x38, 0x180, 0x1E0, 0x1F0] {
        r[at..at + 8].copy_from_slice(&tcb);
    }
    r[0x188..0x18B].copy_from_slice(&[0x19, 0x11, 0]); // CPUID family 19h model 11h: Genoa
    r[0x1A0..0x1E0].copy_from_slice(&[0xa5; 64]); // the test VCEK's hardware id
    let key = SigningKey::from_slice(&testpki("vcek.secret")).expect("test VCEK key");
    let sig: p384::ecdsa::Signature = key.sign(&r[..0x2A0]);
    let (rr, ss) = sig.split_bytes();
    for i in 0..48 {
        r[0x2A0 + i] = rr[47 - i]; // r and s are 72-byte little-endian numbers
        r[0x2A0 + 72 + i] = ss[47 - i];
    }
    r
}

fn key_config(hpke: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0, 0x00, 0x20];
    v.extend_from_slice(hpke);
    v.extend_from_slice(&[0, 4, 0, 1, 0, 2]); // HKDF-SHA256 + AES-256-GCM
    v
}

fn envelope(format: &str, report: &[u8]) -> Vec<u8> {
    format!("{{\"format\":\"{format}\",\"body\":\"{}\"}}", STANDARD.encode(gzip_stored(report))).into_bytes()
}

fn inputs() -> Inputs {
    let (tls, hpke) = (b"fake tls spki".to_vec(), [7u8; 32]);
    let chain = pem::certificates(std::str::from_utf8(&testpki("cert_chain.pem")).unwrap()).unwrap();
    Inputs {
        provider: Provider::Geometer,
        evidence: envelope(geometer::FORMAT_SNP_V1, &report(&tls, &hpke)),
        cert_chain: Some(chain),
        vcek: Some(testpki("vcek.der")),
        expected_measurement: Some(MEASUREMENT.to_vec()),
        tls_key_sha256: Some(Sha256::digest(&tls).to_vec()),
        hpke_keys: Some(key_config(&hpke)),
        bundle: None,
        expected_repo: None,
        now_unix: Some(NOW),
    }
}

fn outcome(r: &VerifyResult, name: &str) -> Outcome {
    r.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}")).result
}

#[cfg(feature = "test-roots")]
#[test]
fn fake_evidence_verifies_with_test_roots_and_says_so() {
    let r = verify(&inputs());
    assert_eq!(r.verdict, Verdict::Verified, "{}", r.to_json());
    assert_eq!(r.provider, "geometer");
    assert_eq!(r.hpke_public_key.as_deref(), Some(hex::encode([7u8; 32]).as_str()));
    let chain = r.checks.iter().find(|c| c.name == "amd-chain").unwrap();
    assert!(chain.detail.contains("TEST root"), "{}", chain.detail);
    assert!(r.not_checked.iter().any(|n| n.starts_with("amd-root:")), "a test-root result must carry its warning");
    for n in ["report-signature", "vcek-matches-report", "certificate-validity", "policy", "measurement", "tls-key-binding", "hpke-keys-match"] {
        assert_eq!(outcome(&r, n), Outcome::Pass, "{n}: {}", r.to_json());
    }
}

/// The same bytes in a normal build: the chain is not AMD's, so the check fails and no key is released.
#[cfg(not(feature = "test-roots"))]
#[test]
fn the_same_evidence_fails_without_test_roots() {
    let r = verify(&inputs());
    assert_eq!(r.verdict, Verdict::Invalid, "{}", r.to_json());
    assert_eq!(outcome(&r, "amd-chain"), Outcome::Fail);
    assert!(r.hpke_public_key.is_none() && r.tls_key_sha256.is_none());
}

#[cfg(feature = "test-roots")]
#[test]
fn tampering_still_fails_with_test_roots() {
    // A flipped REPORT_DATA bit breaks the signature even under the test root: the test root relaxes only who is trusted.
    let (tls, hpke) = (b"fake tls spki".to_vec(), [7u8; 32]);
    let mut rep = report(&tls, &hpke);
    rep[0x71] ^= 1;
    let mut i = inputs();
    i.evidence = envelope(geometer::FORMAT_SNP_V1, &rep);
    let r = verify(&i);
    assert_eq!(r.verdict, Verdict::Invalid);
    assert_eq!(outcome(&r, "report-signature"), Outcome::Fail);
    assert!(r.hpke_public_key.is_none());
    // A different measurement is refused too.
    let mut j = inputs();
    j.expected_measurement = Some(vec![0; 48]);
    assert_eq!(outcome(&verify(&j), "measurement"), Outcome::Fail);
}

#[test]
fn a_provider_never_reads_the_others_format() {
    // Tinfoil's format under the geometer provider, and Geometer's under tinfoil, are both refused at evidence-format.
    let rep = report(b"x", &[1; 32]);
    let mut as_geo = inputs();
    as_geo.evidence = envelope(tinfoil::FORMAT_SNP_V2, &rep);
    let r = verify(&as_geo);
    assert_eq!(outcome(&r, "evidence-format"), Outcome::Fail);
    assert_eq!(r.verdict, Verdict::Invalid);
    let mut as_tin = inputs();
    as_tin.provider = Provider::Tinfoil;
    assert_eq!(outcome(&verify(&as_tin), "evidence-format"), Outcome::Fail);
}

#[test]
fn provider_table_is_consistent() {
    assert_eq!(Provider::parse("geometer"), Some(Provider::Geometer));
    assert_eq!(Provider::Geometer.name(), "geometer");
    assert_eq!(Provider::Geometer.format(), "https://geometer.dev/trust/predicate/sev-snp-guest/v1");
    assert_eq!(Provider::Geometer.release_predicate(), "https://geometer.dev/trust/predicate/sev-snp-guest/v1");
    assert_eq!(geometer::DEFAULT_RELEASE_REPO, "GeometerLabs/geometer-verify");
    // The gateway shares its repository with the verifier, so only its own workflow file and `gateway-v*` tags count.
    assert_eq!(Provider::Geometer.release_identity().workflow_file, Some(".github/workflows/gateway-release.yml"));
    assert_eq!(Provider::Geometer.release_identity().ref_prefix, "refs/tags/gateway-v");
    assert_eq!(Provider::Tinfoil.release_identity().workflow_file, None);
    assert_ne!(Provider::Tinfoil.format(), Provider::Geometer.format());
}

//! The evidence document served at `/.well-known/geometer-attestation`:
//! `{ "format": FORMAT, "body": base64(gzip(report)), "certs": [{ "guid", "der_b64" }, ...] }`.
//!
//! It is Tinfoil's envelope with Geometer's `format` string. `body` is the 1184-byte SEV-SNP report; `certs` are the
//! certificates the guest read from the host (the SEV-SNP certificate table), shown as a convenience and never
//! trusted: the checker takes AMD's certificates from AMD KDS and pins AMD's root itself (ADR 0009).

use crate::tsm::TableCert;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use std::io::Write;

pub const FORMAT: &str = "https://geometer.dev/trust/predicate/sev-snp-guest/v1";

pub fn envelope_json(report: &[u8], certs: &[TableCert]) -> String {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(report).expect("writing to memory cannot fail");
    let body = STANDARD.encode(gz.finish().expect("finishing gzip in memory cannot fail"));
    let mut v = json!({ "format": FORMAT, "body": body });
    if !certs.is_empty() {
        v["certs"] = certs.iter().map(|c| json!({ "guid": c.guid, "der_b64": STANDARD.encode(&c.der) })).collect::<Vec<_>>().into();
    }
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_envelope_has_the_documented_shape_and_the_body_is_a_gzip_of_the_report() {
        let report = vec![5u8; 1184];
        let v: serde_json::Value = serde_json::from_str(&envelope_json(&report, &[TableCert { guid: "g".into(), der: vec![1, 2] }])).unwrap();
        assert_eq!(v["format"], FORMAT);
        assert_eq!(v["certs"][0]["guid"], "g");
        let gz = STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 8], "a gzip header");
        let none: serde_json::Value = serde_json::from_str(&envelope_json(&report, &[])).unwrap();
        assert!(none.get("certs").is_none());
    }
}

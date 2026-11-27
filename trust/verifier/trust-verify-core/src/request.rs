//! The JSON request/response used by the WebAssembly front end (and by the
//! tests that compare it with the command line).
//!
//! Request fields (all strings unless noted):
//! `provider` ("tinfoil"), `evidence` (the envelope JSON text as served),
//! `cert_chain_pem` (AMD KDS `cert_chain` text), `vcek_pem` or `vcek_der_b64`,
//! `expected_measurement` (hex), optional `tls_key_sha256` (hex),
//! `hpke_keys_b64` (base64 of the `hpke-keys` bytes), `now_unix` (number),
//! and, instead of or with `expected_measurement`, `bundle_json` (Tinfoil's Sigstore
//! bundle text) with `expected_repo` (`owner/name`).
//!
//! Optional extras (kept out of `Inputs`, see `Extras`): `crl_b64` (base64 of AMD's DER revocation
//! list for the chip's product line, from KDS `.../crl`) and `floors`, an object with any of
//! `min_tcb` (list of `{product, fmc, boot_loader, tee, snp, microcode}`, each part optional),
//! `require_vmpl` (number), `forbid_smt` and `require_single_socket` (booleans), and `preset`
//! (`"amd-sb-3019-microcode"`, the opt-in microcode floor from policy.rs). Unknown keys inside
//! `floors` are an error, so a typo can never turn a floor off.
//!
//! A second operation checks a receipt file: `{"operation":"receipts","file":"<the receipt
//! file text>","at_ms":<number, optional>,"expect_device_key":"key:...", optional,"plaintext":{"<receipt id>.request":"text"}, optional}`. The answer
//! is a `receipts::ReceiptsResult`. A request without `operation` is the evidence check above.

use crate::result::VerifyResult;
use crate::policy::{Floors, ProductFloor};
use crate::{Extras, Inputs, Provider, pem, verify_with};
#[cfg(feature = "receipts")]
use crate::receipts;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

#[derive(Deserialize)]
struct Request {
    provider: String,
    evidence: String,
    cert_chain_pem: Option<String>,
    vcek_pem: Option<String>,
    vcek_der_b64: Option<String>,
    expected_measurement: Option<String>,
    tls_key_sha256: Option<String>,
    hpke_keys_b64: Option<String>,
    bundle_json: Option<String>,
    expected_repo: Option<String>,
    now_unix: Option<i64>,
    crl_b64: Option<String>,
    floors: Option<FloorsRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FloorsRequest {
    min_tcb: Option<Vec<ProductFloorRequest>>,
    require_vmpl: Option<u32>,
    forbid_smt: Option<bool>,
    require_single_socket: Option<bool>,
    preset: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductFloorRequest {
    product: String,
    fmc: Option<u8>,
    boot_loader: Option<u8>,
    tee: Option<u8>,
    snp: Option<u8>,
    microcode: Option<u8>,
}

impl FloorsRequest {
    fn into_floors(self) -> Result<Floors, String> {
        let mut f = match self.preset.as_deref() {
            None => Floors::default(),
            Some("amd-sb-3019-microcode") => Floors::amd_sb_3019_microcode(),
            Some(other) => return Err(format!("unknown floors preset `{other}`")),
        };
        for p in self.min_tcb.unwrap_or_default() {
            if !["Milan", "Genoa", "Turin"].contains(&p.product.as_str()) {
                return Err(format!("floors: unknown product `{}` (use Milan, Genoa or Turin)", p.product));
            }
            // An explicit entry replaces the preset's entry for the same product.
            f.min_tcb.retain(|e| e.product != p.product);
            f.min_tcb.push(ProductFloor { product: p.product, fmc: p.fmc, boot_loader: p.boot_loader, tee: p.tee, snp: p.snp, microcode: p.microcode });
        }
        f.require_vmpl = self.require_vmpl.or(f.require_vmpl);
        f.forbid_smt |= self.forbid_smt.unwrap_or(false);
        f.require_single_socket |= self.require_single_socket.unwrap_or(false);
        Ok(f)
    }
}

/// Parses a request. A field that is present but unreadable is an error, so a
/// typo can never silently turn a check into "not supplied".
pub fn parse(input: &[u8]) -> Result<Inputs, String> {
    parse_all(input).map(|(i, _)| i)
}

/// [`parse`] plus the optional extras (`crl_b64`, `floors`).
pub fn parse_all(input: &[u8]) -> Result<(Inputs, Extras), String> {
    let r: Request = serde_json::from_slice(input).map_err(|e| format!("the request is not valid JSON of the expected shape: {e}"))?;
    let provider = Provider::parse(&r.provider).ok_or_else(|| format!("unknown provider `{}`", r.provider))?;
    let hex_field = |name: &str, v: &Option<String>| -> Result<Option<Vec<u8>>, String> {
        v.as_deref().map(|s| hex::decode(s).map_err(|_| format!("`{name}` is not valid hex"))).transpose()
    };
    let vcek = match (&r.vcek_pem, &r.vcek_der_b64) {
        (Some(p), None) => Some(pem::der_or_pem(p.as_bytes())?),
        (None, Some(b)) => Some(STANDARD.decode(b.trim()).map_err(|_| "`vcek_der_b64` is not valid base64".to_string())?),
        (None, None) => None,
        _ => return Err("give the VCEK as `vcek_pem` or `vcek_der_b64`, not both".into()),
    };
    let extras = Extras {
        crl: r.crl_b64.as_deref().map(|b| STANDARD.decode(b.trim()).map_err(|_| "`crl_b64` is not valid base64".to_string())).transpose()?,
        floors: r.floors.map(FloorsRequest::into_floors).transpose()?.unwrap_or_default(),
    };
    let inputs = Inputs {
        provider,
        evidence: r.evidence.into_bytes(),
        cert_chain: r.cert_chain_pem.as_deref().map(pem::certificates).transpose()?,
        vcek,
        expected_measurement: hex_field("expected_measurement", &r.expected_measurement)?,
        tls_key_sha256: hex_field("tls_key_sha256", &r.tls_key_sha256)?,
        hpke_keys: r
            .hpke_keys_b64
            .as_deref()
            .map(|b| STANDARD.decode(b.trim()).map_err(|_| "`hpke_keys_b64` is not valid base64".to_string()))
            .transpose()?,
        bundle: r.bundle_json.map(String::into_bytes),
        expected_repo: r.expected_repo,
        now_unix: r.now_unix,
    };
    Ok((inputs, extras))
}

#[derive(Deserialize)]
struct Probe {
    operation: Option<String>,
    provider: Option<String>,
}

/// The Intel TDX request (providers `phala` and `near-ai`; feature `tdx`). Fields: `provider`, `evidence`
/// (the provider's JSON document as served, as text), `collateral_json` (dcap-qvl `QuoteCollateralV3` JSON text,
/// from Intel PCS for this quote's FMSPC), `now_unix`, and optional `target` (`gateway` or `model`, or
/// `model_index` for the n-th model server; NEAR AI only; default the first model), `nonce` (the 64-hex-character
/// nonce you sent), `expected_mrtd` and `expected_rtmr0` to `expected_rtmr3` (hex, 96 characters), and
/// `accept_tcb_status` (list of Intel statuses to accept besides `UpToDate`). An unknown key is an error.
#[cfg(feature = "tdx")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TdxRequest {
    provider: String,
    evidence: String,
    collateral_json: Option<String>,
    now_unix: Option<i64>,
    target: Option<String>,
    model_index: Option<usize>,
    nonce: Option<String>,
    expected_mrtd: Option<String>,
    expected_rtmr0: Option<String>,
    expected_rtmr1: Option<String>,
    expected_rtmr2: Option<String>,
    expected_rtmr3: Option<String>,
    accept_tcb_status: Option<Vec<String>>,
}

#[cfg(feature = "tdx")]
fn run_tdx(input: &[u8]) -> Vec<u8> {
    use crate::tdx::{self, Expected, Target, TdxInputs, TdxProvider};
    let go = || -> Result<TdxInputs, String> {
        let r: TdxRequest = serde_json::from_slice(input).map_err(|e| format!("the request is not valid JSON of the expected shape: {e}"))?;
        let provider = TdxProvider::parse(&r.provider).ok_or_else(|| format!("unknown provider `{}`", r.provider))?;
        let hex_field = |name: &str, v: &Option<String>| -> Result<Option<Vec<u8>>, String> {
            v.as_deref().map(|s| hex::decode(s).map_err(|_| format!("`{name}` is not valid hex"))).transpose()
        };
        let target = match (r.target.as_deref(), r.model_index) {
            (None, None) => Target::Default,
            (Some("gateway"), None) => Target::Gateway,
            (Some("model"), None) => Target::Default,
            (None | Some("model"), Some(n)) => Target::Model(n),
            _ => return Err("`target` is `gateway` or `model` (with an optional `model_index` for the model only)".into()),
        };
        Ok(TdxInputs {
            provider,
            evidence: r.evidence.into_bytes(),
            target,
            collateral: r.collateral_json.map(String::into_bytes),
            now_unix: r.now_unix,
            nonce: r.nonce,
            expected: Expected {
                mrtd: hex_field("expected_mrtd", &r.expected_mrtd)?,
                rtmr: [
                    hex_field("expected_rtmr0", &r.expected_rtmr0)?,
                    hex_field("expected_rtmr1", &r.expected_rtmr1)?,
                    hex_field("expected_rtmr2", &r.expected_rtmr2)?,
                    hex_field("expected_rtmr3", &r.expected_rtmr3)?,
                ],
            },
            accept_tcb_status: r.accept_tcb_status.unwrap_or_default(),
        })
    };
    let provider = serde_json::from_slice::<Probe>(input).ok().and_then(|p| p.provider).unwrap_or_default();
    match go() {
        Ok(i) => tdx::verify(&i),
        Err(why) => tdx::bad_request(&provider, &why),
    }
    .to_json()
    .into_bytes()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "receipts")]
struct ReceiptsRequest {
    #[allow(dead_code)]
    operation: String,
    file: String,
    at_ms: Option<u64>,
    expect_device_key: Option<String>,
    /// Text to compare with the fingerprints (`receipts::plaintext_from_json`); `{}` runs the check with nothing supplied.
    plaintext: Option<serde_json::Value>,
}

/// The `receipts` operation: file text in, receipts result JSON out.
/// Gated with the `receipts` feature (it is what links geo-verify).
#[cfg(feature = "receipts")]
fn run_receipts(input: &[u8]) -> Vec<u8> {
    let result = match serde_json::from_slice::<ReceiptsRequest>(input) {
        Ok(r) => match r.plaintext.as_ref().map(receipts::plaintext_from_json).transpose() {
            Ok(openings) => receipts::check(r.file.as_bytes(), &receipts::Options { at_ms: r.at_ms, expect_device_key: r.expect_device_key, openings }),
            Err(why) => receipts::bad_request(&why),
        },
        Err(e) => receipts::bad_request(&format!("the request is not valid JSON of the expected shape: {e}")),
    };
    result.to_json().into_bytes()
}

/// Request JSON in, result JSON out. An unreadable request still gives a
/// result (verdict `unverifiable`, check `inputs`), so callers parse one shape.
pub fn run(input: &[u8]) -> Vec<u8> {
    // The TDX providers have their own request shape and result chip; dispatch on the provider name first.
    #[cfg(feature = "tdx")]
    if matches!(serde_json::from_slice::<Probe>(input).ok().and_then(|p| p.provider).as_deref(), Some("phala" | "near-ai")) {
        return run_tdx(input);
    }
    match serde_json::from_slice::<Probe>(input).ok().and_then(|p| p.operation) {
        // Without the feature `receipts` is just another unknown operation: a structured
        // `unverifiable` answer naming it, never a trap.
        #[cfg(feature = "receipts")]
        Some(op) if op == "receipts" => return run_receipts(input),
        #[cfg(feature = "receipts")]
        Some(op) => return VerifyResult::bad_request("tinfoil", &format!("unknown operation `{op}`; use `receipts` or leave it out for the evidence check")).to_json().into_bytes(),
        #[cfg(not(feature = "receipts"))]
        Some(op) => return VerifyResult::bad_request("tinfoil", &format!("unknown operation `{op}`; this build has only the evidence check (leave `operation` out)")).to_json().into_bytes(),
        None => {}
    }
    let result = match parse_all(input) {
        Ok((inputs, extras)) => verify_with(&inputs, &extras),
        Err(why) => VerifyResult::bad_request("tinfoil", &why),
    };
    result.to_json().into_bytes()
}

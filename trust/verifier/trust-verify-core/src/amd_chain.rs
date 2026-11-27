//! Checks AMD's certificate chain ARK -> ASK -> VCEK and ties the VCEK to a report.
//!
//! The root (ARK) is never taken from the inputs: each product line's ARK is
//! embedded below and pinned by SHA-256 fingerprint, so an attacker who can
//! substitute the certificate files cannot substitute the root of trust.

use crate::snp::{self, Report};
use crate::x509::{Cert, PublicKey};
use sha2::{Digest, Sha256};

/// AMD's three ARKs as served by AMD KDS (public, no account), fetched
/// 2026-11-27 10:54 UTC. Each is the second certificate in the file served at
///   https://kdsintf.amd.com/vcek/v1/Milan/cert_chain
///   https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain
///   https://kdsintf.amd.com/vcek/v1/Turin/cert_chain
/// `fingerprint` is the SHA-256 of the certificate's DER; it is the pin. The
/// DER is embedded so the root key is available offline. Replacing a root is a
/// deliberate code change in this table plus a new release (ADR 0009).
pub struct Ark {
    pub product: &'static str,
    pub der: &'static [u8],
    pub fingerprint: [u8; 32],
}

pub const ARKS: [Ark; 3] = [
    Ark {
        product: "Milan",
        der: include_bytes!("ark/Milan.der"),
        fingerprint: hex32("69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd"),
    },
    Ark {
        product: "Genoa",
        der: include_bytes!("ark/Genoa.der"),
        fingerprint: hex32("4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"),
    },
    Ark {
        product: "Turin",
        der: include_bytes!("ark/Turin.der"),
        fingerprint: hex32("1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a"),
    },
];

/// Compile-time hex decoding for the fingerprint table above.
const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}
const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("fingerprint must be lowercase hex"),
    }
}

/// OIDs (content bytes) of AMD's VCEK extensions, arc 1.3.6.1.4.1.3704.1.
const OID_PRODUCT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x02];
const OID_BL_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x01];
const OID_TEE_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x02];
const OID_SNP_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x03];
const OID_UCODE_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x08];
const OID_FMC_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x09];
const OID_HWID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x04];

/// TEST root, compiled in ONLY with the cargo feature `test-roots` (never in a default or shipped build;
/// tests/test_roots_off.rs and the SDK's embedded-module test assert it). It lets the Geometer gateway's
/// `fake-tsm` evidence, signed by a throwaway chain in gateway/testpki, pass the same code path as AMD's
/// chain, so the whole stack can be exercised on a machine with no SEV-SNP hardware. The product name is
/// "Genoa" because the fake report claims a Genoa chip; `Chain::test_root` marks the result.
#[cfg(feature = "test-roots")]
pub const TEST_ARK: Ark = Ark {
    product: "Genoa",
    der: include_bytes!("../../../gateway/testpki/ark.der"),
    fingerprint: hex32("a6928f2522183a4aef93b1958e70f44ec7b9de9c5dee9e707abf3574716824c4"),
};

/// The roots this build trusts: AMD's three, plus the TEST root only under `test-roots`.
fn roots() -> Vec<(&'static Ark, bool)> {
    #[allow(unused_mut)]
    let mut v: Vec<(&'static Ark, bool)> = ARKS.iter().map(|a| (a, false)).collect();
    #[cfg(feature = "test-roots")]
    v.push((&TEST_ARK, true));
    v
}

/// True when this build can accept the TEST root. Always false in a shipped build.
pub const TEST_ROOTS_COMPILED_IN: bool = cfg!(feature = "test-roots");

/// The embedded ARK for `product`, after confirming it still matches its pin.
fn pinned(a: &Ark) -> Result<Cert<'static>, String> {
    if Sha256::digest(a.der).as_slice() != a.fingerprint {
        return Err(format!("the embedded {} root does not match its pinned fingerprint", a.product));
    }
    Cert::parse(a.der)
}

/// What a successful chain check found out.
pub struct Chain {
    /// The product line whose pinned ARK anchored the chain.
    pub product: &'static str,
    /// True when the anchor was the TEST root (only possible in a `test-roots` build), not AMD's.
    pub test_root: bool,
}

/// Verifies ARK (pinned) -> ASK -> VCEK.
///
/// `chain` is the file from KDS (the ASK, usually with the ARK). A certificate
/// that claims to be a root but is not byte-identical to a pinned ARK is a
/// failure, not something to trust. Validity dates are checked separately by
/// `check_validity`, because time is an input.
pub fn verify_chain(chain: &[Vec<u8>], vcek_der: &[u8]) -> Result<Chain, String> {
    let mut asks: Vec<Cert<'_>> = Vec::new();
    for der in chain {
        let c = Cert::parse(der).map_err(|e| format!("chain certificate: {e}"))?;
        let is_pinned = roots().iter().any(|(a, _)| a.der == der.as_slice());
        if is_pinned {
            continue; // the real ARK; the embedded copy is used, not this one
        }
        if c.is_self_issued() {
            return Err("the chain carries a root that is not one of AMD's pinned ARKs".into());
        }
        asks.push(c);
    }
    if asks.len() != 1 {
        return Err(format!("expected exactly one ASK in the chain, found {}", asks.len()));
    }
    let ask = &asks[0];

    let mut anchor = None;
    for (a, is_test) in roots() {
        let ark = pinned(a)?;
        // The pinned root must be self-signed correctly (a sanity check on the embedded bytes).
        ark.verify_signed_by(&ark).map_err(|e| format!("pinned {} root: {e}", a.product))?;
        if ask.verify_signed_by(&ark).is_ok() {
            anchor = Some((a.product, is_test));
            break;
        }
    }
    let (product, test_root) = anchor.ok_or("the ASK is not signed by any pinned AMD ARK")?;

    let vcek = Cert::parse(vcek_der).map_err(|e| format!("VCEK: {e}"))?;
    vcek.verify_signed_by(ask).map_err(|e| format!("the VCEK is not signed by the ASK: {e}"))?;
    match vcek.extension(OID_PRODUCT) {
        Some(Ok(t)) if t.value.starts_with(product.as_bytes()) => {}
        _ => return Err(format!("the VCEK is not marked as a {product} chip certificate")),
    }
    Ok(Chain { product, test_root })
}

/// Consults AMD's revocation list (Deferred D15) for the ASK and VCEK of a chain that verified.
///
/// The list must be signed by the SAME pinned ARK that anchored this chain, so a Milan list cannot
/// vouch for a Genoa chain. If the chain itself does not verify there is nothing to look up and the
/// result is `NotChecked` (the `amd-chain` check already carries the failure).
pub fn check_revocation(chain: &[Vec<u8>], vcek_der: &[u8], crl_der: &[u8], now: Option<i64>) -> crate::crl::Finding {
    use crate::crl::Finding;
    let Ok(found) = verify_chain(chain, vcek_der) else {
        return Finding::NotChecked("the certificate chain did not verify, so there is nothing to look up".into());
    };
    let Some(ark_entry) = ARKS.iter().find(|a| a.product == found.product) else {
        return Finding::NotChecked("no pinned root for this product line".into());
    };
    let Ok(ark) = pinned(ark_entry) else {
        return Finding::Fail("the embedded root does not match its pinned fingerprint".into());
    };
    // The one certificate in the file that is not a pinned ARK is the ASK (verify_chain required exactly one).
    let Some(ask_der) = chain.iter().find(|d| !ARKS.iter().any(|a| a.der == d.as_slice())) else {
        return Finding::NotChecked("the chain carries no ASK".into());
    };
    crate::crl::check(crl_der, &ark, &[("ASK", ask_der.as_slice()), ("VCEK", vcek_der)], now)
}

/// Checks every certificate in the chain and the VCEK are inside their validity
/// window at `now` (unix seconds). Time is an input; this never reads a clock.
pub fn check_validity(chain: &[Vec<u8>], vcek_der: &[u8], now: i64) -> Result<(), String> {
    let all = chain.iter().map(|d| ("chain certificate", d.as_slice())).chain([("VCEK", vcek_der)]);
    for (label, der) in all {
        let c = Cert::parse(der).map_err(|e| format!("{label}: {e}"))?;
        if now < c.not_before {
            return Err(format!("{label} is not valid yet at the supplied time"));
        }
        if now > c.not_after {
            return Err(format!("{label} has expired at the supplied time"));
        }
    }
    Ok(())
}

/// Checks the report is signed by this VCEK, which means: the signature
/// verifies with the VCEK key, and the VCEK belongs to this chip and this
/// reported TCB (hwid and SPL extensions equal the report's chip ID and TCB).
/// Returns two results so the caller can name each check separately:
/// (signature result, VCEK-matches-report result).
pub fn check_report(report: &Report, vcek_der: &[u8]) -> (Result<(), String>, Result<(), String>) {
    let vcek = match Cert::parse(vcek_der) {
        Ok(v) => v,
        Err(e) => return (Err(format!("VCEK: {e}")), Err(format!("VCEK: {e}"))),
    };
    let sig = match &vcek.public_key {
        PublicKey::P384(point) => snp::verify_signature(report, point),
        _ => Err("the VCEK does not hold a P-384 key".into()),
    };
    (sig, vcek_matches(report, &vcek))
}

fn vcek_matches(report: &Report, vcek: &Cert<'_>) -> Result<(), String> {
    if report.signing_key() != 0 {
        return Err(format!("the report says it is signed by key type {}, not a VCEK", report.signing_key()));
    }
    if report.chip_id_masked() {
        return Err("the chip ID is masked in the report, so it cannot be matched to a VCEK".into());
    }
    // AMD stores the hardware ID directly as the extension value, not as nested DER.
    let hwid = vcek.extension_bytes(OID_HWID).ok_or("the VCEK has no hardware ID extension")?;
    // Milan and Genoa carry the full 64-byte chip ID; Turin's ID is 8 bytes
    // (AMD KDS uses the first 8 bytes for it). Untested against a Turin chip.
    let expect: &[u8] = if hwid.len() == 8 { &report.chip_id[..8] } else { &report.chip_id };
    if hwid != expect {
        return Err("the VCEK belongs to a different chip than the report".into());
    }
    let (fmc, bl, tee, snp_v, ucode) = snp::tcb_parts(report.reported_tcb, report.is_turin_layout());
    let spl = |oid: &[u8]| match vcek.extension(oid) {
        Some(Ok(t)) => crate::der::small_uint(&t).ok(),
        _ => None,
    };
    let mut want = vec![(OID_BL_SPL, bl), (OID_TEE_SPL, tee), (OID_SNP_SPL, snp_v), (OID_UCODE_SPL, ucode)];
    if let Some(f) = fmc {
        want.push((OID_FMC_SPL, f));
    }
    for (oid, value) in want {
        if spl(oid) != Some(value as u64) {
            return Err("the VCEK was issued for a different TCB version than the report states".into());
        }
    }
    Ok(())
}

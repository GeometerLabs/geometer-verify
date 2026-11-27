//! Parses an AMD SEV-SNP attestation report and checks its signature.
//!
//! Offsets follow the ATTESTATION_REPORT structure in the AMD SEV-SNP Firmware
//! ABI Specification (publication 56860, "Attestation" chapter, report format
//! versions 2 to 5). They were cross-checked against a real version-5 report
//! from a Genoa host whose signature verifies with its VCEK (see the tests).
//! The signed part is bytes 0x000..0x2A0; the signature follows at 0x2A0.

use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};

/// A bare report is exactly 0x4A0 (1184) bytes: 0x2A0 signed bytes plus a
/// 0x200-byte signature area. Any other length is not a report we understand.
pub const REPORT_LEN: usize = 0x4A0;
/// Length of the part of the report the signature covers.
pub const SIGNED_LEN: usize = 0x2A0;

/// The fields of a report that the checker reads or reports.
#[derive(Debug, Clone)]
pub struct Report {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub family_id: [u8; 16],
    pub image_id: [u8; 16],
    pub vmpl: u32,
    pub signature_algo: u32,
    pub current_tcb: u64,
    pub platform_info: u64,
    pub flags: u32,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub id_key_digest: [u8; 48],
    pub author_key_digest: [u8; 48],
    pub report_id: [u8; 32],
    pub report_id_ma: [u8; 32],
    pub reported_tcb: u64,
    /// CPUID family, model and stepping of the chip (report version 3 and up).
    pub cpuid: Option<(u8, u8, u8)>,
    pub chip_id: [u8; 64],
    pub committed_tcb: u64,
    pub launch_tcb: u64,
    /// The first 0x2A0 bytes, exactly as signed.
    pub signed_bytes: Vec<u8>,
    sig_r: [u8; 72],
    sig_s: [u8; 72],
}

fn arr<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    b[at..at + N].try_into().expect("offset and size are fixed by the report layout")
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(arr(b, at))
}
fn u64le(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(arr(b, at))
}

/// Parses a bare report. Refuses a wrong length or an unknown version, because
/// field positions are only defined for the versions listed in the spec.
pub fn parse(b: &[u8]) -> Result<Report, String> {
    if b.len() != REPORT_LEN {
        return Err(format!("the report is {} bytes, expected {REPORT_LEN}", b.len()));
    }
    let version = u32le(b, 0x00);
    if !(2..=5).contains(&version) {
        return Err(format!("report version {version} is not one this checker understands (2 to 5)"));
    }
    Ok(Report {
        version,
        guest_svn: u32le(b, 0x04),
        policy: u64le(b, 0x08),
        family_id: arr(b, 0x10),
        image_id: arr(b, 0x20),
        vmpl: u32le(b, 0x30),
        signature_algo: u32le(b, 0x34),
        current_tcb: u64le(b, 0x38),
        platform_info: u64le(b, 0x40),
        flags: u32le(b, 0x48),
        report_data: arr(b, 0x50),
        measurement: arr(b, 0x90),
        host_data: arr(b, 0xC0),
        id_key_digest: arr(b, 0xE0),
        author_key_digest: arr(b, 0x110),
        report_id: arr(b, 0x140),
        report_id_ma: arr(b, 0x160),
        reported_tcb: u64le(b, 0x180),
        cpuid: (version >= 3).then(|| (b[0x188], b[0x189], b[0x18A])),
        chip_id: arr(b, 0x1A0),
        committed_tcb: u64le(b, 0x1E0),
        launch_tcb: u64le(b, 0x1F0),
        signed_bytes: b[..SIGNED_LEN].to_vec(),
        sig_r: arr(b, 0x2A0),
        sig_s: arr(b, 0x2A0 + 72),
    })
}

impl Report {
    /// Which key signed the report: 0 = VCEK, 1 = VLEK, 7 = none (FLAGS bits 4:2).
    pub fn signing_key(&self) -> u32 {
        (self.flags >> 2) & 0x7
    }
    /// True when the chip ID was masked to zero (FLAGS bit 1, MASK_CHIP_KEY).
    pub fn chip_id_masked(&self) -> bool {
        self.flags & 0x2 != 0
    }
    /// The product line from the report's CPUID family and model (report version 3 and up), the same
    /// mapping AMD's tools use (go-sev-guest ProductLineCpuid). `None` for an older report or an unknown chip.
    pub fn product(&self) -> Option<&'static str> {
        match self.cpuid {
            Some((0x19, 0x01, _)) => Some("Milan"),
            Some((0x19, 0x11, _)) => Some("Genoa"),
            Some((0x1A, 0x02, _)) => Some("Turin"),
            _ => None,
        }
    }
    /// Turin (family 1Ah) packs its TCB version differently from Milan/Genoa.
    pub fn is_turin_layout(&self) -> bool {
        matches!(self.cpuid, Some((0x1A, _, _)))
    }
}

/// Verifies the report signature with the VCEK's P-384 public key (SEC1 point).
///
/// The signature is ECDSA P-384 over SHA-384 of the signed bytes; r and s are
/// stored as 72-byte little-endian numbers, so each must be reversed and its
/// top 24 bytes must be zero. Anything else is a malformed signature.
pub fn verify_signature(report: &Report, vcek_point: &[u8]) -> Result<(), String> {
    if report.signature_algo != 1 {
        return Err(format!("signature algorithm {} is not ECDSA P-384 with SHA-384 (1)", report.signature_algo));
    }
    let mut rs = [0u8; 96];
    for (half, src) in [&report.sig_r, &report.sig_s].into_iter().enumerate() {
        if src[48..].iter().any(|&x| x != 0) {
            return Err("the signature has non-zero padding, so it is malformed".into());
        }
        for i in 0..48 {
            rs[half * 48 + i] = src[47 - i];
        }
    }
    let sig = Signature::from_slice(&rs).map_err(|_| "the signature values are out of range".to_string())?;
    let key = VerifyingKey::from_sec1_bytes(vcek_point).map_err(|_| "the VCEK public key is not valid".to_string())?;
    key.verify(&report.signed_bytes, &sig).map_err(|_| "the signature does not match the report contents".to_string())
}

/// One TCB version split into its named parts. The layout differs by product:
/// Milan/Genoa: boot loader byte 0, TEE byte 1, SNP byte 6, microcode byte 7.
/// Turin: FMC byte 0, boot loader byte 1, TEE byte 2, SNP byte 3, microcode byte 7.
pub fn tcb_parts(raw: u64, turin: bool) -> (Option<u8>, u8, u8, u8, u8) {
    let b = raw.to_le_bytes();
    if turin { (Some(b[0]), b[1], b[2], b[3], b[7]) } else { (None, b[0], b[1], b[6], b[7]) }
}

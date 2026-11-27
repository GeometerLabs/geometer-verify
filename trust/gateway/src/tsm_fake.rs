//! A fake TSM: signs a correctly laid out SEV-SNP report with the TEST VCEK key from `testpki/`. TEST ONLY.
//!
//! Compiled only with the `fake-tsm` cargo feature, which `lib.rs` refuses in release builds. The report is accepted by
//! the real checker (`trust-verify-core`) only when the checker is built with its own `test-roots` feature, because
//! the chain is a throwaway, not AMD's. The layout follows the AMD SEV-SNP ABI spec (publication 56860), the same layout
//! the checker parses; the checker's own test (verifier/trust-verify-core/tests/geometer.rs) builds it separately.

use crate::tsm::{Quote, ReportData, TsmError, TsmProvider};
use p384::ecdsa::{Signature, SigningKey, signature::Signer};

/// The TEST chain and key (see testpki/README.md).
pub mod testpki {
    pub const ARK_DER: &[u8] = include_bytes!("../testpki/ark.der");
    pub const ASK_DER: &[u8] = include_bytes!("../testpki/ask.der");
    pub const VCEK_DER: &[u8] = include_bytes!("../testpki/vcek.der");
    pub const CERT_CHAIN_PEM: &str = include_str!("../testpki/cert_chain.pem");
    pub const VCEK_SECRET: &[u8] = include_bytes!("../testpki/vcek.secret");
}

/// The launch measurement the fake claims unless told otherwise (96 hex characters of `ab`).
pub const FAKE_MEASUREMENT: [u8; 48] = [0xab; 48];

pub struct FakeTsm {
    pub measurement: [u8; 48],
}

impl Default for FakeTsm {
    fn default() -> Self {
        FakeTsm { measurement: FAKE_MEASUREMENT }
    }
}

impl TsmProvider for FakeTsm {
    fn name(&self) -> &'static str {
        "fake-tsm (TEST ONLY)"
    }

    fn quote(&self, data: &ReportData) -> Result<Quote, TsmError> {
        let mut r = vec![0u8; crate::tsm::REPORT_LEN];
        r[0..4].copy_from_slice(&5u32.to_le_bytes()); // report version 5
        r[0x08..0x10].copy_from_slice(&(1u64 << 16).to_le_bytes()); // policy: bit 16 (reserved, must be 1); debug (20) and migration (19) off
        r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes()); // signature algorithm 1: ECDSA P-384 with SHA-384
        // FLAGS (0x48) stay 0: signed by the VCEK, chip id not masked.
        r[0x50..0x90].copy_from_slice(data);
        r[0x90..0xC0].copy_from_slice(&self.measurement);
        // TCB: boot loader 10, TEE 0, SNP 27, microcode 88 (byte 0, 1, 6, 7): the SPLs in the test VCEK.
        let tcb = [10u8, 0, 0, 0, 0, 0, 27, 88];
        for at in [0x38, 0x180, 0x1E0, 0x1F0] {
            r[at..at + 8].copy_from_slice(&tcb);
        }
        r[0x188..0x18B].copy_from_slice(&[0x19, 0x11, 0]); // CPUID family 19h, model 11h: Genoa
        r[0x1A0..0x1E0].copy_from_slice(&[0xa5; 64]); // hardware id in the test VCEK
        let key = SigningKey::from_slice(testpki::VCEK_SECRET).map_err(|e| TsmError(format!("bad test key: {e}")))?;
        let sig: Signature = key.sign(&r[..0x2A0]);
        let (rr, ss) = sig.split_bytes();
        for i in 0..48 {
            r[0x2A0 + i] = rr[47 - i]; // r and s are stored as 72-byte little-endian numbers
            r[0x2A0 + 72 + i] = ss[47 - i];
        }
        Ok(Quote { report: r, aux: cert_table(&[testpki::VCEK_DER, testpki::ASK_DER, testpki::ARK_DER]) })
    }
}

/// Builds an SEV-SNP style certificate table (made-up GUIDs, since the test chain is not AMD's).
fn cert_table(certs: &[&[u8]]) -> Vec<u8> {
    let header = (certs.len() + 1) * 24;
    let mut out = vec![0u8; header];
    let mut blobs = Vec::new();
    for (i, der) in certs.iter().enumerate() {
        let e = &mut out[i * 24..(i + 1) * 24];
        e[..16].copy_from_slice(&[0x7e; 16]);
        e[0] = i as u8;
        e[16..20].copy_from_slice(&((header + blobs.len()) as u32).to_le_bytes());
        e[20..24].copy_from_slice(&(der.len() as u32).to_le_bytes());
        blobs.extend_from_slice(der);
    }
    out.extend_from_slice(&blobs);
    out
}

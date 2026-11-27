//! Reads Tinfoil's evidence envelope: `{ "format": ..., "body": base64(gzip(report)) }`
//! as served at `/.well-known/tinfoil-attestation`.
//!
//! Only the SEV-SNP v2 format is accepted. An unknown format is refused rather
//! than parsed on a guess, because a different predicate could mean a different
//! report layout, and nothing may be claimed about bytes we do not understand.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

/// The one envelope format this checker understands.
pub const FORMAT_SNP_V2: &str = "https://tinfoil.sh/predicate/sev-snp-guest/v2";
/// Upper bound on the unzipped report: the real one is 1184 bytes. The bound
/// stops a hostile "gzip bomb" from using the user's memory.
const MAX_REPORT_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
struct Envelope {
    format: String,
    body: String,
}

/// Returns the bare report bytes from an envelope, or a plain-words reason.
pub fn decode(evidence: &[u8]) -> Result<Vec<u8>, String> {
    let env: Envelope = serde_json::from_slice(evidence)
        .map_err(|_| "the evidence is not a JSON object with `format` and `body`".to_string())?;
    if env.format != FORMAT_SNP_V2 {
        return Err(format!("unknown evidence format `{}`; this checker only reads `{FORMAT_SNP_V2}`", env.format));
    }
    let compressed = STANDARD
        .decode(env.body.trim())
        .map_err(|_| "the evidence body is not valid base64".to_string())?;
    gunzip(&compressed)
}

/// Reads a gzip file (RFC 1952): header, deflate data, CRC-32 and length.
/// The CRC and length are checked so a damaged body is refused, not half-read.
pub(crate) fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let bad = || "the evidence body is not a valid gzip file".to_string();
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(bad());
    }
    let flags = data[3];
    let mut pos = 10;
    if flags & 0x04 != 0 {
        let n = u16::from_le_bytes([*data.get(pos).ok_or_else(bad)?, *data.get(pos + 1).ok_or_else(bad)?]) as usize;
        pos += 2 + n;
    }
    for bit in [0x08u8, 0x10] {
        if flags & bit != 0 {
            let end = data.get(pos..).ok_or_else(bad)?.iter().position(|&b| b == 0).ok_or_else(bad)?;
            pos += end + 1;
        }
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    if pos + 8 > data.len() {
        return Err(bad());
    }
    let (deflated, trailer) = data[pos..].split_at(data.len() - pos - 8);
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(deflated, MAX_REPORT_BYTES)
        .map_err(|_| "the evidence body does not unzip (damaged, or larger than any real report)".to_string())?;
    let crc = u32::from_le_bytes(trailer[..4].try_into().expect("4 bytes"));
    let size = u32::from_le_bytes(trailer[4..].try_into().expect("4 bytes"));
    if crc32(&out) != crc || size as usize != out.len() {
        return Err("the evidence body fails its gzip checksum".into());
    }
    Ok(out)
}

/// CRC-32 (IEEE, reflected), bit by bit: the input is about 1 KB, so a lookup
/// table would only add code.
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

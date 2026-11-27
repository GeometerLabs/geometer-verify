//! Minimal PEM reader for the AMD certificate chain file.
//!
//! The chain from AMD KDS is a text file with several certificates; callers
//! that already hold DER bytes can skip this module.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// Returns the DER bytes of every CERTIFICATE block in `text`, in order.
pub fn certificates(text: &str) -> Result<Vec<Vec<u8>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let stop = after.find(END).ok_or("a PEM certificate block has no end line")?;
        let body: String = after[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        out.push(STANDARD.decode(body).map_err(|_| "a PEM certificate block is not valid base64".to_string())?);
        rest = &after[stop + END.len()..];
    }
    if out.is_empty() {
        return Err("no PEM certificate found".into());
    }
    Ok(out)
}

/// Accepts either one DER certificate or PEM text and returns DER.
pub fn der_or_pem(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.first() == Some(&0x30) {
        return Ok(bytes.to_vec());
    }
    let text = core::str::from_utf8(bytes).map_err(|_| "the certificate is neither DER nor PEM".to_string())?;
    let mut all = certificates(text)?;
    if all.len() != 1 {
        return Err("expected exactly one certificate".into());
    }
    Ok(all.remove(0))
}

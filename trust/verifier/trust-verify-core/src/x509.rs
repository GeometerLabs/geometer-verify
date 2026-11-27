//! Reads the parts of an X.509 certificate the checker needs, and verifies
//! signatures made by AMD's RSA-PSS keys.
//!
//! Only what AMD's ARK, ASK and VCEK use is supported: RSASSA-PSS with SHA-384,
//! MGF1-SHA-384 and a 48-byte salt for certificate signatures; RSA or P-384
//! public keys. Anything else is refused rather than guessed at.

use crate::der::{self, Tlv};
use rsa::pss::{Signature as PssSignature, VerifyingKey as PssKey};
use rsa::sha2::Sha384;
use rsa::signature::Verifier;
use rsa::{BoxedUint, PublicKey as RsaPublicKey};

/// DER of the whole AlgorithmIdentifier AMD uses for every certificate
/// signature: RSASSA-PSS, hash SHA-384, MGF1 with SHA-384, salt length 48.
/// Comparing the whole encoding pins hash, mask function and salt in one step.
const RSA_PSS_SHA384_ALGID: [u8; 67] = [
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x02, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x30,
];
/// AMD's root (ARK) spells the same algorithm with the default `trailerField`
/// written out (`[3] 1`, not strictly DER), which makes the structure 5 bytes longer.
/// Same hash, mask function and salt; only the root's own signature uses it.
fn is_pss_sha384(raw: &[u8]) -> bool {
    if raw == RSA_PSS_SHA384_ALGID {
        return true;
    }
    let mut with_trailer = RSA_PSS_SHA384_ALGID.to_vec();
    with_trailer[1] = 0x46; // outer length grows by 5
    with_trailer[14] = 0x39; // parameters length grows by 5
    with_trailer.extend_from_slice(&[0xa3, 0x03, 0x02, 0x01, 0x01]);
    raw == with_trailer
}

/// OIDs (content bytes): rsaEncryption, id-RSASSA-PSS, id-ecPublicKey, secp384r1.
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// DER of the AlgorithmIdentifier ecdsa-with-SHA384 (no parameters), used by Fulcio.
const ECDSA_SHA384_ALGID: [u8; 12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// A subject public key of one of the two kinds AMD uses.
#[derive(Debug, Clone)]
pub enum PublicKey {
    /// Big-endian modulus and exponent.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// SEC1 uncompressed point (0x04 || X || Y) on P-384.
    P384(Vec<u8>),
    /// SEC1 uncompressed point on P-256 (Fulcio leaf keys, the Rekor log key).
    P256(Vec<u8>),
}

/// An X.509 certificate, parsed in place.
#[derive(Debug)]
pub struct Cert<'a> {
    tbs_raw: &'a [u8],
    outer_alg_raw: &'a [u8],
    tbs_alg_raw: &'a [u8],
    signature: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub subject_raw: &'a [u8],
    /// The serial number's big-endian magnitude (RFC 5280 4.1.2.2), leading zero removed. A CRL lists these.
    pub serial: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub public_key: PublicKey,
    /// (OID content bytes, extension value with the OCTET STRING wrapper removed).
    extensions: Vec<(&'a [u8], &'a [u8])>,
    /// The SubjectPublicKeyInfo exactly as encoded (CT hashes it, RFC 6962 3.2 issuer_key_hash).
    pub spki_raw: &'a [u8],
    /// Pieces for rebuilding the TBSCertificate without one extension (the CT precertificate form, RFC 6962 3.2):
    /// the TBS content, the whole `[3]` wrapper, and every extension's whole encoding with its OID.
    tbs_content: &'a [u8],
    ext_wrapper: Option<&'a [u8]>,
    ext_raw: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Cert<'a> {
    /// Parses one DER certificate and requires nothing to follow it.
    pub fn parse(raw: &'a [u8]) -> Result<Cert<'a>, String> {
        let (cert, rest) = der::expect(raw, der::SEQUENCE)?;
        if !rest.is_empty() {
            return Err("certificate has trailing bytes".into());
        }
        let (tbs, after) = der::expect(cert.value, der::SEQUENCE)?;
        let (outer_alg, after) = der::expect(after, der::SEQUENCE)?;
        let (sig_bits, after) = der::expect(after, der::BIT_STRING)?;
        if !after.is_empty() {
            return Err("certificate has trailing fields".into());
        }
        let signature = der::bit_string_bytes(&sig_bits)?;

        let mut cur = tbs.value;
        if cur.first() == Some(&der::CTX_0) {
            cur = der::read(cur)?.1; // explicit version
        }
        let (serial, cur) = der::expect(cur, der::INTEGER)?; // serial number
        let (tbs_alg, cur) = der::expect(cur, der::SEQUENCE)?;
        let (issuer, cur) = der::expect(cur, der::SEQUENCE)?;
        let (validity, cur) = der::expect(cur, der::SEQUENCE)?;
        let (subject, cur) = der::expect(cur, der::SEQUENCE)?;
        let (spki, mut cur) = der::expect(cur, der::SEQUENCE)?;
        let (nb, v) = der::read(validity.value)?;
        let (na, _) = der::read(v)?;

        let mut extensions = Vec::new();
        let mut ext_wrapper = None;
        let mut ext_raw = Vec::new();
        while !cur.is_empty() {
            let (item, rest) = der::read(cur)?;
            cur = rest;
            if item.tag == der::CTX_3 {
                ext_wrapper = Some(item.raw);
                let (list, _) = der::expect(item.value, der::SEQUENCE)?;
                let mut l = list.value;
                while !l.is_empty() {
                    let (ext, rest) = der::expect(l, der::SEQUENCE)?;
                    l = rest;
                    let (oid, e) = der::expect(ext.value, der::OID)?;
                    // The optional `critical` BOOLEAN sits between OID and value.
                    let e = if e.first() == Some(&0x01) { der::read(e)?.1 } else { e };
                    let (val, _) = der::expect(e, der::OCTET_STRING)?;
                    extensions.push((oid.value, val.value));
                    ext_raw.push((oid.value, ext.raw));
                }
            }
        }

        Ok(Cert {
            tbs_raw: tbs.raw,
            outer_alg_raw: outer_alg.raw,
            tbs_alg_raw: tbs_alg.raw,
            signature,
            issuer_raw: issuer.raw,
            subject_raw: subject.raw,
            serial: der::integer_magnitude(&serial)?,
            not_before: der::time_to_unix(&nb)?,
            not_after: der::time_to_unix(&na)?,
            public_key: parse_spki(&spki)?,
            extensions,
            spki_raw: spki.raw,
            tbs_content: tbs.value,
            ext_wrapper,
            ext_raw,
        })
    }

    /// The DER of this certificate's TBSCertificate with the extension `oid` removed and every
    /// length re-encoded: what a Certificate Transparency log signed when it logged the
    /// precertificate (RFC 6962 3.2, `PreCert.tbs_certificate`, the embedded SCT list removed).
    /// `None` when the certificate has no extensions or no such one.
    pub fn tbs_without_extension(&self, oid: &[u8]) -> Option<Vec<u8>> {
        let wrapper = self.ext_wrapper?;
        if !self.ext_raw.iter().any(|(o, _)| *o == oid) {
            return None;
        }
        let start = (wrapper.as_ptr() as usize).checked_sub(self.tbs_content.as_ptr() as usize)?;
        let prefix = self.tbs_content.get(..start)?;
        let suffix = self.tbs_content.get(start + wrapper.len()..)?;
        let kept: Vec<u8> = self.ext_raw.iter().filter(|(o, _)| *o != oid).flat_map(|(_, raw)| raw.iter().copied()).collect();
        let mut content = prefix.to_vec();
        content.extend(der::encode(der::CTX_3, &der::encode(der::SEQUENCE, &kept)));
        content.extend_from_slice(suffix);
        Some(der::encode(der::SEQUENCE, &content))
    }

    /// The inner value of an extension (the DER item inside its OCTET STRING).
    pub fn extension(&self, oid: &[u8]) -> Option<Result<Tlv<'a>, String>> {
        self.extensions.iter().find(|(o, _)| *o == oid).map(|(_, v)| der::read(v).map(|(t, _)| t))
    }

    /// The raw bytes of an extension whose value is not itself DER (the VCEK
    /// hardware ID is 64 plain bytes inside the OCTET STRING).
    pub fn extension_bytes(&self, oid: &[u8]) -> Option<&'a [u8]> {
        self.extensions.iter().find(|(o, _)| *o == oid).map(|(_, v)| *v)
    }

    /// True when the certificate names itself as issuer.
    pub fn is_self_issued(&self) -> bool {
        self.issuer_raw == self.subject_raw
    }

    /// Verifies that `issuer` signed this certificate with ECDSA P-384 and
    /// SHA-384 (what Fulcio's intermediate and root use). As for RSA, the
    /// algorithm is checked in both places and the issuer name must match.
    pub fn verify_ecdsa_signed_by(&self, issuer: &Cert<'_>) -> Result<(), String> {
        if self.issuer_raw != issuer.subject_raw {
            return Err("issuer name does not match the signing certificate".into());
        }
        if self.outer_alg_raw != ECDSA_SHA384_ALGID || self.tbs_alg_raw != ECDSA_SHA384_ALGID {
            return Err("signature algorithm is not ECDSA with SHA-384".into());
        }
        let PublicKey::P384(point) = &issuer.public_key else {
            return Err("issuer key is not a P-384 key".into());
        };
        use p384::ecdsa::signature::Verifier;
        let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| "issuer key is not valid".to_string())?;
        let sig = p384::ecdsa::DerSignature::from_bytes(self.signature).map_err(|_| "certificate signature is malformed".to_string())?;
        key.verify(self.tbs_raw, &sig).map_err(|_| "ECDSA signature does not verify".to_string())
    }

    /// Verifies that `issuer` signed this certificate with RSASSA-PSS/SHA-384.
    /// Both copies of the algorithm (inside and outside the signed part) must
    /// match AMD's, so a downgraded hash cannot be slipped in.
    pub fn verify_signed_by(&self, issuer: &Cert<'_>) -> Result<(), String> {
        if self.issuer_raw != issuer.subject_raw {
            return Err("issuer name does not match the signing certificate".into());
        }
        if !is_pss_sha384(self.outer_alg_raw) || !is_pss_sha384(self.tbs_alg_raw) {
            return Err("signature algorithm is not RSASSA-PSS with SHA-384".into());
        }
        let PublicKey::Rsa { n, e } = &issuer.public_key else {
            return Err("issuer key is not an RSA key".into());
        };
        verify_rsa_pss_sha384(n, e, self.tbs_raw, self.signature)
    }
}

impl Cert<'_> {
    /// Verifies an RSASSA-PSS/SHA-384 signature that THIS certificate's key made over some other
    /// signed structure, for example an X.509 CRL (RFC 5280 5.1.1: the CRL names its algorithm
    /// twice, outside and inside the signed part, and both must be AMD's). `signed` is the exact
    /// DER of the signed part; the caller has already compared issuer names.
    pub fn verify_pss_sha384_over(&self, signed: &[u8], outer_alg: &[u8], inner_alg: &[u8], signature: &[u8]) -> Result<(), String> {
        if !is_pss_sha384(outer_alg) || !is_pss_sha384(inner_alg) {
            return Err("signature algorithm is not RSASSA-PSS with SHA-384".into());
        }
        let PublicKey::Rsa { n, e } = &self.public_key else {
            return Err("issuer key is not an RSA key".into());
        };
        verify_rsa_pss_sha384(n, e, signed, signature)
    }
}

/// RSASSA-PSS (SHA-384, MGF1-SHA-384, 48-byte salt) verification.
fn verify_rsa_pss_sha384(n: &[u8], e: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let key = RsaPublicKey::new(BoxedUint::from_be_slice_vartime(n), BoxedUint::from_be_slice_vartime(e))
        .map_err(|e| format!("unusable RSA key: {e}"))?;
    let sig = PssSignature::try_from(sig).map_err(|_| "RSA signature has an unusable length".to_string())?;
    PssKey::<Sha384>::new_with_salt_len(key, 48)
        .verify(msg, &sig)
        .map_err(|_| "RSA-PSS signature does not verify".to_string())
}

/// Reads SubjectPublicKeyInfo into one of the two supported key kinds.
fn parse_spki(spki: &Tlv<'_>) -> Result<PublicKey, String> {
    let (alg, rest) = der::expect(spki.value, der::SEQUENCE)?;
    let (bits, _) = der::expect(rest, der::BIT_STRING)?;
    let key = der::bit_string_bytes(&bits)?;
    let (oid, params) = der::expect(alg.value, der::OID)?;
    if oid.value == OID_RSA || oid.value == OID_RSA_PSS {
        let (seq, _) = der::expect(key, der::SEQUENCE)?;
        let (n, r) = der::expect(seq.value, der::INTEGER)?;
        let (e, _) = der::expect(r, der::INTEGER)?;
        Ok(PublicKey::Rsa { n: der::integer_magnitude(&n)?.to_vec(), e: der::integer_magnitude(&e)?.to_vec() })
    } else if oid.value == OID_EC {
        let (curve, _) = der::expect(params, der::OID)?;
        if key.first() != Some(&0x04) {
            return Err("EC key is not an uncompressed point".into());
        }
        match (curve.value, key.len()) {
            (c, 97) if c == OID_P384 => Ok(PublicKey::P384(key.to_vec())),
            (c, 65) if c == OID_P256 => Ok(PublicKey::P256(key.to_vec())),
            _ => Err("EC key is not a P-256 or P-384 point".into()),
        }
    } else {
        Err("unsupported public key algorithm".into())
    }
}

/// Reads a SubjectPublicKeyInfo given as standalone DER (the Rekor key in
/// the Sigstore trusted root).
pub fn public_key_from_spki_der(der: &[u8]) -> Result<PublicKey, String> {
    let (spki, rest) = der::expect(der, der::SEQUENCE)?;
    if !rest.is_empty() {
        return Err("public key has trailing bytes".into());
    }
    parse_spki(&spki)
}

/// ECDSA P-256 with SHA-256 over `msg`, signature in DER (ECDSA-Sig-Value).
/// Used for the DSSE envelope signature and the Rekor signed entry timestamp.
pub fn verify_p256_sha256(key: &PublicKey, msg: &[u8], der_sig: &[u8]) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier;
    let PublicKey::P256(point) = key else {
        return Err("the key is not a P-256 key".into());
    };
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| "the P-256 key is not valid".to_string())?;
    let sig = p256::ecdsa::DerSignature::from_bytes(der_sig).map_err(|_| "the signature is malformed".to_string())?;
    key.verify(msg, &sig).map_err(|_| "the signature does not verify".to_string())
}

/// OIDs of the standard extensions the Sigstore checks read.
pub const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
pub const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// id-kp-codeSigning (1.3.6.1.5.5.7.3.3), content bytes.
pub const OID_CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];

impl<'a> Cert<'a> {
    /// The first URI in the Subject Alternative Name (Fulcio puts the
    /// workflow identity there).
    pub fn san_uri(&self) -> Option<String> {
        let seq = self.extension(OID_SAN)?.ok()?;
        let mut rest = seq.value;
        while !rest.is_empty() {
            let (item, r) = der::read(rest).ok()?;
            if item.tag == 0x86 {
                return String::from_utf8(item.value.to_vec()).ok();
            }
            rest = r;
        }
        None
    }

    /// True when BasicConstraints says cA = TRUE.
    pub fn is_ca(&self) -> bool {
        let Some(Ok(seq)) = self.extension(OID_BASIC_CONSTRAINTS) else { return false };
        matches!(der::read(seq.value), Ok((t, _)) if t.tag == 0x01 && t.value.first().is_some_and(|b| *b != 0))
    }

    /// True when ExtendedKeyUsage lists `oid`.
    pub fn has_ext_key_usage(&self, oid: &[u8]) -> bool {
        let Some(Ok(seq)) = self.extension(OID_EXT_KEY_USAGE) else { return false };
        let mut rest = seq.value;
        while let Ok((item, r)) = der::read(rest) {
            if item.tag == der::OID && item.value == oid {
                return true;
            }
            rest = r;
        }
        false
    }

    /// A Fulcio string extension (DER UTF8String inside the extension value).
    pub fn text_extension(&self, oid: &[u8]) -> Option<String> {
        let t = self.extension(oid)?.ok()?;
        String::from_utf8(t.value.to_vec()).ok()
    }
}

//! The keys made at boot, in memory only: the HPKE key pair for sealed chat bodies and an ECDSA P-256 key pair
//! (the "boot key") used for TLS and for signing decision records. Nothing here is ever written to disk; a restart
//! makes new keys, new attestation, and clients re-verify (sealedFetch caches a key for minutes and refetches on a
//! 422 key-config answer).
//!
//! The attestation binds both: REPORT_DATA = SHA-256(SPKI DER of the boot key) || X25519 HPKE public key. The first
//! half is the same value whether TLS is terminated here (self-signed mode) or by a front (external mode): in the
//! second case the key is still used to sign decision records, so its hash is still meaningful.

use crate::ehbp::HpkeKeys;
use crate::tsm::ReportData;
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PublicKeyData, SigningKey};
use sha2::{Digest, Sha256};

pub struct BootKeys {
    pub hpke: HpkeKeys,
    boot_key: KeyPair,
    /// DER of the self-signed certificate over the boot key (used only in `self-signed` TLS mode).
    pub cert_der: Vec<u8>,
    /// SHA-256 of the boot key's SubjectPublicKeyInfo DER: the first half of REPORT_DATA.
    pub spki_sha256: [u8; 32],
    /// Per-boot salt for decision fingerprints. In memory only; fingerprints from two boots do not link.
    pub fingerprint_salt: [u8; 16],
}

impl BootKeys {
    pub fn generate() -> Result<BootKeys, String> {
        let boot_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| format!("cannot make the boot key: {e}"))?;
        let mut params = CertificateParams::new(vec!["localhost".to_string(), "geometer-gateway".to_string()]).map_err(|e| format!("cannot make the certificate: {e}"))?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, "Geometer sealed gateway (boot key)");
        let cert = params.self_signed(&boot_key).map_err(|e| format!("cannot self-sign the certificate: {e}"))?;
        let spki_sha256: [u8; 32] = Sha256::digest(boot_key.subject_public_key_info()).into();
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("no random source: {e}"))?;
        Ok(BootKeys { hpke: HpkeKeys::generate(), boot_key, cert_der: cert.der().to_vec(), spki_sha256, fingerprint_salt: salt })
    }

    /// REPORT_DATA: SHA-256(boot key SPKI) || HPKE public key.
    pub fn report_data(&self) -> ReportData {
        let mut d = [0u8; 64];
        d[..32].copy_from_slice(&self.spki_sha256);
        d[32..].copy_from_slice(&self.hpke.public);
        d
    }

    /// The boot key as PKCS#8 DER for rustls. Held in memory by the caller only.
    pub fn pkcs8_der(&self) -> Vec<u8> {
        self.boot_key.serialize_der()
    }

    /// ECDSA P-256 / SHA-256 signature (ASN.1 DER) over `msg` with the boot key: used to sign decision records.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        SigningKey::sign(&self.boot_key, msg).map_err(|e| format!("cannot sign: {e}"))
    }

    /// The boot key's SPKI DER (so a verifier of decision records can check signatures against the attested hash).
    pub fn spki_der(&self) -> Vec<u8> {
        self.boot_key.subject_public_key_info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_data_is_the_boot_key_hash_then_the_hpke_key() {
        let k = BootKeys::generate().unwrap();
        let d = k.report_data();
        assert_eq!(&d[..32], Sha256::digest(k.spki_der()).as_slice());
        assert_eq!(&d[32..], &k.hpke.public);
        assert_ne!(BootKeys::generate().unwrap().report_data(), d, "every boot makes new keys");
    }

    #[test]
    fn the_boot_key_signs_and_the_signature_verifies_against_its_spki() {
        let k = BootKeys::generate().unwrap();
        let sig = k.sign(b"a record").unwrap();
        // ring is rustls's backend, so use its verifier to check what rcgen's ring signer produced.
        let spki = k.spki_der();
        let point = &spki[spki.len() - 65..]; // an uncompressed P-256 point ends a P-256 SPKI
        let pk = ring_verify::signature::UnparsedPublicKey::new(&ring_verify::signature::ECDSA_P256_SHA256_ASN1, point);
        pk.verify(b"a record", &sig).expect("signature verifies");
        assert!(pk.verify(b"another record", &sig).is_err());
    }
}

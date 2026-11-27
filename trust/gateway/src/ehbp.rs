//! EHBP (Encrypted HTTP Body Protocol), server side.
//!
//! Spec: https://github.com/tinfoilsh/encrypted-http-body-protocol (SPEC.md, MIT), built on RFC 9180 (HPKE) and the
//! RFC 9458 key configuration and response-key derivation. This file is written from the spec and checked against the
//! same published vectors the TypeScript client uses (vectors/ehbp; tests/ehbp_vectors.rs). The client
//! side lives in sdk/src/sealed-ai/ehbp.ts; the two are independent so one cannot copy the other's mistake.
//!
//! What it does: publishes one X25519 key (HKDF-SHA256 + AES-256-GCM, the only suite), opens a framed request body
//! with an HPKE receiver context (info "ehbp request", empty AAD, the context's own sequence), and seals answer
//! frames with keys derived from the request's exported secret and a fresh 32-byte response nonce.
//! It knows nothing about evidence, keys' owners or HTTP routing.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, Serializable, setup_receiver};
use sha2::Sha256;

type Kem = X25519HkdfSha256;
type PrivateKey = <Kem as KemTrait>::PrivateKey;

pub const HEADER_ENCAPSULATED_KEY: &str = "ehbp-encapsulated-key";
pub const HEADER_RESPONSE_NONCE: &str = "ehbp-response-nonce";
pub const KEYS_MEDIA_TYPE: &str = "application/ohttp-keys";
/// Largest ciphertext in one frame (spec 4.3).
pub const MAX_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Plaintext per answer frame when a buffered answer is sealed.
pub const RESPONSE_FRAME_BYTES: usize = 64 * 1024;
const REQUEST_INFO: &[u8] = b"ehbp request";
const EXPORT_LABEL: &[u8] = b"ehbp response";
const GCM_TAG: usize = 16;
/// The problem type that tells a client "your key configuration is stale" (spec 5.4.2); it must be answered
/// without an `Ehbp-Response-Nonce` header, and the client then verifies afresh and resends.
pub const PROBLEM_KEY_CONFIG: &str = "urn:ietf:params:ehbp:error:key-config";

/// Why a request could not be opened. The server maps each to an HTTP answer in server.rs.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The encapsulated-key header is not 64 lower-case hex characters.
    BadHeader,
    /// The first frame did not open: the client sealed to a key this server does not hold (spec 5.4.2).
    KeyMismatch,
    /// Framing is broken (truncated, a length above the limit, or a frame too short to hold a tag).
    BadFraming,
    /// A later frame did not authenticate.
    BadFrame,
    /// The plaintext is larger than the limit.
    TooLarge,
    /// The body carried no frames at all.
    Empty,
}

/// The server's HPKE key pair. The private half never leaves this struct and is never written anywhere.
pub struct HpkeKeys {
    sk: PrivateKey,
    pub public: [u8; 32],
}

impl HpkeKeys {
    pub fn generate() -> HpkeKeys {
        let (sk, pk) = Kem::gen_keypair();
        HpkeKeys { sk, public: pk.to_bytes().into() }
    }
    /// For the RFC 9180 test vector only: derives the pair from known input keying material.
    pub fn from_ikm(ikm: &[u8]) -> HpkeKeys {
        let (sk, pk) = Kem::derive_keypair(ikm);
        HpkeKeys { sk, public: pk.to_bytes().into() }
    }

    /// The RFC 9458 key configuration served at `/.well-known/hpke-keys`: key id 0, KEM X25519 (0x0020), the public
    /// key, then exactly one suite (HKDF-SHA256 0x0001, AES-256-GCM 0x0002). The checker compares this key with the
    /// one in the hardware report, so the file adds no trust; it just has to be the exact shape clients accept.
    pub fn key_config(&self) -> Vec<u8> {
        let mut v = vec![0x00, 0x00, 0x20];
        v.extend_from_slice(&self.public);
        v.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x02]);
        v
    }

    /// Opens a whole framed request body. `enc_hex` is the `Ehbp-Encapsulated-Key` header value.
    pub fn open_request(&self, enc_hex: &str, body: &[u8], max_plaintext: usize) -> Result<OpenedRequest, OpenError> {
        let enc = decode_hex32(enc_hex).ok_or(OpenError::BadHeader)?;
        let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(&enc).map_err(|_| OpenError::KeyMismatch)?;
        let mut ctx = setup_receiver::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, &self.sk, &encapped, REQUEST_INFO).map_err(|_| OpenError::KeyMismatch)?;
        let mut plaintext = Vec::new();
        let (mut at, mut opened) = (0usize, 0usize);
        while at < body.len() {
            if body.len() - at < 4 {
                return Err(OpenError::BadFraming);
            }
            let len = u32::from_be_bytes(body[at..at + 4].try_into().expect("4 bytes")) as usize;
            if len > MAX_CHUNK_BYTES || (len != 0 && len < GCM_TAG) || at + 4 + len > body.len() {
                return Err(OpenError::BadFraming);
            }
            let ct = &body[at + 4..at + 4 + len];
            at += 4 + len;
            if len == 0 {
                continue; // an empty frame is skipped and not counted (spec 4.3)
            }
            let part = ctx.open(ct, b"").map_err(|_| if opened == 0 { OpenError::KeyMismatch } else { OpenError::BadFrame })?;
            opened += 1;
            if plaintext.len() + part.len() > max_plaintext {
                return Err(OpenError::TooLarge);
            }
            plaintext.extend_from_slice(&part);
        }
        if opened == 0 {
            return Err(OpenError::Empty);
        }
        let mut secret = [0u8; 32];
        ctx.export(EXPORT_LABEL, &mut secret).map_err(|_| OpenError::KeyMismatch)?;
        Ok(OpenedRequest { plaintext, exported_secret: secret, enc })
    }
}

/// A decrypted request plus what is needed to seal its answer.
pub struct OpenedRequest {
    pub plaintext: Vec<u8>,
    exported_secret: [u8; 32],
    enc: [u8; 32],
}

impl OpenedRequest {
    /// A fresh answer sealer with a new random response nonce.
    pub fn sealer(&self) -> ResponseSealer {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).expect("the operating system's random source works");
        ResponseSealer::new(&self.exported_secret, &self.enc, &nonce)
    }
}

/// Seals answer frames (spec 4.4.1). Keys come from RFC 9458: salt = enc || response_nonce;
/// prk = Extract(salt, secret); key = Expand(prk, "key", 32); base nonce = Expand(prk, "nonce", 12);
/// frame i uses base nonce XOR i (64-bit big-endian in the last 8 bytes). Empty AAD.
pub struct ResponseSealer {
    nonce: [u8; 32],
    cipher: Aes256Gcm,
    base: [u8; 12],
    seq: u64,
}

impl ResponseSealer {
    pub fn new(exported_secret: &[u8; 32], enc: &[u8; 32], nonce: &[u8; 32]) -> ResponseSealer {
        let mut salt = Vec::with_capacity(64);
        salt.extend_from_slice(enc);
        salt.extend_from_slice(nonce);
        let hk = Hkdf::<Sha256>::new(Some(&salt), exported_secret);
        let (mut key, mut base) = ([0u8; 32], [0u8; 12]);
        hk.expand(b"key", &mut key).expect("32 bytes is a valid HKDF output length");
        hk.expand(b"nonce", &mut base).expect("12 bytes is a valid HKDF output length");
        ResponseSealer { nonce: *nonce, cipher: Aes256Gcm::new_from_slice(&key).expect("32-byte key"), base, seq: 0 }
    }

    /// The value of the `Ehbp-Response-Nonce` header: 64 lower-case hex characters.
    pub fn nonce_hex(&self) -> String {
        hex::encode(self.nonce)
    }

    /// Seals one plaintext as one frame: 4-byte big-endian length, then ciphertext and tag.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut iv = self.base;
        for i in 0..8 {
            iv[11 - i] ^= ((self.seq >> (8 * i)) & 0xff) as u8;
        }
        self.seq += 1;
        let ct = self.cipher.encrypt(&Nonce::from(iv), plaintext).expect("AES-GCM sealing cannot fail for a valid key and nonce");
        let mut out = Vec::with_capacity(4 + ct.len());
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        out
    }

    /// Seals a whole buffered answer as frames of at most `RESPONSE_FRAME_BYTES` (at least one frame, even for an
    /// empty body: a 2xx answer with no authenticated frame is refused by the client, spec 5.3).
    pub fn seal_all(&mut self, plaintext: &[u8]) -> Vec<u8> {
        if plaintext.is_empty() {
            return self.seal(&[]);
        }
        plaintext.chunks(RESPONSE_FRAME_BYTES).flat_map(|c| self.seal(c)).collect()
    }
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// Test helper: the client side of a request, so the server can be tested without the TypeScript client.
/// Returns (encapsulated key hex, framed body, exported secret). Only in tests; the real client is the SDK's.
#[cfg(any(test, feature = "fake-tsm"))]
pub fn client_seal(server_public: &[u8; 32], plaintext: &[u8]) -> (String, Vec<u8>, [u8; 32]) {
    use hpke::{OpModeS, setup_sender};
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(server_public).expect("valid X25519 public key");
    let (encapped, mut ctx) = setup_sender::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Base, &pk, REQUEST_INFO).expect("HPKE setup");
    let mut body = Vec::new();
    for chunk in plaintext.chunks(64 * 1024) {
        let ct = ctx.seal(chunk, b"").expect("seal");
        body.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        body.extend_from_slice(&ct);
    }
    let mut secret = [0u8; 32];
    ctx.export(EXPORT_LABEL, &mut secret).expect("export");
    (hex::encode(encapped.to_bytes()), body, secret)
}

/// Test helper: opens frames the way the client does, with the same derivation (spec 4.4).
#[cfg(any(test, feature = "fake-tsm"))]
pub fn client_open(exported_secret: &[u8; 32], enc_hex: &str, nonce_hex: &str, body: &[u8]) -> Vec<u8> {
    let enc = decode_hex32(enc_hex).expect("enc hex");
    let nonce = decode_hex32(nonce_hex).expect("nonce hex");
    let mut s = ResponseSealer::new(exported_secret, &enc, &nonce);
    let mut out = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let len = u32::from_be_bytes(body[at..at + 4].try_into().unwrap()) as usize;
        let ct = &body[at + 4..at + 4 + len];
        at += 4 + len;
        let mut iv = s.base;
        for i in 0..8 {
            iv[11 - i] ^= ((s.seq >> (8 * i)) & 0xff) as u8;
        }
        s.seq += 1;
        out.extend_from_slice(&s.cipher.decrypt(&Nonce::from(iv), ct).expect("answer frame authenticates"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    // The TypeScript client's published vectors (spec test vectors), read from the shared vectors/ehbp folder so both sides stay on one set.
    const RESPONSE_VECTOR: &str = include_str!("../../vectors/ehbp/ehbp-response-decryption.json");
    const DERIVE_VECTOR: &str = include_str!("../../vectors/ehbp/ehbp-derive.json");
    const RFC9180_VECTOR: &str = include_str!("../../vectors/ehbp/rfc9180-x25519-sha256-aes256gcm-base.json");

    fn h32(v: &Value) -> [u8; 32] {
        hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
    }

    #[test]
    fn rfc9180_vector_derives_the_published_public_key() {
        let v: Value = serde_json::from_str(RFC9180_VECTOR).unwrap();
        let ikm = hex::decode(v["ikmR"].as_str().unwrap()).unwrap();
        assert_eq!(HpkeKeys::from_ikm(&ikm).public, h32(&v["pkRm"]));
    }

    #[test]
    fn the_vectors_response_is_what_the_sealer_produces() {
        // Sealing is deterministic given the exported secret, the request enc and the response nonce.
        let v: Value = serde_json::from_str(RESPONSE_VECTOR).unwrap();
        let mut s = ResponseSealer::new(&h32(&v["exportedSecret"]), &h32(&v["requestEnc"]), &h32(&v["responseNonce"]));
        let plaintext = hex::decode(v["plaintext"].as_str().unwrap()).unwrap();
        assert_eq!(hex::encode(s.seal(&plaintext)), v["encryptedResponse"].as_str().unwrap());
    }

    #[test]
    fn derived_key_and_base_nonce_match_the_spec_vector() {
        let v: Value = serde_json::from_str(DERIVE_VECTOR).unwrap();
        let (secret, enc, nonce) = (h32(&v["exportedSecret"]), h32(&v["requestEnc"]), h32(&v["responseNonce"]));
        let mut salt = enc.to_vec();
        salt.extend_from_slice(&nonce);
        let hk = Hkdf::<Sha256>::new(Some(&salt), &secret);
        let (mut key, mut base) = ([0u8; 32], [0u8; 12]);
        hk.expand(b"key", &mut key).unwrap();
        hk.expand(b"nonce", &mut base).unwrap();
        assert_eq!(hex::encode(key), v["derivedKey"].as_str().unwrap());
        assert_eq!(hex::encode(base), v["derivedNonceBase"].as_str().unwrap());
        assert_eq!(ResponseSealer::new(&secret, &enc, &nonce).base, base);
    }

    #[test]
    fn key_config_is_exactly_one_x25519_key_with_one_suite() {
        let k = HpkeKeys::generate();
        let c = k.key_config();
        assert_eq!(c.len(), 3 + 32 + 2 + 4);
        assert_eq!(&c[..3], &[0, 0, 0x20]);
        assert_eq!(&c[3..35], &k.public);
        assert_eq!(&c[35..], &[0, 4, 0, 1, 0, 2]);
    }

    #[test]
    fn a_request_round_trips_in_many_frames_and_the_answer_opens_on_the_client() {
        let server = HpkeKeys::generate();
        let plain: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect(); // three frames
        let (enc, body, secret) = client_seal(&server.public, &plain);
        let opened = server.open_request(&enc, &body, 1 << 20).unwrap();
        assert_eq!(opened.plaintext, plain);
        let mut sealer = opened.sealer();
        let answer = sealer.seal_all(b"hello, sealed world");
        assert_eq!(client_open(&secret, &enc, &sealer.nonce_hex(), &answer), b"hello, sealed world");
        assert_eq!(sealer.nonce_hex().len(), 64);
    }

    #[test]
    fn wrong_key_is_a_key_mismatch_and_damage_is_named() {
        let server = HpkeKeys::generate();
        let other = HpkeKeys::generate();
        let (enc, body, _) = client_seal(&other.public, b"secret chat");
        assert_eq!(server.open_request(&enc, &body, 1 << 20).err(), Some(OpenError::KeyMismatch));
        let (enc, body, _) = client_seal(&server.public, b"secret chat");
        assert_eq!(server.open_request("xyz", &body, 1 << 20).err(), Some(OpenError::BadHeader));
        assert_eq!(server.open_request(&enc.to_uppercase(), &body, 1 << 20).err(), Some(OpenError::BadHeader), "hex must be lower case");
        assert_eq!(server.open_request(&enc, &body[..body.len() - 1], 1 << 20).err(), Some(OpenError::BadFraming));
        let mut bad = body.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(server.open_request(&enc, &bad, 1 << 20).err(), Some(OpenError::KeyMismatch), "a first frame that does not open means the key did not match");
        assert_eq!(server.open_request(&enc, &[], 1 << 20).err(), Some(OpenError::Empty));
        assert_eq!(server.open_request(&enc, &[0, 0, 0, 0], 1 << 20).err(), Some(OpenError::Empty));
        // Plain JSON where frames should be: the first length is about two billion.
        assert_eq!(server.open_request(&enc, b"{\"model\":\"m\"}", 1 << 20).err(), Some(OpenError::BadFraming));
        assert_eq!(server.open_request(&enc, &body, 3).err(), Some(OpenError::TooLarge));
    }

    #[test]
    fn a_later_frame_that_fails_is_a_bad_frame_not_a_key_mismatch() {
        let server = HpkeKeys::generate();
        let plain = vec![7u8; 100_000];
        let (enc, mut body, _) = client_seal(&server.public, &plain);
        *body.last_mut().unwrap() ^= 1; // the second frame
        assert_eq!(server.open_request(&enc, &body, 1 << 20).err(), Some(OpenError::BadFrame));
    }

    #[test]
    fn an_empty_answer_still_carries_one_authenticated_frame() {
        let server = HpkeKeys::generate();
        let (enc, body, secret) = client_seal(&server.public, b"x");
        let mut s = server.open_request(&enc, &body, 10).unwrap().sealer();
        let framed = s.seal_all(b"");
        assert_eq!(framed.len(), 4 + 16);
        assert_eq!(client_open(&secret, &enc, &s.nonce_hex(), &framed), b"");
    }
}

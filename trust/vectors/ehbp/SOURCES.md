# Test vector sources

- `rfc9180-x25519-sha256-aes256gcm-base.json`: the entry for mode 0 (base), KEM 0x0020 (DHKEM X25519, HKDF-SHA256), KDF 0x0001 (HKDF-SHA256), AEAD 0x0002 (AES-256-GCM) from the RFC 9180 companion vector file, https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/master/test-vectors.json (fetched 27 Nov 2026). RFC 9180 Appendix A prints only some suites in the text; this suite is in the companion file that the RFC points to.
- `ehbp-derive.json`, `ehbp-response-decryption.json`, `ehbp-session-recovery-token.json`: https://github.com/tinfoilsh/encrypted-http-body-protocol/tree/main/test-vectors (MIT).
- `ehbp-crypto.json`: https://github.com/tinfoilsh/encrypted-http-body-protocol/blob/main/test-vectors/conformance/crypto.json (MIT).

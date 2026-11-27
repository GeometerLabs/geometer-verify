# TEST certificate chain (not AMD's)

These files are a throwaway, AMD-shaped certificate chain (ARK, ASK, VCEK) made by `generate.sh`.
They exist so that the gateway's `fake-tsm` feature can sign a correctly laid out SEV-SNP report on a machine
with no SEV-SNP hardware, and so that the checker's `test-roots` feature can accept it.

- **TEST ONLY.** `vcek.secret` is a private key that is public in this repository. Nothing that trusts this chain
  proves anything about real hardware.
- The checker only knows this root when built with the cargo feature `test-roots`, which no shipped build enables
  (`verifier/trust-verify-core/tests/test_roots_off.rs` and `sdk/test/sealed-ai/geometer-gateway.test.ts` assert it).
- The ARK and ASK private keys were thrown away when the files were made; only the VCEK key is kept.
- Re-running `generate.sh` changes every file and the ARK fingerprint pinned in
  `verifier/trust-verify-core/src/amd_chain.rs` (`TEST_ARK`). Commit them together.

| File | What |
|---|---|
| `ark.der`, `ask.der`, `vcek.der` | the three certificates, DER |
| `cert_chain.pem` | ASK then ARK, the shape AMD KDS serves as `cert_chain` |
| `vcek.secret` | the VCEK's 48-byte P-384 private scalar (TEST) |

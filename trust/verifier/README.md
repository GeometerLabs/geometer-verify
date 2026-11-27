# verifier: the Trust evidence checker

Rust. Decides, offline, whether a server's hardware evidence proves it runs the code you expect. Phase 2 of the plan; decisions in ADR 0009, how it was built in Explanation §3.

| Crate | What it is |
|---|---|
| `trust-verify-core` | The check. No files, no network, no clock; pure Rust, builds for `wasm32-unknown-unknown` with no C and no OpenSSL. Cargo feature `vault` (default on) adds the Vault reader; see "Vault reader" below. Cargo feature `tdx` (default on) adds the Intel TDX checker (`dcap-qvl`); see "Intel TDX" below. |
| `trust-verify` | Command line `trust-verify`. Reads files and the clock, calls the core. |
| `trust-verify-wasm` | WebAssembly module (`allocate`, `deallocate`, `run`), no host imports. Calls the core. Cargo feature `receipts` (default on) adds the receipts operation; see "WebAssembly builds" below. |
| `vendor/geo-*` | Vendored public pack-format crates (see `vendor/SOURCE.md`). Not touched here. |

## What it checks (provider: Tinfoil, chip: AMD SEV-SNP)

| Check | Meaning |
|---|---|
| `evidence-format` | The envelope is `{format, body}` with the known SEV-SNP v2 `format`; the body is valid base64 and gzip (checksum included). |
| `report-format` | The report is exactly 1184 bytes, version 2 to 5. |
| `report-signature` | The report's ECDSA P-384 / SHA-384 signature verifies under the VCEK key. |
| `amd-chain` | VCEK is signed by the ASK, which is signed by an AMD root (ARK) **pinned in this program** by SHA-256 fingerprint (Milan, Genoa, Turin). |
| `vcek-matches-report` | The VCEK is for this chip (hardware ID equals the report's chip ID) and this firmware version (SPL extensions equal the reported TCB), and the report says it was signed by a VCEK. |
| `certificate-validity` | Every certificate is inside its dates at the time you supply. |
| `policy` | Debug is off and no migration agent is allowed; the rest of the policy is reported. Optional floors you set (minimum TCB per product line, required VMPL, no SMT, single socket) are enforced too, and the failure names the floor (`floor min-tcb.microcode: ...`). See "Floors" below. |
| `measurement` | The launch measurement equals the expected one you supply and/or the one the verified release bundle attests (if both are given they must agree). |
| `report-data-binding` | REPORT_DATA splits into SHA-256 of the TLS key and the HPKE X25519 key. |
| `tls-key-binding` | Optional: the TLS key hash you supply equals the attested one. If you supply it, it must pass. |
| `hpke-keys-match` | Optional: the server's `/.well-known/hpke-keys` file (RFC 9458, X25519) holds the attested key. If you supply it, it must pass. |
| `revocation` | Optional, never required. AMD's certificate revocation list for the product line (KDS `.../crl`, DER) is AMD's (issued by and signed under the SAME pinned ARK that anchored the chain) and does not name the ASK. The list speaks only for certificates its issuer signed: the ARK signs the ASK; KDS publishes no list for VCEKs, and the detail says so. `fail`: forged, another product line's, or the ASK is listed. `not-checked`: no list supplied, no time supplied, or the list is past its next-update date (never a pass). |
| `release-provenance` | Optional (required if you give a bundle). Tinfoil's Sigstore bundle verifies: the Rekor signed entry timestamp under the Sigstore root's Rekor key (and the entry is this envelope and certificate), and, when the bundle carries them, the entry's Merkle inclusion proof (RFC 6962 hashing) up to a signed checkpoint whose signature verifies under the same Rekor key; the Fulcio leaf chains to the embedded Sigstore root, valid at the logged time; the DSSE envelope is signed by the leaf; the leaf's GitHub claims say a workflow of the **expected repository** ran on a release tag on a GitHub-hosted runner; the in-toto statement has predicate type `https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1` with an `snp_measurement`. the leaf's embedded Certificate Transparency timestamp (SCT) verifies under the CT log key in the trusted root. Failures name the step: `bundle`, `transparency-log`, `certificate-chain`, `certificate-timestamp`, `dsse-signature`, `identity`, `statement`. Without a bundle it is `not-checked` and says so. |
| `log-inclusion`, `certificate-timestamp` | Optional. `pass` when the verified bundle carried the inclusion proof with a signed checkpoint, or the embedded CT timestamp, and each verified. `not-checked` when the bundle did not carry it or there is no bundle (a bundle that carries one and fails it is refused by `release-provenance`). |

## What it does not check

Always listed in the result's `not_checked`: that a release bundle shows who published a measurement, not that it is the newest release (older signed releases stay valid); the Rekor inclusion proof and the CT timestamp when the bundle does not carry them; the GPU (the provider checks it at boot); freshness (no nonce, so an older genuine report could be replayed); AMD's revocation list when you do not supply a fresh one (and VCEKs are never covered by it); whether the firmware version is current (unless you set a floor); and that the code behind the measurement is safe. A passing result means: *a genuine AMD SEV-SNP guest launched with exactly the code whose measurement you expected, and these keys came from inside it.*

## Inputs

| Input | Required | What |
|---|---|---|
| evidence | yes | The JSON served at `https://<host>/.well-known/tinfoil-attestation`, unchanged. |
| AMD chain | yes | AMD KDS `https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/cert_chain` (PEM: ASK then ARK). The ARK is only compared with the pinned one. |
| VCEK | yes | AMD KDS `https://kdsintf.amd.com/vcek/v1/{product}/{chip_id_hex}?blSPL=..&teeSPL=..&snpSPL=..&ucodeSPL=..` built from the report's chip ID and reported TCB (DER or PEM). |
| expected measurement | one of these two | 48 bytes (96 hex characters). |
| release bundle + expected repository | one of these two | The Sigstore bundle JSON (from `GET https://api.github.com/repos/{owner}/{repo}/attestations/sha256:{digest}`, the `bundle` member, where the digest is the SHA-256 of the release's `tinfoil-deployment.json`) and the repository (`tinfoilsh/confidential-model-router`). Both or neither. A verified bundle replaces a hard-coded measurement. |
| AMD revocation list | no | KDS `https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/crl` (DER). Without it, or past its next-update date, `revocation` is `not-checked`. CLI `--crl FILE`; request field `crl_b64`. |
| floors | no | Minimum TCB per product line, required VMPL, no SMT, single socket. Off unless you set them. |
| current time | yes | Unix seconds. The CLI reads the clock (or `--now`); the WebAssembly caller passes `now_unix`. Missing means `unverifiable`. |
| TLS key hash | no | 32 bytes (hex), SHA-256 of the TLS public key you are connected to. |
| HPKE key file | no | The bytes of `/.well-known/hpke-keys`. |

## Result shape (stable: fields are only ever added)

```json
{
  "chip": "amd-sev-snp",
  "provider": "tinfoil",
  "verdict": "verified",
  "measurement": "<96 hex>",
  "hpke_public_key": "<64 hex>",
  "tls_key_sha256": "<64 hex>",
  "provenance": { "repository": "tinfoilsh/confidential-model-router", "workflow": "https://github.com/...@refs/tags/v0.0.179", "source_ref": "refs/tags/v0.0.179", "source_commit": "<40 hex>", "signed_at": 1795036195, "subject_name": "tinfoil-deployment.json", "subject_sha256": "<64 hex>", "predicate_type": "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1", "snp_measurement": "<96 hex>", "tdx_rtmr1": "<96 hex>|null", "tdx_rtmr2": "<96 hex>|null" },
  "tcb": {
    "report_version": 5, "product": "Genoa",
    "current":   { "raw": "<16 hex>", "fmc": null, "boot_loader": 10, "tee": 0, "snp": 27, "microcode": 88 },
    "reported":  { "...": "same shape" }, "committed": { "...": "..." }, "launch": { "...": "..." }
  },
  "checks": [ { "name": "report-signature", "result": "pass", "detail": "plain words" } ],
  "not_checked": [ "gpu: the GPU is checked by the provider at boot, not by this device" ]
}
```

- `verdict`: `verified` (every required check passed), `invalid` (some check failed: do not send private data), `unverifiable` (an input was missing or unusable, nothing is claimed).
- `checks[].result`: `pass`, `fail` or `not-checked`. Check names: `evidence-format`, `report-format`, `report-signature`, `amd-chain`, `vcek-matches-report`, `certificate-validity`, `policy`, `measurement`, `report-data-binding`, `tls-key-binding`, `hpke-keys-match`, `release-provenance`, and `inputs` (only when a WebAssembly request could not be read).
- Checks are only ever appended: `revocation`, `log-inclusion` and `certificate-timestamp` come after `release-provenance`.
- `provenance` is `null` unless `release-provenance` passed. When it is set it also carries `log_inclusion` and `certificate_timestamp`, each `verified` or `absent`.
- `tdx` (Intel TDX results only; omitted from AMD results): `quote_version`, `mrtd`, `rtmr` (RTMR0 to RTMR3), `mr_config_id`, `mr_owner`, `mr_owner_config`, `mr_seam`, `mr_signer_seam`, `td_attributes`, `xfam`, `tee_tcb_svn`, `report_data`, `fmspc`, `tcb_status`, `advisory_ids`, `collateral_expires`, `target`, and `bound_keys` (what REPORT_DATA binds, as the provider documents it; `null` unless `verified`). For TDX, `chip` is `intel-tdx`, `measurement` is the MRTD, and `hpke_public_key` and `tls_key_sha256` are always `null`.
- `hpke_public_key` and `tls_key_sha256` are `null` unless the verdict is `verified`. `measurement` and `tcb` are filled whenever a report could be read, for diagnosis only.
- `tcb.*.fmc` is set only for Turin (family 1Ah), whose TCB layout differs.

## Command line

```
trust-verify evidence --provider tinfoil --evidence FILE --certs DIR \
    [--expected-measurement HEX] [--bundle FILE --expected-repo OWNER/NAME] \
    [--tls-key-sha256 HEX] [--hpke-keys FILE] [--now UNIX] [--json]
```

`DIR` holds `cert_chain.pem` and `vcek.der` (or `vcek.pem`). Human output is one line per check, the verdict, then what was NOT checked; `--json` prints the result above.

Extra options: `--crl FILE` (AMD's revocation list), and the floors below. Exit codes (as in the public `geo-verify`): `0` verified, `1` invalid, `3` unverifiable, `64` usage or unreadable file.

### Floors (Deferred D17)

Everything is off by default. AMD publishes no machine-readable minimum, and an SPL number is not comparable across Milan, Genoa and Turin, so a minimum TCB is per product line:

```
--min-tcb Genoa:bl=10,tee=0,snp=27,ucode=88     # parts: fmc (Turin), bl, tee, snp, ucode; each optional; repeat for more products
--require-vmpl 0        --forbid-smt        --require-single-socket
--floors-preset amd-sb-3019-microcode           # microcode floors only: Milan 0xDB, Genoa 0x54, Turin 0x47
```

The `policy` check then fails with `floor <name>: ...`: `min-tcb.boot-loader`, `min-tcb.tee`, `min-tcb.snp`, `min-tcb.microcode`, `min-tcb.fmc`, `require-vmpl`, `forbid-smt`, `require-single-socket`. Floors given only for another product line than the report's fail closed. The preset is opt-in because it is the only floor with a citable source: AMD-SB-3019 (CVE-2024-56161), <https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3019.html>, read 27 Nov 2026, microcode patch levels 0x0A0011DB (Milan), 0x0A101154 (Genoa), 0x0B002147 (Turin), whose low byte is the report's microcode SPL. The bulletin's SNP firmware SPLs could not be assigned to a product line with certainty, so there is no SNP default; the VMPL, SMT and single-socket floors have no bulletin and stay off. Request: `floors` object (`min_tcb`, `require_vmpl`, `forbid_smt`, `require_single_socket`, `preset`; unknown keys are an error).

## Intel TDX (Deferred D20; ADR 0012)

```
trust-verify evidence --provider phala|near-ai --evidence FILE --collateral FILE \
    [--target gateway|model] [--model-index N] [--nonce HEX] [--expected-mrtd HEX] \
    [--expected-rtmr0 HEX ... --expected-rtmr3 HEX] [--accept-tcb-status STATUS]... [--now UNIX] [--json]
```

A checker for the evidence of Phala (dstack "ACI" attestation) and NEAR AI Cloud (attestation report). It is **not** a Sealed AI provider: neither provider's request-encryption protocol has a public specification, so the SDK does not talk to them (D20).

`--collateral` is Intel's collateral for the quote's FMSPC, as dcap-qvl's `QuoteCollateralV3` JSON (PCK CRL and issuer chain, root CA CRL, TCB info and QE identity with signatures and issuer chains), fetched by you from Intel PCS: `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der`, `.../tdx/certification/v4/tcb?fmspc=<FMSPC>&update=standard`, `.../tdx/certification/v4/qe/identity?update=standard`, and the root CA CRL from `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der`. The FMSPC is in the quote's PCK certificate (OID 1.2.840.113741.1.13.1.4); the tests' fixtures show the assembly. NEAR AI's report holds several quotes on different platforms: one run verifies one (`--target`, default the first model server), with that quote's collateral.

| Check | Meaning |
|---|---|
| `evidence-format`, `quote-format` | The provider's document holds a readable hex quote; it is an Intel TDX quote (v4 or v5, TEE type 0x81). |
| `intel-quote` | Verified by `dcap-qvl` (pure-RustCrypto backend, Intel's SGX root pinned inside it): attestation key and QE report signatures, the PCK chain to Intel's root, the PCK and root CRLs, Intel's signed TCB info and QE identity, and every date at the supplied time. Needs the collateral and a time, else `not-checked`. |
| `tcb-status` | Intel's TCB status. Only `UpToDate` passes unless you list others with `--accept-tcb-status` (for example `SWHardeningNeeded`); `Revoked` is never accepted. |
| `collateral-freshness` | The earliest next-update date across the collateral has not passed. |
| `td-policy` | The trust domain is not in debug mode. |
| `measurement` | MRTD and RTMR0 to RTMR3 equal the expected values you give (any subset). With none, `not-checked` and the verdict is `unverifiable`. |
| `event-log-replay` | Optional. dstack's event log, extended into RTMR0 to RTMR3 with SHA-384, equals the quote's registers. Runtime events with an empty digest are hashed from their own fields (dstack's rule; it reproduces all three samples). |
| `report-data-binding` | The provider's documented REPORT_DATA rule; see below. |
| `freshness` | Optional. `pass` only against a nonce you supplied (`--nonce`, 64 hex characters, the value you sent in the request). |
| `keyset-expiry` | Phala only: the attested keyset's `not_after` has not passed. |

Provider-specific REPORT_DATA binding, each with its source:

- **Phala:** ACI specification section 3.1 and 3.2 (Dstack-TEE/private-ai-gateway `spec/aci.md`, Apache-2.0, read 27 Nov 2026): `report_data = SHA-256({"keyset_digest":"sha256:<hex>","nonce":<"<hex>"|null>,"purpose":"aci.report_data.v1"})` zero-padded to 64 bytes, and the digest is SHA-256 of the RFC 8785 (JCS) form of the workload keyset. Both are recomputed, so the returned `bound_keys` (receipt-signing, end-to-end encryption and TLS keys) are exactly what the hardware vouches for. A document fetched without `?nonce=` binds `null`, which the spec says proves no freshness; `freshness` is then `not-checked`.
- **NEAR AI:** `nearai/nearai-cloud-verifier` (MIT) `py/model_verifier.py` `check_report_data`: `report_data[0..32]` is the signing address (ed25519: the 32-byte public key; with a `tls_cert_fingerprint` it is SHA-256(address || fingerprint)) and `report_data[32..64]` is the raw request nonce. `ecdsa` signing addresses are padded in a way this checker does not implement: `report-data-binding` is `not-checked` for them, and the verdict `unverifiable`.

What a TDX `verified` means: *a genuine Intel TDX trust domain on a platform whose firmware Intel reports as up to date, running the code whose measurements you expected, and these keys came from inside it.* Not checked, always listed: the GPU (NEAR AI's NVIDIA payload and the provider's GPU claims), that the measurements correspond to published source (`source_provenance` and `compose_manager_attestation` are the provider's own claims here), and that the code is safe. All three real samples (Phala gateway, NEAR AI gateway, NEAR AI model server) report `UpToDate` on 27 Nov 2026, so a non-`UpToDate` status is covered by the code path but not by a real sample.

Request (WebAssembly, `tdx` feature): `{"provider":"phala"|"near-ai","evidence":<text>,"collateral_json":<text>,"now_unix":N,"target","model_index","nonce","expected_mrtd","expected_rtmr0".."expected_rtmr3","accept_tcb_status":[...]}`; an unknown key is an error, and an unreadable request still answers with `chip: "intel-tdx"` and an `inputs` check.
## Vault reader (Deferred D64)

A second, independent implementation of the Vault formats (ADR 0003, ADR 0004), written in `trust-verify-core/src/vault/` from the ADR text, so that TypeScript and Rust both have to agree before the formats freeze. It reads and checks; it never makes keys, never writes a Vault and keeps no state between calls.

| Module | What it reads |
|---|---|
| `record` | The `gtv1.` stored value: the prefix grammar, strict base64url, the header, every refusal in the ADR's order (`parse` is steps 1 to 6, `open` is steps 7 to 12), the context and HKDF `info`, AES-256-GCM, the check value, JSON values. `seal` exists only to reproduce vectors with a fixed random value. |
| `keyfile` | The key file: strict canonical decoding (through the vendored `geo-contracts` parser and `Canon` rules), every refusal, slot unwrap for a passphrase (Argon2id, `argon2` crate), a recovery code and a passkey PRF output (the vector supplies the PRF output; only an authenticator makes a real one), the MAC, the previous-key ring, the pending recovery code, `vault_id`, `revision` and epoch rules. |
| `recovery`, `search`, `passphrase` | The recovery-code text format and input rules; `gts1.` search keys; the rules for setting a passphrase (NFC, length, blocklist, context words, runs). |
| `note` | The device-note acceptance rule alone, as a pure function (not the SDK's `key-file-replaced` or `unanchored` flows). |
| `vectors` | The runner for `vectors/vault/*.json`. |

```
trust-verify vault-vectors DIR [--blocklist FILE]     # DIR = vectors/vault
```

Runs every case of the five shared files and prints `PASS`, `FAIL` or `NOT RUN` for each, then a count per file and section. Every accepted case must reproduce byte for byte (each intermediate value the vector lists is compared) and every refused case must give the named error at the named stage. Exit `0` when every case that can run agrees, `1` when one disagrees, `64` usage. `NOT RUN` is never a pass: it is a case Rust cannot express (a bigint, a cycle, a lone surrogate or a number id are JavaScript values) or the one passphrase case that needs the blocklist (text, from `node scripts/gen-blocklist.mjs --text FILE`), which is not bundled (`--blocklist FILE`). The same runner is the test `trust-verify-core/tests/vault_vectors.rs`, which also checks RFC 9106 section 5.3 (Argon2id with a secret and associated data) and asserts the case counts.

The feature is on by default and in the CLI, and off in the WebAssembly module: `scripts/build-checker-wasm.mjs` builds with `--no-default-features`, so the module is unchanged. The new crates (`aes-gcm`, `hkdf`, `argon2`, `unicode-normalization`, `unicode-properties` and what they pull in) are listed in `NOTICE`.

## WebAssembly

`run` takes request JSON and returns a little-endian `u32` length then the result JSON. Request fields: `provider`, `evidence` (the envelope text), `cert_chain_pem`, `vcek_pem` or `vcek_der_b64`, `expected_measurement` (hex) and/or `bundle_json` (bundle text) with `expected_repo`, optional `tls_key_sha256` (hex), `hpke_keys_b64`, and `now_unix`. A request that cannot be read still returns a result (`unverifiable`, check `inputs`). The caller frees both buffers with `deallocate`. Run it in a worker with a time limit, as the public verifier page does.

## Receipts (Phase 3)

Checks the receipt file that `exportReceipts()` of `@geometer/trust/proof` writes (ADR 0006, how it was built in Explanation §5).

```
trust-verify receipts FILE [--at MS|receipt] [--expect-device-key key:HEX] [--json]
                          [--openings] [--plaintext-dir DIR] [--plaintext-json FILE]
trust-verify unpack FILE --out DIR        # writes DIR/pack.json and DIR/anchor.json
geo-verify DIR/pack.json --anchor DIR/anchor.json     # the public checker, integrity only
```

| File check | Meaning |
|---|---|
| `file-format` | A `geometer.trust-receipts` file with only the known fields; every blob's bytes hash to the digest it is filed under (a swapped blob is `invalid`). |
| `pack-integrity` | The vendored public `geo-verify` code checks the pack against the anchor in the file. `incomplete` (its exit 2) is reported as `unverifiable`. An anchor from the same device proves only that the file was not changed after that device signed it, not who controls the key. |
| `tenant-binding` | The tenant is `gtr:` plus the SHA-256 of the anchor's key, the checkpoint is signed under that key, and the ledger is `geometer-trust/receipts/v1`. |
| `device-key` | Only with `--expect-device-key`: the signer is the key you registered earlier. |
| `fingerprints` | Only with `--openings` and only when some text matched or did not: see below. |

Per receipt: `envelope` (an `observed_fact` of type `geometer.trust.receipt/1`, id and time equal the entry's), `body` (canonical bytes, strict fields, the fixed statement, the mode's own object only, required "not checked" ids, check ids), and for a sent Sealed AI receipt `evidence`: the embedded raw evidence is checked again with the same checker as `trust-verify evidence`, at the receipt's time (or `--at`, milliseconds), and the receipt's report digest, firmware version, measurement and HPKE key are compared with what the hardware proved.

Evidence travels in the file's `blobs`, found by digest and by media type: `application/vnd.geometer.tinfoil-attestation+json` (the evidence document, cited by `sealed_ai.evidence`), `application/vnd.geometer.hpke-key-config` (`key_config`), and cited in `collateral`: `application/pem-certificate-chain` (AMD ASK and ARK), `application/pkix-cert` (the VCEK), `application/vnd.sigstore.bundle+json` (release bundle; the repository is the part of `measurement_ref` before `@`, as `sealedFetch` writes it). If the file carries none of the cited bytes the evidence is `not-checked` for that receipt (never a pass, and it does not lower the verdict); if it carries some but not all, or the evidence fails, the receipt is `invalid`.

**Verdict rule for evidence the file does not carry.** `verified` needs the pack, every body and every piece of evidence the file does carry to check clean. A sent Sealed AI receipt whose evidence bytes are not in the file is `not-checked` for that receipt: it never counts as a pass and does not lower the verdict, because a file need not embed the large evidence. The result always says how many were really re-checked (`evidence_rechecked: { rechecked, not_rechecked }`), and the human output prints "M Sealed AI receipt(s) carry no hardware evidence: their server checks were not re-checked here." whenever M > 0.

**Openings (`--openings`).** A file exported with `exportReceipts({ withOpenings: true })` carries the salt of each fingerprint. Give the text the reviewer holds as files named `<receipt id>.request` and `<receipt id>.response` in `--plaintext-dir DIR`, or as a JSON object `{"<receipt id>.request": "text", "<receipt id>.response": {"base64": "..."}}` in `--plaintext-json FILE` (either implies `--openings`). For each fingerprint the checker computes `sha256(salt ‖ bytes)` and reports `match`, `mismatch`, `not-supplied` (no text given) or `no-opening` (the file has no salt). A `mismatch` fails the `fingerprints` check and the verdict is `invalid` (exit 1); the others never count as a pass and do not lower the verdict, and the `not_checked` list says how many were not compared. The text is only hashed, never printed. The result JSON gains `fingerprints[]` (`seq`, `receipt`, `which`, `fingerprint`, `status`). WebAssembly: add `"plaintext": {"<receipt id>.request": "text", ...}` (an empty object runs the check with nothing supplied).

**Pruned files.** An export made after `deleteReceipts` starts mid-chain (`from_seq` above 1, `base_prev` set) and verifies like any other; its `notes` carries a `pruned:` line. Cutting out a middle entry, or changing or dropping `base_prev`, is not `verified`.

Verdict and exit codes as the evidence command: `0` verified, `1` invalid, `3` unverifiable (also: the file is not a receipt file, or no anchor covers the entries), `64` usage or unreadable file. The result JSON has `verdict`, `tenant`, `device_key`, `integrity`, `checks`, `receipts[]` (each with `checks`, `evidence`, `notes`), `evidence_rechecked` (`rechecked` and `not_rechecked` counts), `notes` (including a TEST KEY warning when the published test key signed the file) and `not_checked`.

WebAssembly: the same `run` takes `{"operation":"receipts","file":"<file text>","at_ms":<optional>,"expect_device_key":"key:...","plaintext":{...}}` and returns the receipts result; a request without `operation` is the evidence check. A module built without the `receipts` feature answers `receipts` (or any other operation) with the usual `unverifiable` result whose `inputs` check names the unknown operation.

### WebAssembly builds

The `receipts` feature of `trust-verify-core` and `trust-verify-wasm` (default on) is the only thing that links the vendored `geo-verify` (ed25519, ML-DSA), which took the module from about 475 KB to 818 KB.

- SDK build: `node scripts/build-checker-wasm.mjs` builds with `--no-default-features` (evidence and provenance only) into `sdk/src/sealed-ai/checker-wasm.generated.ts`; `--check` compares against that build. The SDK only calls the evidence operation in the browser; TypeScript reads receipts itself.
- Sizes (27 Nov 2026, `--no-default-features`): 477,597 bytes before the revocation, floors and Rekor/SCT work; 544,773 now (+66 KB; 549,823 after merging the geometer provider, which is what the SDK embeds); 1,008,295 with `--features tdx` (+453 KB). TDX is over the 150 KB limit, so the `tdx` feature is **off** in the SDK's module and on in the CLI and the default full build.
- Full build (for a future browser receipt viewer): `cargo build --release --target wasm32-unknown-unknown -p trust-verify-wasm` (default features, or `--features receipts` after `--no-default-features`).
- The `trust-verify` CLI always enables `receipts`, `vault` and `tdx`, so it keeps every command. The Vault reader (feature `vault`) is not in the SDK's module; it still builds for `wasm32-unknown-unknown` if a later page needs it.

## Build

```
cd verifier
cargo build --release -p trust-verify                         # target/release/trust-verify
cargo build --release --target wasm32-unknown-unknown -p trust-verify-wasm
                                                              # target/wasm32-unknown-unknown/release/trust_verify_wasm.wasm
```

Toolchain pinned in `rust-toolchain.toml` (1.96.1 and the wasm32 target). Third-party licences: `NOTICE`. A test (`trust-verify-core/tests/licences.rs`) fails on AGPL, GPL, LGPL, MPL or SSPL crates. Test fixtures and their sources: `trust-verify-core/tests/fixtures/README.md`.

## Updating the Sigstore root

`src/sigstore/trusted_root.json` and `TRUSTED_ROOT_SHA256` in `src/provenance.rs` change together, from the sigstore/root-signing TUF repository (`https://tuf-repo-cdn.sigstore.dev`), in a reviewed release. Fulcio roots rotate rarely, but a bundle signed under a newer root fails until the release carries it.

## Updating AMD roots

`trust-verify-core/src/ark/*.der` and the fingerprints in `src/amd_chain.rs` change together, from `https://kdsintf.amd.com/vcek/v1/<product>/cert_chain`, in a reviewed release. Do not load roots at run time.

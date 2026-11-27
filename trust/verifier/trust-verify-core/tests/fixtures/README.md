# Test fixtures

All of these are public data fetched with plain GET requests, no account, no cookies, nothing sent.

| File | Source URL | Fetched (UTC) |
|---|---|---|
| `tinfoil/attestation.json` | `https://inference.tinfoil.sh/.well-known/tinfoil-attestation` | 2026-11-27 10:38 |
| `tinfoil/hpke-keys.bin` | `https://inference.tinfoil.sh/.well-known/hpke-keys` | 2026-11-27 10:38 |
| `genoa-certs/cert_chain.pem` (ASK, then ARK) | `https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain` | 2026-11-27 10:54 |
| `genoa-certs/vcek.der` | `https://kdsintf.amd.com/vcek/v1/Genoa/f5ae5e21401c09392abba1422bac36f12fc115e78beb51f13693e9282e0c2847463f47b0f4996ac33608a9c0490dbea37579f4d55219bef5f624aeb9dc905b5c?blSPL=10&teeSPL=0&snpSPL=27&ucodeSPL=88` | 2026-11-27 10:54 |
| `amd/Milan.cert_chain.pem` | `https://kdsintf.amd.com/vcek/v1/Milan/cert_chain` | 2026-11-27 10:54 |
| `amd/Turin.cert_chain.pem` | `https://kdsintf.amd.com/vcek/v1/Turin/cert_chain` | 2026-11-27 10:54 |

| `sigstore/bundle.json` | `https://gh-attestation-proxy.tinfoil.sh/repos/tinfoilsh/confidential-model-router/attestations/sha256:63ccf36e517f064725749c9feaf5c0521f4a4e8603398db9d7877f357757dfbc` (Tinfoil's pass-through of the GitHub attestations API `GET /repos/{repo}/attestations/sha256:{digest}`; `api.github.com` itself was rate-limited for unauthenticated calls). The file is the `bundle` member of the one attestation returned. Release v0.0.179, published 2026-11-18. | 2026-11-27 11:17 |
| `sigstore/tinfoil-deployment.json` | `https://github.com/tinfoilsh/confidential-model-router/releases/download/v0.0.179/tinfoil-deployment.json` (its SHA-256 is the digest above, also the release's `tinfoil.hash` asset) | 2026-11-27 11:10 |
| `sigstore/trusted_root.json` | `https://tuf-repo-cdn.sigstore.dev/targets/6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66.trusted_root.json`; named by TUF targets v14 (`/14.targets.json`, snapshot v166, timestamp v845). SHA-256 `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`. A copy is embedded in `src/sigstore/trusted_root.json`. | 2026-11-27 11:17 |

The TUF metadata signatures were not verified when fetching (the file was taken over TLS from the Sigstore CDN and its hash matches the signed-metadata listing); the embedded copy is pinned by hash in code.

The VCEK URL is built from the sample report: the chip ID (report offset 0x1A0, 64 bytes) and the reported TCB
(boot loader 10, TEE 0, SNP 27, microcode 88; report offset 0x180). The report's CPUID family 0x19 model 0x11 is Genoa.

The Sigstore bundle's signing certificate is valid for ten minutes (2026-11-18 21:09:54 to 21:19:54 UTC), so verification uses the log's signing time, not the clock.

The Milan and Turin chains are used only to check that the roots embedded in `src/ark/*.der` are the ones AMD serves, and as a wrong-product-line chain.
No real Milan or Turin report is available, so those two product lines are untested against live evidence.
The test clock is 2026-11-27 12:00 UTC (the VCEK is valid from 2026-11-26 to 2033-11-26).

## Added 27 Nov 2026: revocation lists and Intel TDX (ADR 0012)

All plain GETs, no account, nothing sent. Times are UTC.

| File | Source URL | Fetched |
|---|---|---|
| `amd/Genoa.crl.der`, `amd/Milan.crl.der`, `amd/Turin.crl.der` (+ `.headers`) | `https://kdsintf.amd.com/vcek/v1/{Genoa,Milan,Turin}/crl` (issuer: the product's ARK; Genoa: issued 2026-11-24 03:56, next update 2027-01-09, one entry, serial 020001) | 2026-11-27 14:39 |
| `tdx/phala.aci-attestation.json` | a sample captured from (`https://inference.phala.com/v1/aci/attestation`) | 2026-11-27 10:41 |
| `tdx/near-ai.attestation-report.json` | a sample captured from (`https://cloud-api.near.ai/v1/attestation/report?model=deepseek-ai/DeepSeek-V4.1-Flash-1017&signing_algo=ed25519&nonce=<64 hex>`) | 2026-11-27 10:41 |
| `tdx/raw/pckcrl-platform.der` | `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der` (all three quotes' PCK certificates are issued by "Intel SGX PCK Platform CA") | 2026-11-27 15:45:10 |
| `tdx/raw/tcb-20A06F000000.json` (Phala gateway) | `https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=20A06F000000&update=standard` | 2026-11-27 15:45:11 |
| `tdx/raw/tcb-70A06D070000.json` (NEAR AI gateway quote) | `.../tdx/certification/v4/tcb?fmspc=70A06D070000&update=standard` | 2026-11-27 15:45:12 |
| `tdx/raw/tcb-90C06F000000.json` (NEAR AI model quote) | `.../tdx/certification/v4/tcb?fmspc=90C06F000000&update=standard` | 2026-11-27 15:45:13 |
| `tdx/raw/qe-identity.json` | `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=standard` | 2026-11-27 15:45:15 |
| `tdx/raw/IntelSGXRootCA.crl.der` | `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der` (the root CA's CRL distribution point) | 2026-11-27 15:45:16 |
| `tdx/{phala,near-gateway,near-model}.collateral.json` | assembled from the raw files above into dcap-qvl's `QuoteCollateralV3` JSON (hex for byte fields; `tcb_info` and `qe_identity` are the compact JSON of the `tcbInfo` / `enclaveIdentity` objects, signatures as served; issuer chains are the URL-decoded `SGX-PCK-CRL-Issuer-Chain`, `TCB-Info-Issuer-Chain` and `SGX-Enclave-Identity-Issuer-Chain` response headers, which are kept in `tdx/raw/*.headers`) | built 2026-11-27 |

The three FMSPCs were read from the PCK certificate inside each quote (OID 1.2.840.113741.1.13.1.4): Phala `20a06f000000`, NEAR AI gateway `70a06d070000`, NEAR AI model `90c06f000000`. Intel's TCB info and QE identity are valid for 30 days (next update 2026-12-27), so the TDX tests use the clock 2026-11-27 17:00 UTC and one test moves it past the next-update date. The quotes were made at 10:41 UTC the same day. All three quotes are version 4, TEE type 0x81 (TDX).

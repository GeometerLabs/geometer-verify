# Geometer Quantum: Offline Evidence-Pack Verifier & Open PQC Scanner

This folder holds the standalone, zero-dependency Apache-2.0 offline verifier (`quantum-verify`) for Geometer Quantum dual-signed evidence packs (`quantum:v1:`), together with the standalone open cryptographic inventory scanner (`scan/` -> `quantum-scan`).

Every verification runs completely offline against the Go standard library with zero external packages, zero database drivers, and zero network access:

- Domain-separated SHA-256 file and pack digest verification (`quantum:v1:` and RFC 8785 JCS canonicalization)
- Dual post-quantum signature verification: classical Ed25519 + pure-Go FIPS 204 ML-DSA-65 (`ed25519+ml-dsa-65`), with pinned trusted key bundles (`--trusted-key`) and explicit opt-in warning mode for Ed25519-only packs (`--accept-classical-only`)
- Tamper-evident history hash-chain and dual-signed checkpoint verification (`history_checkpoint.json`)
- Offline `manifest.json` bundle digest verification (`bundle.VerifyManifest`)
- Signed algorithm catalogue verification (`prove/catalogue_sig.go`)
- Standalone open PQC cryptographic scanner (`scan/`, separate stdlib-only Go module)

Everything in this folder is licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).

## Build and test

Requires Go 1.27 or newer (for standard-library `crypto/mldsa` FIPS 204 ML-DSA-65 support). No external packages or network access are required.

```sh
cd quantum
GOWORK=off GOPROXY=off go test ./...
GOWORK=off GOPROXY=off go build -trimpath -o quantum-verify ./cmd/quantum-verify
```

To build or test the open PQC scanner (`scan/`, requires Go 1.26 or newer for hybrid ML-KEM TLS curves):

```sh
cd quantum/scan
GOWORK=off GOPROXY=off go test ./...
GOWORK=off GOPROXY=off go build -trimpath -o quantum-scan ./cmd/quantum-scan
```

## Usage

```sh
./quantum-verify verify [--trusted-key FILE] [--accept-classical-only] [--json] <pack-or-bundle-dir>
./quantum-verify --version
```

Exit codes:

- `0`: Verified — all digests, signatures, and (if present) history hash chains and checkpoints matched
- `1`: Verification failure (tampered file or manifest, missing/extra file, invalid or untrusted signature, missing ML-DSA-65 without `--accept-classical-only`, or broken history chain)
- `2`: Bad usage or invalid CLI invocation

## Exported

This folder is exported from the Geometer Quantum repository; `EXPORTED_FROM` names the source commit. Please open issues and pull requests here; changes are reviewed and flow back out on the next export.

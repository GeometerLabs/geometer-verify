# Geometer Markets: Offline Record Verifier

This folder holds the standalone, zero-dependency offline verifier for Geometer Markets signed-record directories and `.tar.gz` bundles (`geometer-markets-attest/1`).

Every verification runs completely offline against the Go standard library:

- Strict canonical JSON validation and domain-separated SHA-256 hash-chain checks
- Strict RFC 8032 Ed25519 checkpoint signature and key-rotation verification
- Full 256-bit key pinning (`--expect-key`, `--expect-initial-key`, `--expect-active-key`) and external checkpoint witness pinning (`--expect-anchor`)
- In-memory `.tar.gz` stream verification with gzip-bomb and path-traversal defenses (zero disk extraction)
- Three-tier offline OpenTimestamps anchor verification (`ANCHORED_VERIFIED`, `ANCHORED_UNVERIFIED_HEADERS`, `PENDING`)

Everything in this folder is licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).

## Build and test

Requires Go 1.25 or newer. No external packages or network access are required.

```sh
cd markets
GOWORK=off GOPROXY=off go test ./...
GOWORK=off GOPROXY=off go build -trimpath -o geometer-markets-verify ./cmd/geometer-markets-verify
```

## Usage

```sh
./geometer-markets-verify <record-dir | bundle.tar.gz>
./geometer-markets-verify --json --expect-key <64-hex-or-sha256:64-hex> <bundle.tar.gz>
```

Exit codes:

- `0`: PASS — all hashes, sequences, signatures, coverage, key pins, and required anchors are valid
- `1`: Integrity, archive security, coverage, key pin, or anchor failure
- `2`: Usage, I/O, or unsupported format-version error

## Exported

This folder is exported deterministically from the private Geometer Markets repository; `EXPORTED_FROM` names the source commit. Please open issues and pull requests here; changes are reviewed and flow back out on the next export.

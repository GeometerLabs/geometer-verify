# Geometer Commerce: Offline Dispute Pack Verifier & Feed Linter

This folder holds the standalone, zero-dependency offline verifier (`commerce-verify`) for Geometer Commerce hash-chained sale records and Chargeback & Mandate Dispute Packs (`geometer-commerce-attest/1`), alongside the offline ACP/UCP feed linter (`commerce-lint`).

Every verification runs completely offline against the Go standard library:

- Domain-separated SHA-256 hash-chain integrity checks (`geometer-commerce-attest/1`)
- Ed25519 checkpoint signature verification and key-ID binding checks (`-pubkey`)
- Cross-entry dispute pack invariant checks (quote, policy snapshot digest, mandate cap, payment capture, and order commit consistency)
- Offline ACP product feed (`.jsonl`, `.csv`, `.gz`) and UCP discovery profile linting

Everything in this folder is licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).

## Build and test

Requires Go 1.25 or newer. No external packages or network access are required.

```sh
cd commerce
GOWORK=off GOPROXY=off go test ./...
GOWORK=off GOPROXY=off go build -trimpath -o commerce-verify ./verify/cmd/commerce-verify
GOWORK=off GOPROXY=off go build -trimpath -o commerce-lint ./lint/cmd/commerce-lint
```

## Usage

```sh
./commerce-verify [-kind dispute|chain] [-pubkey <64-hex>] <file.json>
./commerce-lint [-kind acp-jsonl|acp-csv|ucp] <file>
```

Exit codes:

- `0`: PASS — all hashes, signatures, and invariants (or lint checks) passed
- `1`: Verification or lint failure
- `2`: Usage, I/O, or unsupported format-version error

## Exported

This folder is exported from the Geometer Commerce repository; `EXPORTED_FROM` names the source commit. Please open issues and pull requests here; changes are reviewed and flow back out on the next export.

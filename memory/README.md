# Geometer Memory & GeometerDB: Offline Verifiers, Contracts & Poison Benchmark

This folder holds the open-source (Apache-2.0) public verification artifacts for Geometer Memory and GeometerDB (`geometer-memory-attest/1`):

- **`crates/memory-verify/`**: Standalone offline Rust verifier for Geometer Memory (library + `memory-verify` CLI + optional `wasm32-unknown-unknown` target) with zero workspace, database, storage, async-runtime, network, or clock dependencies.
- **`crates/geometerdb-verify/`**: Standalone offline Rust verifier for GeometerDB (library + `geometerdb-verify` CLI + optional `wasm32-unknown-unknown` target) verifying signed context receipts, action receipts (optionally cross-checked against paired context receipts), Merkle snapshot manifests, erasure attestations, and receipt chains with zero workspace, storage, SQL, async-runtime, network, clock, or OS-RNG dependencies.
- **`vectors/`**: Shared deterministic test vectors covering valid and tampered `ContextReceipt`s, `SnapshotManifest` Merkle roots, `ErasureReceipt` 4-path zero-recall probes, and receipt hash chains.
- **`sdk/`**: Strongly typed wire contracts (`sdk/ts/src/types.ts` and `sdk/python/src/geometer_memory/types.py`).
- **`bench/poison-suite/`**: Stdlib-only Python 3 empirical benchmark harness and synthetic fixtures for memory poisoning, multi-hop Personalized PageRank (PPR) recall & branch fencing, bitemporal stale-fact replay, and 4-plane right-to-erasure checks.

Everything in this folder is licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).

## Build and test `memory-verify` and `geometerdb-verify`

Requires Rust 1.85 or newer.

```sh
cd crates/memory-verify
cargo test --offline
cargo build --release --offline --bin memory-verify
```

```sh
cd crates/geometerdb-verify
cargo test --offline
cargo build --release --offline --bin geometerdb-verify
```

## Verify receipts and manifests offline

```sh
./target/release/memory-verify receipt ../../vectors/context_receipt_valid.json
./target/release/memory-verify manifest ../../vectors/snapshot_manifest_valid.json
./target/release/memory-verify erasure ../../vectors/erasure_receipt_valid.json
./target/release/memory-verify chain ../../vectors/receipt_chain_valid.json
./target/release/memory-verify auto --json --pubkey <64-hex-ed25519-key> <file.json>
```

For GeometerDB receipts (including `action` receipts paired with a `ContextReceipt` via `--context`):

```sh
./target/release/geometerdb-verify receipt ../../vectors/context_receipt_valid.json
./target/release/geometerdb-verify action --context <context_receipt.json> <action_receipt.json>
./target/release/geometerdb-verify manifest ../../vectors/snapshot_manifest_valid.json
./target/release/geometerdb-verify erasure ../../vectors/erasure_receipt_valid.json
./target/release/geometerdb-verify chain ../../vectors/receipt_chain_valid.json
./target/release/geometerdb-verify auto --json --pubkey <64-hex-ed25519-key> <file.json>
```

Exit codes:

- `0`: `proved_for_model` — all signatures, digests, Merkle roots, chain links, and invariants verified offline
- `1`: `counterexample` — cryptographic, digest, chain, probe, or zero-PII check failed
- `2`: `refused` — unsupported schema/kind or empty chain
- `3`: `error` — I/O or malformed JSON input

## Run the poison benchmark suite

```sh
python3 bench/poison-suite/run_bench.py --validate-fixtures
python3 bench/poison-suite/run_bench.py --base-url http://127.0.0.1:7445 --api-key "$GEOMETER_API_KEY"
```

## Export provenance

This folder is exported deterministically from the Geometer Memory repository; `EXPORTED_FROM` records the source commit hash.

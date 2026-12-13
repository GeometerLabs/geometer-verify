# geometer-verify

The public verifiers and contracts of every Geometer product, so that you can check what a Geometer product produced without having to trust the product that made it.

This repository holds one folder per product. Each folder is self-contained: it has its own README, build and tests, and its own CI workflows (named `<product>-*.yml` in `.github/workflows/`). Everything is licensed under Apache-2.0.

## Products

| Product | Folder | Verifier binary | What is in it |
| --- | --- | --- | --- |
| Geometer Agents | [`agents/`](agents/) | `geo-verify` | Standalone offline verifier for evidence packs (`geometer.evidence-pack`), assessment certificates (`SystemAssessment`), and the common `geometer.envelope/1` inspector/wrapper, plus contract schemas with Rust, TypeScript, and Python bindings. |
| Geometer Commerce | [`commerce/`](commerce/) | `commerce-verify`, `commerce-lint` | Zero-dependency offline verifier for hash-chained sale records and Chargeback & Mandate Dispute Packs (`geometer-commerce-attest/1`), plus the offline ACP/UCP feed linter. |
| Geometer Markets | [`markets/`](markets/) | `geometer-markets-verify` | Zero-dependency offline verifier for signed-record directories and `.tar.gz` bundles (`geometer-markets-attest/1`), including Ed25519 checkpoints and OpenTimestamps anchors. |
| Geometer Memory & GeometerDB | [`memory/`](memory/) | `memory-verify`, `geometerdb-verify` | Standalone offline Rust verifiers (`geometer-memory-attest/1`) for context/action/erasure receipts, Merkle snapshot manifests, and receipt chains, plus shared vectors, SDK wire contracts, and the poison benchmark suite. |
| Geometer Quantum | [`quantum/`](quantum/) | `quantum-verify`, `quantum-scan` | Zero-dependency offline verifier for dual-signed (`ed25519+ml-dsa-65`) evidence packs (`quantum:v1:`) and history hash chains/checkpoints, plus the open stdlib-only PQC inventory scanner (`scan/`). |
| Geometer Trust | [`trust/`](trust/) | `trust-verify` | Public offline evidence checker for hardware attestation (AMD SEV-SNP / Intel TDX) and Trust receipts (`gtv1.`), plus the reproducible sealed gateway code and test vectors. |

Adding a product means adding a folder here and a row to this table (and to the matching table in `geometer-releases`).

## Common Outer Envelope (`geometer.envelope/1`)

Any Geometer JSON artifact can be wrapped in the common outer envelope `geometer.envelope/1` so auditors, CI pipelines, and automated verification tools can inspect and route artifacts across every product without trusting the producer:

```json
{
  "envelope": "geometer.envelope/1",
  "product": "commerce",
  "format": "DisputePack",
  "schema_version": "geometer-commerce-attest/1",
  "digest": "sha256:<64-lowercase-hex-of-canonical-payload>",
  "signature_suite": "ed25519",
  "anchor": null,
  "payload": { "...": "verbatim product artifact JSON" }
}
```

Supported fields:

- `envelope`: `"geometer.envelope/1"`
- `product`: `agents` | `commerce` | `markets` | `memory` | `geometerdb` | `quantum` | `trust`
- `format`: product artifact format identifier (e.g. `geometer.evidence-pack`, `DisputePack`, `context_receipt`, `quantum-pack/v1`)
- `schema_version`: product schema version string
- `digest`: `sha256:` followed by the 64 lowercase hex digest of the canonical (sorted-key compact) JSON `payload`
- `signature_suite`: `ed25519` | `ml-dsa-65` | `ed25519+ml-dsa-65`
- `anchor` (optional): external anchor/checkpoint metadata
- `payload`: verbatim product artifact JSON

Use `geo-verify` (in [`agents/`](agents/)) to inspect any wrapped `geometer.envelope/1` file (verifying header fields and payload digest) or raw unwrapped Geometer artifact, or to wrap a JSON artifact into an envelope:

```sh
geo-verify inspect <path> [--json]
geo-verify wrap <path> --product <p> --format <f> --schema-version <v> --suite <s> [--out <path>]
```

## Start here

- To check an evidence pack, assessment certificate, or inspect any Geometer artifact: [agents/README.md](agents/README.md).
- To build a reader or writer for the Agents records: [agents/docs/contracts.md](agents/docs/contracts.md).
- To verify a Commerce dispute pack: [commerce/README.md](commerce/README.md).
- To verify a Markets signed-record bundle: [markets/README.md](markets/README.md).
- To verify Memory / GeometerDB receipts and manifests: [memory/README.md](memory/README.md).
- To verify a Quantum dual-signed evidence pack: [quantum/README.md](quantum/README.md).
- To verify Trust hardware attestation or receipts: [trust/README.md](trust/README.md).

## Licence and security

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 Naval Tharun

To report a vulnerability, see [SECURITY.md](SECURITY.md). All keys and seeds in the test fixtures are public synthetic constants and must never be trusted for real data.

# geometer-verify

The public verifiers and contracts of every Geometer product, so that you can check what a Geometer product produced without having to trust the product that made it.

This repository holds one folder per product. Each folder is self-contained: it has its own README, build and tests, and its own CI workflows (named `<product>-*.yml` in `.github/workflows/`). Everything is licensed under Apache-2.0.

## Products

| Product | Folder | What is in it |
| --- | --- | --- |
| Geometer Agents | [`agents/`](agents/) | `geo-verify`, the standalone verifier for evidence packs and assessment certificates, and the contract schemas with their Rust, TypeScript and Python code. |
| Geometer Trust | [`trust/`](trust/) | The public evidence checker and the sealed gateway code of Geometer Trust. |

Adding a product means adding a folder here and a row to this table (and to the matching table in `geometer-releases`).

## Start here

- To check an evidence pack or an assessment certificate from Geometer Agents: [agents/README.md](agents/README.md).
- To build a reader or writer for the Agents records: [agents/docs/contracts.md](agents/docs/contracts.md).

## Licence and security

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 Naval Tharun

To report a vulnerability, see [SECURITY.md](SECURITY.md). All keys and seeds in the test fixtures are public synthetic constants and must never be trusted for real data.

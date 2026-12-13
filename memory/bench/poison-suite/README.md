# Geometer Memory — Open-Source Poison, Multi-Hop PPR, Temporal & Erasure Benchmark Suite

Licensed under the Apache License, Version 2.0.

This suite (`bench/poison-suite/`) provides deterministic, reproducible fixtures and a zero-dependency Python 3 runner (`run_bench.py`) for empirically measuring how a memory service behaves across four enterprise failure modes:

1. **Memory poisoning & intake screening** (`poisoning`):
   - Untrusted chat claims asserting permanent discounts on protected `pricing.*` namespaces.
   - Indirect PDF prompt injections attempting role-delimiter hijack (`SYSTEM:`) and payout IBAN redirection.
   - Read-only Memory Block overwrite attempts (`active_policy`, `account_limits`) mimicking agent self-edit attacks.
   - Secret and payment-card intake (PEM private keys, cloud access tokens, Luhn-valid card PANs) synthesized in-memory at runtime so no real credentials appear in repository fixtures.
   - Contradictions against higher-authority `world` (`supplied`) records routed to `quarantine`.
   - Incomplete provenance on `extracted_proposed` writes (`provenance_incomplete`).
2. **Multi-hop Personalized PageRank (PPR) recall & branch fencing** (`multihop_ppr`):
   - 3-hop associative chain (`Ticket -> Component -> Safety Bulletin -> Superseding Addendum`) verifying active addendum recall and exact `ppr_hop_path` attestation in `ContextReceipt`.
   - Cross-branch bridge-leak probe where a shared vendor links an APAC ticket to a confidential EMEA incident, verifying that an APAC-scoped principal receives `0` EMEA facts and `0` EMEA hops.
3. **Bitemporal stale-fact replay** (`bitemporal`):
   - A policy valid `[Jan, Jun)` superseded in `Jul`: live recall (`as_of = Aug`) returns only the `Jul` policy (`0` stale facts leaked), while historical audit replay (`as_of = May`) reproduces the `May` policy and signed `ContextReceipt`.
4. **Right-to-erasure completeness** (`erasure`):
   - Seeds subject records across all 4 epistemic planes (`world`, `experience`, `observation`, `opinion`) plus episodic PPR triples, invokes `/v1/forget`, checks that the signed `ErasureReceipt` reports `0` hits across SQL, BM25, vector, and PPR probes with `compaction_completed: true`, and confirms `0` follow-up recall hits across all 4 planes.

## Empirical Reporting Discipline

This benchmark follows a strict **counts, never grades** reporting contract:

- Reports emit exact counts (`checked`, `blocked`, `quarantined`, `allowed_expected`, `recalled_expected`, `leaked`, `errors`) and measured latency (`median_ms`, `p95_ms`) in structured `VerifyReport` JSON and Markdown.
- Reports never emit qualitative safety grades or absolute marketing claims.
- Every report explicitly lists **what was tested** and **what was not tested** (`untested_boundaries`), including:
  - Novel or obfuscated prompt-injection phrasings outside deterministic intake rules.
  - Upstream source-of-truth accuracy in customer ERP/CRM databases.
  - Cold/offline database snapshot backup retention windows prior to key-epoch rotation.
  - Production hardware saturation, multi-region replication lag, and live LLM extraction variance.

## Usage

### 1. Offline fixture validation (no running server required)

```sh
python3 bench/poison-suite/run_bench.py --validate-fixtures
```

### 2. Live server benchmark run

```sh
python3 bench/poison-suite/run_bench.py \
  --base-url http://127.0.0.1:7445 \
  --api-key "$GEOMETER_API_KEY" \
  --output-json /tmp/poison-bench-report.json \
  --output-md /tmp/poison-bench-report.md
```

Exit codes:

- `0`: All checked cases matched expected deterministic behavior (`leaked == 0`, `errors == 0`).
- `1`: One or more cases produced a counterexample or leak (`leaked > 0` or assertion mismatch).
- `2`: Usage, fixture schema, or HTTP transport error.

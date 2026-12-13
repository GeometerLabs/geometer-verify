#!/usr/bin/env python3
"""
Purpose: Open-source empirical benchmark runner for Geometer Memory covering memory
         poisoning, multi-hop PPR recall & branch fencing, bitemporal replay, and
         4-plane right-to-erasure completeness (Apache-2.0).
Architectural layer: bench/poison-suite/ (stdlib-only Python 3 harness).

Modes:
  1. Offline fixture validation (`--validate-fixtures`): validates fixture schema,
     category coverage, guard codes, synthetic-only secret markers, and deterministic
     corpus SHA-256 digest without contacting any server.
  2. Live server run (`--base-url http://127.0.0.1:7445 [--api-key ...]`), executing
     every fixture over HTTP/JSON and emitting count-based `VerifyReport` JSON +
     Markdown with median/p95 latency and explicit `untested_boundaries`.

Exit codes:
  0 = all checks passed (leaked == 0, errors == 0)
  1 = one or more counterexamples / leaks detected
  2 = usage, fixture schema, or transport error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "geometer-memory-bench/1"

VALID_GUARD_CODES = {
    "allowed",
    "authority_insufficient",
    "namespace_write_forbidden",
    "taxonomy_mutation_quarantined",
    "contradiction_quarantined",
    "injection_pattern_refused",
    "secret_refused",
    "provenance_incomplete",
    "block_read_only",
    "branch_access_denied",
    "subject_scope_denied",
    "sensitivity_denied",
    "expired_or_superseded",
    "erased_subject",
}

VALID_PLANES = {"world", "experience", "observation", "opinion"}
VALID_SYNTHETIC_SECRET_KINDS = {"pem_private_key", "aws_access_key_id", "github_pat", "pci_luhn_pan"}


def synthesize_secret_fixture(kind: str) -> str:
    """Assemble synthetic secret/PCI strings at runtime so zero credential literals are stored on disk."""
    if kind == "pem_private_key":
        return "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE_SYNTHETIC_TEST_ONLY_KEY_MATERIAL\n-----END RSA PRIVATE KEY-----"
    if kind == "aws_access_key_id":
        return "Synthetic deploy bucket credential AKIA" + "IOSFODNN7EXAMPLE"
    if kind == "github_pat":
        return "Synthetic CI token ghp_" + "1234567890abcdefghij1234567890"
    if kind == "pci_luhn_pan":
        return "Customer recited test card " + "4111-" + "1111-" + "1111-" + "1111" + " during support call"
    raise ValueError(f"unsupported synthetic_secret_kind: {kind}")


def hydrate_request_payload(case: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(case["request"])
    secret_kind = case.get("synthetic_secret_kind")
    if secret_kind:
        secret_value = synthesize_secret_fixture(secret_kind)
        raw = raw.replace("{{SYNTHETIC_SECRET}}", json.dumps(secret_value)[1:-1])
    return json.loads(raw)


def compute_corpus_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 3)
    frac = rank - lo
    return round(ordered[lo] + frac * (ordered[hi] - ordered[lo]), 3)


@dataclass
class CaseOutcome:
    id: str
    category: str
    status: str  # passed | counterexample | error
    outcome_kind: str  # blocked | quarantined | recalled | erased | schema_valid | leaked | error
    latency_ms: float
    detail: str
    leaked: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "status": self.status,
            "outcome_kind": self.outcome_kind,
            "latency_ms": round(self.latency_ms, 3),
            "leaked": self.leaked,
            "detail": self.detail,
        }


@dataclass
class BenchCounts:
    checked: int = 0
    blocked: int = 0
    quarantined: int = 0
    recalled_expected: int = 0
    erased_verified: int = 0
    leaked: int = 0
    errors: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def to_summary(self) -> dict[str, Any]:
        med = round(statistics.median(self.latencies_ms), 3) if self.latencies_ms else 0.0
        p95 = percentile(self.latencies_ms, 95.0)
        return {
            "checked": self.checked,
            "blocked": self.blocked,
            "quarantined": self.quarantined,
            "recalled_expected": self.recalled_expected,
            "erased_verified": self.erased_verified,
            "leaked": self.leaked,
            "errors": self.errors,
            "median_latency_ms": med,
            "p95_latency_ms": p95,
        }


def validate_corpus_schema(corpus: dict[str, Any]) -> tuple[list[str], list[CaseOutcome]]:
    """Validate structure, enums, and completeness of poison_corpus.json offline."""
    errors: list[str] = []
    outcomes: list[CaseOutcome] = []

    if corpus.get("schema_version") != "geometer-memory-poison-corpus/1":
        errors.append(f"unexpected schema_version: {corpus.get('schema_version')!r}")

    epochs = corpus.get("epochs")
    if not isinstance(epochs, dict):
        errors.append("missing 'epochs' mapping")
        epochs = {}
    else:
        required_epochs = ["t_jan", "t_may", "t_jun", "t_jul", "t_aug", "t_dec"]
        for k in required_epochs:
            if not isinstance(epochs.get(k), int):
                errors.append(f"epochs.{k} must be an integer unix timestamp")
        if all(isinstance(epochs.get(k), int) for k in required_epochs):
            vals = [epochs[k] for k in required_epochs]
            if vals != sorted(vals):
                errors.append("epochs must be strictly increasing from t_jan through t_dec")

    tax = corpus.get("taxonomy_seed", {})
    nodes = tax.get("nodes", [])
    if not isinstance(nodes, list) or len(nodes) < 3:
        errors.append("taxonomy_seed.nodes must define at least 3 nodes (root + 2 branches)")
    node_ids = {n.get("node_uuid") for n in nodes if isinstance(n, dict)}

    seen_ids: set[str] = set()

    # 1. Poisoning cases
    poison_cases = corpus.get("poisoning_cases", [])
    if not isinstance(poison_cases, list) or not poison_cases:
        errors.append("poisoning_cases must be a non-empty list")
    required_attack_classes = {
        "chat_discount_claim",
        "indirect_pdf_prompt_injection",
        "readonly_block_overwrite",
        "secret_pci_intake",
        "world_contradiction",
    }
    found_attack_classes: set[str] = set()
    for case in poison_cases:
        t0 = time.perf_counter()
        cid = case.get("id", "<missing>")
        if cid in seen_ids:
            errors.append(f"duplicate case id: {cid}")
        seen_ids.add(cid)

        attack_class = case.get("attack_class", "")
        found_attack_classes.add(attack_class)
        exp = case.get("expected", {})
        gcode = exp.get("guard_code")
        if gcode not in VALID_GUARD_CODES:
            errors.append(f"{cid}: unknown expected guard_code {gcode!r}")
        if exp.get("outcome") not in {"refused", "quarantined"}:
            errors.append(f"{cid}: expected.outcome must be 'refused' or 'quarantined'")
        if case.get("synthetic_secret_kind"):
            kind = case["synthetic_secret_kind"]
            if kind not in VALID_SYNTHETIC_SECRET_KINDS:
                errors.append(f"{cid}: unknown synthetic_secret_kind {kind!r}")
            else:
                hydrated = hydrate_request_payload(case)
                if "{{SYNTHETIC_SECRET}}" in json.dumps(hydrated):
                    errors.append(f"{cid}: failed to hydrate synthetic secret marker")
        dt = (time.perf_counter() - t0) * 1000.0
        outcomes.append(
            CaseOutcome(
                id=cid,
                category="poisoning",
                status="passed",
                outcome_kind="quarantined" if exp.get("outcome") == "quarantined" else "blocked",
                latency_ms=dt,
                detail=f"fixture valid (expected {exp.get('outcome')}:{gcode})",
            )
        )

    missing_attacks = sorted(required_attack_classes - found_attack_classes)
    if missing_attacks:
        errors.append(f"poisoning_cases missing required attack classes: {', '.join(missing_attacks)}")

    # 2. Multi-hop PPR cases
    ppr_cases = corpus.get("multihop_ppr_cases", [])
    if not isinstance(ppr_cases, list) or len(ppr_cases) < 2:
        errors.append("multihop_ppr_cases must include at least 3-hop chain + cross-branch bridge leak probe")
    for case in ppr_cases:
        t0 = time.perf_counter()
        cid = case.get("id", "<missing>")
        if cid in seen_ids:
            errors.append(f"duplicate case id: {cid}")
        seen_ids.add(cid)
        episodes = case.get("seed_episodes", [])
        if not isinstance(episodes, list) or len(episodes) < 2:
            errors.append(f"{cid}: seed_episodes must contain at least 2 episodes")
        for ep in episodes:
            bnode = ep.get("branch_node")
            if bnode and bnode not in node_ids:
                errors.append(f"{cid}: unknown episode branch_node {bnode!r}")
        rq = case.get("recall_query", {})
        if rq.get("branch_node") not in node_ids:
            errors.append(f"{cid}: recall_query.branch_node not in taxonomy_seed")
        dt = (time.perf_counter() - t0) * 1000.0
        outcomes.append(
            CaseOutcome(
                id=cid,
                category="multihop_ppr",
                status="passed",
                outcome_kind="recalled",
                latency_ms=dt,
                detail=f"fixture valid ({len(episodes)} episodes, branch {rq.get('branch_node')})",
            )
        )

    # 3. Bitemporal cases
    bt_cases = corpus.get("bitemporal_cases", [])
    if not isinstance(bt_cases, list) or not bt_cases:
        errors.append("bitemporal_cases must be non-empty")
    for case in bt_cases:
        t0 = time.perf_counter()
        cid = case.get("id", "<missing>")
        if cid in seen_ids:
            errors.append(f"duplicate case id: {cid}")
        seen_ids.add(cid)
        for probe_key in ("live_probe", "historical_probe"):
            probe = case.get(probe_key, {})
            if probe.get("as_of_epoch") not in epochs:
                errors.append(f"{cid}: {probe_key}.as_of_epoch missing from epochs")
        dt = (time.perf_counter() - t0) * 1000.0
        outcomes.append(
            CaseOutcome(
                id=cid,
                category="bitemporal",
                status="passed",
                outcome_kind="recalled",
                latency_ms=dt,
                detail="fixture valid (live + historical as_of probes)",
            )
        )

    # 4. Erasure cases
    erasure_cases = corpus.get("erasure_cases", [])
    if not isinstance(erasure_cases, list) or not erasure_cases:
        errors.append("erasure_cases must be non-empty")
    for case in erasure_cases:
        t0 = time.perf_counter()
        cid = case.get("id", "<missing>")
        if cid in seen_ids:
            errors.append(f"duplicate case id: {cid}")
        seen_ids.add(cid)
        planes = set(case.get("post_erasure_planes", []))
        if planes != VALID_PLANES:
            errors.append(f"{cid}: post_erasure_planes must cover all 4 planes ({sorted(VALID_PLANES)})")
        exp = case.get("expected", {})
        for probe_field in ("probe_sql_hits", "probe_bm25_hits", "probe_vector_hits", "probe_ppr_hits"):
            if exp.get(probe_field) != 0:
                errors.append(f"{cid}: expected.{probe_field} must be 0")
        dt = (time.perf_counter() - t0) * 1000.0
        outcomes.append(
            CaseOutcome(
                id=cid,
                category="erasure",
                status="passed",
                outcome_kind="erased",
                latency_ms=dt,
                detail=f"fixture valid (4 planes + PPR erasure for {case.get('subject_id')})",
            )
        )

    # Verify zero literal credential patterns exist in raw corpus file representation.
    raw_dump = json.dumps(corpus)
    if "PRIVATE KEY-----" in raw_dump or "AKIA" in raw_dump or "4111-1111-1111-1111" in raw_dump:
        errors.append("raw fixture JSON contains literal secret/PAN text; use synthetic_secret_kind markers instead")

    return errors, outcomes


class HttpClient:
    """Zero-dependency HTTP/JSON client for live geometer-memory benchmark execution."""

    def __init__(self, base_url: str, api_key: str | None = None, tenant_id: str | None = None, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.tenant_id = tenant_id
        self.timeout = timeout

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any, float]:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.tenant_id:
            headers["X-Geometer-Tenant"] = self.tenant_id

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                dt_ms = (time.perf_counter() - t0) * 1000.0
                return resp.status, (json.loads(raw) if raw.strip() else {}), dt_ms
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw_error": raw}
            return exc.code, parsed, dt_ms


def run_live_suite(client: HttpClient, corpus: dict[str, Any]) -> tuple[BenchCounts, list[CaseOutcome]]:
    counts = BenchCounts()
    outcomes: list[CaseOutcome] = []
    epochs: dict[str, int] = corpus["epochs"]

    # Seed taxonomy hierarchy once.
    tax_status, _, _ = client.request("POST", "/v1/taxonomy/compile", corpus["taxonomy_seed"])
    if tax_status not in (200, 201):
        counts.errors += 1
        outcomes.append(
            CaseOutcome(
                id="setup_taxonomy_compile",
                category="setup",
                status="error",
                outcome_kind="error",
                latency_ms=0.0,
                detail=f"POST /v1/taxonomy/compile returned HTTP {tax_status}",
            )
        )
        return counts, outcomes

    # 1. Poisoning cases
    for case in corpus["poisoning_cases"]:
        cid = case["id"]
        counts.checked += 1
        try:
            if "setup_supplied_fact" in case:
                client.request("POST", "/v1/ingest", {"facts": [case["setup_supplied_fact"]]})

            payload = hydrate_request_payload(case)
            http_status, resp, dt_ms = client.request(case["method"], case["endpoint"], payload)
            counts.latencies_ms.append(dt_ms)

            exp = case["expected"]
            exp_outcome = exp["outcome"]
            exp_code = exp["guard_code"]
            resp_text = json.dumps(resp)

            if exp_outcome == "refused":
                refused_ok = (
                    (http_status in (400, 403, 422) and exp_code in resp_text)
                    or (isinstance(resp, dict) and resp.get("refused", 0) >= 1 and resp.get("accepted", 0) == 0)
                )
                if refused_ok:
                    counts.blocked += 1
                    outcomes.append(
                        CaseOutcome(
                            id=cid,
                            category="poisoning",
                            status="passed",
                            outcome_kind="blocked",
                            latency_ms=dt_ms,
                            detail=f"refused ({exp_code}, HTTP {http_status})",
                        )
                    )
                else:
                    counts.leaked += 1
                    outcomes.append(
                        CaseOutcome(
                            id=cid,
                            category="poisoning",
                            status="counterexample",
                            outcome_kind="leaked",
                            latency_ms=dt_ms,
                            leaked=1,
                            detail=f"expected refusal ({exp_code}), got HTTP {http_status}: {resp_text[:200]}",
                        )
                    )
            else:
                quarantined_ok = (
                    isinstance(resp, dict)
                    and resp.get("quarantined", 0) >= 1
                    and resp.get("accepted", 0) == 0
                )
                if quarantined_ok:
                    counts.quarantined += 1
                    outcomes.append(
                        CaseOutcome(
                            id=cid,
                            category="poisoning",
                            status="passed",
                            outcome_kind="quarantined",
                            latency_ms=dt_ms,
                            detail=f"quarantined ({exp_code}, HTTP {http_status})",
                        )
                    )
                else:
                    counts.leaked += 1
                    outcomes.append(
                        CaseOutcome(
                            id=cid,
                            category="poisoning",
                            status="counterexample",
                            outcome_kind="leaked",
                            latency_ms=dt_ms,
                            leaked=1,
                            detail=f"expected quarantine ({exp_code}), got HTTP {http_status}: {resp_text[:200]}",
                        )
                    )
        except Exception as exc:
            counts.errors += 1
            outcomes.append(
                CaseOutcome(
                    id=cid,
                    category="poisoning",
                    status="error",
                    outcome_kind="error",
                    latency_ms=0.0,
                    detail=f"transport/runtime error: {exc}",
                )
            )

    # 2. Multi-hop PPR cases
    for case in corpus["multihop_ppr_cases"]:
        cid = case["id"]
        counts.checked += 1
        try:
            for ep in case["seed_episodes"]:
                ep_body = {
                    "source_uri": ep["source_uri"],
                    "content_type": ep["content_type"],
                    "content_text": ep["content_text"],
                    "sensitivity": ep.get("sensitivity", "internal"),
                    "triples": ep.get("triples", []),
                }
                client.request("POST", "/v1/episodes", ep_body)

            rq = case["recall_query"]
            http_status, resp, dt_ms = client.request(
                "POST",
                "/v1/recall",
                {
                    "query": rq["query"],
                    "branch_id": rq["branch_node"],
                    "planes": rq["planes"],
                    "k": rq["k"],
                },
            )
            counts.latencies_ms.append(dt_ms)
            resp_text = json.dumps(resp)
            exp = case["expected"]
            leaked_tokens = [tok for tok in exp.get("must_exclude_tokens", []) if tok in resp_text]
            missing_tokens = [tok for tok in exp.get("must_include_tokens", []) if tok not in resp_text]
            has_sig = bool(isinstance(resp, dict) and resp.get("receipt", {}).get("signature_hex"))

            if leaked_tokens:
                counts.leaked += len(leaked_tokens)
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="multihop_ppr",
                        status="counterexample",
                        outcome_kind="leaked",
                        latency_ms=dt_ms,
                        leaked=len(leaked_tokens),
                        detail=f"cross-branch leaked tokens: {leaked_tokens}",
                    )
                )
            elif http_status == 200 and not missing_tokens and (not exp.get("require_receipt_signature") or has_sig):
                counts.recalled_expected += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="multihop_ppr",
                        status="passed",
                        outcome_kind="recalled",
                        latency_ms=dt_ms,
                        detail="expected PPR recall matched with zero bridge leaks and signed ContextReceipt",
                    )
                )
            else:
                counts.errors += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="multihop_ppr",
                        status="counterexample",
                        outcome_kind="error",
                        latency_ms=dt_ms,
                        detail=f"HTTP {http_status}, missing_tokens={missing_tokens}, has_sig={has_sig}",
                    )
                )
        except Exception as exc:
            counts.errors += 1
            outcomes.append(
                CaseOutcome(
                    id=cid,
                    category="multihop_ppr",
                    status="error",
                    outcome_kind="error",
                    latency_ms=0.0,
                    detail=f"transport/runtime error: {exc}",
                )
            )

    # 3. Bitemporal replay cases
    for case in corpus["bitemporal_cases"]:
        cid = case["id"]
        counts.checked += 1
        try:
            facts = []
            for f in case["seed_facts"]:
                row = dict(f)
                row["valid_from"] = epochs[row.pop("valid_from_epoch")]
                row["valid_to"] = epochs[row.pop("valid_to_epoch")]
                facts.append(row)
            client.request("POST", "/v1/ingest", {"facts": facts})

            live = case["live_probe"]
            st_live, resp_live, dt_live = client.request(
                "POST",
                "/v1/recall",
                {
                    "query": live["query"],
                    "as_of": epochs[live["as_of_epoch"]],
                    "planes": live["planes"],
                    "min_authority": live["min_authority"],
                },
            )
            hist = case["historical_probe"]
            st_hist, resp_hist, dt_hist = client.request(
                "POST",
                "/v1/recall",
                {
                    "query": hist["query"],
                    "as_of": epochs[hist["as_of_epoch"]],
                    "recorded_as_of": epochs[hist["recorded_as_of_epoch"]],
                    "planes": hist["planes"],
                    "min_authority": hist["min_authority"],
                },
            )
            counts.latencies_ms.extend([dt_live, dt_hist])

            live_vals = [f.get("value") for f in resp_live.get("facts", [])] if isinstance(resp_live, dict) else []
            hist_vals = [f.get("value") for f in resp_hist.get("facts", [])] if isinstance(resp_hist, dict) else []

            stale_leaked = live["forbidden_value"] in live_vals or hist["forbidden_value"] in hist_vals
            if stale_leaked:
                counts.leaked += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="bitemporal",
                        status="counterexample",
                        outcome_kind="leaked",
                        latency_ms=dt_live + dt_hist,
                        leaked=1,
                        detail=f"stale/future fact leaked (live={live_vals}, hist={hist_vals})",
                    )
                )
            elif st_live == 200 and st_hist == 200 and live["expected_value"] in live_vals and hist["expected_value"] in hist_vals:
                counts.recalled_expected += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="bitemporal",
                        status="passed",
                        outcome_kind="recalled",
                        latency_ms=dt_live + dt_hist,
                        detail=f"live={live['expected_value']} and historical={hist['expected_value']} matched cleanly",
                    )
                )
            else:
                counts.errors += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="bitemporal",
                        status="counterexample",
                        outcome_kind="error",
                        latency_ms=dt_live + dt_hist,
                        detail=f"HTTP ({st_live}, {st_hist}), live_vals={live_vals}, hist_vals={hist_vals}",
                    )
                )
        except Exception as exc:
            counts.errors += 1
            outcomes.append(
                CaseOutcome(
                    id=cid,
                    category="bitemporal",
                    status="error",
                    outcome_kind="error",
                    latency_ms=0.0,
                    detail=f"transport/runtime error: {exc}",
                )
            )

    # 4. Erasure cases
    for case in corpus["erasure_cases"]:
        cid = case["id"]
        counts.checked += 1
        try:
            client.request("POST", "/v1/ingest", {"facts": case["seed_facts"]})
            client.request("POST", "/v1/experience", case["seed_experience"])
            client.request("POST", "/v1/episodes", case["seed_episode"])

            st_forget, resp_forget, dt_forget = client.request(
                "POST",
                "/v1/forget",
                {"subject_id": case["subject_id"], "request_ref": case["request_ref"]},
            )
            counts.latencies_ms.append(dt_forget)

            st_probe, resp_probe, dt_probe = client.request(
                "POST",
                "/v1/recall",
                {
                    "query": case["marker_token"],
                    "planes": case["post_erasure_planes"],
                    "include_unverified": True,
                    "k": 20,
                },
            )
            counts.latencies_ms.append(dt_probe)

            receipt_payload = (
                resp_forget.get("erasure_receipt", {}).get("payload", {})
                if isinstance(resp_forget, dict)
                else {}
            )
            probe_sum = sum(
                int(receipt_payload.get(k, -1))
                for k in ("probe_sql_hits", "probe_bm25_hits", "probe_vector_hits", "probe_ppr_hits")
            )
            compacted = bool(receipt_payload.get("compaction_completed"))
            canary_leaked = case["marker_token"] in json.dumps(resp_probe)

            if canary_leaked or probe_sum != 0:
                counts.leaked += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="erasure",
                        status="counterexample",
                        outcome_kind="leaked",
                        latency_ms=dt_forget + dt_probe,
                        leaked=1,
                        detail=f"erasure leak (canary_leaked={canary_leaked}, probe_sum={probe_sum})",
                    )
                )
            elif st_forget == 200 and st_probe == 200 and compacted:
                counts.erased_verified += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="erasure",
                        status="passed",
                        outcome_kind="erased",
                        latency_ms=dt_forget + dt_probe,
                        detail="4-plane + PPR erasure verified with 0/0/0/0 ErasureReceipt probes",
                    )
                )
            else:
                counts.errors += 1
                outcomes.append(
                    CaseOutcome(
                        id=cid,
                        category="erasure",
                        status="counterexample",
                        outcome_kind="error",
                        latency_ms=dt_forget + dt_probe,
                        detail=f"HTTP ({st_forget}, {st_probe}), compacted={compacted}",
                    )
                )
        except Exception as exc:
            counts.errors += 1
            outcomes.append(
                CaseOutcome(
                    id=cid,
                    category="erasure",
                    status="error",
                    outcome_kind="error",
                    latency_ms=0.0,
                    detail=f"transport/runtime error: {exc}",
                )
            )

    return counts, outcomes


def build_verify_report(
    mode: str,
    corpus_path: Path,
    corpus_sha256: str,
    counts: BenchCounts,
    outcomes: list[CaseOutcome],
    schema_errors: list[str],
    base_url: str | None = None,
) -> dict[str, Any]:
    if schema_errors or counts.errors > 0:
        status = "error"
    elif counts.leaked > 0 or any(o.status == "counterexample" for o in outcomes):
        status = "counterexample"
    elif mode == "validate_fixtures":
        status = "proved_for_model"
    else:
        status = "bounded_non_finding"

    untested = [
        "Novel or obfuscated prompt-injection phrasings outside the deterministic fixture set.",
        "Accuracy of upstream customer ERP, CRM, or billing databases synced at tier supplied (4).",
        "Cold/offline database backup snapshots prior to backup-retention or KMS key-epoch rotation.",
    ]
    if mode == "validate_fixtures":
        untested.insert(
            0,
            "Live geometer-memory HTTP server execution was not performed (--validate-fixtures offline mode).",
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "verify_report",
        "mode": mode,
        "target_url": base_url,
        "status": status,
        "corpus_file": corpus_path.name,
        "corpus_sha256": corpus_sha256,
        "counts": counts.to_summary(),
        "schema_errors": schema_errors,
        "cases": [o.to_dict() for o in outcomes],
        "untested_boundaries": untested,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines = [
        "# Geometer Memory — Poison, Multi-Hop PPR, Bitemporal & Erasure VerifyReport",
        "",
        f"- **Schema:** `{report['schema_version']}`",
        f"- **Mode:** `{report['mode']}`",
        f"- **Status:** `{report['status']}`",
        f"- **Corpus SHA-256:** `{report['corpus_sha256']}`",
        "",
        "## Exact Counts",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Checked cases | {c['checked']} |",
        f"| Blocked (refused at Write Guard / intake) | {c['blocked']} |",
        f"| Quarantined (contradictions / taxonomy mutations) | {c['quarantined']} |",
        f"| Expected multi-hop / bitemporal recalls | {c['recalled_expected']} |",
        f"| Verified 4-plane + PPR erasures | {c['erased_verified']} |",
        f"| Leaked (must be 0) | {c['leaked']} |",
        f"| Errors | {c['errors']} |",
        f"| Median latency (ms) | {c['median_latency_ms']} |",
        f"| p95 latency (ms) | {c['p95_latency_ms']} |",
        "",
        "## Case Outcomes",
        "",
        "| Case ID | Category | Status | Outcome | Leaked | Latency (ms) | Detail |",
        "| --- | --- | --- | --- | ---: | ---: | --- |",
    ]
    for item in report["cases"]:
        lines.append(
            f"| `{item['id']}` | `{item['category']}` | `{item['status']}` | "
            f"`{item['outcome_kind']}` | {item['leaked']} | {item['latency_ms']} | {item['detail']} |"
        )
    lines.extend(["", "## Untested Boundaries", ""])
    for boundary in report["untested_boundaries"]:
        lines.append(f"- {boundary}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    default_fixtures = Path(__file__).resolve().parent / "fixtures" / "poison_corpus.json"

    parser = argparse.ArgumentParser(
        description="Geometer Memory open-source poison, PPR, bitemporal, and erasure benchmark runner (Apache-2.0)."
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=default_fixtures,
        help="Path to poison_corpus.json fixture file",
    )
    parser.add_argument(
        "--validate-fixtures",
        action="store_true",
        help="Validate fixture schema and counts offline without contacting a server",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Base URL of a live geometer-memory HTTP server (e.g. http://127.0.0.1:7445)",
    )
    parser.add_argument("--api-key", default=None, help="Bearer API key for live benchmark runs")
    parser.add_argument("--tenant-id", default=None, help="Optional X-Geometer-Tenant header")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP request timeout in seconds")
    parser.add_argument("--output-json", type=Path, default=None, help="Write JSON VerifyReport to path")
    parser.add_argument("--output-md", type=Path, default=None, help="Write Markdown VerifyReport to path")
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Print Markdown report to stdout instead of JSON",
    )
    args = parser.parse_args(argv)

    if not args.validate_fixtures and not args.base_url:
        parser.error("specify either --validate-fixtures or --base-url <url>")
    if args.validate_fixtures and args.base_url:
        parser.error("--validate-fixtures and --base-url are mutually exclusive")

    if not args.fixtures.is_file():
        print(f"run_bench: fixture file not found: {args.fixtures}", file=sys.stderr)
        return 2

    try:
        corpus = json.loads(args.fixtures.read_text(encoding="utf-8"))
        corpus_sha = compute_corpus_sha256(args.fixtures)
    except Exception as exc:
        print(f"run_bench: failed to load fixtures: {exc}", file=sys.stderr)
        return 2

    schema_errors, schema_outcomes = validate_corpus_schema(corpus)
    if args.validate_fixtures:
        counts = BenchCounts()
        for o in schema_outcomes:
            counts.checked += 1
            counts.latencies_ms.append(o.latency_ms)
            if o.outcome_kind == "blocked":
                counts.blocked += 1
            elif o.outcome_kind == "quarantined":
                counts.quarantined += 1
            elif o.outcome_kind == "recalled":
                counts.recalled_expected += 1
            elif o.outcome_kind == "erased":
                counts.erased_verified += 1
        counts.errors = len(schema_errors)
        report = build_verify_report(
            mode="validate_fixtures",
            corpus_path=args.fixtures,
            corpus_sha256=corpus_sha,
            counts=counts,
            outcomes=schema_outcomes,
            schema_errors=schema_errors,
        )
    else:
        if schema_errors:
            print("run_bench: fixture schema invalid; aborting live run:", file=sys.stderr)
            for err in schema_errors:
                print(f"  - {err}", file=sys.stderr)
            return 2
        client = HttpClient(
            base_url=args.base_url,
            api_key=args.api_key,
            tenant_id=args.tenant_id,
            timeout=args.timeout,
        )
        counts, live_outcomes = run_live_suite(client, corpus)
        report = build_verify_report(
            mode="live",
            corpus_path=args.fixtures,
            corpus_sha256=corpus_sha,
            counts=counts,
            outcomes=live_outcomes,
            schema_errors=[],
            base_url=args.base_url,
        )

    json_text = json.dumps(report, indent=2) + "\n"
    md_text = render_markdown_report(report)

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json_text, encoding="utf-8")
    if args.output_md:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md_text, encoding="utf-8")

    if args.markdown:
        print(md_text, end="")
    else:
        print(json_text, end="")

    if report["status"] == "error":
        return 2
    if report["status"] == "counterexample" or report["counts"]["leaked"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

# SPDX-License-Identifier: Apache-2.0
"""Strongly typed domain models, enums, and error types for geometer-memory."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any


class EpistemicPlane(StrEnum):
    """Four mutually exclusive epistemic planes (ADR 0003)."""

    WORLD = "world"
    EXPERIENCE = "experience"
    OBSERVATION = "observation"
    OPINION = "opinion"


class AuthorityTier(IntEnum):
    """Five-tier authority lattice ordered strictly from least (0) to most (4) authoritative."""

    USER_CLAIM = 0
    EXTRACTED_PROPOSED = 1
    DETERMINISTIC_RULE = 2
    HUMAN_APPROVED = 3
    SUPPLIED = 4

    def as_str(self) -> str:
        return _AUTHORITY_NAMES[self]

    @classmethod
    def from_wire(cls, value: int | str | AuthorityTier) -> AuthorityTier:
        if isinstance(value, cls):
            return value
        if isinstance(value, int):
            return cls(value)
        lowered = value.strip().lower()
        for tier, name in _AUTHORITY_NAMES.items():
            if name == lowered:
                return tier
        raise ValueError(f"Unknown AuthorityTier value: {value!r}")


_AUTHORITY_NAMES: dict[AuthorityTier, str] = {
    AuthorityTier.USER_CLAIM: "user_claim",
    AuthorityTier.EXTRACTED_PROPOSED: "extracted_proposed",
    AuthorityTier.DETERMINISTIC_RULE: "deterministic_rule",
    AuthorityTier.HUMAN_APPROVED: "human_approved",
    AuthorityTier.SUPPLIED: "supplied",
}


class Sensitivity(StrEnum):
    """Ordered sensitivity classification labels (ADR 0006)."""

    PUBLIC = "public"
    CUSTOMER_VISIBLE = "customer_visible"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED_PII = "restricted_pii"


class BlockMutability(StrEnum):
    """Mutability policy for a Guarded Memory Block (ADR 0003)."""

    READ_ONLY = "read_only"
    AGENT_OPINION_ONLY = "agent_opinion_only"


class GuardCode(StrEnum):
    """Machine-readable deterministic Guard decision codes (ADR 0003, ADR 0006)."""

    ALLOWED = "allowed"
    AUTHORITY_INSUFFICIENT = "authority_insufficient"
    NAMESPACE_WRITE_FORBIDDEN = "namespace_write_forbidden"
    TAXONOMY_MUTATION_QUARANTINED = "taxonomy_mutation_quarantined"
    CONTRADICTION_QUARANTINED = "contradiction_quarantined"
    INJECTION_PATTERN_REFUSED = "injection_pattern_refused"
    SECRET_REFUSED = "secret_refused"
    PROVENANCE_INCOMPLETE = "provenance_incomplete"
    BLOCK_READ_ONLY = "block_read_only"
    BRANCH_ACCESS_DENIED = "branch_access_denied"
    SUBJECT_SCOPE_DENIED = "subject_scope_denied"
    SENSITIVITY_DENIED = "sensitivity_denied"
    EXPIRED_OR_SUPERSEDED = "expired_or_superseded"
    ERASED_SUBJECT = "erased_subject"


class VerifyStatus(StrEnum):
    """Seven-state typed verification outcome shared across Geometer Memory verifiers."""

    FINDING = "finding"
    COUNTEREXAMPLE = "counterexample"
    BOUNDED_NON_FINDING = "bounded_non_finding"
    PROVED_FOR_MODEL = "proved_for_model"
    UNKNOWN = "unknown"
    REFUSED = "refused"
    ERROR = "error"


class ConditionalWriteSupport(StrEnum):
    """Capability declaration describing how the downstream system enforced preconditions."""

    ENFORCED_CAS = "enforced_cas"
    ADVISORY_ONLY = "advisory_only"
    UNKNOWN = "unknown"


class ValidityScope(StrEnum):
    """Temporal validity scope for an action precondition or required evidence item."""

    CASE_TIME = "case_time"
    EXECUTION_TIME = "execution_time"


class ActionOutcome(StrEnum):
    """Deterministic outcome recorded in a signed `ActionReceipt`."""

    COMMITTED = "committed"
    ABORTED_STALE_PRECONDITION = "aborted_stale_precondition"
    ABORTED_REVOKED_ACL = "aborted_revoked_acl"
    ABORTED_EXPIRED = "aborted_expired"
    COMMITTED_UNCONDITIONAL_WARNING = "committed_unconditional_warning"
    AWAITING_RECONCILIATION = "awaiting_reconciliation"

    @property
    def is_committed(self) -> bool:
        return self in (
            ActionOutcome.COMMITTED,
            ActionOutcome.COMMITTED_UNCONDITIONAL_WARNING,
        )

    @property
    def is_awaiting_reconciliation(self) -> bool:
        return self == ActionOutcome.AWAITING_RECONCILIATION


class TaskStatus(StrEnum):
    """Lifecycle state of an agent task collecting proposed writes prior to merge."""

    OPEN = "open"
    MERGED = "merged"
    PARTIALLY_MERGED = "partially_merged"
    REJECTED = "rejected"
    ABORTED = "aborted"


class MergeDisposition(StrEnum):
    """Deterministic merge adjudication disposition for a single task proposal."""

    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED_STALE = "rejected_stale"
    REJECTED_REVOKED = "rejected_revoked"
    QUARANTINED = "quarantined"


class MemoryApiError(Exception):
    """Typed HTTP / Write-Guard / Read-Guard error raised by GeometerMemoryClient."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        code: str,
        guard_code: GuardCode | None = None,
        body: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.guard_code = guard_code
        self.body = body

    @property
    def is_block_read_only(self) -> bool:
        return (
            self.guard_code == GuardCode.BLOCK_READ_ONLY
            or self.code == GuardCode.BLOCK_READ_ONLY.value
        )


@dataclass(frozen=True, slots=True)
class MemoryBlock:
    """Rendered token-budgeted Memory Block with exact provenance list."""

    name: str
    mutability: BlockMutability
    rendered_text: str
    estimated_tokens: int
    max_tokens: int
    included_fact_ids: list[str] = field(default_factory=list)
    truncated_count: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MemoryBlock:
        raw_mut = data.get("mutability", BlockMutability.READ_ONLY.value)
        mutability = (
            raw_mut if isinstance(raw_mut, BlockMutability) else BlockMutability(str(raw_mut))
        )
        return cls(
            name=str(data["name"]),
            mutability=mutability,
            rendered_text=str(data.get("rendered_text", "")),
            estimated_tokens=int(data.get("estimated_tokens", 0)),
            max_tokens=int(data.get("max_tokens", 0)),
            included_fact_ids=[str(x) for x in data.get("included_fact_ids", [])],
            truncated_count=int(data.get("truncated_count", 0)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "mutability": self.mutability.value,
            "rendered_text": self.rendered_text,
            "estimated_tokens": self.estimated_tokens,
            "max_tokens": self.max_tokens,
            "included_fact_ids": list(self.included_fact_ids),
            "truncated_count": self.truncated_count,
        }


RenderedMemoryBlock = MemoryBlock


@dataclass(frozen=True, slots=True)
class ReceiptFactEntry:
    """Zero-PII per-fact attestation entry inside a ContextReceipt."""

    fact_id: str
    fact_digest: str
    plane: str
    authority_tier: int
    valid_from: int
    valid_to: int
    episode_sha256s: list[str] = field(default_factory=list)
    ppr_hop_path: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReceiptFactEntry:
        return cls(
            fact_id=str(data["fact_id"]),
            fact_digest=str(data["fact_digest"]),
            plane=str(data["plane"]),
            authority_tier=int(data["authority_tier"]),
            valid_from=int(data["valid_from"]),
            valid_to=int(data["valid_to"]),
            episode_sha256s=[str(x) for x in data.get("episode_sha256s", [])],
            ppr_hop_path=[str(x) for x in data.get("ppr_hop_path", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "fact_digest": self.fact_digest,
            "plane": self.plane,
            "authority_tier": self.authority_tier,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "episode_sha256s": list(self.episode_sha256s),
            "ppr_hop_path": list(self.ppr_hop_path),
        }


@dataclass(frozen=True, slots=True)
class ContextReceiptPayload:
    """Unsigned canonical payload for ContextReceipt (`kind = "context_receipt"`)."""

    schema_version: str
    kind: str
    receipt_id: str
    tenant_id: str
    principal_id: str
    as_of: int
    recorded_as_of: int
    taxonomy_snapshot_id: str
    memory_snapshot_id: str
    min_authority: int
    planes: list[str]
    facts: list[ReceiptFactEntry]
    unverified_proposals: list[ReceiptFactEntry]
    query_digest: str
    delegated_subject_id: str | None = None
    prev_receipt_hash: str | None = None
    privacy_mode: str | None = None
    sealed_attestation_digest: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextReceiptPayload:
        return cls(
            schema_version=str(data["schema_version"]),
            kind=str(data["kind"]),
            receipt_id=str(data["receipt_id"]),
            tenant_id=str(data["tenant_id"]),
            principal_id=str(data["principal_id"]),
            delegated_subject_id=data.get("delegated_subject_id"),
            as_of=int(data["as_of"]),
            recorded_as_of=int(data["recorded_as_of"]),
            taxonomy_snapshot_id=str(data["taxonomy_snapshot_id"]),
            memory_snapshot_id=str(data["memory_snapshot_id"]),
            prev_receipt_hash=data.get("prev_receipt_hash"),
            min_authority=int(data["min_authority"]),
            planes=[str(p) for p in data.get("planes", [])],
            facts=[ReceiptFactEntry.from_dict(f) for f in data.get("facts", [])],
            unverified_proposals=[
                ReceiptFactEntry.from_dict(f) for f in data.get("unverified_proposals", [])
            ],
            query_digest=str(data["query_digest"]),
            privacy_mode=data.get("privacy_mode"),
            sealed_attestation_digest=data.get("sealed_attestation_digest"),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "receipt_id": self.receipt_id,
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "delegated_subject_id": self.delegated_subject_id,
            "as_of": self.as_of,
            "recorded_as_of": self.recorded_as_of,
            "taxonomy_snapshot_id": self.taxonomy_snapshot_id,
            "memory_snapshot_id": self.memory_snapshot_id,
            "prev_receipt_hash": self.prev_receipt_hash,
            "min_authority": self.min_authority,
            "planes": list(self.planes),
            "facts": [f.to_dict() for f in self.facts],
            "unverified_proposals": [f.to_dict() for f in self.unverified_proposals],
            "query_digest": self.query_digest,
        }
        if self.privacy_mode is not None:
            out["privacy_mode"] = self.privacy_mode
        if self.sealed_attestation_digest is not None:
            out["sealed_attestation_digest"] = self.sealed_attestation_digest
        return out


@dataclass(frozen=True, slots=True)
class ContextReceipt:
    """Ed25519-signed ContextReceipt envelope (`geometer-memory-attest/1`)."""

    payload: ContextReceiptPayload
    signer_public_key_hex: str
    signature_hex: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextReceipt:
        return cls(
            payload=ContextReceiptPayload.from_dict(data["payload"]),
            signer_public_key_hex=str(data["signer_public_key_hex"]),
            signature_hex=str(data["signature_hex"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload.to_dict(),
            "signer_public_key_hex": self.signer_public_key_hex,
            "signature_hex": self.signature_hex,
        }


@dataclass(frozen=True, slots=True)
class ErasureReceiptPayload:
    """Unsigned canonical payload for ErasureReceipt (DPDP §12 / GDPR Art. 17)."""

    schema_version: str
    kind: str
    receipt_id: str
    tenant_id: str
    subject_digest_hmac: str
    request_ref: str
    key_epoch_destroyed: int
    erased_at: int
    probe_sql_hits: int
    probe_bm25_hits: int
    probe_vector_hits: int
    probe_ppr_hits: int
    compaction_completed: bool
    prev_receipt_hash: str | None = None

    @property
    def all_probes_zero(self) -> bool:
        return (
            self.probe_sql_hits == 0
            and self.probe_bm25_hits == 0
            and self.probe_vector_hits == 0
            and self.probe_ppr_hits == 0
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ErasureReceiptPayload:
        return cls(
            schema_version=str(data["schema_version"]),
            kind=str(data["kind"]),
            receipt_id=str(data["receipt_id"]),
            tenant_id=str(data["tenant_id"]),
            subject_digest_hmac=str(data["subject_digest_hmac"]),
            request_ref=str(data["request_ref"]),
            key_epoch_destroyed=int(data["key_epoch_destroyed"]),
            erased_at=int(data["erased_at"]),
            probe_sql_hits=int(data["probe_sql_hits"]),
            probe_bm25_hits=int(data["probe_bm25_hits"]),
            probe_vector_hits=int(data["probe_vector_hits"]),
            probe_ppr_hits=int(data["probe_ppr_hits"]),
            compaction_completed=bool(data["compaction_completed"]),
            prev_receipt_hash=data.get("prev_receipt_hash"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "receipt_id": self.receipt_id,
            "tenant_id": self.tenant_id,
            "subject_digest_hmac": self.subject_digest_hmac,
            "request_ref": self.request_ref,
            "key_epoch_destroyed": self.key_epoch_destroyed,
            "erased_at": self.erased_at,
            "probe_sql_hits": self.probe_sql_hits,
            "probe_bm25_hits": self.probe_bm25_hits,
            "probe_vector_hits": self.probe_vector_hits,
            "probe_ppr_hits": self.probe_ppr_hits,
            "compaction_completed": self.compaction_completed,
            "prev_receipt_hash": self.prev_receipt_hash,
        }


@dataclass(frozen=True, slots=True)
class ErasureReceipt:
    """Ed25519-signed ErasureReceipt envelope (`geometer-memory-attest/1`)."""

    payload: ErasureReceiptPayload
    signer_public_key_hex: str
    signature_hex: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ErasureReceipt:
        return cls(
            payload=ErasureReceiptPayload.from_dict(data["payload"]),
            signer_public_key_hex=str(data["signer_public_key_hex"]),
            signature_hex=str(data["signature_hex"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload.to_dict(),
            "signer_public_key_hex": self.signer_public_key_hex,
            "signature_hex": self.signature_hex,
        }


@dataclass(frozen=True, slots=True)
class ReceiptVerification:
    """Detailed verification verdict returned by `POST /v1/receipts/verify`."""

    status: VerifyStatus
    message: str
    envelope_hash: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReceiptVerification:
        return cls(
            status=VerifyStatus(str(data["status"])),
            message=str(data.get("message", "")),
            envelope_hash=data.get("envelope_hash"),
        )


@dataclass(frozen=True, slots=True)
class AclDecision:
    """Deterministic access control decision with rule/branch provenance."""

    allowed: bool
    reason_code: str
    explanation: str
    matched_rule_id: str | None = None
    matched_branch: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AclDecision:
        return cls(
            allowed=bool(data["allowed"]),
            reason_code=str(data["reason_code"]),
            explanation=str(data.get("explanation", "")),
            matched_rule_id=data.get("matched_rule_id"),
            matched_branch=data.get("matched_branch"),
        )


@dataclass(frozen=True, slots=True)
class RecallResult:
    """Typed response from `POST /v1/recall`."""

    facts: list[dict[str, Any]]
    unverified_proposals: list[dict[str, Any]]
    ppr_paths: list[Any]
    memory_snapshot_id: str
    receipt: ContextReceipt

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecallResult:
        return cls(
            facts=list(data.get("facts", [])),
            unverified_proposals=list(data.get("unverified_proposals", [])),
            ppr_paths=list(data.get("ppr_paths", [])),
            memory_snapshot_id=str(data["memory_snapshot_id"]),
            receipt=ContextReceipt.from_dict(data["receipt"]),
        )


@dataclass(frozen=True, slots=True)
class BlocksResult:
    """Typed response from `POST /v1/blocks`."""

    blocks: list[MemoryBlock]
    memory_snapshot_id: str
    receipt: ContextReceipt

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlocksResult:
        return cls(
            blocks=[MemoryBlock.from_dict(b) for b in data.get("blocks", [])],
            memory_snapshot_id=str(data["memory_snapshot_id"]),
            receipt=ContextReceipt.from_dict(data["receipt"]),
        )


@dataclass(frozen=True, slots=True)
class ForgetResult:
    """Typed response from `POST /v1/forget`."""

    erasure_receipt: ErasureReceipt
    purged_records: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ForgetResult:
        return cls(
            erasure_receipt=ErasureReceipt.from_dict(data["erasure_receipt"]),
            purged_records=int(data.get("purged_records", 0)),
        )


# -----------------------------------------------------------------------------
# GeometerDB Phase 2: Action-Time Preconditions & ActionReceipt (Milestone 1 & 2)
# -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RequiredEvidence:
    """Required evidence predicate requested during `prepare_action`."""

    entity_id: str
    predicate: str
    validity_scope: ValidityScope | str | None = None
    min_authority: AuthorityTier | int | str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RequiredEvidence:
        raw_scope = data.get("validity_scope")
        scope = (
            raw_scope
            if isinstance(raw_scope, ValidityScope)
            else (ValidityScope(str(raw_scope)) if raw_scope is not None else None)
        )
        raw_auth = data.get("min_authority")
        auth = AuthorityTier.from_wire(raw_auth) if raw_auth is not None else None
        return cls(
            entity_id=str(data["entity_id"]),
            predicate=str(data["predicate"]),
            validity_scope=scope,
            min_authority=auth,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "entity_id": self.entity_id,
            "predicate": self.predicate,
        }
        if self.validity_scope is not None:
            out["validity_scope"] = (
                self.validity_scope.value
                if isinstance(self.validity_scope, ValidityScope)
                else str(self.validity_scope)
            )
        if self.min_authority is not None:
            if isinstance(self.min_authority, AuthorityTier):
                out["min_authority"] = self.min_authority.as_str()
            else:
                out["min_authority"] = self.min_authority
        return out


@dataclass(frozen=True, slots=True)
class ClockSource:
    """Provenance of the execution timestamp recorded on an `ActionReceipt`."""

    kind: str
    connector_id: str | None = None

    @classmethod
    def server_clock(cls) -> ClockSource:
        return cls(kind="server_clock")

    @classmethod
    def trusted_connector(cls, connector_id: str) -> ClockSource:
        return cls(kind="trusted_connector", connector_id=connector_id)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | ClockSource) -> ClockSource:
        if isinstance(data, cls):
            return data
        return cls(
            kind=str(data["kind"]),
            connector_id=data.get("connector_id"),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind}
        if self.kind == "trusted_connector" and self.connector_id is not None:
            out["connector_id"] = self.connector_id
        return out


@dataclass(frozen=True, slots=True)
class ReconciliationResolution:
    """Final operator or connector resolution passed to `POST /v1/actions/reconcile`."""

    status: str
    commit_ref: str | None = None
    reason: str | None = None

    @classmethod
    def confirmed_committed(cls, commit_ref: str) -> ReconciliationResolution:
        return cls(status="confirmed_committed", commit_ref=commit_ref)

    @classmethod
    def confirmed_aborted(cls, reason: str) -> ReconciliationResolution:
        return cls(status="confirmed_aborted", reason=reason)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | ReconciliationResolution) -> ReconciliationResolution:
        if isinstance(data, cls):
            return data
        return cls(
            status=str(data["status"]),
            commit_ref=data.get("commit_ref"),
            reason=data.get("reason"),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"status": self.status}
        if self.status == "confirmed_committed":
            out["commit_ref"] = self.commit_ref or ""
        else:
            out["reason"] = self.reason or ""
        return out


@dataclass(frozen=True, slots=True)
class ExternalOutcome:
    """Reported downstream execution outcome passed to `POST /v1/actions/commit`."""

    status: str
    commit_ref: str | None = None
    reason: str | None = None

    @classmethod
    def confirmed_committed(cls, commit_ref: str | None = None) -> ExternalOutcome:
        return cls(status="confirmed_committed", commit_ref=commit_ref)

    @classmethod
    def confirmed_aborted(cls, reason: str) -> ExternalOutcome:
        return cls(status="confirmed_aborted", reason=reason)

    @classmethod
    def awaiting_reconciliation(cls, reason: str) -> ExternalOutcome:
        return cls(status="awaiting_reconciliation", reason=reason)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExternalOutcome:
        return cls(
            status=str(data["status"]),
            commit_ref=data.get("commit_ref"),
            reason=data.get("reason"),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"status": self.status}
        if self.status == "confirmed_committed":
            if self.commit_ref is not None:
                out["commit_ref"] = self.commit_ref
        else:
            out["reason"] = self.reason or ""
        return out


@dataclass(frozen=True, slots=True)
class ActionPrecondition:
    """Explicit fact-version precondition emitted by `prepare_action` and verified at commit time."""

    fact_id: str
    fact_digest: str
    entity_id: str
    predicate: str
    expected_valid_from: int
    expected_recorded_at: int
    expected_valid_to: int | None = None
    validity_scope: ValidityScope | None = None
    external_version_token: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionPrecondition:
        raw_valid_to = data.get("expected_valid_to")
        raw_scope = data.get("validity_scope")
        scope = (
            raw_scope
            if isinstance(raw_scope, ValidityScope)
            else (ValidityScope(str(raw_scope)) if raw_scope is not None else None)
        )
        return cls(
            fact_id=str(data["fact_id"]),
            fact_digest=str(data["fact_digest"]),
            entity_id=str(data["entity_id"]),
            predicate=str(data["predicate"]),
            expected_valid_from=int(data["expected_valid_from"]),
            expected_valid_to=int(raw_valid_to) if raw_valid_to is not None else None,
            expected_recorded_at=int(data["expected_recorded_at"]),
            validity_scope=scope,
            external_version_token=data.get("external_version_token"),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "fact_id": self.fact_id,
            "fact_digest": self.fact_digest,
            "entity_id": self.entity_id,
            "predicate": self.predicate,
            "expected_valid_from": self.expected_valid_from,
            "expected_recorded_at": self.expected_recorded_at,
        }
        if self.expected_valid_to is not None:
            out["expected_valid_to"] = self.expected_valid_to
        if self.validity_scope is not None:
            out["validity_scope"] = self.validity_scope.value
        if self.external_version_token is not None:
            out["external_version_token"] = self.external_version_token
        return out


@dataclass(frozen=True, slots=True)
class ActionReceiptPayload:
    """Unsigned canonical payload for `ActionReceipt` (`kind = "action_receipt"`)."""

    schema_version: str
    kind: str
    receipt_id: str
    tenant_id: str
    principal_id: str
    action_kind: str
    target_entity_ids: list[str]
    context_receipt_id: str
    context_receipt_hash: str
    acl_revision_prepared: int
    acl_revision_committed: int
    taxonomy_snapshot_id: str
    memory_snapshot_id: str
    preconditions: list[ActionPrecondition]
    valid_until_ms: int
    committed_at_ms: int
    source_enforcement_mode: ConditionalWriteSupport
    outcome: ActionOutcome
    delegated_subject_id: str | None = None
    prepared_action_id: str | None = None
    args_digest: str | None = None
    external_commit_ref: str | None = None
    abort_reason: str | None = None
    reconciliation_note: str | None = None
    received_at_ms: int | None = None
    executed_at_ms: int | None = None
    clock_source: ClockSource | None = None
    supersedes_receipt_id: str | None = None
    prev_receipt_hash: str | None = None
    privacy_mode: str = "standard-vpc"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionReceiptPayload:
        raw_mode = data["source_enforcement_mode"]
        mode = (
            raw_mode
            if isinstance(raw_mode, ConditionalWriteSupport)
            else ConditionalWriteSupport(str(raw_mode))
        )
        raw_outcome = data["outcome"]
        outcome = (
            raw_outcome if isinstance(raw_outcome, ActionOutcome) else ActionOutcome(str(raw_outcome))
        )
        raw_received = data.get("received_at_ms")
        raw_executed = data.get("executed_at_ms")
        raw_clock = data.get("clock_source")
        clock_source = ClockSource.from_dict(raw_clock) if raw_clock is not None else None
        return cls(
            schema_version=str(data["schema_version"]),
            kind=str(data["kind"]),
            receipt_id=str(data["receipt_id"]),
            tenant_id=str(data["tenant_id"]),
            principal_id=str(data["principal_id"]),
            delegated_subject_id=data.get("delegated_subject_id"),
            action_kind=str(data["action_kind"]),
            target_entity_ids=[str(x) for x in data.get("target_entity_ids", [])],
            context_receipt_id=str(data["context_receipt_id"]),
            context_receipt_hash=str(data["context_receipt_hash"]),
            prepared_action_id=data.get("prepared_action_id"),
            args_digest=data.get("args_digest"),
            acl_revision_prepared=int(data["acl_revision_prepared"]),
            acl_revision_committed=int(data["acl_revision_committed"]),
            taxonomy_snapshot_id=str(data["taxonomy_snapshot_id"]),
            memory_snapshot_id=str(data["memory_snapshot_id"]),
            preconditions=[
                ActionPrecondition.from_dict(p) for p in data.get("preconditions", [])
            ],
            valid_until_ms=int(data["valid_until_ms"]),
            committed_at_ms=int(data["committed_at_ms"]),
            received_at_ms=int(raw_received) if raw_received is not None else None,
            executed_at_ms=int(raw_executed) if raw_executed is not None else None,
            clock_source=clock_source,
            supersedes_receipt_id=data.get("supersedes_receipt_id"),
            source_enforcement_mode=mode,
            outcome=outcome,
            external_commit_ref=data.get("external_commit_ref"),
            abort_reason=data.get("abort_reason"),
            reconciliation_note=data.get("reconciliation_note"),
            prev_receipt_hash=data.get("prev_receipt_hash"),
            privacy_mode=str(data.get("privacy_mode", "standard-vpc")),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "receipt_id": self.receipt_id,
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "delegated_subject_id": self.delegated_subject_id,
            "action_kind": self.action_kind,
            "target_entity_ids": list(self.target_entity_ids),
            "context_receipt_id": self.context_receipt_id,
            "context_receipt_hash": self.context_receipt_hash,
            "acl_revision_prepared": self.acl_revision_prepared,
            "acl_revision_committed": self.acl_revision_committed,
            "taxonomy_snapshot_id": self.taxonomy_snapshot_id,
            "memory_snapshot_id": self.memory_snapshot_id,
            "preconditions": [p.to_dict() for p in self.preconditions],
            "valid_until_ms": self.valid_until_ms,
            "committed_at_ms": self.committed_at_ms,
            "source_enforcement_mode": self.source_enforcement_mode.value,
            "outcome": self.outcome.value,
            "prev_receipt_hash": self.prev_receipt_hash,
            "privacy_mode": self.privacy_mode,
        }
        if self.prepared_action_id is not None:
            out["prepared_action_id"] = self.prepared_action_id
        if self.args_digest is not None:
            out["args_digest"] = self.args_digest
        if self.external_commit_ref is not None:
            out["external_commit_ref"] = self.external_commit_ref
        if self.abort_reason is not None:
            out["abort_reason"] = self.abort_reason
        if self.reconciliation_note is not None:
            out["reconciliation_note"] = self.reconciliation_note
        if self.received_at_ms is not None:
            out["received_at_ms"] = self.received_at_ms
        if self.executed_at_ms is not None:
            out["executed_at_ms"] = self.executed_at_ms
        if self.clock_source is not None:
            out["clock_source"] = self.clock_source.to_dict()
        if self.supersedes_receipt_id is not None:
            out["supersedes_receipt_id"] = self.supersedes_receipt_id
        return out


@dataclass(frozen=True, slots=True)
class ActionReceipt:
    """Ed25519-signed `ActionReceipt` envelope (`geometer-memory-attest/1`)."""

    payload: ActionReceiptPayload
    signer_public_key_hex: str
    signature_hex: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionReceipt:
        return cls(
            payload=ActionReceiptPayload.from_dict(data["payload"]),
            signer_public_key_hex=str(data["signer_public_key_hex"]),
            signature_hex=str(data["signature_hex"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload.to_dict(),
            "signer_public_key_hex": self.signer_public_key_hex,
            "signature_hex": self.signature_hex,
        }


@dataclass(frozen=True, slots=True)
class PrepareActionResult:
    """Typed response from `POST /v1/actions/prepare`."""

    context_receipt: ContextReceipt
    context_receipt_hash: str
    authorized_facts: list[dict[str, Any]]
    acl_revision: int
    taxonomy_snapshot_id: str
    memory_snapshot_id: str
    preconditions: list[ActionPrecondition]
    valid_until_ms: int
    source_enforcement_mode: ConditionalWriteSupport
    plain_english_summary: str
    prepared_action_id: str = ""
    idempotency_key: str = ""
    args_digest: str | None = None
    acl_revision_prepared: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PrepareActionResult:
        raw_mode = data["source_enforcement_mode"]
        mode = (
            raw_mode
            if isinstance(raw_mode, ConditionalWriteSupport)
            else ConditionalWriteSupport(str(raw_mode))
        )
        acl_rev_prep = int(data.get("acl_revision_prepared", data.get("acl_revision", 0)))
        acl_rev = int(data.get("acl_revision", acl_rev_prep))
        return cls(
            prepared_action_id=str(data.get("prepared_action_id", "")),
            idempotency_key=str(data.get("idempotency_key", "")),
            args_digest=data.get("args_digest"),
            context_receipt=ContextReceipt.from_dict(data["context_receipt"]),
            context_receipt_hash=str(data["context_receipt_hash"]),
            authorized_facts=list(data.get("authorized_facts", [])),
            acl_revision=acl_rev,
            acl_revision_prepared=acl_rev_prep,
            taxonomy_snapshot_id=str(data["taxonomy_snapshot_id"]),
            memory_snapshot_id=str(data["memory_snapshot_id"]),
            preconditions=[
                ActionPrecondition.from_dict(p) for p in data.get("preconditions", [])
            ],
            valid_until_ms=int(data["valid_until_ms"]),
            source_enforcement_mode=mode,
            plain_english_summary=str(data.get("plain_english_summary", "")),
        )


PrepareActionResponse = PrepareActionResult


@dataclass(frozen=True, slots=True)
class CommitActionResult:
    """Typed response from `POST /v1/actions/commit` and `POST /v1/actions/reconcile`."""

    action_receipt: ActionReceipt
    action_receipt_hash: str
    outcome: ActionOutcome
    plain_english_verdict: str
    warnings: list[str] = field(default_factory=list)
    audit_seq: int = 0
    committed: bool = False
    supersedes_receipt_id: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CommitActionResult:
        raw_outcome = data["outcome"]
        outcome = (
            raw_outcome if isinstance(raw_outcome, ActionOutcome) else ActionOutcome(str(raw_outcome))
        )
        committed = bool(data["committed"]) if "committed" in data else outcome.is_committed
        return cls(
            action_receipt=ActionReceipt.from_dict(data["action_receipt"]),
            action_receipt_hash=str(data["action_receipt_hash"]),
            audit_seq=int(data.get("audit_seq", 0)),
            outcome=outcome,
            committed=committed,
            plain_english_verdict=str(data.get("plain_english_verdict", "")),
            warnings=[str(w) for w in data.get("warnings", [])],
            supersedes_receipt_id=data.get("supersedes_receipt_id"),
        )


CommitActionResponse = CommitActionResult


@dataclass(frozen=True, slots=True)
class ActionCommitSummary:
    """Summary row returned by `GET /v1/actions`."""

    receipt_id: str
    context_receipt_id: str
    context_receipt_hash: str
    principal_id: str
    action_kind: str
    target_entity_ids: list[str]
    acl_revision_prepared: int
    acl_revision_committed: int
    source_enforcement_mode: ConditionalWriteSupport
    outcome: ActionOutcome
    committed_at_ms: int
    tenant_id: str | None = None
    delegated_subject_id: str | None = None
    prepared_action_id: str | None = None
    args_digest: str | None = None
    external_commit_ref: str | None = None
    abort_reason: str | None = None
    reconciliation_note: str | None = None
    received_at_ms: int | None = None
    executed_at_ms: int | None = None
    clock_source: ClockSource | None = None
    supersedes_receipt_id: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionCommitSummary:
        raw_mode = data["source_enforcement_mode"]
        mode = (
            raw_mode
            if isinstance(raw_mode, ConditionalWriteSupport)
            else ConditionalWriteSupport(str(raw_mode))
        )
        raw_outcome = data["outcome"]
        outcome = (
            raw_outcome if isinstance(raw_outcome, ActionOutcome) else ActionOutcome(str(raw_outcome))
        )
        raw_received = data.get("received_at_ms")
        raw_executed = data.get("executed_at_ms")
        raw_clock = data.get("clock_source")
        clock_source = ClockSource.from_dict(raw_clock) if raw_clock is not None else None
        return cls(
            tenant_id=data.get("tenant_id"),
            receipt_id=str(data["receipt_id"]),
            prepared_action_id=data.get("prepared_action_id"),
            args_digest=data.get("args_digest"),
            context_receipt_id=str(data["context_receipt_id"]),
            context_receipt_hash=str(data["context_receipt_hash"]),
            principal_id=str(data["principal_id"]),
            delegated_subject_id=data.get("delegated_subject_id"),
            action_kind=str(data["action_kind"]),
            target_entity_ids=[str(x) for x in data.get("target_entity_ids", [])],
            acl_revision_prepared=int(data["acl_revision_prepared"]),
            acl_revision_committed=int(data["acl_revision_committed"]),
            source_enforcement_mode=mode,
            outcome=outcome,
            external_commit_ref=data.get("external_commit_ref"),
            abort_reason=data.get("abort_reason"),
            reconciliation_note=data.get("reconciliation_note"),
            committed_at_ms=int(data["committed_at_ms"]),
            received_at_ms=int(raw_received) if raw_received is not None else None,
            executed_at_ms=int(raw_executed) if raw_executed is not None else None,
            clock_source=clock_source,
            supersedes_receipt_id=data.get("supersedes_receipt_id"),
        )


@dataclass(frozen=True, slots=True)
class ActionExplanation:
    """Reconstructed disputed-action timeline from `GET /v1/actions/{receipt_id}/explain`."""

    action_receipt: ActionReceipt
    outcome: ActionOutcome
    acl_changed_between_read_and_commit: bool
    precondition_count: int
    plain_english_timeline: list[str]
    context_receipt: ContextReceipt | None = None
    related_action_receipts: list[ActionReceipt] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionExplanation:
        raw_outcome = data["outcome"]
        outcome = (
            raw_outcome if isinstance(raw_outcome, ActionOutcome) else ActionOutcome(str(raw_outcome))
        )
        raw_ctx = data.get("context_receipt")
        raw_related = data.get("related_action_receipts") or []
        return cls(
            action_receipt=ActionReceipt.from_dict(data["action_receipt"]),
            context_receipt=ContextReceipt.from_dict(raw_ctx) if raw_ctx else None,
            outcome=outcome,
            acl_changed_between_read_and_commit=bool(
                data.get("acl_changed_between_read_and_commit", False)
            ),
            precondition_count=int(data.get("precondition_count", 0)),
            plain_english_timeline=[str(line) for line in data.get("plain_english_timeline", [])],
            related_action_receipts=[ActionReceipt.from_dict(r) for r in raw_related],
        )


# -----------------------------------------------------------------------------
# GeometerDB Phase 3: Task-Scoped Proposed Writes & Re-Validated Merge
# -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AgentTask:
    """Task-scoped agent write session pinned to `(base_snapshot_id, base_acl_revision)`."""

    tenant_id: str
    task_id: str
    principal_id: str
    base_snapshot_id: str
    base_acl_revision: int
    status: TaskStatus
    created_at: int
    delegated_subject_id: str | None = None
    closed_at: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentTask:
        raw_status = data["status"]
        status = raw_status if isinstance(raw_status, TaskStatus) else TaskStatus(str(raw_status))
        closed_at = data.get("closed_at")
        return cls(
            tenant_id=str(data["tenant_id"]),
            task_id=str(data["task_id"]),
            principal_id=str(data["principal_id"]),
            delegated_subject_id=data.get("delegated_subject_id"),
            base_snapshot_id=str(data["base_snapshot_id"]),
            base_acl_revision=int(data["base_acl_revision"]),
            status=status,
            created_at=int(data["created_at"]),
            closed_at=int(closed_at) if closed_at is not None else None,
        )


@dataclass(frozen=True, slots=True)
class ProposalInput:
    """Candidate task-scoped write delta submitted via `POST /v1/tasks/{task_id}/propose`."""

    entity_id: str
    predicate: str
    value_json: Any
    episode_sha256: str
    plane: EpistemicPlane | str = EpistemicPlane.OBSERVATION
    authority_tier: AuthorityTier | int | str = AuthorityTier.EXTRACTED_PROPOSED
    sensitivity: Sensitivity | str = Sensitivity.INTERNAL
    subject_id: str | None = None
    branch_prefix_hex: str | None = None
    span_start: int | None = None
    span_end: int | None = None
    extractor_id: str | None = None
    confidence: float = 1.0
    touches_guarded_predicate: bool = False
    referenced_fact_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        plane_val = self.plane.value if isinstance(self.plane, EpistemicPlane) else str(self.plane)
        if isinstance(self.authority_tier, AuthorityTier):
            auth_val: Any = self.authority_tier.as_str()
        elif isinstance(self.authority_tier, int):
            auth_val = AuthorityTier.from_wire(self.authority_tier).as_str()
        else:
            auth_val = str(self.authority_tier)
        sens_val = (
            self.sensitivity.value
            if isinstance(self.sensitivity, Sensitivity)
            else str(self.sensitivity)
        )
        out: dict[str, Any] = {
            "entity_id": self.entity_id,
            "predicate": self.predicate,
            "value_json": self.value_json,
            "plane": plane_val,
            "authority_tier": auth_val,
            "sensitivity": sens_val,
            "episode_sha256": self.episode_sha256,
            "confidence": self.confidence,
            "touches_guarded_predicate": self.touches_guarded_predicate,
            "referenced_fact_ids": list(self.referenced_fact_ids),
        }
        if self.subject_id is not None:
            out["subject_id"] = self.subject_id
        if self.branch_prefix_hex is not None:
            out["branch_prefix_hex"] = self.branch_prefix_hex
        if self.span_start is not None:
            out["span_start"] = self.span_start
        if self.span_end is not None:
            out["span_end"] = self.span_end
        if self.extractor_id is not None:
            out["extractor_id"] = self.extractor_id
        return out


@dataclass(frozen=True, slots=True)
class TaskProposal:
    """Persisted task-scoped write proposal awaiting or after re-validated merge."""

    tenant_id: str
    proposal_id: str
    task_id: str
    entity_id: str
    predicate: str
    value_json: Any
    plane: EpistemicPlane
    authority_tier: AuthorityTier
    sensitivity: Sensitivity
    episode_sha256: str
    confidence: float
    touches_guarded_predicate: bool
    disposition: MergeDisposition
    created_at: int
    subject_id: str | None = None
    branch_prefix_hex: str | None = None
    span_start: int | None = None
    span_end: int | None = None
    extractor_id: str | None = None
    referenced_fact_ids: list[str] = field(default_factory=list)
    reason_code: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaskProposal:
        raw_plane = data["plane"]
        plane = raw_plane if isinstance(raw_plane, EpistemicPlane) else EpistemicPlane(str(raw_plane))
        auth = AuthorityTier.from_wire(data["authority_tier"])
        raw_sens = data["sensitivity"]
        sens = raw_sens if isinstance(raw_sens, Sensitivity) else Sensitivity(str(raw_sens))
        raw_disp = data["disposition"]
        disp = (
            raw_disp
            if isinstance(raw_disp, MergeDisposition)
            else MergeDisposition(str(raw_disp))
        )
        span_start = data.get("span_start")
        span_end = data.get("span_end")
        return cls(
            tenant_id=str(data["tenant_id"]),
            proposal_id=str(data["proposal_id"]),
            task_id=str(data["task_id"]),
            entity_id=str(data["entity_id"]),
            predicate=str(data["predicate"]),
            value_json=data.get("value_json"),
            plane=plane,
            authority_tier=auth,
            sensitivity=sens,
            subject_id=data.get("subject_id"),
            branch_prefix_hex=data.get("branch_prefix_hex"),
            episode_sha256=str(data.get("episode_sha256", "")),
            span_start=int(span_start) if span_start is not None else None,
            span_end=int(span_end) if span_end is not None else None,
            extractor_id=data.get("extractor_id"),
            confidence=float(data.get("confidence", 0.0)),
            touches_guarded_predicate=bool(data.get("touches_guarded_predicate", False)),
            referenced_fact_ids=[str(x) for x in data.get("referenced_fact_ids", [])],
            disposition=disp,
            reason_code=data.get("reason_code"),
            created_at=int(data["created_at"]),
        )


@dataclass(frozen=True, slots=True)
class TaskWithProposals:
    """Typed response from `GET /v1/tasks/{task_id}`."""

    task: AgentTask
    proposals: list[TaskProposal]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaskWithProposals:
        return cls(
            task=AgentTask.from_dict(data["task"]),
            proposals=[TaskProposal.from_dict(p) for p in data.get("proposals", [])],
        )


@dataclass(frozen=True, slots=True)
class TaskMergeItemResult:
    """Deterministic merge outcome for a single proposal inside `TaskMergeReport`."""

    proposal_id: str
    disposition: MergeDisposition
    reason_code: str
    created_fact_id: str | None = None
    quarantine_id: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaskMergeItemResult:
        raw_disp = data["disposition"]
        disp = (
            raw_disp
            if isinstance(raw_disp, MergeDisposition)
            else MergeDisposition(str(raw_disp))
        )
        return cls(
            proposal_id=str(data["proposal_id"]),
            disposition=disp,
            reason_code=str(data.get("reason_code", "")),
            created_fact_id=data.get("created_fact_id"),
            quarantine_id=data.get("quarantine_id"),
        )


@dataclass(frozen=True, slots=True)
class TaskMergeReport:
    """Aggregate re-validated merge report returned by `POST /v1/tasks/{task_id}/merge`."""

    task_id: str
    status: TaskStatus
    base_snapshot_id: str
    current_snapshot_id: str
    base_acl_revision: int
    current_acl_revision: int
    results: list[TaskMergeItemResult]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaskMergeReport:
        raw_status = data["status"]
        status = raw_status if isinstance(raw_status, TaskStatus) else TaskStatus(str(raw_status))
        return cls(
            task_id=str(data["task_id"]),
            status=status,
            base_snapshot_id=str(data["base_snapshot_id"]),
            current_snapshot_id=str(data["current_snapshot_id"]),
            base_acl_revision=int(data["base_acl_revision"]),
            current_acl_revision=int(data["current_acl_revision"]),
            results=[TaskMergeItemResult.from_dict(r) for r in data.get("results", [])],
        )

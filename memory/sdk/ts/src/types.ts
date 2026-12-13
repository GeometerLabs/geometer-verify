// SPDX-License-Identifier: Apache-2.0
// Strongly typed domain models and HTTP wire contracts for @geometer/memory.

/** Four mutually exclusive epistemic planes (ADR 0003). */
export type EpistemicPlane = "world" | "experience" | "observation" | "opinion";

export const EPISTEMIC_PLANES = [
  "world",
  "experience",
  "observation",
  "opinion",
] as const;

/**
 * Five-tier authority lattice (ADR 0003):
 * 0 = user_claim, 1 = extracted_proposed, 2 = deterministic_rule,
 * 3 = human_approved, 4 = supplied.
 */
export type AuthorityTierName =
  | "user_claim"
  | "extracted_proposed"
  | "deterministic_rule"
  | "human_approved"
  | "supplied";

export type AuthorityTierRank = 0 | 1 | 2 | 3 | 4;

/** Accepts either canonical snake_case name or numeric rank 0..=4. */
export type AuthorityTier = AuthorityTierName | AuthorityTierRank;

export const AUTHORITY_TIER_RANK: Record<AuthorityTierName, AuthorityTierRank> = {
  user_claim: 0,
  extracted_proposed: 1,
  deterministic_rule: 2,
  human_approved: 3,
  supplied: 4,
};

/** Ordered sensitivity classification labels (ADR 0006). */
export type Sensitivity =
  | "public"
  | "customer_visible"
  | "internal"
  | "confidential"
  | "restricted_pii";

/** Mutability policy for a Guarded Memory Block (ADR 0003). */
export type BlockMutability = "read_only" | "agent_opinion_only";

/** Machine-readable deterministic Guard decision codes (ADR 0003, ADR 0006). */
export type GuardCode =
  | "allowed"
  | "authority_insufficient"
  | "namespace_write_forbidden"
  | "taxonomy_mutation_quarantined"
  | "contradiction_quarantined"
  | "injection_pattern_refused"
  | "secret_refused"
  | "provenance_incomplete"
  | "block_read_only"
  | "branch_access_denied"
  | "subject_scope_denied"
  | "sensitivity_denied"
  | "expired_or_superseded"
  | "erased_subject";

/** Seven-state typed verification outcome shared across Geometer Memory verifiers. */
export type VerifyStatus =
  | "finding"
  | "counterexample"
  | "bounded_non_finding"
  | "proved_for_model"
  | "unknown"
  | "refused"
  | "error";

/** Built-in enterprise RBAC roles (ADR 0006). */
export type Role =
  | "viewer"
  | "agent_runtime"
  | "extractor"
  | "curator"
  | "policy_admin"
  | "privacy_officer"
  | "security_admin"
  | "sync_service";

/** Controlled memory operations gated by role and branch ACLs. */
export type Operation =
  | "read_fact"
  | "write_fact"
  | "propose_memory"
  | "record_experience"
  | "update_block"
  | "promote_quarantine"
  | "manage_taxonomy"
  | "manage_acl"
  | "forget_subject"
  | "view_visualiser"
  | "simulate_acl"
  | "verify_receipt";

export type GrantEffect = "allow" | "deny";

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

/** Rendered token-budgeted Memory Block with exact provenance list. */
export interface MemoryBlock {
  name: string;
  mutability: BlockMutability;
  rendered_text: string;
  estimated_tokens: number;
  max_tokens: number;
  included_fact_ids: string[];
  truncated_count: number;
}

/** Alias matching Rust `RenderedMemoryBlock`. */
export type RenderedMemoryBlock = MemoryBlock;

/** Zero-PII per-fact attestation entry inside a ContextReceipt. */
export interface ReceiptFactEntry {
  fact_id: string;
  fact_digest: string;
  plane: string;
  authority_tier: number;
  valid_from: number;
  valid_to: number;
  episode_sha256s: string[];
  ppr_hop_path: string[];
}

/** Three mutually exclusive, non-mixing privacy modes (ADR 0007). */
export type PrivacyMode = "standard-vpc" | "trust-vault" | "trust-sealed";

/** Unsigned canonical payload for ContextReceipt (`kind = "context_receipt"`). */
export interface ContextReceiptPayload {
  schema_version: string;
  kind: string;
  receipt_id: string;
  tenant_id: string;
  principal_id: string;
  delegated_subject_id?: string | null;
  as_of: number;
  recorded_as_of: number;
  taxonomy_snapshot_id: string;
  memory_snapshot_id: string;
  prev_receipt_hash?: string | null;
  min_authority: number;
  planes: string[];
  facts: ReceiptFactEntry[];
  unverified_proposals: ReceiptFactEntry[];
  query_digest: string;
  /** Active non-mixing privacy mode recorded verbatim by the server (ADR 0007). */
  privacy_mode?: PrivacyMode;
  /** Verified hardware attestation digest when `privacy_mode === "trust-sealed"`. */
  sealed_attestation_digest?: string | null;
}

/** Ed25519-signed ContextReceipt envelope (`geometer-memory-attest/1`). */
export interface ContextReceipt {
  payload: ContextReceiptPayload;
  signer_public_key_hex: string;
  signature_hex: string;
}

/** Unsigned canonical payload for ErasureReceipt (`kind = "erasure_receipt"`). */
export interface ErasureReceiptPayload {
  schema_version: string;
  kind: string;
  receipt_id: string;
  tenant_id: string;
  subject_digest_hmac: string;
  request_ref: string;
  key_epoch_destroyed: number;
  erased_at: number;
  probe_sql_hits: number;
  probe_bm25_hits: number;
  probe_vector_hits: number;
  probe_ppr_hits: number;
  compaction_completed: boolean;
  prev_receipt_hash?: string | null;
}

/** Ed25519-signed ErasureReceipt envelope (`geometer-memory-attest/1`). */
export interface ErasureReceipt {
  payload: ErasureReceiptPayload;
  signer_public_key_hex: string;
  signature_hex: string;
}

/** Detailed verification verdict for any signed attestation envelope. */
export interface ReceiptVerification {
  status: VerifyStatus;
  message: string;
  envelope_hash?: string | null;
}

/** Stored receipt envelope wrapper returned by `GET /v1/receipts/:receipt_id`. */
export type ReceiptEnvelope =
  | ContextReceipt
  | ErasureReceipt
  | ActionReceipt
  | Record<string, unknown>;

// -----------------------------------------------------------------------------
// GeometerDB Phase 2: Action-Time Preconditions & ActionReceipt (Milestone 1 & 2)
// -----------------------------------------------------------------------------

/** Capability declaration describing how the downstream system enforced action preconditions. */
export type ConditionalWriteSupport =
  | "enforced_cas"
  | "advisory_only"
  | "unknown";

/** Temporal validity scope for an action precondition or required evidence item. */
export type ValidityScope = "case_time" | "execution_time";

/** Required evidence predicate requested during `prepareAction`. */
export interface RequiredEvidence {
  entity_id: string;
  predicate: string;
  validity_scope?: ValidityScope;
  min_authority?: AuthorityTier | number | string;
}

/** Provenance of the execution timestamp recorded on an `ActionReceipt`. */
export type ClockSource =
  | { kind: "server_clock" }
  | { kind: "trusted_connector"; connector_id: string };

/** Final operator or connector resolution passed to `POST /v1/actions/reconcile`. */
export type ReconciliationResolution =
  | { status: "confirmed_committed"; commit_ref: string }
  | { status: "confirmed_aborted"; reason: string };

/** Reported downstream execution outcome passed to `POST /v1/actions/commit`. */
export type ExternalOutcome =
  | { status: "confirmed_committed"; commit_ref?: string | null }
  | { status: "confirmed_aborted"; reason: string }
  | { status: "awaiting_reconciliation"; reason: string };

/** Deterministic outcome recorded in a signed `ActionReceipt`. */
export type ActionOutcome =
  | "committed"
  | "aborted_stale_precondition"
  | "aborted_revoked_acl"
  | "aborted_expired"
  | "committed_unconditional_warning"
  | "awaiting_reconciliation";

/** Explicit fact-version precondition emitted by `prepareAction` and verified at commit time. */
export interface ActionPrecondition {
  fact_id: string;
  fact_digest: string;
  entity_id: string;
  predicate: string;
  expected_valid_from: number;
  expected_valid_to?: number | null;
  expected_recorded_at: number;
  validity_scope?: ValidityScope;
  external_version_token?: string | null;
}

/** Unsigned canonical payload for `ActionReceipt` (`kind = "action_receipt"`). */
export interface ActionReceiptPayload {
  schema_version: string;
  kind: string;
  receipt_id: string;
  tenant_id: string;
  principal_id: string;
  delegated_subject_id?: string | null;
  action_kind: string;
  target_entity_ids: string[];
  context_receipt_id: string;
  context_receipt_hash: string;
  prepared_action_id?: string | null;
  args_digest?: string | null;
  acl_revision_prepared: number;
  acl_revision_committed: number;
  taxonomy_snapshot_id: string;
  memory_snapshot_id: string;
  preconditions: ActionPrecondition[];
  valid_until_ms: number;
  committed_at_ms: number;
  /** Server-side reception timestamp (milliseconds since epoch), always generated by the server. */
  received_at_ms?: number;
  /** Optional downstream execution timestamp reported by a trusted connector (milliseconds since epoch). */
  executed_at_ms?: number | null;
  /** Provenance of the timestamp used for receipt attestation (`server_clock` vs `trusted_connector`). */
  clock_source?: ClockSource | null;
  /** Prior `awaiting_reconciliation` receipt ID superseded by this final reconciliation receipt. */
  supersedes_receipt_id?: string | null;
  source_enforcement_mode: ConditionalWriteSupport;
  outcome: ActionOutcome;
  external_commit_ref?: string | null;
  abort_reason?: string | null;
  reconciliation_note?: string | null;
  prev_receipt_hash?: string | null;
  privacy_mode?: PrivacyMode;
}

/** Ed25519-signed `ActionReceipt` envelope (`geometer-memory-attest/1`). */
export interface ActionReceipt {
  payload: ActionReceiptPayload;
  signer_public_key_hex: string;
  signature_hex: string;
}

/** Request body for `POST /v1/actions/prepare`. */
export interface PrepareActionRequest {
  action_kind: string;
  query_text: string;
  target_entity_ids?: string[];
  subject_id?: string;
  branch_id?: string;
  as_of?: number;
  case_as_of?: number;
  recorded_as_of?: number;
  ttl_ms?: number;
  source_enforcement_mode?: ConditionalWriteSupport;
  top_k?: number;
  required_evidence?: RequiredEvidence[];
  args_json?: unknown;
  idempotency_key?: string;
  [key: string]: unknown;
}

/** Alias for `PrepareActionRequest`. */
export type ActionPrepRequest = PrepareActionRequest;

/** Response body for `POST /v1/actions/prepare`. */
export interface PrepareActionResponse {
  prepared_action_id: string;
  idempotency_key: string;
  args_digest?: string | null;
  context_receipt: ContextReceipt;
  context_receipt_hash: string;
  authorized_facts: RecalledFact[];
  acl_revision_prepared: number;
  acl_revision?: number;
  taxonomy_snapshot_id: string;
  memory_snapshot_id: string;
  preconditions: ActionPrecondition[];
  valid_until_ms: number;
  source_enforcement_mode: ConditionalWriteSupport;
  plain_english_summary: string;
}

/** Alias for `PrepareActionResponse`. */
export type ActionPrepResponse = PrepareActionResponse;

/** Simplified Milestone 1 & 2 request body for `POST /v1/actions/commit` (commit by `prepared_action_id`). */
export interface CommitActionRequest {
  prepared_action_id: string;
  external_outcome: ExternalOutcome;
  committed_at_ms?: number;
  executed_at_ms?: number;
  connector_id?: string;
  clock_source?: ClockSource;
  args_digest?: string | null;
  [key: string]: unknown;
}

/** Alias for `CommitActionRequest`. */
export type ActionCommitRequest = CommitActionRequest;

/** Request body for `POST /v1/actions/reconcile` (atomic reconciliation of an `awaiting_reconciliation` action). */
export interface ReconcileActionRequest {
  prepared_action_id: string;
  resolution: ReconciliationResolution;
  executed_at_ms?: number;
  connector_id?: string;
  clock_source?: ClockSource;
  [key: string]: unknown;
}

/** Alias for `ReconcileActionRequest`. */
export type ActionReconcileRequest = ReconcileActionRequest;

/** Response body for `POST /v1/actions/commit` and `POST /v1/actions/reconcile`. */
export interface CommitActionResponse {
  action_receipt: ActionReceipt;
  action_receipt_hash: string;
  audit_seq: number;
  outcome: ActionOutcome;
  committed: boolean;
  plain_english_verdict: string;
  warnings: string[];
  supersedes_receipt_id?: string | null;
}

/** Alias for `CommitActionResponse`. */
export type ActionCommitResponse = CommitActionResponse;

/** Summary row returned by `GET /v1/actions`. */
export interface ActionCommitSummary {
  tenant_id?: string;
  receipt_id: string;
  prepared_action_id?: string | null;
  args_digest?: string | null;
  context_receipt_id: string;
  context_receipt_hash: string;
  principal_id: string;
  delegated_subject_id?: string | null;
  action_kind: string;
  target_entity_ids: string[];
  acl_revision_prepared: number;
  acl_revision_committed: number;
  source_enforcement_mode: ConditionalWriteSupport;
  outcome: ActionOutcome;
  external_commit_ref?: string | null;
  abort_reason?: string | null;
  reconciliation_note?: string | null;
  committed_at_ms: number;
  received_at_ms?: number;
  executed_at_ms?: number | null;
  clock_source?: ClockSource | null;
  supersedes_receipt_id?: string | null;
  [key: string]: unknown;
}

/** Reconstructed disputed-action timeline returned by `GET /v1/actions/{receiptId}/explain`. */
export interface ActionExplanation {
  action_receipt: ActionReceipt;
  context_receipt?: ContextReceipt | null;
  outcome: ActionOutcome;
  acl_changed_between_read_and_commit: boolean;
  precondition_count: number;
  plain_english_timeline: string[];
  /** Chronological list of related receipts (preserving initial `awaiting_reconciliation` and final resolution receipts). */
  related_action_receipts?: ActionReceipt[];
}

// -----------------------------------------------------------------------------
// GeometerDB Phase 3: Task-Scoped Proposed Writes & Re-Validated Merge
// -----------------------------------------------------------------------------

/** Lifecycle state of an agent task collecting proposed writes prior to merge. */
export type TaskStatus =
  | "open"
  | "merged"
  | "partially_merged"
  | "rejected"
  | "aborted";

/** Deterministic merge adjudication disposition for a single task proposal. */
export type MergeDisposition =
  | "pending"
  | "accepted"
  | "rejected_stale"
  | "rejected_revoked"
  | "quarantined";

/** Task-scoped agent write session pinned to `(base_snapshot_id, base_acl_revision)`. */
export interface AgentTask {
  tenant_id: string;
  task_id: string;
  principal_id: string;
  delegated_subject_id?: string | null;
  base_snapshot_id: string;
  base_acl_revision: number;
  status: TaskStatus;
  created_at: number;
  closed_at?: number | null;
}

/** Candidate task-scoped write delta submitted via `POST /v1/tasks/{taskId}/propose`. */
export interface ProposalInput {
  entity_id: string;
  predicate: string;
  value_json: JsonValue;
  plane?: EpistemicPlane;
  authority_tier?: AuthorityTier;
  sensitivity?: Sensitivity;
  subject_id?: string | null;
  branch_prefix_hex?: string | null;
  episode_sha256: string;
  span_start?: number | null;
  span_end?: number | null;
  extractor_id?: string | null;
  confidence?: number;
  touches_guarded_predicate?: boolean;
  referenced_fact_ids?: string[];
  [key: string]: unknown;
}

/** Persisted task-scoped write proposal awaiting or after re-validated merge. */
export interface TaskProposal {
  tenant_id: string;
  proposal_id: string;
  task_id: string;
  entity_id: string;
  predicate: string;
  value_json: JsonValue;
  plane: EpistemicPlane;
  authority_tier: number | AuthorityTierName;
  sensitivity: Sensitivity;
  subject_id?: string | null;
  branch_prefix_hex?: string | null;
  episode_sha256: string;
  span_start?: number | null;
  span_end?: number | null;
  extractor_id?: string | null;
  confidence: number;
  touches_guarded_predicate: boolean;
  referenced_fact_ids: string[];
  disposition: MergeDisposition;
  reason_code?: string | null;
  created_at: number;
}

/** Response body for `GET /v1/tasks/{taskId}`. */
export interface TaskWithProposals {
  task: AgentTask;
  proposals: TaskProposal[];
}

/** Deterministic merge outcome for a single proposal inside `TaskMergeReport`. */
export interface TaskMergeItemResult {
  proposal_id: string;
  disposition: MergeDisposition;
  reason_code: string;
  created_fact_id?: string | null;
  quarantine_id?: string | null;
}

/** Aggregate re-validated merge report returned by `POST /v1/tasks/{taskId}/merge`. */
export interface TaskMergeReport {
  task_id: string;
  status: TaskStatus;
  base_snapshot_id: string;
  current_snapshot_id: string;
  base_acl_revision: number;
  current_acl_revision: number;
  results: TaskMergeItemResult[];
}

/** Deterministic access control decision with rule/branch provenance. */
export interface AclDecision {
  allowed: boolean;
  reason_code: string;
  matched_rule_id?: string | null;
  matched_branch?: string | null;
  explanation: string;
}

/** Pending quarantined write item awaiting human curator review. */
export interface QuarantineItem {
  id: string;
  entity_id?: string;
  predicate?: string;
  value?: JsonValue;
  plane?: EpistemicPlane;
  authority_tier?: number | AuthorityTierName;
  guard_code?: GuardCode;
  reason?: string;
  subject_id?: string | null;
  branch_prefix_hex?: string | null;
  episode_sha256?: string | null;
  created_at?: number | string;
  status?: string;
  [key: string]: unknown;
}

/** Recalled fact record returned by `POST /v1/recall`. */
export interface RecalledFact {
  fact_id: string;
  entity_id: string;
  predicate: string;
  value: JsonValue;
  plane: EpistemicPlane;
  authority_tier: number | AuthorityTierName;
  sensitivity?: Sensitivity;
  valid_from?: number;
  valid_to?: number;
  recorded_at?: number;
  score?: number;
  branch_prefix_hex?: string | null;
  subject_id?: string | null;
  episode_sha256?: string | null;
  [key: string]: unknown;
}

/** Health / readiness response payload. */
export interface HealthResponse {
  status: string;
  [key: string]: unknown;
}

/** Request body for `POST /v1/taxonomy/compile`. */
export interface CompileTaxonomyRequest {
  nodes: Array<Record<string, unknown>>;
  rules?: Array<Record<string, unknown>>;
}

/** Response body for `POST /v1/taxonomy/compile`. */
export interface CompileTaxonomyResponse {
  taxonomy_snapshot_id: string;
  node_count: number;
  roots: string[];
}

/** Response body for `GET /v1/taxonomy/inspect?node_uuid=...`. */
export interface InspectTaxonomyResponse {
  node: Record<string, unknown>;
  effective_rules: Array<Record<string, unknown>>;
  prefix: string;
  [key: string]: unknown;
}

/** Request body for `POST /v1/acl/grants`. */
export interface UpsertAclGrantRequest {
  rule_id?: string;
  principal_id: string;
  branch_prefix_hex?: string;
  branch_label?: string;
  effect: GrantEffect;
  max_sensitivity?: Sensitivity;
  operations?: Operation[];
  [key: string]: unknown;
}

/** Response body for `POST /v1/acl/grants`. */
export interface UpsertAclGrantResponse {
  rule_id: string;
  [key: string]: unknown;
}

/** Request body for `POST /v1/acl/explain`. */
export interface ExplainAclRequest {
  principal_id?: string;
  delegated_user_id?: string;
  branch_prefix_hex?: string;
  sensitivity?: Sensitivity;
  plane?: EpistemicPlane;
  subject_id?: string;
  operation: Operation;
  [key: string]: unknown;
}

/** Request body for `POST /v1/acl/view-as`. */
export interface ViewAsAclRequest {
  principal_id?: string;
  delegated_user_id?: string;
  branch_id?: string;
  query?: string;
  as_of?: number;
  [key: string]: unknown;
}

/** Response body for `POST /v1/acl/view-as`. */
export interface ViewAsAclResponse {
  nodes?: Array<Record<string, unknown>>;
  facts?: RecalledFact[];
  denied_count?: number;
  [key: string]: unknown;
}

/** Fact entry submitted via `POST /v1/ingest`. */
export interface IngestFactInput {
  entity_id: string;
  predicate: string;
  value: JsonValue;
  plane?: EpistemicPlane;
  authority?: AuthorityTier;
  sensitivity?: Sensitivity;
  subject_id?: string;
  branch_prefix_hex?: string;
  valid_from?: number;
  valid_to?: number;
  episode_sha256?: string;
  span?: [number, number];
  extractor_id?: string;
  is_taxonomy_edge?: boolean;
  [key: string]: unknown;
}

/** Request body for `POST /v1/ingest`. */
export interface IngestRequest {
  facts: IngestFactInput[];
}

/** Response body for `POST /v1/ingest`. */
export interface IngestResponse {
  accepted: number;
  quarantined: number;
  refused: number;
  memory_snapshot_id: string;
  details?: Array<Record<string, unknown>>;
}

/** Request body for `POST /v1/episodes`. */
export interface IngestEpisodeRequest {
  source_uri: string;
  content_text: string;
  content_type: string;
  subject_ids?: string[];
  branch_prefix_hex?: string;
  sensitivity?: Sensitivity;
  triples?: Array<Record<string, unknown>>;
  extractor_id?: string;
}

/** Response body for `POST /v1/episodes`. */
export interface IngestEpisodeResponse {
  episode_id: string;
  episode_sha256: string;
  indexed_facts: number;
  quarantined: number;
  refused: number;
}

/** Request body for `POST /v1/experience`. */
export interface RecordExperienceRequest {
  session_id: string;
  action: string;
  outcome: string;
  guard_code?: GuardCode;
  receipt_digest?: string;
  subject_id?: string;
  branch_prefix_hex?: string;
  details?: Record<string, unknown>;
}

/** Response body for `POST /v1/experience`. */
export interface RecordExperienceResponse {
  experience_id: string;
  recorded_at: number | string;
}

/** Request body for `POST /v1/recall`. */
export interface RecallRequest {
  query: string;
  as_of?: number;
  recorded_as_of?: number;
  planes?: EpistemicPlane[];
  min_authority?: AuthorityTier;
  branch_id?: string;
  max_depth_delta?: number;
  k?: number;
  include_unverified?: boolean;
}

/** Response body for `POST /v1/recall`. */
export interface RecallResponse {
  facts: RecalledFact[];
  unverified_proposals: RecalledFact[];
  ppr_paths: Array<string[] | Record<string, unknown>>;
  memory_snapshot_id: string;
  receipt: ContextReceipt;
}

/** Request body for `POST /v1/blocks`. */
export interface BlocksRequest {
  session_id?: string;
  query?: string;
  as_of?: number;
  block_names?: string[];
  include_unverified?: boolean;
}

/** Response body for `POST /v1/blocks`. */
export interface BlocksResponse {
  blocks: RenderedMemoryBlock[];
  memory_snapshot_id: string;
  receipt: ContextReceipt;
}

/** Request body for `POST /v1/blocks/:block_name`. */
export interface UpdateBlockRequest {
  content: string;
  ttl_seconds?: number;
  subject_id?: string;
}

/** Response body for `POST /v1/blocks/:block_name`. */
export interface UpdateBlockResponse {
  block_name?: string;
  updated?: boolean;
  fact_id?: string;
  memory_snapshot_id?: string;
  [key: string]: unknown;
}

/** Request body for `POST /v1/forget`. */
export interface ForgetRequest {
  subject_id: string;
  request_ref: string;
}

/** Response body for `POST /v1/forget`. */
export interface ForgetResponse {
  erasure_receipt: ErasureReceipt;
  purged_records: number;
}

/** Request body for `POST /v1/receipts/verify`. */
export interface VerifyReceiptRequest {
  receipt: ReceiptEnvelope;
  expected_pubkey_hex?: string;
}

/** Per-call overrides supported on all client methods. */
export interface CallOptions {
  /** Per-call delegated end-user or subject token (`X-Geometer-Act-As`). */
  actAs?: string;
  /** Per-call tenant override (`X-Geometer-Tenant`). */
  tenantId?: string;
  /** Optional AbortSignal for request cancellation / timeout. */
  signal?: AbortSignal;
  /** Additional HTTP headers for this request. */
  headers?: Record<string, string>;
}

/** Configuration options for `GeometerMemoryClient`. */
export interface ClientOptions {
  /** Base URL of `geometer-memory` server, e.g. `http://127.0.0.1:7445`. */
  baseUrl: string;
  /** API key or JWT sent as `Authorization: Bearer <token>`. */
  apiKey?: string;
  /** Default delegated end-user / subject token (`X-Geometer-Act-As`). */
  actAs?: string;
  /** Optional tenant identifier (`X-Geometer-Tenant`). */
  tenantId?: string;
  /** Default request timeout in milliseconds (default: 30_000). */
  timeoutMs?: number;
  /** Optional custom `fetch` implementation (defaults to global `fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Optional callback invoked whenever a `ContextReceipt` is captured. */
  onReceipt?: (receipt: ContextReceipt) => void;
  /** Maximum receipts retained in `receiptHistory` (default: 100). */
  maxReceiptHistory?: number;
  /** Default extra headers attached to every request. */
  defaultHeaders?: Record<string, string>;
}

/** Options controlling prompt-safe Memory Block rendering. */
export interface RenderBlocksOptions {
  /** Include explicit LLM trust-boundary instructions header (default: true). */
  includeTrustBoundaryPreamble?: boolean;
  /** Optional memory snapshot ID to embed as metadata attribute. */
  memorySnapshotId?: string;
  /** Optional ContextReceipt ID to embed as metadata attribute. */
  receiptId?: string;
}

/** Typed HTTP / Guard error thrown by `GeometerMemoryClient`. */
export class GeometerMemoryError extends Error {
  readonly status: number;
  readonly code: string;
  readonly guardCode: GuardCode | undefined;
  readonly body: unknown;

  constructor(
    message: string,
    status: number,
    code: string,
    guardCode?: GuardCode,
    body?: unknown,
  ) {
    super(message);
    this.name = "GeometerMemoryError";
    this.status = status;
    this.code = code;
    this.guardCode = guardCode;
    this.body = body;
  }

  /** True when the server refused a write because the target Memory Block is read-only. */
  get isBlockReadOnly(): boolean {
    return this.guardCode === "block_read_only" || this.code === "block_read_only";
  }
}

// Commerce-specific attested event payloads for core/attest.
// Architectural boundary: pure stdlib types, deterministic JSON marshaling.
package attest

import (
	"fmt"
)

// EventKind names the 10 commerce audit entry types defined in docs/plan.md.
type EventKind string

const (
	KindQuote          EventKind = "quote"
	KindPolicySnapshot EventKind = "policy_snapshot"
	KindPolicyChange   EventKind = "policy_change"
	KindMandateCheck   EventKind = "mandate_check"
	KindGuardDecision  EventKind = "guard_decision"
	KindReservation    EventKind = "reservation"
	KindPaymentCapture EventKind = "payment_capture"
	KindOrderCommit    EventKind = "order_commit"
	KindApproval       EventKind = "approval"
	KindReturnDecision EventKind = "return_decision"
	KindExchangeCommit EventKind = "exchange_commit"
	KindKillSwitch     EventKind = "kill_switch"
)

// Event wraps exactly one typed commerce payload with a unique EventID.
type Event struct {
	EventID        string               `json:"event_id"`
	Kind           EventKind            `json:"kind"`
	OrderID        string               `json:"order_id,omitempty"`
	SessionID      string               `json:"session_id,omitempty"`
	Protocol       string               `json:"protocol,omitempty"`
	Quote          *QuotePayload        `json:"quote,omitempty"`
	PolicySnapshot *PolicySnapshot      `json:"policy_snapshot,omitempty"`
	PolicyChange   *PolicyChangePayload `json:"policy_change,omitempty"`
	MandateCheck   *MandateCheckPayload `json:"mandate_check,omitempty"`
	GuardDecision  *GuardDecision       `json:"guard_decision,omitempty"`
	Reservation    *ReservationPayload  `json:"reservation,omitempty"`
	PaymentCapture *PaymentCapture      `json:"payment_capture,omitempty"`
	OrderCommit    *OrderCommit         `json:"order_commit,omitempty"`
	Approval       *ApprovalPayload     `json:"approval,omitempty"`
	ReturnDecision *ReturnDecision      `json:"return_decision,omitempty"`
	ExchangeCommit *ExchangeCommit      `json:"exchange_commit,omitempty"`
	KillSwitch     *KillSwitchPayload   `json:"kill_switch,omitempty"`
}

// Key validates that Event has an EventID and exactly one matching payload.
func (e Event) Key() (string, error) {
	if e.EventID == "" {
		return "", fmt.Errorf("%w: event_id is required", ErrInvalid)
	}
	count := 0
	var matched bool
	if e.Quote != nil {
		count++
		matched = matched || e.Kind == KindQuote
	}
	if e.PolicySnapshot != nil {
		count++
		matched = matched || e.Kind == KindPolicySnapshot
	}
	if e.PolicyChange != nil {
		count++
		matched = matched || e.Kind == KindPolicyChange
	}
	if e.MandateCheck != nil {
		count++
		matched = matched || e.Kind == KindMandateCheck
	}
	if e.GuardDecision != nil {
		count++
		matched = matched || e.Kind == KindGuardDecision
	}
	if e.Reservation != nil {
		count++
		matched = matched || e.Kind == KindReservation
	}
	if e.PaymentCapture != nil {
		count++
		matched = matched || e.Kind == KindPaymentCapture
	}
	if e.OrderCommit != nil {
		count++
		matched = matched || e.Kind == KindOrderCommit
	}
	if e.Approval != nil {
		count++
		matched = matched || e.Kind == KindApproval
	}
	if e.ReturnDecision != nil {
		count++
		matched = matched || e.Kind == KindReturnDecision
	}
	if e.ExchangeCommit != nil {
		count++
		matched = matched || e.Kind == KindExchangeCommit
	}
	if e.KillSwitch != nil {
		count++
		matched = matched || e.Kind == KindKillSwitch
	}
	if count != 1 || !matched {
		return "", fmt.Errorf("%w: event %q must carry exactly one payload matching kind %q", ErrInvalid, e.EventID, e.Kind)
	}
	return string(e.Kind) + "/" + e.EventID, nil
}

// QuoteLine is one item in an attested cart quote.
type QuoteLine struct {
	SKU            string `json:"sku"`
	Title          string `json:"title"`
	Quantity       int64  `json:"quantity"`
	UnitPriceMinor int64  `json:"unit_price_minor"`
	DiscountMinor  int64  `json:"discount_minor"`
	TaxMinor       int64  `json:"tax_minor"`
	LineTotalMinor int64  `json:"line_total_minor"`
}

// QuotePayload records the binding cart quote presented to the agent.
type QuotePayload struct {
	QuoteID             string      `json:"quote_id"`
	Currency            string      `json:"currency"`
	Lines               []QuoteLine `json:"lines"`
	GrossTotalMinor     int64       `json:"gross_total_minor"`
	DiscountTotalMinor  int64       `json:"discount_total_minor"`
	ShippingMinor       int64       `json:"shipping_minor"`
	TaxTotalMinor       int64       `json:"tax_total_minor"`
	GrandTotalMinor     int64       `json:"grand_total_minor"`
	NetRealizationMinor int64       `json:"net_realization_minor"`
	CartSHA256          string      `json:"cart_sha256"`
	PolicySHA256        string      `json:"policy_sha256"`
	AppliedPromos       []string    `json:"applied_promos,omitempty"`
}

// PolicySnapshot captures the exact return, cancellation and seller terms in force at checkout.
type PolicySnapshot struct {
	PolicySHA256        string   `json:"policy_sha256"`
	ReturnWindowDays    int      `json:"return_window_days"`
	ReturnShippingPayer string   `json:"return_shipping_payer"`
	CancellationCutoff  string   `json:"cancellation_cutoff"`
	WarrantySummary     string   `json:"warranty_summary"`
	TOSURL              string   `json:"tos_url"`
	TOSContentSHA256    string   `json:"tos_content_sha256"`
	NonReturnableSKUs   []string `json:"non_returnable_skus,omitempty"`
	ValidFrom           string   `json:"valid_from,omitempty"`
	ValidTo             string   `json:"valid_to,omitempty"`
}

// Digest computes the deterministic SHA-256 of the policy terms (excluding PolicySHA256 itself).
func (p PolicySnapshot) Digest() Hash {
	cp := p
	cp.PolicySHA256 = ""
	return digest("policy", mustJSON(cp))
}

// MandateCheckPayload records the cryptographic verification of an AP2 mandate or delegated payment token.
type MandateCheckPayload struct {
	MandateID      string `json:"mandate_id"`
	Scheme         string `json:"scheme"` // "ap2_vc", "acp_spt", "razorpay_upi_reserve"
	Issuer         string `json:"issuer"`
	Subject        string `json:"subject,omitempty"`
	Audience       string `json:"audience"`
	Currency       string `json:"currency"`
	MaxAmountMinor int64  `json:"max_amount_minor"`
	ExpiresAt      string `json:"expires_at"`
	MandateSHA256  string `json:"mandate_sha256"`
	Verified       bool   `json:"verified"`
	Reason         string `json:"reason,omitempty"`
}

// GuardDecision records the deterministic Guard evaluation outcome.
type GuardDecision struct {
	DecisionID     string   `json:"decision_id"`
	Action         string   `json:"action"` // "quote", "reserve", "capture", "commit", "refund"
	Allowed        bool     `json:"allowed"`
	RefusalCode    string   `json:"refusal_code,omitempty"`
	ChecksPassed   []string `json:"checks_passed"`
	ChecksFailed   []string `json:"checks_failed,omitempty"`
	AgentID        string   `json:"agent_id,omitempty"`
	CartSHA256     string   `json:"cart_sha256,omitempty"`
	NetMarginMinor int64    `json:"net_margin_minor,omitempty"`
}

// ReservationPayload records an inventory hold acquisition or release.
type ReservationPayload struct {
	ReservationID string `json:"reservation_id"`
	SKU           string `json:"sku"`
	Quantity      int64  `json:"quantity"`
	AgentID       string `json:"agent_id"`
	TTLSeconds    int64  `json:"ttl_seconds"`
	Action        string `json:"action"` // "acquired", "released", "expired", "committed"
}

// PaymentCapture records a payment gateway capture reference (never raw PANs or secret tokens).
type PaymentCapture struct {
	Gateway        string `json:"gateway"` // "stripe", "razorpay", "shadowpay"
	CaptureID      string `json:"capture_id"`
	IdempotencyKey string `json:"idempotency_key"`
	Currency       string `json:"currency"`
	AmountMinor    int64  `json:"amount_minor"`
	ReferenceRRN   string `json:"reference_rrn,omitempty"`
	Status         string `json:"status"` // "captured", "outcome_unknown", "failed"
}

// OrderCommit records the OMS order confirmation linked to quote and capture.
type OrderCommit struct {
	OMSOrderID             string `json:"oms_order_id"`
	ReceiptID              string `json:"receipt_id"`
	QuoteID                string `json:"quote_id"`
	CaptureID              string `json:"capture_id"`
	PolicySHA256           string `json:"policy_sha256"`
	CartSHA256             string `json:"cart_sha256"`
	Currency               string `json:"currency"`
	TotalMinor             int64  `json:"total_minor"`
	DeliveryPOD            string `json:"delivery_pod_sha256,omitempty"`
	MemoryContextReceiptID string `json:"memory_context_receipt_id,omitempty"`
}

// ApprovalPayload records a one-shot human approval bound to a specific cart digest.
type ApprovalPayload struct {
	ApprovalID   string `json:"approval_id"`
	Approver     string `json:"approver"`
	Channel      string `json:"channel"` // "console", "webhook", "whatsapp", "slack"
	CartSHA256   string `json:"cart_sha256"`
	AmountMinor  int64  `json:"amount_minor"`
	Currency     string `json:"currency"`
	Decision     string `json:"decision"` // "approved", "rejected"
	ConsumedOnce bool   `json:"consumed_once"`
}

// ReturnDecision records a post-purchase return/refund evaluation against the committed PolicySnapshot.
type ReturnDecision struct {
	ReturnID       string `json:"return_id"`
	OrderID        string `json:"order_id"`
	PolicySHA256   string `json:"policy_sha256"`
	Allowed        bool   `json:"allowed"`
	RefusalCode    string `json:"refusal_code,omitempty"`
	RefundMinor    int64  `json:"refund_minor"`
	Currency       string `json:"currency"`
	GatewayRefund  string `json:"gateway_refund_id,omitempty"`
	DaysSinceDeliv int    `json:"days_since_delivery"`
}

// ExchangeCommit records a post-purchase SKU exchange commit bound to the
// original order, committed policy snapshot, and any delta refund or credit.
type ExchangeCommit struct {
	OrderID            string   `json:"order_id"`
	OriginalSKU        string   `json:"original_sku"`
	ReplacementSKU     string   `json:"replacement_sku"`
	Quantity           int64    `json:"quantity"`
	SettlementKind     string   `json:"settlement_kind"`
	DeltaMinor         int64    `json:"delta_minor"`
	Currency           string   `json:"currency"`
	RefundID           string   `json:"refund_id,omitempty"`
	CreditID           string   `json:"credit_id,omitempty"`
	ReplacementOrderID string   `json:"replacement_order_id,omitempty"`
	PolicySHA256       string   `json:"policy_sha256"`
	AbuseFlags         []string `json:"abuse_flags,omitempty"`
	ApprovalID         string   `json:"approval_id,omitempty"`
}

// KillSwitchPayload records an operator kill-switch state transition.
type KillSwitchPayload struct {
	Scope    string `json:"scope"` // "global", "protocol", "agent_id", "sku", "promo_id"
	Target   string `json:"target,omitempty"`
	Mode     string `json:"mode"` // "halt_all", "no_new_checkouts", "browse_only", "disarmed"
	Operator string `json:"operator"`
	Reason   string `json:"reason"`
}

// PolicyChangePayload records an audited operator change to Guard limits,
// seller terms, cost basis overlays, software terms acceptance, or operating mode (shadow vs live).
type PolicyChangePayload struct {
	Operator               string `json:"operator"`
	Reason                 string `json:"reason"`
	Mode                   string `json:"mode,omitempty"`
	Currency               string `json:"currency,omitempty"`
	MaxOrderNotionalMinor  int64  `json:"max_order_notional_minor,omitempty"`
	ApprovalThresholdMinor int64  `json:"approval_threshold_minor,omitempty"`
	AgenticStockPoolBps    int64  `json:"agentic_stock_pool_bps,omitempty"`
	MaxDiscountShareBps    int64  `json:"max_discount_share_bps,omitempty"`
	RequireCostBasis       bool   `json:"require_cost_basis"`
	RequireMandate         bool   `json:"require_mandate"`
	PolicySHA256           string `json:"policy_sha256,omitempty"`
	CostsUpdated           int    `json:"costs_updated,omitempty"`
	TermsVersion           string `json:"terms_version,omitempty"`
	TermsSHA256            string `json:"terms_sha256,omitempty"`
	AcceptedAt             string `json:"accepted_at,omitempty"`
	StoreID                string `json:"store_id,omitempty"`
	AcceptedBy             string `json:"accepted_by,omitempty"`
}

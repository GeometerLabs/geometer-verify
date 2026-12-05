// Typed entry kinds and payload schemas for Geometer Markets signed records
// (ADR 005 Section 4). Every kind is strictly typed and validated; unknown
// kinds, unknown fields, non-canonical decimal strings, and missing required
// fields fail verification.

package attest

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// EntryKind identifies one of the 9 typed signed-record entry schemas.
type EntryKind string

// Supported entry kinds (ADR 005 Section 4).
const (
	KindDecision      EntryKind = "decision"
	KindOrder         EntryKind = "order"
	KindFill          EntryKind = "fill"
	KindCashFlow      EntryKind = "cash_flow"
	KindStopSwitch    EntryKind = "stop_switch"
	KindLimitsChange  EntryKind = "limits_change"
	KindSessionEvent  EntryKind = "session_event"
	KindAddressChange EntryKind = "address_change"
	KindOutsideOrder  EntryKind = "outside_order"
)

var weekKeyRE = regexp.MustCompile(`^[0-9]{4}-W(0[1-9]|[1-4][0-9]|5[0-3])$`)

// OrderRequestPayload is the order specification embedded in a place decision.
type OrderRequestPayload struct {
	Instrument   string `json:"instrument"`
	OrderType    string `json:"order_type"`
	Price        string `json:"price,omitempty"`
	Product      string `json:"product"`
	Quantity     string `json:"quantity"`
	ReduceOnly   bool   `json:"reduce_only"`
	Segment      string `json:"segment"`
	Side         string `json:"side"`
	TriggerPrice string `json:"trigger_price,omitempty"`
	Validity     string `json:"validity"`
}

// Validate checks all required fields and decimal strings of an OrderRequestPayload.
func (o OrderRequestPayload) Validate() error {
	if o.Instrument == "" || o.Segment == "" || o.Side == "" || o.OrderType == "" || o.Product == "" || o.Validity == "" {
		return fmt.Errorf("%w: order_request requires instrument, segment, side, order_type, product, and validity", ErrInvalid)
	}
	if err := ValidateDecimalString(o.Quantity); err != nil {
		return fmt.Errorf("order_request.quantity: %w", err)
	}
	if o.Price != "" {
		if err := ValidateDecimalString(o.Price); err != nil {
			return fmt.Errorf("order_request.price: %w", err)
		}
	}
	if o.TriggerPrice != "" {
		if err := ValidateDecimalString(o.TriggerPrice); err != nil {
			return fmt.Errorf("order_request.trigger_price: %w", err)
		}
	}
	return nil
}

// ChargesPreviewPayload records the pre-trade estimated charge total.
type ChargesPreviewPayload struct {
	RateCardVersion string `json:"rate_card_version"`
	Total           string `json:"total"`
}

// Validate checks the charges preview fields.
func (c ChargesPreviewPayload) Validate() error {
	if c.RateCardVersion == "" {
		return fmt.Errorf("%w: charges_preview.rate_card_version is required", ErrInvalid)
	}
	if err := ValidateDecimalString(c.Total); err != nil {
		return fmt.Errorf("charges_preview.total: %w", err)
	}
	return nil
}

// DecisionPayload records every pre-trade risk evaluation (place, modify, cancel, or ADR 007 probe).
type DecisionPayload struct {
	Action          string                 `json:"action"`
	ChargesPreview  *ChargesPreviewPayload `json:"charges_preview,omitempty"`
	ClientModifyID  string                 `json:"client_modify_id,omitempty"`
	ClientOrderID   string                 `json:"client_order_id,omitempty"`
	DecisionID      string                 `json:"decision_id"`
	IsProbe         bool                   `json:"is_probe,omitempty"`
	KeyID           string                 `json:"key_id"`
	LimitsHash      string                 `json:"limits_hash"`
	LimitsVersion   uint64                 `json:"limits_version"`
	ModifiedFields  map[string]string      `json:"modified_fields,omitempty"`
	OrderID         string                 `json:"order_id,omitempty"`
	OrderRequest    *OrderRequestPayload   `json:"order_request,omitempty"`
	Outcome         string                 `json:"outcome"`
	RefusalCodes    []string               `json:"refusal_codes"`
	RefusalMessages []string               `json:"refusal_messages,omitempty"`
	StrategyID      string                 `json:"strategy_id"`
	TargetOrderID   string                 `json:"target_order_id,omitempty"`
}

// Validate checks all invariants of a decision payload.
func (p DecisionPayload) Validate() error {
	if p.DecisionID == "" || p.StrategyID == "" || p.KeyID == "" {
		return fmt.Errorf("%w: decision requires decision_id, strategy_id, and key_id", ErrInvalid)
	}
	if p.LimitsVersion < 1 {
		return fmt.Errorf("%w: decision.limits_version must be >= 1", ErrInvalid)
	}
	if err := ValidateHexLower(p.LimitsHash, 64); err != nil {
		return fmt.Errorf("decision.limits_hash: %w", err)
	}
	if p.RefusalCodes == nil {
		return fmt.Errorf("%w: decision.refusal_codes is required (use [] when approved)", ErrInvalid)
	}
	if !slices.IsSorted(p.RefusalCodes) {
		return fmt.Errorf("%w: decision.refusal_codes must be sorted ascending", ErrInvalid)
	}
	switch p.Outcome {
	case "approved":
		if len(p.RefusalCodes) != 0 {
			return fmt.Errorf("%w: approved decision must have empty refusal_codes", ErrInvalid)
		}
	case "refused":
		if len(p.RefusalCodes) == 0 {
			return fmt.Errorf("%w: refused decision must list at least one refusal_code", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: invalid decision outcome %q", ErrInvalid, p.Outcome)
	}
	switch p.Action {
	case "place":
		if p.ClientOrderID == "" || p.OrderRequest == nil {
			return fmt.Errorf("%w: place decision requires client_order_id and order_request", ErrInvalid)
		}
		if err := p.OrderRequest.Validate(); err != nil {
			return err
		}
	case "modify":
		if p.TargetOrderID == "" || p.ClientModifyID == "" || len(p.ModifiedFields) == 0 {
			return fmt.Errorf("%w: modify decision requires target_order_id, client_modify_id, and modified_fields", ErrInvalid)
		}
	case "cancel":
		if p.OrderID == "" {
			return fmt.Errorf("%w: cancel decision requires order_id", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: invalid decision action %q", ErrInvalid, p.Action)
	}
	if p.ChargesPreview != nil {
		if err := p.ChargesPreview.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// OrderPayload records every broker order or probe lifecycle transition.
type OrderPayload struct {
	Action        string `json:"action"`
	BrokerMessage string `json:"broker_message,omitempty"`
	BrokerOrderID string `json:"broker_order_id,omitempty"`
	BrokerStatus  string `json:"broker_status,omitempty"`
	BrokerTag     string `json:"broker_tag"`
	ClientOrderID string `json:"client_order_id,omitempty"`
	DecisionID    string `json:"decision_id,omitempty"`
	HTTPStatus    uint64 `json:"http_status,omitempty"`
	Instrument    string `json:"instrument,omitempty"`
	IsProbe       bool   `json:"is_probe,omitempty"`
	OrderID       string `json:"order_id"`
	OrderType     string `json:"order_type,omitempty"`
	Price         string `json:"price,omitempty"`
	Product       string `json:"product,omitempty"`
	Quantity      string `json:"quantity,omitempty"`
	Segment       string `json:"segment,omitempty"`
	Side          string `json:"side,omitempty"`
	SourceIP      string `json:"source_ip"`
}

// Validate checks all invariants of an order payload.
func (p OrderPayload) Validate() error {
	if p.OrderID == "" || p.BrokerTag == "" || p.SourceIP == "" {
		return fmt.Errorf("%w: order requires order_id, broker_tag, and source_ip", ErrInvalid)
	}
	switch p.Action {
	case "sent", "modified", "cancelled", "broker_ack", "broker_rejected", "outcome_unknown", "reconciled":
	default:
		return fmt.Errorf("%w: invalid order action %q", ErrInvalid, p.Action)
	}
	if p.Quantity != "" {
		if err := ValidateDecimalString(p.Quantity); err != nil {
			return fmt.Errorf("order.quantity: %w", err)
		}
	}
	if p.Price != "" {
		if err := ValidateDecimalString(p.Price); err != nil {
			return fmt.Errorf("order.price: %w", err)
		}
	}
	return nil
}

// ChargesPayload holds the itemized statutory and brokerage charges for a fill.
type ChargesPayload struct {
	Brokerage   string `json:"brokerage"`
	ExchangeTxn string `json:"exchange_txn"`
	GST         string `json:"gst"`
	SEBIFee     string `json:"sebi_fee"`
	STT         string `json:"stt"`
	StampDuty   string `json:"stamp_duty"`
	Total       string `json:"total"`
}

// Validate checks that every charge component is a canonical decimal string.
func (c ChargesPayload) Validate() error {
	fields := []struct {
		name string
		val  string
	}{
		{"brokerage", c.Brokerage},
		{"stt", c.STT},
		{"exchange_txn", c.ExchangeTxn},
		{"sebi_fee", c.SEBIFee},
		{"stamp_duty", c.StampDuty},
		{"gst", c.GST},
		{"total", c.Total},
	}
	for _, f := range fields {
		if err := ValidateDecimalString(f.val); err != nil {
			return fmt.Errorf("charges.%s: %w", f.name, err)
		}
	}
	return nil
}

// FillPayload records every executed fill with itemized charges.
type FillPayload struct {
	BrokerFeeVersion string         `json:"broker_fee_version"`
	BrokerOrderID    string         `json:"broker_order_id"`
	Charges          ChargesPayload `json:"charges"`
	FillID           string         `json:"fill_id"`
	GrossValue       string         `json:"gross_value"`
	Instrument       string         `json:"instrument"`
	NetValue         string         `json:"net_value"`
	OrderID          string         `json:"order_id,omitempty"`
	OutsideOrderID   string         `json:"outside_order_id,omitempty"`
	Price            string         `json:"price"`
	Product          string         `json:"product"`
	Quantity         string         `json:"quantity"`
	RateCardVersion  string         `json:"rate_card_version"`
	Segment          string         `json:"segment"`
	Side             string         `json:"side"`
	StrategyID       string         `json:"strategy_id"`
}

// Validate checks all required fields, decimal strings, and the order_id XOR outside_order_id invariant.
func (p FillPayload) Validate() error {
	if p.FillID == "" || p.BrokerOrderID == "" || p.StrategyID == "" ||
		p.Instrument == "" || p.Segment == "" || p.Side == "" || p.Product == "" ||
		p.RateCardVersion == "" || p.BrokerFeeVersion == "" {
		return fmt.Errorf("%w: fill missing required string field", ErrInvalid)
	}
	hasOrder := p.OrderID != ""
	hasOutside := p.OutsideOrderID != ""
	if hasOrder == hasOutside {
		return fmt.Errorf("%w: fill must set exactly one of order_id or outside_order_id", ErrInvalid)
	}
	for _, f := range []struct {
		name string
		val  string
	}{
		{"quantity", p.Quantity},
		{"price", p.Price},
		{"gross_value", p.GrossValue},
		{"net_value", p.NetValue},
	} {
		if err := ValidateDecimalString(f.val); err != nil {
			return fmt.Errorf("fill.%s: %w", f.name, err)
		}
	}
	return p.Charges.Validate()
}

// CashFlowPayload records non-trade ledger cash movements.
type CashFlowPayload struct {
	Amount    string `json:"amount"`
	Currency  string `json:"currency"`
	FlowID    string `json:"flow_id"`
	FlowType  string `json:"flow_type"`
	Reference string `json:"reference"`
}

// Validate checks all invariants of a cash_flow payload.
func (p CashFlowPayload) Validate() error {
	if p.FlowID == "" || p.Reference == "" {
		return fmt.Errorf("%w: cash_flow requires flow_id and reference", ErrInvalid)
	}
	switch p.FlowType {
	case "deposit", "withdrawal", "dividend", "interest", "other_charge", "settlement":
	default:
		return fmt.Errorf("%w: invalid cash_flow.flow_type %q", ErrInvalid, p.FlowType)
	}
	if p.Currency != "INR" {
		return fmt.Errorf("%w: cash_flow.currency must be \"INR\", got %q", ErrInvalid, p.Currency)
	}
	if err := ValidateDecimalString(p.Amount); err != nil {
		return fmt.Errorf("cash_flow.amount: %w", err)
	}
	return nil
}

// StopSwitchPayload records every engage, escalate, or human re-arm of a stop switch.
type StopSwitchPayload struct {
	Actor    string `json:"actor"`
	NewMode  string `json:"new_mode"`
	PrevMode string `json:"prev_mode"`
	Reason   string `json:"reason"`
	Scope    string `json:"scope"`
	Target   string `json:"target"`
}

// Validate checks all invariants of a stop_switch payload.
func (p StopSwitchPayload) Validate() error {
	switch p.Scope {
	case "global":
	case "account", "strategy", "symbol":
		if p.Target == "" {
			return fmt.Errorf("%w: stop_switch.target is required for scope %q", ErrInvalid, p.Scope)
		}
	default:
		return fmt.Errorf("%w: invalid stop_switch.scope %q", ErrInvalid, p.Scope)
	}
	if !validStopSwitchMode(p.PrevMode) {
		return fmt.Errorf("%w: invalid stop_switch.prev_mode %q", ErrInvalid, p.PrevMode)
	}
	if !validStopSwitchMode(p.NewMode) {
		return fmt.Errorf("%w: invalid stop_switch.new_mode %q", ErrInvalid, p.NewMode)
	}
	if !validStopSwitchActor(p.Actor) {
		return fmt.Errorf("%w: invalid stop_switch.actor %q", ErrInvalid, p.Actor)
	}
	if p.Reason == "" {
		return fmt.Errorf("%w: stop_switch.reason is required", ErrInvalid)
	}
	return nil
}

func validStopSwitchMode(m string) bool {
	switch m {
	case "normal", "no_new_risk", "cancel_all", "close_positions", "halted":
		return true
	}
	return false
}

func validStopSwitchActor(a string) bool {
	switch a {
	case "human_cli", "human_web", "guard_auto":
		return true
	}
	return strings.HasPrefix(a, "bot_key:") && len(a) > len("bot_key:")
}

// LimitsChangePayload records every modification or initial activation of limits.json.
type LimitsChangePayload struct {
	Actor             string   `json:"actor"`
	ChangedFields     []string `json:"changed_fields"`
	NewLimitsHash     string   `json:"new_limits_hash"`
	NewLimitsVersion  uint64   `json:"new_limits_version"`
	PrevLimitsHash    string   `json:"prev_limits_hash,omitempty"`
	PrevLimitsVersion uint64   `json:"prev_limits_version,omitempty"`
}

// Validate checks all invariants of a limits_change payload.
func (p LimitsChangePayload) Validate() error {
	if p.NewLimitsVersion < 1 {
		return fmt.Errorf("%w: limits_change.new_limits_version must be >= 1", ErrInvalid)
	}
	if err := ValidateHexLower(p.NewLimitsHash, 64); err != nil {
		return fmt.Errorf("limits_change.new_limits_hash: %w", err)
	}
	switch p.Actor {
	case "human_cli", "human_web":
	default:
		return fmt.Errorf("%w: invalid limits_change.actor %q", ErrInvalid, p.Actor)
	}
	if p.ChangedFields == nil {
		return fmt.Errorf("%w: limits_change.changed_fields is required", ErrInvalid)
	}
	if !slices.IsSorted(p.ChangedFields) {
		return fmt.Errorf("%w: limits_change.changed_fields must be sorted ascending", ErrInvalid)
	}
	hasPrevVer := p.PrevLimitsVersion > 0
	hasPrevHash := p.PrevLimitsHash != ""
	if hasPrevVer != hasPrevHash {
		return fmt.Errorf("%w: limits_change must omit both prev_limits_version and prev_limits_hash or set both", ErrInvalid)
	}
	if hasPrevHash {
		if err := ValidateHexLower(p.PrevLimitsHash, 64); err != nil {
			return fmt.Errorf("limits_change.prev_limits_hash: %w", err)
		}
	}
	return nil
}

// SessionEventPayload records broker authentication lifecycle events.
type SessionEventPayload struct {
	Actor            string `json:"actor"`
	Broker           string `json:"broker"`
	Event            string `json:"event"`
	SessionExpiresAt string `json:"session_expires_at,omitempty"`
}

// Validate checks all invariants of a session_event payload.
func (p SessionEventPayload) Validate() error {
	if p.Broker == "" || p.Actor == "" {
		return fmt.Errorf("%w: session_event requires broker and actor", ErrInvalid)
	}
	switch p.Event {
	case "login", "logout_daily", "logout_manual", "expired", "login_failed":
	default:
		return fmt.Errorf("%w: invalid session_event.event %q", ErrInvalid, p.Event)
	}
	if p.SessionExpiresAt != "" {
		if _, err := ParseTimestamp(p.SessionExpiresAt); err != nil {
			return fmt.Errorf("session_event.session_expires_at: %w", err)
		}
	}
	return nil
}

// AddressChangePayload records static egress IP setup, rotation, or ADR 007 probe outcomes.
type AddressChangePayload struct {
	IPVersion      uint64 `json:"ip_version"`
	NewAddress     string `json:"new_address"`
	OverrideUsed   bool   `json:"override_used"`
	PatternVersion string `json:"pattern_version,omitempty"`
	PrevAddress    string `json:"prev_address,omitempty"`
	ProbeDetail    string `json:"probe_detail,omitempty"`
	ProbeOrderID   string `json:"probe_order_id,omitempty"`
	ProbeOutcome   string `json:"probe_outcome"`
	Provider       string `json:"provider"`
	WeekKey        string `json:"week_key"`
}

// Validate checks all invariants of an address_change payload.
func (p AddressChangePayload) Validate() error {
	if p.NewAddress == "" {
		return fmt.Errorf("%w: address_change.new_address is required", ErrInvalid)
	}
	if p.IPVersion != 4 && p.IPVersion != 6 {
		return fmt.Errorf("%w: address_change.ip_version must be 4 or 6", ErrInvalid)
	}
	switch p.Provider {
	case "gcp", "aws", "manual", "hosted_pool":
	default:
		return fmt.Errorf("%w: invalid address_change.provider %q", ErrInvalid, p.Provider)
	}
	if !weekKeyRE.MatchString(p.WeekKey) {
		return fmt.Errorf("%w: address_change.week_key %q must match YYYY-Www", ErrInvalid, p.WeekKey)
	}
	switch p.ProbeOutcome {
	case "ip_accepted", "ip_not_registered", "inconclusive", "unsafe", "not_run":
	default:
		return fmt.Errorf("%w: invalid address_change.probe_outcome %q", ErrInvalid, p.ProbeOutcome)
	}
	return nil
}

// OutsideOrderPayload records an order discovered on the broker book that was not sent by the guard.
type OutsideOrderPayload struct {
	ActionTaken    string `json:"action_taken"`
	AveragePrice   string `json:"average_price"`
	BrokerOrderID  string `json:"broker_order_id"`
	BrokerTag      string `json:"broker_tag,omitempty"`
	DetectedAt     string `json:"detected_at"`
	FilledQuantity string `json:"filled_quantity"`
	Instrument     string `json:"instrument"`
	OutsideOrderID string `json:"outside_order_id"`
	Product        string `json:"product"`
	Quantity       string `json:"quantity"`
	Segment        string `json:"segment"`
	Side           string `json:"side"`
}

// Validate checks all invariants of an outside_order payload.
func (p OutsideOrderPayload) Validate() error {
	if p.OutsideOrderID == "" || p.BrokerOrderID == "" || p.Instrument == "" ||
		p.Segment == "" || p.Side == "" || p.Product == "" {
		return fmt.Errorf("%w: outside_order missing required string field", ErrInvalid)
	}
	for _, f := range []struct {
		name string
		val  string
	}{
		{"quantity", p.Quantity},
		{"filled_quantity", p.FilledQuantity},
		{"average_price", p.AveragePrice},
	} {
		if err := ValidateDecimalString(f.val); err != nil {
			return fmt.Errorf("outside_order.%s: %w", f.name, err)
		}
	}
	if _, err := ParseTimestamp(p.DetectedAt); err != nil {
		return fmt.Errorf("outside_order.detected_at: %w", err)
	}
	switch p.ActionTaken {
	case "flagged", "counted_in_limits", "tripped_stop_switch":
	default:
		return fmt.Errorf("%w: invalid outside_order.action_taken %q", ErrInvalid, p.ActionTaken)
	}
	return nil
}

// DecodeAndValidatePayload strictly decodes canonical JSON bytes into the
// typed payload struct for kind, enforces DisallowUnknownFields, checks all
// semantic invariants, and verifies exact canonical round-trip encoding.
func DecodeAndValidatePayload(kind EntryKind, raw []byte) (any, error) {
	switch kind {
	case KindDecision:
		var p DecisionPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindOrder:
		var p OrderPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindFill:
		var p FillPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindCashFlow:
		var p CashFlowPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindStopSwitch:
		var p StopSwitchPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindLimitsChange:
		var p LimitsChangePayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindSessionEvent:
		var p SessionEventPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindAddressChange:
		var p AddressChangePayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	case KindOutsideOrder:
		var p OutsideOrderPayload
		if err := decodeCanonicalPayload(raw, &p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if err := AssertCanonicalRoundTrip(raw, p); err != nil {
			return nil, err
		}
		return p, nil
	default:
		return nil, fmt.Errorf("%w: unknown entry kind %q", ErrInvalid, kind)
	}
}

func decodeCanonicalPayload(raw []byte, dst any) error {
	if len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("%w: payload must be a canonical JSON object", ErrCanonicalJSON)
	}
	return UnmarshalStrict(raw, dst)
}

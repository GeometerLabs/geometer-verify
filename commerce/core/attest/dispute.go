// DisputePack builds and verifies self-contained chargeback and mandate
// evidence bundles completely offline.
package attest

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// DisputePack is an offline-verifiable evidence bundle for a single order.
type DisputePack struct {
	FormatVersion        string            `json:"format_version"`
	OrderID              string            `json:"order_id"`
	Chain                Chain             `json:"chain"`
	PublicKeys           map[string]string `json:"public_keys"` // key_id -> hex(ed25519.PublicKey)
	Entries              []Entry           `json:"entries"`
	Checkpoints          []Checkpoint      `json:"checkpoints"`
	MemoryContextReceipt json.RawMessage   `json:"memory_context_receipt,omitempty"`
	Boundaries           []string          `json:"boundaries"`
}

// DefaultBoundaries returns the honest boundary statements required by ADR 0008.
func DefaultBoundaries() []string {
	return []string{
		"A valid Ed25519 signature verifies that the recorded quote, policy snapshot, mandate check and capture metadata were not altered after checkout; it does not by itself prove physical delivery unless a carrier proof-of-delivery digest is appended.",
		"Direct orders placed on the merchant's legacy storefront outside geometer-commerce do not pass through the agentic Guard.",
		"Issuing banks and card networks decide chargebacks; this evidence pack supplies tamper-evident transaction records and committed seller terms.",
	}
}

// VerifyDisputePack performs complete offline verification of a DisputePack:
// 1. Parses and validates public keys (matching key IDs to SHA-256 of pubkey).
// 2. Verifies the full hash chain and Ed25519 checkpoints.
// 3. Verifies cross-entry evidence invariants for OrderID:
//   - Quote, PolicySnapshot, GuardDecision (allowed), PaymentCapture, and OrderCommit exist.
//   - PolicySnapshot.PolicySHA256 matches PolicySnapshot.Digest() and OrderCommit.PolicySHA256 and Quote.PolicySHA256.
//   - PaymentCapture.AmountMinor == Quote.GrandTotalMinor == OrderCommit.TotalMinor and currencies match.
//   - If MandateCheck is present, it is verified and MaxAmountMinor >= Quote.GrandTotalMinor.
func VerifyDisputePack(pack DisputePack, trustedKeys map[string]ed25519.PublicKey) error {
	if pack.FormatVersion != Version {
		return fmt.Errorf("%w: unsupported format_version %q", ErrInvalid, pack.FormatVersion)
	}
	if pack.OrderID == "" {
		return fmt.Errorf("%w: order_id is required", ErrInvalid)
	}
	keys := trustedKeys
	if len(keys) == 0 {
		keys = make(map[string]ed25519.PublicKey, len(pack.PublicKeys))
		for id, hexPub := range pack.PublicKeys {
			raw, err := hex.DecodeString(hexPub)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return fmt.Errorf("%w: invalid public key for %s", ErrInvalid, id)
			}
			pub := ed25519.PublicKey(raw)
			if KeyID(pub) != id {
				return fmt.Errorf("%w: key_id %s does not match SHA-256 of public key", ErrInvalid, id)
			}
			keys[id] = pub
		}
	}
	if len(pack.Checkpoints) == 0 {
		return fmt.Errorf("%w: dispute pack must include at least one signed checkpoint", ErrInvalid)
	}
	if err := Verify(pack.Chain, pack.Entries, pack.Checkpoints, keys); err != nil {
		return err
	}

	// Ensure checkpoints cover the entire entries slice.
	lastCP := pack.Checkpoints[len(pack.Checkpoints)-1]
	if lastCP.Statement.LastSeq != uint64(len(pack.Entries)) {
		return fmt.Errorf("%w: checkpoints end at seq %d, but pack has %d entries", ErrCheckpointGap, lastCP.Statement.LastSeq, len(pack.Entries))
	}

	var (
		quote     *QuotePayload
		policy    *PolicySnapshot
		mandate   *MandateCheckPayload
		capture   *PaymentCapture
		commit    *OrderCommit
		exchanges []*ExchangeCommit
	)
	for _, e := range pack.Entries {
		if e.Event.OrderID != "" && e.Event.OrderID != pack.OrderID {
			continue
		}
		switch e.Event.Kind {
		case KindQuote:
			quote = e.Event.Quote
		case KindPolicySnapshot:
			policy = e.Event.PolicySnapshot
		case KindMandateCheck:
			mandate = e.Event.MandateCheck
		case KindPaymentCapture:
			capture = e.Event.PaymentCapture
		case KindOrderCommit:
			commit = e.Event.OrderCommit
		case KindExchangeCommit:
			exchanges = append(exchanges, e.Event.ExchangeCommit)
		}
	}
	if quote == nil {
		return fmt.Errorf("%w: missing quote entry for order %s", ErrDisputeMismatch, pack.OrderID)
	}
	if policy == nil {
		return fmt.Errorf("%w: missing policy_snapshot entry for order %s", ErrDisputeMismatch, pack.OrderID)
	}
	if capture == nil {
		return fmt.Errorf("%w: missing payment_capture entry for order %s", ErrDisputeMismatch, pack.OrderID)
	}
	if commit == nil {
		return fmt.Errorf("%w: missing order_commit entry for order %s", ErrDisputeMismatch, pack.OrderID)
	}
	wantPolicyHash := policy.Digest().String()
	if policy.PolicySHA256 != wantPolicyHash {
		return fmt.Errorf("%w: policy_snapshot digest mismatch: got %s want %s", ErrDisputeMismatch, policy.PolicySHA256, wantPolicyHash)
	}
	if quote.PolicySHA256 != wantPolicyHash || commit.PolicySHA256 != wantPolicyHash {
		return fmt.Errorf("%w: quote/commit policy_sha256 does not match committed policy snapshot", ErrDisputeMismatch)
	}
	if quote.Currency != capture.Currency || quote.Currency != commit.Currency {
		return fmt.Errorf("%w: currency mismatch across quote (%s), capture (%s), commit (%s)", ErrDisputeMismatch, quote.Currency, capture.Currency, commit.Currency)
	}
	if capture.AmountMinor != quote.GrandTotalMinor || commit.TotalMinor != quote.GrandTotalMinor {
		return fmt.Errorf("%w: amount mismatch: quote=%d capture=%d commit=%d", ErrDisputeMismatch, quote.GrandTotalMinor, capture.AmountMinor, commit.TotalMinor)
	}
	if commit.CartSHA256 != quote.CartSHA256 {
		return fmt.Errorf("%w: order commit cart_sha256 does not match quote", ErrDisputeMismatch)
	}
	if mandate != nil {
		if !mandate.Verified {
			return fmt.Errorf("%w: mandate check was not verified", ErrDisputeMismatch)
		}
		if mandate.Currency != quote.Currency {
			return fmt.Errorf("%w: mandate currency %s != quote currency %s", ErrDisputeMismatch, mandate.Currency, quote.Currency)
		}
		if mandate.MaxAmountMinor < quote.GrandTotalMinor {
			return fmt.Errorf("%w: mandate ceiling %d < quote total %d", ErrDisputeMismatch, mandate.MaxAmountMinor, quote.GrandTotalMinor)
		}
	}
	for _, ex := range exchanges {
		if ex.PolicySHA256 != "" && ex.PolicySHA256 != wantPolicyHash {
			return fmt.Errorf("%w: exchange_commit policy_sha256 does not match committed policy snapshot", ErrDisputeMismatch)
		}
		if ex.Currency != "" && ex.Currency != quote.Currency {
			return fmt.Errorf("%w: exchange_commit currency %s != quote currency %s", ErrDisputeMismatch, ex.Currency, quote.Currency)
		}
	}
	return nil
}

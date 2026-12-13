package attest

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func deterministicKey(seedByte byte) ed25519.PrivateKey {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed[:])
}

func buildSampleDisputePack(t *testing.T, priv ed25519.PrivateKey) DisputePack {
	t.Helper()
	chain := Chain{
		ID:       "chain-demo-1",
		StoreID:  "store-d2c-01",
		Merchant: "Acme Apparel Pvt Ltd",
		Mode:     ModeShadow,
	}
	rec, err := NewRecorder(chain, nil, 0)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	pol := PolicySnapshot{
		ReturnWindowDays:    7,
		ReturnShippingPayer: "buyer",
		CancellationCutoff:  "before_dispatch",
		WarrantySummary:     "30-day manufacturing defect replacement",
		TOSURL:              "https://merchant.example/terms",
		TOSContentSHA256:    "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
	}
	pol.PolicySHA256 = pol.Digest().String()

	events := []Event{
		{
			EventID:        "evt-pol-1",
			Kind:           KindPolicySnapshot,
			OrderID:        "ORD-1001",
			SessionID:      "sess-1",
			Protocol:       "ucp",
			PolicySnapshot: &pol,
		},
		{
			EventID:   "evt-quote-1",
			Kind:      KindQuote,
			OrderID:   "ORD-1001",
			SessionID: "sess-1",
			Protocol:  "ucp",
			Quote: &QuotePayload{
				QuoteID:             "Q-1001",
				Currency:            "INR",
				Lines:               []QuoteLine{{SKU: "TEE-BLK-M", Title: "Cotton Tee", Quantity: 2, UnitPriceMinor: 99900, LineTotalMinor: 199800}},
				GrossTotalMinor:     199800,
				GrandTotalMinor:     199800,
				NetRealizationMinor: 195804,
				CartSHA256:          "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
				PolicySHA256:        pol.PolicySHA256,
			},
		},
		{
			EventID:   "evt-mandate-1",
			Kind:      KindMandateCheck,
			OrderID:   "ORD-1001",
			SessionID: "sess-1",
			Protocol:  "ucp",
			MandateCheck: &MandateCheckPayload{
				MandateID:      "mnd-01",
				Scheme:         "ap2_vc",
				Issuer:         "did:web:wallet.example",
				Audience:       "store-d2c-01",
				Currency:       "INR",
				MaxAmountMinor: 250000,
				ExpiresAt:      "2026-12-06T12:00:00Z",
				MandateSHA256:  "abcd1234",
				Verified:       true,
			},
		},
		{
			EventID:   "evt-cap-1",
			Kind:      KindPaymentCapture,
			OrderID:   "ORD-1001",
			SessionID: "sess-1",
			Protocol:  "ucp",
			PaymentCapture: &PaymentCapture{
				Gateway:        "razorpay",
				CaptureID:      "pay_1001",
				IdempotencyKey: "idem-1001",
				Currency:       "INR",
				AmountMinor:    199800,
				ReferenceRRN:   "434100991122",
				Status:         "captured",
			},
		},
		{
			EventID:   "evt-ord-1",
			Kind:      KindOrderCommit,
			OrderID:   "ORD-1001",
			SessionID: "sess-1",
			Protocol:  "ucp",
			OrderCommit: &OrderCommit{
				OMSOrderID:   "ORD-1001",
				ReceiptID:    "RCP-1001",
				QuoteID:      "Q-1001",
				CaptureID:    "pay_1001",
				PolicySHA256: pol.PolicySHA256,
				CartSHA256:   "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
				Currency:     "INR",
				TotalMinor:   199800,
			},
		},
	}

	var entries []Entry
	for i, ev := range events {
		e, err := rec.Append(ev, base.Add(time.Duration(i+1)*time.Second))
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		entries = append(entries, e)
	}
	cp, err := Sign(rec, nil, base, base.Add(time.Hour), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return DisputePack{
		FormatVersion: Version,
		OrderID:       "ORD-1001",
		Chain:         chain,
		PublicKeys:    map[string]string{KeyID(pub): hex.EncodeToString(pub)},
		Entries:       entries,
		Checkpoints:   []Checkpoint{cp},
		Boundaries:    DefaultBoundaries(),
	}
}

func TestDisputePackVerifyAndTamperDetection(t *testing.T) {
	priv := deterministicKey(7)
	pack := buildSampleDisputePack(t, priv)
	if err := VerifyDisputePack(pack, nil); err != nil {
		t.Fatalf("valid pack failed: %v", err)
	}

	// Tamper 1: mutate price in quote
	badPrice := pack
	badEntries := append([]Entry(nil), pack.Entries...)
	qCopy := *badEntries[1].Event.Quote
	qCopy.GrandTotalMinor = 199801
	badEntries[1].Event.Quote = &qCopy
	badPrice.Entries = badEntries
	if err := VerifyDisputePack(badPrice, nil); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("expected ErrBrokenChain on price mutation, got %v", err)
	}

	// Tamper 2: wrong key
	otherPriv := deterministicKey(99)
	otherPub := otherPriv.Public().(ed25519.PublicKey)
	if err := VerifyDisputePack(pack, map[string]ed25519.PublicKey{KeyID(otherPub): otherPub}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("expected ErrUnknownKey for untrusted key, got %v", err)
	}

	// Tamper 3: strip an entry
	stripped := pack
	stripped.Entries = pack.Entries[:len(pack.Entries)-1]
	if err := VerifyDisputePack(stripped, nil); !errors.Is(err, ErrCheckpointGap) {
		t.Fatalf("expected ErrCheckpointGap on stripped entry, got %v", err)
	}
}

func TestPolicySnapshotValidityDigestBackwardsCompat(t *testing.T) {
	base := PolicySnapshot{
		ReturnWindowDays:    7,
		ReturnShippingPayer: "buyer",
		CancellationCutoff:  "before_dispatch",
		WarrantySummary:     "30 days",
		TOSURL:              "https://merchant.example/terms",
		TOSContentSHA256:    "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
	}
	// Digest without ValidFrom/ValidTo must match a snapshot serialized without those fields.
	noDatesJSON := mustJSON(struct {
		PolicySHA256        string   `json:"policy_sha256"`
		ReturnWindowDays    int      `json:"return_window_days"`
		ReturnShippingPayer string   `json:"return_shipping_payer"`
		CancellationCutoff  string   `json:"cancellation_cutoff"`
		WarrantySummary     string   `json:"warranty_summary"`
		TOSURL              string   `json:"tos_url"`
		TOSContentSHA256    string   `json:"tos_content_sha256"`
		NonReturnableSKUs   []string `json:"non_returnable_skus,omitempty"`
	}{
		ReturnWindowDays:    base.ReturnWindowDays,
		ReturnShippingPayer: base.ReturnShippingPayer,
		CancellationCutoff:  base.CancellationCutoff,
		WarrantySummary:     base.WarrantySummary,
		TOSURL:              base.TOSURL,
		TOSContentSHA256:    base.TOSContentSHA256,
	})
	if got, want := base.Digest(), digest("policy", noDatesJSON); got != want {
		t.Fatalf("empty ValidFrom/ValidTo changed PolicySnapshot digest: got %s want %s", got, want)
	}

	dated := base
	dated.ValidFrom = "2026-12-01T00:00:00Z"
	dated.ValidTo = "2027-01-01T00:00:00Z"
	if dated.Digest() == base.Digest() {
		t.Fatalf("dated PolicySnapshot must produce distinct digest from undated snapshot")
	}
}

func TestExchangeCommitInSignedChainAndDisputePack(t *testing.T) {
	priv := deterministicKey(11)
	pub := priv.Public().(ed25519.PublicKey)

	pack := buildSampleDisputePack(t, priv)
	// Resume chain from existing entries and append an ExchangeCommit event.
	rec, err := NewRecorder(pack.Chain, pack.Entries, uint64(len(pack.Entries)))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	polHash := pack.Entries[0].Event.PolicySnapshot.PolicySHA256
	cp1 := pack.Checkpoints[0]

	exEv := Event{
		EventID:   "evt-exch-1",
		Kind:      KindExchangeCommit,
		OrderID:   "ORD-1001",
		SessionID: "sess-exch-1",
		Protocol:  "ucp",
		ExchangeCommit: &ExchangeCommit{
			OrderID:            "ORD-1001",
			OriginalSKU:        "TEE-BLK-M",
			ReplacementSKU:     "TEE-BLK-L",
			Quantity:           1,
			SettlementKind:     "refund_difference",
			DeltaMinor:         -10000,
			Currency:           "INR",
			RefundID:           "rfnd_ex_1",
			ReplacementOrderID: "ORD-1001-EX1",
			PolicySHA256:       polHash,
			AbuseFlags:         []string{"late_window_pattern"},
			ApprovalID:         "appr-ex-1",
		},
	}
	if key, err := exEv.Key(); err != nil || key != "exchange_commit/evt-exch-1" {
		t.Fatalf("unexpected Event.Key(): key=%q err=%v", key, err)
	}
	// Mismatched kind must fail Key() validation.
	badEv := exEv
	badEv.Kind = KindReturnDecision
	if _, err := badEv.Key(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on mismatched kind, got %v", err)
	}

	exEntry, err := rec.Append(exEv, cp1.Statement.To.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("Append exchange_commit: %v", err)
	}
	cp2, err := Sign(rec, &cp1, cp1.Statement.To, cp1.Statement.To.Add(time.Hour), priv)
	if err != nil {
		t.Fatalf("Sign cp2: %v", err)
	}

	pack.Entries = append(pack.Entries, exEntry)
	pack.Checkpoints = append(pack.Checkpoints, cp2)
	keys := map[string]ed25519.PublicKey{KeyID(pub): pub}

	if err := Verify(pack.Chain, pack.Entries, pack.Checkpoints, keys); err != nil {
		t.Fatalf("Verify chain with ExchangeCommit failed: %v", err)
	}
	if err := VerifyDisputePack(pack, keys); err != nil {
		t.Fatalf("VerifyDisputePack with ExchangeCommit failed: %v", err)
	}

	// Tampering with ExchangeCommit DeltaMinor must break chain verification.
	tampered := pack
	tampered.Entries = append([]Entry(nil), pack.Entries...)
	exCopy := *tampered.Entries[len(tampered.Entries)-1].Event.ExchangeCommit
	exCopy.DeltaMinor = -99999
	tampered.Entries[len(tampered.Entries)-1].Event.ExchangeCommit = &exCopy
	if err := VerifyDisputePack(tampered, keys); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("expected ErrBrokenChain on ExchangeCommit tamper, got %v", err)
	}
}

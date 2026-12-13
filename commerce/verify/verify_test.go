package verify

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/commerce/core/attest"
)

func TestVerifyDisputePackJSON(t *testing.T) {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	chain := attest.Chain{
		ID:       "chain-v1",
		StoreID:  "store-1",
		Merchant: "Demo Store",
		Mode:     attest.ModeShadow,
	}
	rec, err := attest.NewRecorder(chain, nil, 0)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	pol := attest.PolicySnapshot{
		ReturnWindowDays:    7,
		ReturnShippingPayer: "buyer",
		CancellationCutoff:  "before_dispatch",
		WarrantySummary:     "30 days",
		TOSURL:              "https://demo.example/tos",
		TOSContentSHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	pol.PolicySHA256 = pol.Digest().String()

	evs := []attest.Event{
		{EventID: "e1", Kind: attest.KindPolicySnapshot, OrderID: "O1", PolicySnapshot: &pol},
		{EventID: "e2", Kind: attest.KindQuote, OrderID: "O1", Quote: &attest.QuotePayload{
			QuoteID: "Q1", Currency: "INR", GrandTotalMinor: 50000, GrossTotalMinor: 50000,
			CartSHA256: "cart-hash-1", PolicySHA256: pol.PolicySHA256,
		}},
		{EventID: "e3", Kind: attest.KindPaymentCapture, OrderID: "O1", PaymentCapture: &attest.PaymentCapture{
			Gateway: "shadowpay", CaptureID: "cap1", IdempotencyKey: "k1", Currency: "INR", AmountMinor: 50000, Status: "captured",
		}},
		{EventID: "e4", Kind: attest.KindOrderCommit, OrderID: "O1", OrderCommit: &attest.OrderCommit{
			OMSOrderID: "O1", ReceiptID: "R1", QuoteID: "Q1", CaptureID: "cap1",
			PolicySHA256: pol.PolicySHA256, CartSHA256: "cart-hash-1", Currency: "INR", TotalMinor: 50000,
		}},
	}
	var entries []attest.Entry
	for i, ev := range evs {
		e, err := rec.Append(ev, base.Add(time.Duration(i+1)*time.Second))
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		entries = append(entries, e)
	}
	cp, err := attest.Sign(rec, nil, base, base.Add(time.Hour), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pack := attest.DisputePack{
		FormatVersion: attest.Version,
		OrderID:       "O1",
		Chain:         chain,
		PublicKeys:    map[string]string{attest.KeyID(pub): hex.EncodeToString(pub)},
		Entries:       entries,
		Checkpoints:   []attest.Checkpoint{cp},
		Boundaries:    attest.DefaultBoundaries(),
	}
	raw, _ := json.Marshal(pack)

	res := VerifyDisputePackJSON(raw, nil)
	if !res.OK {
		t.Fatalf("expected OK, got error: %s", res.Error)
	}

	// Mutate 1 byte of the price in serialized JSON
	mutated := make([]byte, len(raw))
	copy(mutated, raw)
	// Swap "50000" -> "50001"
	for i := 0; i < len(mutated)-5; i++ {
		if string(mutated[i:i+5]) == "50000" {
			mutated[i+4] = '1'
			break
		}
	}
	badRes := VerifyDisputePackJSON(mutated, nil)
	if badRes.OK {
		t.Fatalf("expected tampered JSON to fail verification")
	}
}

func TestVerifyExchangeCommitOffline(t *testing.T) {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 21)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	chain := attest.Chain{
		ID:       "chain-ex-1",
		StoreID:  "store-1",
		Merchant: "Demo Store",
		Mode:     attest.ModeLive,
	}
	rec, err := attest.NewRecorder(chain, nil, 0)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	base := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

	pol := attest.PolicySnapshot{
		ReturnWindowDays:    14,
		ReturnShippingPayer: "merchant",
		CancellationCutoff:  "before_dispatch",
		WarrantySummary:     "30 days",
		TOSURL:              "https://demo.example/tos",
		TOSContentSHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ValidFrom:           "2026-12-01T00:00:00Z",
		ValidTo:             "2027-01-01T00:00:00Z",
	}
	pol.PolicySHA256 = pol.Digest().String()

	evs := []attest.Event{
		{EventID: "e1", Kind: attest.KindPolicySnapshot, OrderID: "O-EX1", PolicySnapshot: &pol},
		{EventID: "e2", Kind: attest.KindQuote, OrderID: "O-EX1", Quote: &attest.QuotePayload{
			QuoteID: "Q-EX1", Currency: "INR", GrandTotalMinor: 112000, GrossTotalMinor: 100000, TaxTotalMinor: 12000,
			CartSHA256: "cart-ex-1", PolicySHA256: pol.PolicySHA256,
		}},
		{EventID: "e3", Kind: attest.KindPaymentCapture, OrderID: "O-EX1", PaymentCapture: &attest.PaymentCapture{
			Gateway: "razorpay", CaptureID: "cap-ex-1", IdempotencyKey: "k-ex-1", Currency: "INR", AmountMinor: 112000, Status: "captured",
		}},
		{EventID: "e4", Kind: attest.KindOrderCommit, OrderID: "O-EX1", OrderCommit: &attest.OrderCommit{
			OMSOrderID: "O-EX1", ReceiptID: "R-EX1", QuoteID: "Q-EX1", CaptureID: "cap-ex-1",
			PolicySHA256: pol.PolicySHA256, CartSHA256: "cart-ex-1", Currency: "INR", TotalMinor: 112000,
		}},
		{EventID: "e5", Kind: attest.KindExchangeCommit, OrderID: "O-EX1", ExchangeCommit: &attest.ExchangeCommit{
			OrderID:            "O-EX1",
			OriginalSKU:        "TEE-BLK-M",
			ReplacementSKU:     "TEE-WHT-M",
			Quantity:           1,
			SettlementKind:     "credit_difference",
			DeltaMinor:         -22400,
			Currency:           "INR",
			CreditID:           "cred-1",
			ReplacementOrderID: "O-EX1-R1",
			PolicySHA256:       pol.PolicySHA256,
			AbuseFlags:         []string{"high_return_rate"},
			ApprovalID:         "appr-1",
		}},
	}

	var entries []attest.Entry
	for i, ev := range evs {
		e, err := rec.Append(ev, base.Add(time.Duration(i+1)*time.Second))
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		entries = append(entries, e)
	}
	cp, err := attest.Sign(rec, nil, base, base.Add(time.Hour), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pubKeys := map[string]string{attest.KeyID(pub): hex.EncodeToString(pub)}

	// 1. Offline ChainRecord verification
	chainRec := ChainRecord{
		FormatVersion: attest.Version,
		Chain:         chain,
		PublicKeys:    pubKeys,
		Entries:       entries,
		Checkpoints:   []attest.Checkpoint{cp},
	}
	chainJSON, err := json.Marshal(chainRec)
	if err != nil {
		t.Fatalf("marshal chain record: %v", err)
	}
	if res := VerifyChainRecordJSON(chainJSON, nil); !res.OK {
		t.Fatalf("VerifyChainRecordJSON with ExchangeCommit failed: %s", res.Error)
	}

	// 2. Offline DisputePack verification
	pack := attest.DisputePack{
		FormatVersion: attest.Version,
		OrderID:       "O-EX1",
		Chain:         chain,
		PublicKeys:    pubKeys,
		Entries:       entries,
		Checkpoints:   []attest.Checkpoint{cp},
		Boundaries:    attest.DefaultBoundaries(),
	}
	packJSON, err := json.Marshal(pack)
	if err != nil {
		t.Fatalf("marshal dispute pack: %v", err)
	}
	if res := VerifyDisputePackJSON(packJSON, nil); !res.OK {
		t.Fatalf("VerifyDisputePackJSON with ExchangeCommit failed: %s", res.Error)
	}

	// 3. Mutating ExchangeCommit credit_id in JSON must fail both verifiers
	tampered := make([]byte, len(packJSON))
	copy(tampered, packJSON)
	for i := 0; i < len(tampered)-6; i++ {
		if string(tampered[i:i+6]) == "cred-1" {
			tampered[i+5] = '9'
			break
		}
	}
	if res := VerifyDisputePackJSON(tampered, nil); res.OK {
		t.Fatalf("expected tampered ExchangeCommit DisputePack to fail verification")
	}
}

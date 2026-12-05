// Tests for Geometer Markets signed-record canonical JSON, all 9 payload
// schemas, domain-separated hashing, RFC 8032 Ed25519 checkpoint signing,
// key rotation, key pinning, OTS 3-tier verification, and tamper detection
// (ADR 005).

package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/markets/internal/attest/opentimestamps"
)

func deterministicKey(seedByte byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func makeSamplePayloads(ts time.Time) []struct {
	kind    EntryKind
	payload any
} {
	limitsHash := strings.Repeat("a", 64)
	prevLimitsHash := strings.Repeat("b", 64)
	return []struct {
		kind    EntryKind
		payload any
	}{
		{
			KindDecision,
			DecisionPayload{
				DecisionID:    "dec-001",
				Action:        "place",
				StrategyID:    "momentum-1",
				KeyID:         "bot_k1",
				Outcome:       "approved",
				LimitsVersion: 1,
				LimitsHash:    limitsHash,
				RefusalCodes:  []string{},
				ClientOrderID: "co-001",
				OrderRequest: &OrderRequestPayload{
					Instrument: "NSE:INFY",
					Segment:    "NSE_EQ",
					Side:       "BUY",
					OrderType:  "LIMIT",
					Product:    "CNC",
					Quantity:   "10",
					Price:      "1520.5",
					Validity:   "DAY",
					ReduceOnly: false,
				},
				ChargesPreview: &ChargesPreviewPayload{
					Total:           "18.42",
					RateCardVersion: "nse-2026-04-01",
				},
			},
		},
		{
			KindOrder,
			OrderPayload{
				OrderID:       "ord-001",
				BrokerTag:     "gm-001",
				Action:        "sent",
				SourceIP:      "2001:db8::1",
				DecisionID:    "dec-001",
				ClientOrderID: "co-001",
				Instrument:    "NSE:INFY",
				Segment:       "NSE_EQ",
				Side:          "BUY",
				OrderType:     "LIMIT",
				Product:       "CNC",
				Quantity:      "10",
				Price:         "1520.5",
				HTTPStatus:    200,
			},
		},
		{
			KindFill,
			FillPayload{
				FillID:           "fill-001",
				BrokerOrderID:    "brk-1001",
				OrderID:          "ord-001",
				StrategyID:       "momentum-1",
				Instrument:       "NSE:INFY",
				Segment:          "NSE_EQ",
				Side:             "BUY",
				Product:          "CNC",
				Quantity:         "10",
				Price:            "1520.5",
				GrossValue:       "15205",
				RateCardVersion:  "nse-2026-04-01",
				BrokerFeeVersion: "zerodha-2026-04-01",
				NetValue:         "15223.42",
				Charges: ChargesPayload{
					Brokerage:   "0",
					STT:         "15.21",
					ExchangeTxn: "0.49",
					SEBIFee:     "0.02",
					StampDuty:   "2.28",
					GST:         "0.42",
					Total:       "18.42",
				},
			},
		},
		{
			KindCashFlow,
			CashFlowPayload{
				FlowID:    "cf-001",
				FlowType:  "deposit",
				Amount:    "500000",
				Currency:  "INR",
				Reference: "UPI-20260406-001",
			},
		},
		{
			KindStopSwitch,
			StopSwitchPayload{
				Scope:    "account",
				Target:   "acct_live_1",
				PrevMode: "normal",
				NewMode:  "no_new_risk",
				Actor:    "human_cli",
				Reason:   "operator pause",
			},
		},
		{
			KindLimitsChange,
			LimitsChangePayload{
				NewLimitsVersion:  2,
				NewLimitsHash:     limitsHash,
				PrevLimitsVersion: 1,
				PrevLimitsHash:    prevLimitsHash,
				Actor:             "human_cli",
				ChangedFields:     []string{"max_daily_loss_inr", "max_order_notional_inr"},
			},
		},
		{
			KindSessionEvent,
			SessionEventPayload{
				Broker:           "zerodha",
				Event:            "login",
				Actor:            "human_cli",
				SessionExpiresAt: FormatTimestamp(ts.Add(8 * time.Hour)),
			},
		},
		{
			KindAddressChange,
			AddressChangePayload{
				NewAddress:     "2001:db8::2",
				PrevAddress:    "2001:db8::1",
				IPVersion:      6,
				Provider:       "gcp",
				WeekKey:        "2026-W15",
				OverrideUsed:   false,
				ProbeOutcome:   "ip_accepted",
				ProbeOrderID:   "probe-001",
				PatternVersion: "zerodha-2026-04-01",
				ProbeDetail:    "limit order accepted on registered IP",
			},
		},
		{
			KindOutsideOrder,
			OutsideOrderPayload{
				OutsideOrderID: "out-001",
				BrokerOrderID:  "brk-9999",
				Instrument:     "NSE:TCS",
				Segment:        "NSE_EQ",
				Side:           "SELL",
				Product:        "CNC",
				Quantity:       "5",
				FilledQuantity: "5",
				AveragePrice:   "3800.25",
				DetectedAt:     FormatTimestamp(ts),
				ActionTaken:    "flagged",
				BrokerTag:      "manual-kite",
			},
		},
	}
}

func buildValidMarketsChain(t *testing.T) (Manifest, []RecordEntry, []SignedCheckpoint, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := deterministicKey(0x11)
	baseTime := time.Date(2026, 4, 6, 3, 45, 0, 123456789, time.UTC)
	manifest, err := NewManifest("acct_live_1", Live, baseTime, pub)
	if err != nil {
		t.Fatalf("NewManifest: %v", err)
	}
	samples := makeSamplePayloads(baseTime)
	entries := make([]RecordEntry, 0, len(samples))
	prev := ZeroHashHex
	for i, s := range samples {
		ts := baseTime.Add(time.Duration(i+1) * time.Second)
		var skew uint64
		if i == 2 {
			// Exercise optional clock_skew_ms committed into entry_hash.
			skew = 15
		}
		e, err := NewRecordEntry(manifest.ChainID, uint64(i+1), prev, s.kind, ts, skew, s.payload)
		if err != nil {
			t.Fatalf("NewRecordEntry %d (%s): %v", i+1, s.kind, err)
		}
		entries = append(entries, e)
		prev = e.EntryHash
	}

	// Sign checkpoint 1 covering entries 1..5 (stop_switch), checkpoint 2 covering 6..9 (daily_close).
	cp1Body := CheckpointBody{
		V:                  MarketsVersion,
		CheckpointSeq:      1,
		ChainID:            manifest.ChainID,
		FromSeq:            1,
		ToSeq:              5,
		EntryCount:         5,
		HeadHash:           entries[4].EntryHash,
		PrevCheckpointHash: ZeroHashHex,
		TS:                 FormatTimestamp(baseTime.Add(10 * time.Second)),
		Reason:             ReasonStopSwitch,
	}
	cp1, err := SignCheckpoint(cp1Body, priv)
	if err != nil {
		t.Fatalf("SignCheckpoint 1: %v", err)
	}
	cp1Hash, err := CheckpointHashHex(cp1.Body())
	if err != nil {
		t.Fatalf("CheckpointHashHex 1: %v", err)
	}
	cp2Body := CheckpointBody{
		V:                  MarketsVersion,
		CheckpointSeq:      2,
		ChainID:            manifest.ChainID,
		FromSeq:            6,
		ToSeq:              9,
		EntryCount:         4,
		HeadHash:           entries[8].EntryHash,
		PrevCheckpointHash: cp1Hash,
		TS:                 FormatTimestamp(baseTime.Add(20 * time.Second)),
		Reason:             ReasonDailyClose,
	}
	cp2, err := SignCheckpoint(cp2Body, priv)
	if err != nil {
		t.Fatalf("SignCheckpoint 2: %v", err)
	}
	return manifest, entries, []SignedCheckpoint{cp1, cp2}, pub, priv
}

func TestAccountIDAndChainID(t *testing.T) {
	valid := []string{"a", "acct_1", "zero-123", strings.Repeat("a", 64)}
	for _, id := range valid {
		if err := ValidateAccountID(id); err != nil {
			t.Errorf("ValidateAccountID(%q) unexpected error: %v", id, err)
		}
	}
	invalid := []string{"", "A", "Acct_1", "-lead", "_lead", "../etc", "a/b", "a\x00b", strings.Repeat("a", 65), "a.b"}
	for _, id := range invalid {
		if err := ValidateAccountID(id); err == nil {
			t.Errorf("ValidateAccountID(%q) expected error, got nil", id)
		}
	}

	// Deterministic golden ChainID vector.
	got, err := ChainID("acct_live_1", Live)
	if err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256([]byte("geometer-markets-chain/1\x00acct_live_1\x00live"))
	want := hex.EncodeToString(wantSum[:])
	if got != want {
		t.Fatalf("ChainID = %s, want %s", got, want)
	}
	paperID, err := ChainID("acct_live_1", Paper)
	if err != nil || paperID == got {
		t.Fatalf("paper ChainID must differ from live: %s vs %s (%v)", paperID, got, err)
	}
	btID, err := ChainID("acct_live_1", Backtest)
	if err != nil || btID == got || btID == paperID {
		t.Fatalf("backtest ChainID must be distinct: %s (%v)", btID, err)
	}
}

func TestCanonicalJSONAndDecimals(t *testing.T) {
	goodDec := []string{"0", "1", "100", "24150.05", "-1250.5", "0.0001", "-0.5", "9999999999999.99"}
	for _, s := range goodDec {
		if err := ValidateDecimalString(s); err != nil {
			t.Errorf("ValidateDecimalString(%q) failed: %v", s, err)
		}
	}
	badDec := []string{"", "-0", "-0.0", "0.0", "100.00", "01", "-01", "+10", "1e2", "1E2", "10.", ".5", " 10", "10 ", "NaN", "Infinity"}
	for _, s := range badDec {
		if err := ValidateDecimalString(s); err == nil {
			t.Errorf("ValidateDecimalString(%q) should fail", s)
		}
	}

	// Canonical encoding: SetEscapeHTML(false), literal non-ASCII UTF-8, sorted keys.
	in := map[string]any{
		"z_html":    "a<b>c&d",
		"a_unicode": "₹100",
		"m_int":     uint64(42),
	}
	b, err := MarshalCanonical(in)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	want := `{"a_unicode":"₹100","m_int":42,"z_html":"a<b>c&d"}`
	if string(b) != want {
		t.Fatalf("canonical = %s, want %s", b, want)
	}
	if err := ValidateCanonicalJSON(b); err != nil {
		t.Fatalf("ValidateCanonicalJSON failed on canonical output: %v", err)
	}

	// Non-canonical JSON inputs MUST be rejected.
	badJSON := map[string]string{
		"whitespace":     `{"a": 1}`,
		"unsorted":       `{"b":1,"a":2}`,
		"duplicate key":  `{"a":1,"a":2}`,
		"float":          `{"a":12.5}`,
		"exponent":       `{"a":1e5}`,
		"negative int":   `{"a":-1}`,
		"null":           `{"a":null}`,
		"html escape":    `{"a":"\u003c"}`,
		"non-ascii esc":  `{"a":"\u00e9"}`,
		"uppercase key":  `{"A":1}`,
		"leading zero":   `{"a":01}`,
		"utf8 bom":       "\xef\xbb\xbf{\"a\":1}",
		"int over 2^53":  `{"a":9007199254740992}`,
		"slash escape":   `{"a":"a\/b"}`,
		"trailing bytes": `{"a":1} `,
	}
	for name, raw := range badJSON {
		if err := ValidateCanonicalJSON([]byte(raw)); err == nil {
			t.Errorf("%s (%s): expected ValidateCanonicalJSON error", name, raw)
		}
	}
}

func TestVerifyMarketsChainAndTampering(t *testing.T) {
	manifest, entries, cps, pub, _ := buildValidMarketsChain(t)
	pubHex, _ := PubKeyHex(pub)
	pubDigest := PubKeyDigest(pub)

	res, err := VerifyChain(manifest, entries, cps, nil, VerifyOptions{
		ExpectKey: pubHex,
	})
	if err != nil {
		t.Fatalf("VerifyChain valid chain failed: %v", err)
	}
	if !res.ChainValid || res.TotalEntries != 9 || res.TotalCheckpoints != 2 || res.ActiveSignerPubKey != pubHex {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}

	// Pinning by full sha256:<64-hex> digest also works.
	if _, err := VerifyChain(manifest, entries, cps, nil, VerifyOptions{ExpectKey: pubDigest}); err != nil {
		t.Fatalf("VerifyChain with sha256 key digest failed: %v", err)
	}

	// Truncated 16-hex display ID MUST be rejected for key pinning.
	if _, err := VerifyChain(manifest, entries, cps, nil, VerifyOptions{ExpectKey: DisplayKeyID(pub)}); err == nil {
		t.Fatal("truncated 16-hex display key ID must be rejected for --expect-key")
	}

	// External witness --expect-anchor works and detects mismatch.
	if _, err := VerifyChain(manifest, entries, cps, nil, VerifyOptions{
		ExpectAnchors: []ExpectedAnchor{{CheckpointSeq: 2, HeadHash: entries[8].EntryHash}},
	}); err != nil {
		t.Fatalf("ExpectAnchors valid failed: %v", err)
	}
	if _, err := VerifyChain(manifest, entries, cps, nil, VerifyOptions{
		ExpectAnchors: []ExpectedAnchor{{CheckpointSeq: 2, HeadHash: strings.Repeat("f", 64)}},
	}); !errors.Is(err, ErrAnchorPinMismatch) {
		t.Fatalf("ExpectAnchors mismatch: got %v, want ErrAnchorPinMismatch", err)
	}

	// Non-empty chain with 0 checkpoints MUST fail by default, and pass with warning when AllowUncheckpointedTail is set.
	if _, err := VerifyChain(manifest, entries, nil, nil, VerifyOptions{}); !errors.Is(err, ErrUncheckpointedTail) {
		t.Fatalf("0 checkpoints: got %v, want ErrUncheckpointedTail", err)
	}
	resUnchk, err := VerifyChain(manifest, entries, nil, nil, VerifyOptions{AllowUncheckpointedTail: true})
	if err != nil || !resUnchk.UncheckpointedTail || resUnchk.UncheckpointedFrom != 1 || resUnchk.UncheckpointedTo != 9 || len(resUnchk.Warnings) == 0 {
		t.Fatalf("AllowUncheckpointedTail=true with 0 checkpoints: res=%+v err=%v", resUnchk, err)
	}

	// Uncheckpointed tail entries (only cp1 covering 1..5, entries 6..9 uncheckpointed).
	if _, err := VerifyChain(manifest, entries, cps[:1], nil, VerifyOptions{}); !errors.Is(err, ErrUncheckpointedTail) {
		t.Fatalf("uncheckpointed tail: got %v, want ErrUncheckpointedTail", err)
	}
	resTail, err := VerifyChain(manifest, entries, cps[:1], nil, VerifyOptions{AllowUncheckpointedTail: true})
	if err != nil || !resTail.UncheckpointedTail || resTail.UncheckpointedFrom != 6 || resTail.UncheckpointedTo != 9 {
		t.Fatalf("AllowUncheckpointedTail=true tail: res=%+v err=%v", resTail, err)
	}

	// Tail truncation (entries < last_checkpoint.to_seq) MUST ALWAYS fail even with AllowUncheckpointedTail.
	if _, err := VerifyChain(manifest, entries[:7], cps, nil, VerifyOptions{AllowUncheckpointedTail: true}); !errors.Is(err, ErrTailTruncated) {
		t.Fatalf("tail truncation: got %v, want ErrTailTruncated", err)
	}

	// Tamper cases.
	t.Run("tamper single byte in payload", func(t *testing.T) {
		e2 := append([]RecordEntry(nil), entries...)
		e2[0].Payload = json.RawMessage(strings.Replace(string(e2[0].Payload), "dec-001", "dec-002", 1))
		if _, err := VerifyChain(manifest, e2, cps, nil, VerifyOptions{}); !errors.Is(err, ErrBrokenChain) {
			t.Fatalf("got %v, want ErrBrokenChain", err)
		}
	})
	t.Run("tamper clock_skew_ms", func(t *testing.T) {
		e2 := append([]RecordEntry(nil), entries...)
		e2[2].ClockSkewMS = 16
		if _, err := VerifyChain(manifest, e2, cps, nil, VerifyOptions{}); !errors.Is(err, ErrBrokenChain) {
			t.Fatalf("got %v, want ErrBrokenChain", err)
		}
	})
	t.Run("remove interior entry", func(t *testing.T) {
		e2 := append(append([]RecordEntry(nil), entries[:3]...), entries[4:]...)
		if _, err := VerifyChain(manifest, e2, cps, nil, VerifyOptions{}); !errors.Is(err, ErrBrokenChain) {
			t.Fatalf("got %v, want ErrBrokenChain", err)
		}
	})
	t.Run("reorder entries", func(t *testing.T) {
		e2 := append([]RecordEntry(nil), entries...)
		e2[0], e2[1] = e2[1], e2[0]
		if _, err := VerifyChain(manifest, e2, cps, nil, VerifyOptions{}); !errors.Is(err, ErrBrokenChain) {
			t.Fatalf("got %v, want ErrBrokenChain", err)
		}
	})
	t.Run("unknown field in payload", func(t *testing.T) {
		e2 := append([]RecordEntry(nil), entries...)
		// Inject extra key inside cash_flow payload and recompute hash to prove schema check catches it.
		raw := strings.Replace(string(e2[3].Payload), `{"amount":`, `{"amount":`, 1)
		raw = raw[:len(raw)-1] + `,"extra":"nope"}`
		e2[3].Payload = json.RawMessage(raw)
		if _, err := VerifyChain(manifest, e2, cps, nil, VerifyOptions{}); err == nil {
			t.Fatal("unknown payload field must fail verification")
		}
	})
	t.Run("tampered checkpoint signature", func(t *testing.T) {
		c2 := append([]SignedCheckpoint(nil), cps...)
		sigBytes, _ := hex.DecodeString(c2[1].Signature)
		sigBytes[0] ^= 0xff
		c2[1].Signature = hex.EncodeToString(sigBytes)
		if _, err := VerifyChain(manifest, entries, c2, nil, VerifyOptions{}); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("got %v, want ErrBadSignature", err)
		}
	})
	t.Run("malleable signature S >= L rejected", func(t *testing.T) {
		c2 := append([]SignedCheckpoint(nil), cps...)
		sigBytes, _ := hex.DecodeString(c2[0].Signature)
		// Add L to S (little-endian) so S >= L.
		s := bigIntFromLE(sigBytes[32:64])
		s.Add(s, ed25519L)
		sBE := s.Bytes()
		var sLE [32]byte
		for i := 0; i < len(sBE) && i < 32; i++ {
			sLE[i] = sBE[len(sBE)-1-i]
		}
		copy(sigBytes[32:64], sLE[:])
		c2[0].Signature = hex.EncodeToString(sigBytes)
		if _, err := VerifyChain(manifest, entries, c2, nil, VerifyOptions{}); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("malleable S>=L: got %v, want ErrBadSignature", err)
		}
	})
	t.Run("wrong signer key", func(t *testing.T) {
		_, otherPriv := deterministicKey(0x22)
		c2 := append([]SignedCheckpoint(nil), cps...)
		body := c2[1].Body()
		body.SignerPubKey = ""
		body.SignerKeyID = ""
		badCP, err := SignCheckpoint(body, otherPriv)
		if err != nil {
			t.Fatal(err)
		}
		c2[1] = badCP
		if _, err := VerifyChain(manifest, entries, c2, nil, VerifyOptions{}); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("wrong signer key: got %v, want ErrUnknownKey", err)
		}
	})
}

func TestKeyRotationAndHeartbeats(t *testing.T) {
	pub1, priv1 := deterministicKey(0x31)
	pub2, priv2 := deterministicKey(0x32)
	pub1Hex, _ := PubKeyHex(pub1)
	pub2Hex, _ := PubKeyHex(pub2)

	t0 := time.Date(2026, 4, 6, 3, 45, 0, 0, time.UTC)
	manifest, err := NewManifest("acct_rot", Live, t0, pub1)
	if err != nil {
		t.Fatal(err)
	}

	// Checkpoint 1: initial zero-entry heartbeat (from_seq=0, to_seq=0, entry_count=0, head_hash=0..0).
	cp1, err := SignCheckpoint(CheckpointBody{
		V:                  MarketsVersion,
		CheckpointSeq:      1,
		ChainID:            manifest.ChainID,
		FromSeq:            0,
		ToSeq:              0,
		EntryCount:         0,
		HeadHash:           ZeroHashHex,
		PrevCheckpointHash: ZeroHashHex,
		TS:                 FormatTimestamp(t0.Add(time.Minute)),
		Reason:             ReasonDailyClose,
	}, priv1)
	if err != nil {
		t.Fatal(err)
	}
	cp1Hash, _ := CheckpointHashHex(cp1.Body())

	// Entry 1 recorded after initial heartbeat.
	e1, err := NewRecordEntry(manifest.ChainID, 1, ZeroHashHex, KindCashFlow, t0.Add(2*time.Minute), 0, CashFlowPayload{
		FlowID: "cf-1", FlowType: "deposit", Amount: "10000", Currency: "INR", Reference: "ref-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Checkpoint 2: key_rotation signed by priv1 rotating active key to pub2.
	cp2, err := SignCheckpoint(CheckpointBody{
		V:                  MarketsVersion,
		CheckpointSeq:      2,
		ChainID:            manifest.ChainID,
		FromSeq:            1,
		ToSeq:              1,
		EntryCount:         1,
		HeadHash:           e1.EntryHash,
		PrevCheckpointHash: cp1Hash,
		TS:                 FormatTimestamp(t0.Add(3 * time.Minute)),
		Reason:             ReasonKeyRotation,
		NextSignerPubKey:   pub2Hex,
		NextSignerKeyID:    DisplayKeyID(pub2),
	}, priv1)
	if err != nil {
		t.Fatal(err)
	}
	cp2Hash, _ := CheckpointHashHex(cp2.Body())

	// Checkpoint 3: zero-entry heartbeat after entries, signed by NEW key priv2!
	cp3, err := SignCheckpoint(CheckpointBody{
		V:                  MarketsVersion,
		CheckpointSeq:      3,
		ChainID:            manifest.ChainID,
		FromSeq:            1,
		ToSeq:              1,
		EntryCount:         0,
		HeadHash:           e1.EntryHash,
		PrevCheckpointHash: cp2Hash,
		TS:                 FormatTimestamp(t0.Add(4 * time.Minute)),
		Reason:             ReasonDailyClose,
	}, priv2)
	if err != nil {
		t.Fatal(err)
	}

	res, err := VerifyChain(manifest, []RecordEntry{e1}, []SignedCheckpoint{cp1, cp2, cp3}, nil, VerifyOptions{
		ExpectInitialKey: pub1Hex,
		ExpectActiveKey:  pub2Hex,
	})
	if err != nil {
		t.Fatalf("key rotation chain failed: %v", err)
	}
	if len(res.KeyRotations) != 1 || res.KeyRotations[0].OldPubKey != pub1Hex || res.KeyRotations[0].NewPubKey != pub2Hex {
		t.Fatalf("unexpected key rotations: %+v", res.KeyRotations)
	}
	// Wrong active key pin fails.
	if _, err := VerifyChain(manifest, []RecordEntry{e1}, []SignedCheckpoint{cp1, cp2, cp3}, nil, VerifyOptions{
		ExpectActiveKey: pub1Hex,
	}); !errors.Is(err, ErrKeyPinMismatch) {
		t.Fatalf("wrong active pin: got %v, want ErrKeyPinMismatch", err)
	}
	// --expect-key alerts on rotated chain.
	if _, err := VerifyChain(manifest, []RecordEntry{e1}, []SignedCheckpoint{cp1, cp2, cp3}, nil, VerifyOptions{
		ExpectKey: pub1Hex,
	}); !errors.Is(err, ErrKeyPinMismatch) {
		t.Fatalf("--expect-key on rotated chain: got %v, want ErrKeyPinMismatch", err)
	}
	// Unauthorized next_signer_pub_key on non-key_rotation checkpoint fails.
	badBody := cp1.Body()
	badBody.NextSignerPubKey = pub2Hex
	badBody.NextSignerKeyID = DisplayKeyID(pub2)
	if err := badBody.Validate(); err == nil {
		t.Fatal("next_signer_pub_key on daily_close checkpoint must be rejected")
	}
}

func mineSyntheticHeader(t *testing.T, prevHashLE []byte, merkleRootLE []byte) ([]byte, [32]byte) {
	t.Helper()
	hdr := make([]byte, 80)
	if len(prevHashLE) == 32 {
		copy(hdr[4:36], prevHashLE)
	}
	if len(merkleRootLE) == 32 {
		copy(hdr[36:68], merkleRootLE)
	}
	// Easy PoW target (regtest nBits 0x207fffff).
	hdr[72], hdr[73], hdr[74], hdr[75] = 0xff, 0xff, 0x7f, 0x20
	for nonce := uint32(0); nonce < 10000; nonce++ {
		binary.LittleEndian.PutUint32(hdr[76:80], nonce)
		h, err := opentimestamps.VerifyBitcoinHeaderPoW(hdr)
		if err == nil {
			return hdr, h
		}
	}
	t.Fatal("could not mine synthetic header")
	return nil, [32]byte{}
}

func TestOTSThreeTierVerification(t *testing.T) {
	manifest, entries, cps, _, _ := buildValidMarketsChain(t)
	cp2Hash, err := CheckpointHash(cps[1].Body())
	if err != nil {
		t.Fatal(err)
	}

	// 1. PENDING OTS proof.
	pendingOTS, err := opentimestamps.Proof{
		Digest: cp2Hash,
		Root: &opentimestamps.Node{
			Steps: []opentimestamps.Step{{
				Op:   opentimestamps.Op{Tag: opentimestamps.TagSHA256},
				Next: &opentimestamps.Node{Attestations: []opentimestamps.Attestation{{Kind: opentimestamps.Pending, Calendar: "https://a.pool.opentimestamps.org"}}},
			}},
		},
	}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyChain(manifest, entries, cps, map[uint64][]byte{2: pendingOTS}, VerifyOptions{})
	if err != nil || len(res.Anchors) != 1 || res.Anchors[0].Status != AnchorTierPending || res.Anchored {
		t.Fatalf("pending OTS: res=%+v err=%v", res, err)
	}
	if _, err := VerifyChain(manifest, entries, cps, map[uint64][]byte{2: pendingOTS}, VerifyOptions{RequireAnchored: true}); !errors.Is(err, ErrAnchorRequired) {
		t.Fatalf("RequireAnchored with PENDING: got %v, want ErrAnchorRequired", err)
	}

	// 2. ANCHORED_UNVERIFIED_HEADERS (Bitcoin attestation, no headers supplied).
	btcOTS, err := opentimestamps.Proof{
		Digest: cp2Hash,
		Root: &opentimestamps.Node{
			Steps: []opentimestamps.Step{{
				Op:   opentimestamps.Op{Tag: opentimestamps.TagSHA256},
				Next: &opentimestamps.Node{Attestations: []opentimestamps.Attestation{{Kind: opentimestamps.Bitcoin, Height: 900001}}},
			}},
		},
	}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	res, err = VerifyChain(manifest, entries, cps, map[uint64][]byte{2: btcOTS}, VerifyOptions{})
	if err != nil || res.Anchors[0].Status != AnchorUnverifiedHeaders || res.Anchored {
		t.Fatalf("unverified headers OTS: res=%+v err=%v", res, err)
	}
	// Verify merkle root display hex is reversed (big-endian) relative to internal little-endian commitment.
	merkleLE := sha256.Sum256(cp2Hash[:])
	wantBE := hex.EncodeToString(opentimestamps.ReverseBytes(merkleLE[:]))
	if res.Anchors[0].MerkleRootsHex[0] != wantBE {
		t.Fatalf("merkle root display hex = %s, want %s", res.Anchors[0].MerkleRootsHex[0], wantBE)
	}

	// 3. ANCHORED_VERIFIED with valid PoW header chained to a pinned Bitcoin checkpoint block!
	hdr900000, hash900000LE := mineSyntheticHeader(t, nil, nil)
	hdr900001, _ := mineSyntheticHeader(t, hash900000LE[:], merkleLE[:])
	pinnedHashBE := hex.EncodeToString(opentimestamps.ReverseBytes(hash900000LE[:]))

	res, err = VerifyChain(manifest, entries, cps, map[uint64][]byte{2: btcOTS}, VerifyOptions{
		RequireAnchored: true,
		BitcoinHeaders: map[uint64][]byte{
			900000: hdr900000,
			900001: hdr900001,
		},
		PinnedBitcoinHeight: 900000,
		PinnedBitcoinHash:   pinnedHashBE,
	})
	if err != nil || !res.Anchored || res.Anchors[0].Status != AnchorVerified {
		t.Fatalf("ANCHORED_VERIFIED failed: res=%+v err=%v", res, err)
	}

	// Tampered merkle root in supplied header MUST fail verification.
	badHdr := append([]byte(nil), hdr900001...)
	badHdr[40] ^= 1
	if _, err := VerifyChain(manifest, entries, cps, map[uint64][]byte{2: btcOTS}, VerifyOptions{
		BitcoinHeaders: map[uint64][]byte{900001: badHdr},
	}); !errors.Is(err, ErrBadAnchor) {
		t.Fatalf("bad header merkle root: got %v, want ErrBadAnchor", err)
	}
}

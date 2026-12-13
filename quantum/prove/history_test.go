// Tests for the tamper-evident append-only history hash chain and dual-signed
// checkpoints: modified fields, removed entries, reordering, skipped sequence
// numbers, and checkpoint signature verification.
package prove

import (
	"testing"
	"time"
)

func buildTestHistory(t *testing.T, kp *KeyPair) ([]ChainEntry, Checkpoint) {
	t.Helper()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	specs := []struct {
		kind    string
		author  string
		summary string
		digest  string
	}{
		{KindScanSnapshot, "scanner@ci", "initial scan snapshot", "1111"},
		{KindPolicyChange, "alice@corp", "set CNSA 2.0 target date", "2222"},
		{KindBaselineChange, "bob@corp", "accepted baseline for legacy HSM", "3333"},
		{KindExceptionChange, "bob@corp", "added 90-day exception for partner TLS", "4444"},
		{KindKeyRotation, "ops@corp", "rotated signing key", "5555"},
	}

	var entries []ChainEntry
	var prev *ChainEntry
	for i, sp := range specs {
		e, err := AppendEntry(prev, ChainEntry{
			Timestamp:     base.Add(time.Duration(i) * 24 * time.Hour),
			Scope:         "payments-prod",
			Kind:          sp.kind,
			Author:        sp.author,
			Summary:       sp.summary,
			PayloadDigest: sp.digest,
		})
		if err != nil {
			t.Fatalf("AppendEntry[%d]: %v", i, err)
		}
		entries = append(entries, e)
		prev = &entries[len(entries)-1]
	}

	cp, err := SignCheckpoint(kp, entries, "payments-prod", base.Add(6*24*time.Hour))
	if err != nil {
		t.Fatalf("SignCheckpoint: %v", err)
	}
	return entries, cp
}

func TestHistoryChainAndCheckpointTamperDetection(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("history-signer", t0)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()

	entries, cp := buildTestHistory(t, kp)
	if err := VerifyChain(entries, &cp, &pub, VerifyOptions{}); err != nil {
		t.Fatalf("VerifyChain on valid chain: %v", err)
	}

	// 1. Modify a field in an intermediate entry.
	modified := append([]ChainEntry(nil), entries...)
	modified[2].Summary = "quietly hidden finding"
	if err := VerifyChain(modified, &cp, &pub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject modified entry summary")
	}

	// 2. Remove a middle entry.
	removedMid := append([]ChainEntry(nil), entries[:2]...)
	removedMid = append(removedMid, entries[3:]...)
	if err := VerifyChain(removedMid, &cp, &pub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject removed middle entry")
	}

	// 3. Remove the first entry.
	removedFirst := append([]ChainEntry(nil), entries[1:]...)
	if err := VerifyChain(removedFirst, &cp, &pub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject removed first entry")
	}

	// 4. Truncate the last entry (caught by checkpoint!).
	truncated := append([]ChainEntry(nil), entries[:len(entries)-1]...)
	if err := VerifyChain(truncated, &cp, &pub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject truncated chain against checkpoint")
	}

	// 5. Reorder entries.
	reordered := append([]ChainEntry(nil), entries...)
	reordered[1], reordered[2] = reordered[2], reordered[1]
	if err := VerifyChain(reordered, &cp, &pub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject reordered entries")
	}

	// 6. Skipped sequence number.
	skipped := append([]ChainEntry(nil), entries...)
	skipped[3].Seq = 99
	if err := VerifyChain(skipped, nil, nil, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject skipped sequence number")
	}

	// 7. Tampered checkpoint signature.
	badCP := cp
	badCP.Signature.MLDSA65SigB64 = flipOneBase64Byte(t, cp.Signature.MLDSA65SigB64)
	if err := VerifyChain(entries, &badCP, &pub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject tampered checkpoint signature")
	}

	// 8. Wrong public key for checkpoint.
	otherKP, err := GenerateKeyPair("other", t0)
	if err != nil {
		t.Fatalf("GenerateKeyPair other: %v", err)
	}
	otherPub := otherKP.PublicBundle()
	if err := VerifyChain(entries, &cp, &otherPub, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyChain to reject wrong checkpoint public key")
	}

	// 9. Reject invalid kind in AppendEntry.
	if _, err := AppendEntry(nil, ChainEntry{
		Timestamp: t0,
		Scope:     "payments-prod",
		Kind:      "unknown_kind",
	}); err == nil {
		t.Fatal("expected AppendEntry to reject invalid kind")
	}
}

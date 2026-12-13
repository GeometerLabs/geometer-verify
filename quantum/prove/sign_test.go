// Tests for dual Ed25519 + ML-DSA-65 digest signing and verification,
// including strict dual enforcement and AcceptClassicalOnly opt-in warnings.
package prove

import (
	"strings"
	"testing"
	"time"
)

func TestSignAndVerifyDualSignature(t *testing.T) {
	now := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("signer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()
	digest := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	sig, err := SignDigest(kp, digest, now)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	if sig.AlgorithmSuite != AlgorithmSuiteDual {
		t.Fatalf("AlgorithmSuite = %q, want %q", sig.AlgorithmSuite, AlgorithmSuiteDual)
	}

	// Default verification requires both Ed25519 and ML-DSA-65.
	res := VerifySignature(pub, digest, sig, VerifyOptions{})
	if !res.Valid || !res.Ed25519Valid || !res.MLDSA65Valid {
		t.Fatalf("expected valid dual verification, got %+v", res)
	}
	if len(res.Warnings) != 0 || len(res.Errors) != 0 {
		t.Fatalf("unexpected warnings/errors: %+v", res)
	}

	// 1-byte tamper in Ed25519 signature must fail.
	tamperedEd := sig
	tamperedEd.Ed25519SigB64 = flipOneBase64Byte(t, sig.Ed25519SigB64)
	resEd := VerifySignature(pub, digest, tamperedEd, VerifyOptions{})
	if resEd.Valid || resEd.Ed25519Valid || !resEd.MLDSA65Valid {
		t.Fatalf("expected Ed25519 failure only, got %+v", resEd)
	}

	// 1-byte tamper in ML-DSA-65 signature must fail even if AcceptClassicalOnly is true.
	tamperedPQ := sig
	tamperedPQ.MLDSA65SigB64 = flipOneBase64Byte(t, sig.MLDSA65SigB64)
	resPQ := VerifySignature(pub, digest, tamperedPQ, VerifyOptions{AcceptClassicalOnly: true})
	if resPQ.Valid || !resPQ.Ed25519Valid || resPQ.MLDSA65Valid {
		t.Fatalf("expected forged ML-DSA-65 signature to fail even with AcceptClassicalOnly, got %+v", resPQ)
	}

	// Wrong digest must fail.
	resDigest := VerifySignature(pub, "deadbeef", sig, VerifyOptions{})
	if resDigest.Valid {
		t.Fatalf("expected digest mismatch to fail, got %+v", resDigest)
	}

	// Wrong public key must fail.
	otherKP, err := GenerateKeyPair("other", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair other: %v", err)
	}
	resWrongKey := VerifySignature(otherKP.PublicBundle(), digest, sig, VerifyOptions{})
	if resWrongKey.Valid {
		t.Fatalf("expected wrong public key to fail, got %+v", resWrongKey)
	}
}

func TestClassicalOnlySignaturePolicy(t *testing.T) {
	now := time.Date(2026, 12, 6, 13, 15, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("legacy-compat", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()
	digest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	sig, err := SignDigest(kp, digest, now)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	// Strip ML-DSA-65 signature to simulate an Ed25519-only pack.
	sig.MLDSA65SigB64 = ""
	sig.AlgorithmSuite = AlgorithmSuiteClassicalOnly

	// Default mode MUST reject classical-only signatures.
	defaultRes := VerifySignature(pub, digest, sig, VerifyOptions{})
	if defaultRes.Valid {
		t.Fatalf("expected default mode to reject Ed25519-only signature, got %+v", defaultRes)
	}
	if !defaultRes.Ed25519Valid || defaultRes.MLDSA65Valid {
		t.Fatalf("unexpected per-algorithm states: %+v", defaultRes)
	}
	if len(defaultRes.Errors) == 0 || !strings.Contains(strings.Join(defaultRes.Errors, "; "), "ML-DSA-65") {
		t.Fatalf("expected clear ML-DSA-65 error, got %v", defaultRes.Errors)
	}

	// AcceptClassicalOnly MUST accept valid Ed25519-only signature with warning.
	optRes := VerifySignature(pub, digest, sig, VerifyOptions{AcceptClassicalOnly: true})
	if !optRes.Valid || !optRes.Ed25519Valid || optRes.MLDSA65Valid {
		t.Fatalf("expected AcceptClassicalOnly to accept valid Ed25519-only signature, got %+v", optRes)
	}
	foundWarning := false
	for _, w := range optRes.Warnings {
		if w == ClassicalOnlyWarning {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("expected warning %q, got %v", ClassicalOnlyWarning, optRes.Warnings)
	}
}

func TestVerifySignatureRejectsDualSuiteDowngradeAndEmptyKeyID(t *testing.T) {
	now := time.Date(2026, 12, 6, 13, 30, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("downgrade-test", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()
	digest := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

	sig, err := SignDigest(kp, digest, now)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}

	// 1. Dual suite with stripped ML-DSA-65 signature MUST fail even when AcceptClassicalOnly is true.
	downgraded := sig
	downgraded.MLDSA65SigB64 = ""
	downgraded.AlgorithmSuite = AlgorithmSuiteDual
	resDown := VerifySignature(pub, digest, downgraded, VerifyOptions{AcceptClassicalOnly: true})
	if resDown.Valid {
		t.Fatalf("expected dual-suite downgrade (missing ML-DSA-65) to fail even with AcceptClassicalOnly, got %+v", resDown)
	}
	if !strings.Contains(strings.Join(resDown.Errors, "; "), "downgrade") {
		t.Fatalf("expected downgrade error message, got %v", resDown.Errors)
	}

	// 2. Empty KeyID on signature MUST NOT bypass key_id check when pub.KeyID is set.
	emptyKeyID := sig
	emptyKeyID.KeyID = ""
	resEmptyID := VerifySignature(pub, digest, emptyKeyID, VerifyOptions{})
	if resEmptyID.Valid {
		t.Fatalf("expected empty sig.KeyID to fail verification when pub.KeyID is non-empty, got %+v", resEmptyID)
	}
	if !strings.Contains(strings.Join(resEmptyID.Errors, "; "), "key_id mismatch") {
		t.Fatalf("expected key_id mismatch error, got %v", resEmptyID.Errors)
	}
}

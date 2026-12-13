// Tests for dual-signed offline catalogue update bundles (docs/catalogue.md rule 4).
package prove

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSignedCatalogueUpdateVerification(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("catalogue-release-2026", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()

	files := map[string][]byte{
		"algorithms/ml-kem.json": []byte(`{"id":"kem/ml-kem-768","nist_quantum_level":3}`),
		"algorithms/ml-dsa.json": []byte(`{"id":"sig/ml-dsa-65","nist_quantum_level":3}`),
		"sources.json":           []byte(`[{"id":"fips-203"},{"id":"fips-204"}]`),
	}

	update, err := SignCatalogueUpdate(kp, "2026.12.1", files, now)
	if err != nil {
		t.Fatalf("SignCatalogueUpdate: %v", err)
	}

	raw, err := json.Marshal(update)
	if err != nil {
		t.Fatalf("marshal SignedCatalogueUpdate: %v", err)
	}

	decoded, res, err := VerifyCatalogueUpdateBytes(raw, pub, VerifyOptions{})
	if err != nil || !res.Valid {
		t.Fatalf("VerifyCatalogueUpdateBytes failed: res=%+v err=%v", res, err)
	}
	if decoded.Version != "2026.12.1" || len(decoded.Files) != 3 {
		t.Fatalf("unexpected decoded catalogue update: version=%q files=%d", decoded.Version, len(decoded.Files))
	}

	// 1-byte tamper in catalogue file content must fail.
	tamperedFile := decoded
	tamperedFile.Files = make(map[string][]byte, len(decoded.Files))
	for k, v := range decoded.Files {
		cp := append([]byte(nil), v...)
		tamperedFile.Files[k] = cp
	}
	tamperedFile.Files["algorithms/ml-kem.json"][0] ^= 0x01
	if _, err := VerifyCatalogueUpdate(tamperedFile, pub, VerifyOptions{}); err == nil {
		t.Fatal("expected tampered catalogue file to be rejected")
	}

	// Modified version must fail.
	tamperedVer := decoded
	tamperedVer.Version = "2026.12.999"
	if _, err := VerifyCatalogueUpdate(tamperedVer, pub, VerifyOptions{}); err == nil {
		t.Fatal("expected modified catalogue version to be rejected")
	}

	// Wrong public key must fail.
	otherKP, err := GenerateKeyPair("other", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair other: %v", err)
	}
	if _, err := VerifyCatalogueUpdate(decoded, otherKP.PublicBundle(), VerifyOptions{}); err == nil {
		t.Fatal("expected wrong catalogue signing key to be rejected")
	}

	// Stripping ML-DSA-65 signature must fail by default and succeed with warning under AcceptClassicalOnly.
	classical := decoded
	classical.Signature.MLDSA65SigB64 = ""
	classical.Signature.AlgorithmSuite = AlgorithmSuiteClassicalOnly
	if _, err := VerifyCatalogueUpdate(classical, pub, VerifyOptions{}); err == nil {
		t.Fatal("expected Ed25519-only catalogue update to be rejected by default")
	}
	cRes, err := VerifyCatalogueUpdate(classical, pub, VerifyOptions{AcceptClassicalOnly: true})
	if err != nil || !cRes.Valid || len(cRes.Warnings) == 0 {
		t.Fatalf("expected Ed25519-only catalogue update with AcceptClassicalOnly to verify with warning, got res=%+v err=%v", cRes, err)
	}
}

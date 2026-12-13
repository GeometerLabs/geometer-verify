// Package catalogue tests verify dated-window lookups, strict out-of-window errors,
// alias/OID/codepoint resolution, library version evaluation, and content hashing.
package catalogue_test

import (
	"errors"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
)

func TestLoadDefaultAndContentHash(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault() failed: %v", err)
	}
	if cat.ContentHash() == "" {
		t.Fatal("expected non-empty ContentHash")
	}
	cat2, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("second LoadDefault() failed: %v", err)
	}
	if cat.ContentHash() != cat2.ContentHash() {
		t.Fatalf("ContentHash not deterministic: %s != %s", cat.ContentHash(), cat2.ContentHash())
	}
}

func TestLookupAliasesOIDsCodepoints(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		query      string
		wantID     string
		wantStatus catalogue.Status
		wantWeak   bool
	}{
		{"secp256r1", "kex/ecdh-p256", catalogue.StatusVulnerable, false},
		{"prime256v1", "kex/ecdh-p256", catalogue.StatusVulnerable, false},
		{"1.2.840.10045.3.1.7", "kex/ecdh-p256", catalogue.StatusVulnerable, false},
		{"2.16.840.1.101.3.4.4.2", "kem/ml-kem-768", catalogue.StatusSafe, false},
		{"X25519MLKEM768", "hybrid/x25519-mlkem768", catalogue.StatusHybrid, false},
		{"ML-DSA-65", "sig/ml-dsa-65", catalogue.StatusSafe, false},
		{"HQC-128", "kem/hqc-128", catalogue.StatusPending, false},
		{"FN-DSA-512", "sig/fn-dsa-512", catalogue.StatusPending, false},
		{"RSA-1024", "sig/rsa-1024", catalogue.StatusWeakNow, true},
		{"MD5", "hash/md5", catalogue.StatusWeakNow, true},
		{"SHA-1", "hash/sha1", catalogue.StatusWeakNow, true},
		{"AES-128-GCM", "sym/aes-128-gcm", catalogue.StatusReduced, false},
		{"AES-256-GCM", "sym/aes-256-gcm", catalogue.StatusSafe, false},
		{"TLSv1.0", "proto/tls-1.0", catalogue.StatusWeakNow, true},
		{"TLSv1.3", "proto/tls-1.3", catalogue.StatusHybrid, false},
	}

	for _, tc := range tests {
		got, err := cat.Lookup(tc.query, now)
		if err != nil {
			t.Errorf("Lookup(%q) error: %v", tc.query, err)
			continue
		}
		if !got.Found {
			t.Errorf("Lookup(%q) not found", tc.query)
			continue
		}
		if got.Algorithm.ID != tc.wantID {
			t.Errorf("Lookup(%q) id = %q, want %q", tc.query, got.Algorithm.ID, tc.wantID)
		}
		if got.QuantumStatus != tc.wantStatus {
			t.Errorf("Lookup(%q) status = %q, want %q", tc.query, got.QuantumStatus, tc.wantStatus)
		}
		if got.WeakNow != tc.wantWeak {
			t.Errorf("Lookup(%q) weakNow = %v, want %v", tc.query, got.WeakNow, tc.wantWeak)
		}
	}

	// Codepoint lookups
	grp, err := cat.LookupTLSGroup(4588, now)
	if err != nil || !grp.Found || grp.Algorithm.ID != "hybrid/x25519-mlkem768" || grp.QuantumStatus != catalogue.StatusHybrid {
		t.Fatalf("LookupTLSGroup(4588) = %+v, err=%v", grp, err)
	}
	sig, err := cat.LookupTLSSig(0x0905, now)
	if err != nil || !sig.Found || sig.Algorithm.ID != "sig/ml-dsa-65" || sig.QuantumStatus != catalogue.StatusSafe {
		t.Fatalf("LookupTLSSig(0x0905) = %+v, err=%v", sig, err)
	}
	kex, err := cat.LookupSSHKex("mlkem768x25519-sha256", now)
	if err != nil || !kex.Found || kex.Algorithm.ID != "hybrid/ssh-mlkem768-x25519" || kex.QuantumStatus != catalogue.StatusHybrid {
		t.Fatalf("LookupSSHKex = %+v, err=%v", kex, err)
	}
}

func TestDatedWindowsAndOutOfWindowError(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	// ML-KEM-768 was pending before 2024-08-13 and safe on/after 2024-08-13.
	beforeFIPS := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	gotBefore, err := cat.Lookup("kem/ml-kem-768", beforeFIPS)
	if err != nil {
		t.Fatalf("Lookup before FIPS: %v", err)
	}
	if gotBefore.QuantumStatus != catalogue.StatusPending {
		t.Fatalf("before FIPS status = %q, want pending", gotBefore.QuantumStatus)
	}

	onFIPS := time.Date(2024, 8, 13, 0, 0, 0, 0, time.UTC)
	gotOn, err := cat.Lookup("kem/ml-kem-768", onFIPS)
	if err != nil {
		t.Fatalf("Lookup on FIPS: %v", err)
	}
	if gotOn.QuantumStatus != catalogue.StatusSafe {
		t.Fatalf("on FIPS status = %q, want safe", gotOn.QuantumStatus)
	}

	// Lookup outside every window must return ErrOutsideWindow (never a default).
	tooEarly := time.Date(1995, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err = cat.Lookup("kem/ml-kem-768", tooEarly)
	if !errors.Is(err, catalogue.ErrOutsideWindow) {
		t.Fatalf("expected ErrOutsideWindow, got %v", err)
	}

	// Missing algorithm returns StatusUnknown with no error.
	missing, err := cat.Lookup("totally-unknown-cipher-xyz", onFIPS)
	if err != nil {
		t.Fatalf("unexpected error for unknown algorithm: %v", err)
	}
	if missing.Found || missing.QuantumStatus != catalogue.StatusUnknown {
		t.Fatalf("expected Found=false and StatusUnknown, got %+v", missing)
	}
}

func TestLookupLibrary(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	oldGo, err := cat.LookupLibrary("go", "1.22.5", now)
	if err != nil {
		t.Fatalf("LookupLibrary go 1.22.5: %v", err)
	}
	if oldGo.SupportsPQC || oldGo.Status != catalogue.StatusVulnerable {
		t.Fatalf("expected go 1.22.5 to lack PQC, got %+v", oldGo)
	}

	newGo, err := cat.LookupLibrary("go", "1.27.1", now)
	if err != nil {
		t.Fatalf("LookupLibrary go 1.27.1: %v", err)
	}
	if !newGo.SupportsPQC || !newGo.SupportsHybrid || newGo.Status != catalogue.StatusHybrid {
		t.Fatalf("expected go 1.27.1 to support hybrid PQC, got %+v", newGo)
	}

	ossl, err := cat.LookupLibrary("openssl", "3.5.0", now)
	if err != nil {
		t.Fatalf("LookupLibrary openssl 3.5.0: %v", err)
	}
	if !ossl.SupportsPQC || !ossl.SupportsHybrid {
		t.Fatalf("expected openssl 3.5.0 to support PQC+hybrid, got %+v", ossl)
	}
}

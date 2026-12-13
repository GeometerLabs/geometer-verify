// Package model tests verify deterministic fingerprinting and asset deduplication.
package model_test

import (
	"testing"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func TestFingerprintDeterminismAndDeduplication(t *testing.T) {
	a1 := model.Asset{
		CatalogueID:   "sig/rsa-2048",
		Name:          "RSA-2048",
		AssetType:     model.AssetAlgorithm,
		KeySize:       2048,
		QuantumStatus: catalogue.StatusVulnerable,
		EvidenceLevel: model.EvidenceInferred,
		Occurrences: []model.Occurrence{
			{File: "a.go", Line: 10, Symbol: "rsa.GenerateKey"},
		},
	}
	a2 := model.Asset{
		CatalogueID:   "sig/rsa-2048",
		Name:          "RSA-2048",
		AssetType:     model.AssetAlgorithm,
		KeySize:       2048,
		QuantumStatus: catalogue.StatusVulnerable,
		EvidenceLevel: model.EvidenceObserved,
		Occurrences: []model.Occurrence{
			{File: "b.pem", Line: 1, Symbol: "x509.Certificate"},
			{File: "a.go", Line: 10, Symbol: "rsa.GenerateKey"},
		},
	}

	if a1.Fingerprint() != a2.Fingerprint() {
		t.Fatalf("expected matching fingerprints, got %q and %q", a1.Fingerprint(), a2.Fingerprint())
	}

	merged := model.DeduplicateAssets([]model.Asset{a1, a2})
	if len(merged) != 1 {
		t.Fatalf("expected 1 merged asset, got %d", len(merged))
	}
	if merged[0].EvidenceLevel != model.EvidenceObserved {
		t.Fatalf("expected strongest evidence level observed, got %q", merged[0].EvidenceLevel)
	}
	if len(merged[0].Occurrences) != 2 {
		t.Fatalf("expected 2 deduplicated occurrences, got %d", len(merged[0].Occurrences))
	}
}

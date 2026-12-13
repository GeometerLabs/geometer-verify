// Package cbom tests verify deterministic CycloneDX 1.6 and 1.7 CBOM writing,
// lossless round-trip re-importing, and external CBOM classification.
package cbom_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/cbom"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func TestCBOMRoundTrip16And17(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	clRSA, _ := cat.Lookup("sig/rsa-2048", now)
	clHybrid, _ := cat.Lookup("hybrid/x25519-mlkem768", now)
	clTLS, _ := cat.Lookup("proto/tls-1.3", now)

	certAsset := model.AssetFromClassification("leaf.example.com", model.AssetCertificate, clRSA, model.EvidenceObserved, "certs", model.Occurrence{
		File: "certs/server.pem", Line: 1, Symbol: "x509.Certificate",
	})
	certAsset.KeySize = 2048
	certAsset.Certificate = &model.CertificateInfo{
		SubjectCN:          "leaf.example.com",
		IssuerCN:           "Example Root CA",
		PublicKeyAlgorithm: "RSA",
		PublicKeyBits:      2048,
		SignatureAlgorithm: "SHA256-RSA",
		NotBefore:          now.Add(-24 * time.Hour),
		NotAfter:           now.Add(365 * 24 * time.Hour),
		TrustLifetimeDays:  366,
		SHA256Fingerprint:  "abcdef0123456789",
		ChainPosition:      "leaf",
	}
	certAsset.ID = certAsset.Fingerprint()

	libAsset := model.Asset{
		CatalogueID:        "lib/go",
		Name:               "go",
		AssetType:          model.AssetLibrary,
		QuantumStatus:      catalogue.StatusHybrid,
		EvidenceLevel:      model.EvidenceInferred,
		Scanner:            "deps",
		LibraryName:        "go",
		LibraryVersion:     "1.27.1",
		LibrarySupportsPQC: true,
		Occurrences:        []model.Occurrence{{File: "go.mod", Line: 3, Symbol: "go"}},
	}
	libAsset.ID = libAsset.Fingerprint()

	orig := model.ScanResult{
		Scope:            "demo-service",
		CatalogueVersion: cat.ContentHash(),
		ScannedAt:        now,
		SourcesRun:       []string{"certs", "code", "deps", "tls"},
		Assets: model.DeduplicateAssets([]model.Asset{
			model.AssetFromClassification("X25519MLKEM768", model.AssetAlgorithm, clHybrid, model.EvidenceObserved, "tls", model.Occurrence{
				Endpoint: "127.0.0.1:8443", Symbol: "tls.CurveID",
			}),
			model.AssetFromClassification("TLS 1.3", model.AssetProtocol, clTLS, model.EvidenceObserved, "tls", model.Occurrence{
				Endpoint: "127.0.0.1:8443", Symbol: "tls.Version",
			}),
			certAsset,
			libAsset,
		}),
		Connections: []model.Connection{
			{
				Source:              "tls",
				Target:              "127.0.0.1:8443",
				Protocol:            "tls",
				ProtocolVersion:     "TLS 1.3",
				NegotiatedKex:       "X25519MLKEM768",
				NegotiatedKexID:     "hybrid/x25519-mlkem768",
				NegotiatedKexStatus: catalogue.StatusHybrid,
				EvidenceLevel:       model.EvidenceObserved,
			},
		},
	}

	for _, ver := range []string{cbom.SpecVersion16, cbom.SpecVersion17} {
		data1, err := cbom.WriteCBOM(orig, ver)
		if err != nil {
			t.Fatalf("WriteCBOM(%s) failed: %v", ver, err)
		}
		data2, err := cbom.WriteCBOM(orig, ver)
		if err != nil {
			t.Fatalf("second WriteCBOM(%s) failed: %v", ver, err)
		}
		if !bytes.Equal(data1, data2) {
			t.Fatalf("WriteCBOM(%s) is not deterministic", ver)
		}

		reimported, err := cbom.ReadCBOM(data1, cat, now)
		if err != nil {
			t.Fatalf("ReadCBOM(%s) failed: %v", ver, err)
		}
		if reimported.Scope != orig.Scope {
			t.Errorf("spec %s scope = %q, want %q", ver, reimported.Scope, orig.Scope)
		}
		if len(reimported.Assets) != len(orig.Assets) {
			t.Fatalf("spec %s assets len = %d, want %d", ver, len(reimported.Assets), len(orig.Assets))
		}
		for i := range orig.Assets {
			a, b := orig.Assets[i], reimported.Assets[i]
			if a.ID != b.ID || a.CatalogueID != b.CatalogueID || a.QuantumStatus != b.QuantumStatus || a.EvidenceLevel != b.EvidenceLevel {
				t.Errorf("spec %s asset[%d] mismatch:\n got: %+v\nwant: %+v", ver, i, b, a)
			}
			if len(a.Occurrences) != len(b.Occurrences) {
				t.Errorf("spec %s asset[%d] occurrences len = %d, want %d", ver, i, len(b.Occurrences), len(a.Occurrences))
			}
		}
		if len(reimported.Connections) != 1 || reimported.Connections[0].NegotiatedKex != "X25519MLKEM768" {
			t.Errorf("spec %s connections mismatch: %+v", ver, reimported.Connections)
		}
	}
}

func TestReadExternalCBOM(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	external := []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "component": { "type": "application", "name": "external-app" }
  },
  "components": [
    {
      "bom-ref": "alg-1",
      "type": "cryptographic-asset",
      "name": "ML-KEM-768",
      "cryptoProperties": {
        "assetType": "algorithm",
        "oid": "2.16.840.1.101.3.4.4.2",
        "algorithmProperties": { "primitive": "kem" }
      },
      "evidence": {
        "occurrences": [{ "location": "src/tls.go", "line": 42 }]
      }
    }
  ]
}`)
	res, err := cbom.ReadCBOM(external, cat, now)
	if err != nil {
		t.Fatalf("ReadCBOM external failed: %v", err)
	}
	if len(res.Assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(res.Assets))
	}
	if res.Assets[0].CatalogueID != "kem/ml-kem-768" || res.Assets[0].QuantumStatus != catalogue.StatusSafe {
		t.Fatalf("unexpected classification: %+v", res.Assets[0])
	}
}

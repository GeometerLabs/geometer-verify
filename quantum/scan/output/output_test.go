// Package output tests verify table wording, --quiet footer suppression,
// JSON, CBOM, and SARIF 2.1.0 output generation.
package output_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/output"
)

func TestOutputFormats(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	clMD5, _ := cat.Lookup("hash/md5", now)
	clHybrid, _ := cat.Lookup("hybrid/x25519-mlkem768", now)

	res := model.ScanResult{
		Scope:            "demo",
		CatalogueVersion: cat.ContentHash(),
		ScannedAt:        now,
		SourcesRun:       []string{"code"},
		Assets: []model.Asset{
			model.AssetFromClassification("MD5", model.AssetAlgorithm, clMD5, model.EvidenceInferred, "code", model.Occurrence{File: "main.go", Line: 12}),
			model.AssetFromClassification("X25519MLKEM768", model.AssetAlgorithm, clHybrid, model.EvidenceObserved, "tls", model.Occurrence{Endpoint: "localhost:443"}),
		},
	}

	tbl := output.FormatTable(res, false)
	if !strings.Contains(tbl, "Geometer Quantum") {
		t.Fatal("expected table output to mention Geometer Quantum when quiet=false")
	}
	if !strings.Contains(tbl, "Weak today: fix first") || !strings.Contains(tbl, "Quantum-safe (hybrid)") {
		t.Fatalf("missing catalogue status wording in table:\n%s", tbl)
	}
	lower := strings.ToLower(tbl)
	if strings.Contains(lower, "quantum-proof") || strings.Contains(lower, "\tpass\t") {
		t.Fatalf("forbidden wording appeared in table:\n%s", tbl)
	}

	tblQuiet := output.FormatTable(res, true)
	if strings.Contains(tblQuiet, "Geometer Quantum") {
		t.Fatal("expected quiet table output to omit Geometer Quantum footer")
	}

	sarifBytes, err := output.FormatSARIF(res)
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("SARIF version = %v, want 2.1.0", parsed["version"])
	}
}

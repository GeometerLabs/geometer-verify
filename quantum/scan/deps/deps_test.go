// Package deps tests verify manifest/lockfile parsing and catalogue PQC library assessment.
package deps_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/deps"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func TestDepsScanning(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	files := map[string]string{
		"go.mod":           "module example.com/app\n\ngo 1.22.5\n\nrequire golang.org/x/crypto v0.31.0\n",
		"package.json":     `{"name":"web","engines":{"node":">=24.0.0"},"dependencies":{"jsonwebtoken":"^9.0.2"}}`,
		"requirements.txt": "cryptography==44.0.1\nparamiko>=3.4.0\n",
		"pom.xml":          `<project><properties><java.version>24</java.version></properties></project>`,
		"app.csproj":       `<Project><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>`,
		"Cargo.toml":       "[dependencies]\naws-lc-rs = \"1.36.0\"\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	res, err := deps.ScanPath(dir, cat, now)
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	byLib := map[string]model.Asset{}
	for _, a := range res.Assets {
		if a.EvidenceLevel != model.EvidenceInferred {
			t.Errorf("expected inferred evidence level, got %q", a.EvidenceLevel)
		}
		byLib[a.LibraryName] = a
	}

	if goAsset, ok := byLib["go"]; !ok || goAsset.LibrarySupportsPQC || goAsset.QuantumStatus != catalogue.StatusVulnerable {
		t.Errorf("expected go 1.22.5 to be vulnerable/no-PQC, got %+v", goAsset)
	}
	if nodeAsset, ok := byLib["nodejs"]; !ok || !nodeAsset.LibrarySupportsPQC || nodeAsset.QuantumStatus != catalogue.StatusHybrid {
		t.Errorf("expected nodejs 24.0.0 to support hybrid PQC, got %+v", nodeAsset)
	}
	if pyAsset, ok := byLib["cryptography"]; !ok || !pyAsset.LibrarySupportsPQC {
		t.Errorf("expected python cryptography 44.0.1 to report PQC support, got %+v", pyAsset)
	}
	if javaAsset, ok := byLib["java"]; !ok || !javaAsset.LibrarySupportsPQC {
		t.Errorf("expected java 24 to support PQC, got %+v", javaAsset)
	}
	if dotnetAsset, ok := byLib["dotnet"]; !ok || !dotnetAsset.LibrarySupportsPQC {
		t.Errorf("expected dotnet 10.0 to support PQC, got %+v", dotnetAsset)
	}
	if awsAsset, ok := byLib["aws-lc-rs"]; !ok || !awsAsset.LibrarySupportsPQC {
		t.Errorf("expected aws-lc-rs 1.36.0 to support PQC, got %+v", awsAsset)
	}
}

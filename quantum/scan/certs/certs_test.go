// Package certs tests verify X.509 certificate metadata extraction, SSH public
// key parsing, subject redaction, and strict private key redaction.
package certs_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/certs"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func TestCertScanAndPrivateKeyRedaction(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// Generate throwaway ECDSA P-256 key and self-signed certificate at runtime.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "test-root.internal"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	// Write throwaway private key PEM and verify its base64 material NEVER appears in outputs.
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keySecretB64 := base64.StdEncoding.EncodeToString(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "server.key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	// Write a test SSH Ed25519 public key.
	pubLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@host\n"
	if err := os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte(pubLine), 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}

	res, err := certs.ScanPath(dir, cat, now, certs.Options{})
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	// Serialize full result and confirm no private key bytes leaked anywhere!
	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if strings.Contains(string(rawJSON), keySecretB64[:24]) {
		t.Fatal("CRITICAL: private key material leaked into scan output!")
	}

	var sawCert, sawRedactedKey, sawSSHPub bool
	for _, a := range res.Assets {
		if a.EvidenceLevel != model.EvidenceObserved {
			t.Errorf("expected observed evidence level, got %q for %s", a.EvidenceLevel, a.Name)
		}
		if a.AssetType == model.AssetCertificate && a.Certificate != nil {
			sawCert = true
			if a.Certificate.ChainPosition != "root" {
				t.Errorf("chain position = %q, want root", a.Certificate.ChainPosition)
			}
			if a.Certificate.PublicKeyBits != 256 || a.CatalogueID != "sig/ecdsa-p256" {
				t.Errorf("unexpected cert classification: %+v", a)
			}
		}
		if a.PrivateKeyRedacted {
			sawRedactedKey = true
		}
		if a.CatalogueID == "sig/ed25519" {
			sawSSHPub = true
		}
	}
	if !sawCert || !sawRedactedKey || !sawSSHPub {
		t.Fatalf("missing expected findings: cert=%v redactedKey=%v sshPub=%v", sawCert, sawRedactedKey, sawSSHPub)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warning when private key file was encountered")
	}
}

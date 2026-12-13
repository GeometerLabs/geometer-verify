// Package config tests verify nginx, Apache, HAProxy, Envoy, OpenSSH, OpenSSL,
// Java security, and Kubernetes Ingress configuration parsing.
package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/config"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func TestConfigScanners(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	files := map[string]string{
		"nginx.conf": `
ssl_protocols TLSv1.1 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA;
`,
		"sshd_config": `
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256
HostKeyAlgorithms ssh-ed25519,rsa-sha2-256
Ciphers aes256-gcm@openssh.com
MACs hmac-sha2-256
`,
		"openssl.cnf": `
[system_default_sect]
MinProtocol = TLSv1.2
Groups = X25519MLKEM768:X25519
SignatureAlgorithms = ML-DSA-65:ECDSA+SHA256
`,
		"java.security": `
jdk.tls.namedGroups = X25519MLKEM768, x25519, secp256r1
jdk.tls.disabledAlgorithms = SSLv3, TLSv1, TLSv1.1, MD5, RC4
`,
		"envoy.yaml": `
tls_minimum_protocol_version: TLSv1_2
ecdh_curves:
  - X25519MLKEM768
  - P-256
`,
		"ingress.yaml": `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2 TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256"
`,
	}

	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	res, err := config.ScanPath(dir, cat, now)
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	foundIDs := map[string]bool{}
	for _, a := range res.Assets {
		if a.EvidenceLevel != model.EvidenceDeclared {
			t.Errorf("expected declared evidence level, got %q for %s", a.EvidenceLevel, a.Name)
		}
		if a.CatalogueID != "" {
			foundIDs[a.CatalogueID] = true
		}
	}

	want := []string{
		"proto/tls-1.1",
		"proto/tls-1.3",
		"hybrid/x25519-mlkem768",
		"kex/x25519",
		"sym/3des",
		"hybrid/ssh-mlkem768-x25519",
		"sig/ed25519",
		"sig/ml-dsa-65",
		"hash/md5",
	}
	for _, id := range want {
		if !foundIDs[id] {
			t.Errorf("expected catalogue ID %q in config scan findings", id)
		}
	}
}

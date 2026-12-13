// Package code tests verify Go AST scanning and Python/JS/Java/C# pattern scanning.
package code_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/code"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func TestCodeScanningMultiLanguage(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	files := map[string]string{
		"main.go": `package main
import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)
func main() {
	_ = md5.New()
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	_ = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
	}
}
`,
		"app.py": `import hashlib, ssl
from cryptography.hazmat.primitives.asymmetric import rsa, ec
h = hashlib.md5(b"x")
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
c = ec.SECP256R1()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
`,
		"server.ts": `import crypto from 'crypto';
import tls from 'tls';
crypto.createHash('sha1');
crypto.generateKeyPair('ed25519', {}, () => {});
tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1.2' });
const alg = 'RS256';
`,
		"Crypto.java": `class Crypto {
  void f() throws Exception {
    KeyPairGenerator.getInstance("RSA");
    MessageDigest.getInstance("SHA-1");
    SSLContext.getInstance("TLSv1.1");
  }
}
`,
		"Security.cs": `using System.Security.Cryptography;
class Security {
  void Run() {
    var r = new RSACryptoServiceProvider();
    var e = ECDsa.Create();
    var m = MD5.Create();
  }
}
`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	res, err := code.ScanPath(dir, cat, now)
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	found := map[string]model.EvidenceLevel{}
	for _, a := range res.Assets {
		if a.CatalogueID != "" {
			if model.EvidenceRank(a.EvidenceLevel) > model.EvidenceRank(found[a.CatalogueID]) {
				found[a.CatalogueID] = a.EvidenceLevel
			}
		}
	}

	expected := []string{
		"hash/md5",
		"hash/sha1",
		"sig/rsa-1024",
		"sig/rsa-2048",
		"sig/ecdsa-p256",
		"sig/ed25519",
		"hybrid/x25519-mlkem768",
		"kex/ecdh-p256",
		"proto/tls-1.0",
		"proto/tls-1.1",
		"proto/tls-1.2",
		"proto/tls-1.3",
	}
	for _, id := range expected {
		if _, ok := found[id]; !ok {
			t.Errorf("expected catalogue ID %q from code scan", id)
		}
	}
	if found["hybrid/x25519-mlkem768"] != model.EvidenceDeclared {
		t.Errorf("expected tls.Config.CurvePreferences X25519MLKEM768 to have declared evidence, got %q", found["hybrid/x25519-mlkem768"])
	}
}

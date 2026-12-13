// Package certs tests for Java KeyStore (.jks) and PKCS#12 (.p12/.pfx)
// metadata inspection and strict private-key redaction.
package certs_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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

func TestJKSKeystoreScanAndPrivateKeyRedaction(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	// Build throwaway RSA-2048 CA and ECDSA-P256 leaf signed by that CA,
	// plus a separate RSA-2048 trusted root cert.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2001),
		Subject:               pkix.Name{CommonName: "jks-intermediate-ca.internal"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(730 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2002),
		Subject:               pkix.Name{CommonName: "payments.internal"},
		DNSNames:              []string{"payments.internal"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}

	trustedKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey trusted: %v", err)
	}
	trustedTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2003),
		Subject:               pkix.Name{CommonName: "partner-root-ca.example"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(1095 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	trustedDER, err := x509.CreateCertificate(rand.Reader, trustedTmpl, trustedTmpl, &trustedKey.PublicKey, trustedKey)
	if err != nil {
		t.Fatalf("CreateCertificate trusted: %v", err)
	}

	// Sentinel dummy encrypted private key blob that must NEVER appear in scan outputs.
	secretKeyBlob := []byte("JKS-PROTECTED-PRIVATE-KEY-SENTINEL-SECRET-BYTES-0123456789abcdef")

	jksBytes := buildJKSFixture(t, 2, []jksTestEntry{
		{
			tag:          1,
			alias:        "app-tls",
			timestampMS:  now.UnixMilli(),
			protectedKey: secretKeyBlob,
			certChain:    [][]byte{leafDER, caDER},
		},
		{
			tag:         2,
			alias:       "partner-ca",
			timestampMS: now.UnixMilli(),
			certChain:   [][]byte{trustedDER},
		},
	})

	dir := t.TempDir()
	jksPath := filepath.Join(dir, "service.jks")
	if err := os.WriteFile(jksPath, jksBytes, 0o600); err != nil {
		t.Fatalf("write jks: %v", err)
	}

	res, err := certs.ScanPath(dir, cat, now, certs.Options{})
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	outStr := string(rawJSON)
	for _, needle := range []string{
		string(secretKeyBlob),
		base64.StdEncoding.EncodeToString(secretKeyBlob),
		hex.EncodeToString(secretKeyBlob),
		"SENTINEL-SECRET",
	} {
		if strings.Contains(outStr, needle) {
			t.Fatalf("CRITICAL: JKS private key material leaked into output (%q)", needle)
		}
	}

	var sawLeaf, sawChainCA, sawTrusted bool
	for _, a := range res.Assets {
		if a.EvidenceLevel != model.EvidenceObserved {
			t.Errorf("expected observed evidence level for JKS asset %s, got %q", a.Name, a.EvidenceLevel)
		}
		if a.AssetType != model.AssetCertificate || a.Certificate == nil {
			continue
		}
		switch a.Certificate.SubjectCN {
		case "payments.internal":
			sawLeaf = true
			if a.CatalogueID != "sig/ecdsa-p256" || a.QuantumStatus != catalogue.StatusVulnerable {
				t.Errorf("leaf classification = (%s, %s), want (sig/ecdsa-p256, vulnerable)", a.CatalogueID, a.QuantumStatus)
			}
			if !a.PrivateKeyRedacted || a.Metadata["private_key_redacted"] != "true" {
				t.Errorf("expected private_key_redacted=true on Tag 1 leaf cert, got redacted=%v meta=%v", a.PrivateKeyRedacted, a.Metadata)
			}
			if a.Metadata["keystore_alias"] != "app-tls" || a.Metadata["keystore_format"] != "jks" {
				t.Errorf("unexpected JKS metadata on leaf: %v", a.Metadata)
			}
		case "jks-intermediate-ca.internal":
			sawChainCA = true
			if a.CatalogueID != "sig/rsa-2048" || a.QuantumStatus != catalogue.StatusVulnerable {
				t.Errorf("chain CA classification = (%s, %s), want (sig/rsa-2048, vulnerable)", a.CatalogueID, a.QuantumStatus)
			}
			if !a.PrivateKeyRedacted || a.Metadata["private_key_redacted"] != "true" {
				t.Errorf("expected private_key_redacted=true on Tag 1 chain CA")
			}
		case "partner-root-ca.example":
			sawTrusted = true
			if a.CatalogueID != "sig/rsa-2048" || a.QuantumStatus != catalogue.StatusVulnerable {
				t.Errorf("trusted cert classification = (%s, %s), want (sig/rsa-2048, vulnerable)", a.CatalogueID, a.QuantumStatus)
			}
			if a.PrivateKeyRedacted {
				t.Errorf("trusted cert entry should not set PrivateKeyRedacted")
			}
			if a.Metadata["keystore_entry_type"] != "trusted_cert" || a.Metadata["keystore_alias"] != "partner-ca" {
				t.Errorf("unexpected trusted cert metadata: %v", a.Metadata)
			}
		}
	}

	if !sawLeaf || !sawChainCA || !sawTrusted {
		t.Fatalf("missing expected JKS certs: leaf=%v chainCA=%v trusted=%v (assets=%d)", sawLeaf, sawChainCA, sawTrusted, len(res.Assets))
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warning noting redacted JKS private key entry")
	}
}

func TestPKCS12InspectorWeakMACAndCertBagAndEncryptedSafe(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	certTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3001),
		Subject:               pkix.Name{CommonName: "api-gateway.internal"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	secretShrouded := []byte("PKCS12-SHROUDED-PRIVATE-KEY-SENTINEL-NEVER-EMIT-7777777")
	secretEncrypted := []byte("PKCS12-ENCRYPTED-SAFEBAG-CIPHERTEXT-SENTINEL-8888888")

	// Build valid DER PKCS#12 PFX with SHA-1 MAC (weak-now), an unencrypted CertBag,
	// a redacted shrouded key bag, and an EncryptedData safe bag using 3DES-CBC.
	pfxBytes := buildPKCS12Fixture(t, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, certDER, secretShrouded, secretEncrypted)

	dir := t.TempDir()
	p12Path := filepath.Join(dir, "gateway.p12")
	if err := os.WriteFile(p12Path, pfxBytes, 0o600); err != nil {
		t.Fatalf("write p12: %v", err)
	}

	res, err := certs.ScanPath(dir, cat, now, certs.Options{})
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	outStr := string(rawJSON)
	for _, secret := range [][]byte{secretShrouded, secretEncrypted} {
		for _, needle := range []string{
			string(secret),
			base64.StdEncoding.EncodeToString(secret),
			hex.EncodeToString(secret),
		} {
			if strings.Contains(outStr, needle) {
				t.Fatalf("CRITICAL: PKCS#12 secret bytes leaked into output (%q)", needle)
			}
		}
	}

	var sawWeakSHA1MAC, sawCert, sawDeclaredContainer, sawWeak3DESPBE bool
	for _, a := range res.Assets {
		if a.CatalogueID == "hash/sha1" && a.QuantumStatus == catalogue.StatusWeakNow && a.WeakNow {
			sawWeakSHA1MAC = true
		}
		if a.CatalogueID == "sym/3des" && a.QuantumStatus == catalogue.StatusWeakNow {
			sawWeak3DESPBE = true
		}
		if a.AssetType == model.AssetCertificate && a.Certificate != nil && a.Certificate.SubjectCN == "api-gateway.internal" {
			sawCert = true
			if a.CatalogueID != "sig/ecdsa-p384" || a.EvidenceLevel != model.EvidenceObserved {
				t.Errorf("unexpected PKCS#12 cert classification: id=%s ev=%s", a.CatalogueID, a.EvidenceLevel)
			}
		}
		if a.AssetType == model.AssetKeyMaterial && a.Name == "pkcs12-keystore" {
			sawDeclaredContainer = true
			if a.EvidenceLevel != model.EvidenceDeclared {
				t.Errorf("expected declared evidence for PKCS#12 container metadata, got %q", a.EvidenceLevel)
			}
			if !a.PrivateKeyRedacted {
				t.Errorf("expected PrivateKeyRedacted=true on PKCS#12 container asset")
			}
			if a.QuantumStatus != catalogue.StatusWeakNow {
				t.Errorf("expected weak-now status on SHA-1/3DES PKCS#12 container, got %q", a.QuantumStatus)
			}
		}
	}

	if !sawWeakSHA1MAC || !sawCert || !sawDeclaredContainer || !sawWeak3DESPBE {
		t.Fatalf("missing expected PKCS#12 findings: sha1MAC=%v cert=%v declaredContainer=%v pbe3des=%v",
			sawWeakSHA1MAC, sawCert, sawDeclaredContainer, sawWeak3DESPBE)
	}
	if len(res.Warnings) < 2 {
		t.Fatalf("expected warnings for weak MAC, key bag redaction, and encrypted safe bags; got %v", res.Warnings)
	}
}

func TestPKCS12SHA256MACNotWeakNow(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	certTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3002),
		Subject:               pkix.Name{CommonName: "modern.internal"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(60 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	pfxBytes := buildPKCS12Fixture(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, certDER, nil, nil)

	dir := t.TempDir()
	pfxPath := filepath.Join(dir, "modern.pfx")
	if err := os.WriteFile(pfxPath, pfxBytes, 0o600); err != nil {
		t.Fatalf("write pfx: %v", err)
	}

	res, err := certs.ScanPath(dir, cat, now, certs.Options{})
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}

	var sawSHA256 bool
	for _, a := range res.Assets {
		if a.CatalogueID == "hash/sha256" {
			sawSHA256 = true
			if a.QuantumStatus == catalogue.StatusWeakNow || a.WeakNow {
				t.Errorf("SHA-256 MAC should not be weak-now: %+v", a)
			}
		}
	}
	if !sawSHA256 {
		t.Fatal("expected SHA-256 MAC asset from .pfx file")
	}
}

type jksTestEntry struct {
	tag          uint32
	alias        string
	timestampMS  int64
	protectedKey []byte
	certChain    [][]byte
}

func buildJKSFixture(t *testing.T, version uint32, entries []jksTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	writeU32 := func(v uint32) {
		_ = binary.Write(&buf, binary.BigEndian, v)
	}
	writeI64 := func(v int64) {
		_ = binary.Write(&buf, binary.BigEndian, v)
	}
	writeUTF := func(s string) {
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(s)))
		buf.WriteString(s)
	}

	writeU32(0xFEEDFEED)
	writeU32(version)
	writeU32(uint32(len(entries)))

	for _, e := range entries {
		writeU32(e.tag)
		writeUTF(e.alias)
		writeI64(e.timestampMS)
		switch e.tag {
		case 1:
			writeU32(uint32(len(e.protectedKey)))
			buf.Write(e.protectedKey)
			writeU32(uint32(len(e.certChain)))
			for _, der := range e.certChain {
				if version == 2 {
					writeUTF("X.509")
				}
				writeU32(uint32(len(der)))
				buf.Write(der)
			}
		case 2:
			if version == 2 {
				writeUTF("X.509")
			}
			writeU32(uint32(len(e.certChain[0])))
			buf.Write(e.certChain[0])
		}
	}
	// Trailing 20-byte JKS integrity digest placeholder.
	buf.Write(make([]byte, 20))
	return buf.Bytes()
}

func buildPKCS12Fixture(t *testing.T, macDigestOID asn1.ObjectIdentifier, certDER, shroudedKey, encryptedPayload []byte) []byte {
	t.Helper()

	type testContentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	type testDigestInfo struct {
		DigestAlgorithm pkix.AlgorithmIdentifier
		Digest          []byte
	}
	type testMacData struct {
		Mac        testDigestInfo
		MacSalt    []byte
		Iterations int
	}
	type testPFX struct {
		Version  int
		AuthSafe testContentInfo
		MacData  testMacData
	}
	type testCertBag struct {
		CertID    asn1.ObjectIdentifier
		CertValue asn1.RawValue `asn1:"explicit,tag:0"`
	}
	type testSafeBag struct {
		BagID    asn1.ObjectIdentifier
		BagValue asn1.RawValue `asn1:"explicit,tag:0"`
	}
	type testEncryptedContentInfo struct {
		ContentType                asn1.ObjectIdentifier
		ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
		EncryptedContent           []byte `asn1:"optional,tag:0"`
	}
	type testEncryptedData struct {
		Version              int
		EncryptedContentInfo testEncryptedContentInfo
	}

	mustMarshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatalf("asn1.Marshal: %v", err)
		}
		return b
	}

	var bags []testSafeBag
	if len(certDER) > 0 {
		certOctet := mustMarshal(certDER)
		cb := testCertBag{
			CertID:    asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1},
			CertValue: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certOctet},
		}
		bags = append(bags, testSafeBag{
			BagID:    asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3},
			BagValue: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(cb)},
		})
	}
	if len(shroudedKey) > 0 {
		bags = append(bags, testSafeBag{
			BagID:    asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2},
			BagValue: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(shroudedKey)},
		})
	}

	var safeInfos []testContentInfo
	if len(bags) > 0 {
		safeContentsOctet := mustMarshal(mustMarshal(bags))
		safeInfos = append(safeInfos, testContentInfo{
			ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: safeContentsOctet},
		})
	}
	if len(encryptedPayload) > 0 {
		encData := testEncryptedData{
			Version: 0,
			EncryptedContentInfo: testEncryptedContentInfo{
				ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
				ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
					Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}, // pbeWithSHA1And3-KeyTripleDES-CBC
				},
				EncryptedContent: encryptedPayload,
			},
		}
		safeInfos = append(safeInfos, testContentInfo{
			ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6},
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(encData)},
		})
	}

	authSafeOctet := mustMarshal(mustMarshal(safeInfos))
	pfx := testPFX{
		Version: 3,
		AuthSafe: testContentInfo{
			ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: authSafeOctet},
		},
		MacData: testMacData{
			Mac: testDigestInfo{
				DigestAlgorithm: pkix.AlgorithmIdentifier{Algorithm: macDigestOID},
				Digest:          bytes.Repeat([]byte{0xAA}, 20),
			},
			MacSalt:    []byte("salt1234"),
			Iterations: 2048,
		},
	}
	return mustMarshal(pfx)
}

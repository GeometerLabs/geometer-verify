// Package scan tests verify the end-to-end Runner over the labelled corpus,
// runtime-generated certificate and redacted private key files, in-process TLS
// and SSH servers, CBOM 1.6/1.7 round-trip fidelity, and scope-guard enforcement.
package scan_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/cbom"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/netprobe"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/output"
)

func TestRunnerCorpusAndCBOMRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	// Generate runtime cert + private key in a temp dir so no private keys are committed.
	certDir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: "corpus-leaf.internal"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(180 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(filepath.Join(certDir, "leaf.pem"), certPEM, 0o600); err != nil {
		t.Fatalf("write leaf.pem: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keySecretPrefix := base64.StdEncoding.EncodeToString(keyDER)[:24]
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(certDir, "leaf.key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write leaf.key: %v", err)
	}

	// Start in-process hybrid TLS server and mock SSH server.
	tlsCert := tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: priv}
	tlsAddr, stopTLS := startInProcessTLS(t, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	defer stopTLS()

	sshAddr, stopSSH := startInProcessSSH(t)
	defer stopSSH()

	runner, err := scan.NewRunner(scan.Options{
		Targets: []string{
			filepath.Join("testdata", "corpus"),
			certDir,
			"tls://" + tlsAddr,
			"ssh://" + sshAddr,
		},
		At:                 now,
		InsecureSkipVerify: true,
		ProbeTimeout:       3 * time.Second,
		ProbeMinInterval:   1 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	res, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	if len(res.Errors) > 0 {
		t.Fatalf("unexpected scan errors: %v", res.Errors)
	}

	// Verify key labelled corpus findings are present.
	byID := map[string]catalogue.Status{}
	var sawRedactedKey bool
	for _, a := range res.Assets {
		if a.CatalogueID != "" {
			byID[a.CatalogueID] = a.QuantumStatus
		}
		if a.PrivateKeyRedacted {
			sawRedactedKey = true
		}
	}
	if !sawRedactedKey {
		t.Fatal("expected redacted private key asset from certDir")
	}

	requiredIDs := map[string]catalogue.Status{
		"hash/md5":                   catalogue.StatusWeakNow,
		"hash/sha1":                  catalogue.StatusWeakNow,
		"sig/rsa-1024":               catalogue.StatusWeakNow,
		"sig/rsa-2048":               catalogue.StatusVulnerable,
		"sig/ecdsa-p256":             catalogue.StatusVulnerable,
		"sig/ed25519":                catalogue.StatusVulnerable,
		"sig/ml-dsa-65":              catalogue.StatusSafe,
		"sym/3des":                   catalogue.StatusWeakNow,
		"hybrid/x25519-mlkem768":     catalogue.StatusHybrid,
		"hybrid/ssh-mlkem768-x25519": catalogue.StatusHybrid,
		"proto/tls-1.0":              catalogue.StatusWeakNow,
		"proto/tls-1.1":              catalogue.StatusWeakNow,
		"proto/tls-1.3":              catalogue.StatusHybrid,
		"lib/go":                     catalogue.StatusHybrid,
		"lib/nodejs":                 catalogue.StatusHybrid,
	}
	for id, wantStatus := range requiredIDs {
		got, ok := byID[id]
		if !ok {
			t.Errorf("missing expected catalogue ID %q", id)
			continue
		}
		if got != wantStatus {
			t.Errorf("catalogue ID %q status = %q, want %q", id, got, wantStatus)
		}
	}

	// Verify all output formats never leak private key bytes or forbidden wording.
	tbl := output.FormatTable(res, false)
	jsonOut, err := output.FormatJSON(res)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	sarifOut, err := output.FormatSARIF(res)
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}
	for name, body := range map[string]string{
		"table": tbl,
		"json":  string(jsonOut),
		"sarif": string(sarifOut),
	} {
		if strings.Contains(body, keySecretPrefix) {
			t.Fatalf("CRITICAL: private key material leaked into %s output", name)
		}
		if strings.Contains(strings.ToLower(body), "quantum-proof") {
			t.Fatalf("forbidden phrase 'quantum-proof' appeared in %s output", name)
		}
	}

	// Verify CBOM 1.6 and 1.7 write -> read round-trip produces the exact same asset inventory.
	for _, specVer := range []string{cbom.SpecVersion16, cbom.SpecVersion17} {
		rawCBOM, err := cbom.WriteCBOM(res, specVer)
		if err != nil {
			t.Fatalf("WriteCBOM(%s): %v", specVer, err)
		}
		if strings.Contains(string(rawCBOM), keySecretPrefix) {
			t.Fatalf("CRITICAL: private key material leaked into CBOM %s", specVer)
		}
		reimported, err := cbom.ReadCBOM(rawCBOM, runner.Catalogue(), now)
		if err != nil {
			t.Fatalf("ReadCBOM(%s): %v", specVer, err)
		}
		if len(reimported.Assets) != len(res.Assets) {
			t.Fatalf("CBOM %s round-trip asset count = %d, want %d", specVer, len(reimported.Assets), len(res.Assets))
		}
		for i := range res.Assets {
			if reimported.Assets[i].ID != res.Assets[i].ID {
				t.Errorf("CBOM %s asset[%d] fingerprint = %q, want %q", specVer, i, reimported.Assets[i].ID, res.Assets[i].ID)
			}
			if reimported.Assets[i].QuantumStatus != res.Assets[i].QuantumStatus {
				t.Errorf("CBOM %s asset[%d] status = %q, want %q", specVer, i, reimported.Assets[i].QuantumStatus, res.Assets[i].QuantumStatus)
			}
		}
	}
}

func TestRunnerRejectsCIDRTarget(t *testing.T) {
	runner, err := scan.NewRunner(scan.Options{
		Targets: []string{"10.0.0.0/24"},
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	_, err = runner.Run(context.Background())
	if !errors.Is(err, netprobe.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for CIDR target, got %v", err)
	}
}

func startInProcessTLS(t *testing.T, cfg *tls.Config) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func startInProcessSSH(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	pkt := makeSSHTestPacket()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = conn.Write(pkt)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func makeSSHTestPacket() []byte {
	payload := make([]byte, 0, 256)
	payload = append(payload, 20)
	payload = append(payload, make([]byte, 16)...)
	appendList := func(s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, s...)
	}
	appendList("mlkem768x25519-sha256,curve25519-sha256")
	appendList("ssh-ed25519,rsa-sha2-256")
	appendList("aes256-gcm@openssh.com")
	appendList("aes256-gcm@openssh.com")
	appendList("hmac-sha2-256")
	appendList("hmac-sha2-256")
	appendList("none")
	appendList("none")
	appendList("")
	appendList("")
	payload = append(payload, 0, 0, 0, 0, 0)

	padLen := 8 - ((len(payload) + 5) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	pkt := make([]byte, 0, 4+int(pktLen))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], pktLen)
	pkt = append(pkt, lenBuf[:]...)
	pkt = append(pkt, byte(padLen))
	pkt = append(pkt, payload...)
	pkt = append(pkt, make([]byte, padLen)...)
	return pkt
}

// Package netprobe tests verify strict scope-guard rejection of ranges/unlisted
// hosts and live probing against in-process hybrid TLS, classical-only TLS, and
// mock SSH_MSG_KEXINIT servers.
package netprobe_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/netprobe"
)

func TestScopeGuardRejectsRangesAndUnlisted(t *testing.T) {
	badTargets := []string{
		"10.0.0.0/24",
		"10.0.0.1-10.0.0.50",
		"*.example.com:443",
		"host1:443,host2:443",
		"",
	}
	for _, target := range badTargets {
		if _, err := netprobe.NewScopeGuard([]string{target}, 0); !errors.Is(err, netprobe.ErrScopeViolation) {
			t.Errorf("expected ErrScopeViolation for %q, got %v", target, err)
		}
	}

	sg, err := netprobe.NewScopeGuard([]string{"127.0.0.1:8443"}, 0)
	if err != nil {
		t.Fatalf("NewScopeGuard valid target failed: %v", err)
	}
	if err := sg.Check("127.0.0.1:8443"); err != nil {
		t.Fatalf("expected allow-listed host to pass: %v", err)
	}
	if err := sg.Check("127.0.0.1:9443"); !errors.Is(err, netprobe.ErrScopeViolation) {
		t.Fatalf("expected unlisted host to fail with ErrScopeViolation, got %v", err)
	}
}

func TestProbeTLSHybridAndClassicalServers(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	cert := makeSelfSignedTLSCert(t, now)

	// 1. Hybrid-capable TLS 1.3 server (default Go CurvePreferences includes X25519MLKEM768).
	hybridAddr, stopHybrid := startTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	defer stopHybrid()

	// 2. Classical-only TLS server (forces X25519/P-256 only).
	classicalAddr, stopClassical := startTestTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	defer stopClassical()

	sg, err := netprobe.NewScopeGuard([]string{hybridAddr, classicalAddr}, 0)
	if err != nil {
		t.Fatalf("NewScopeGuard: %v", err)
	}

	hRes, err := netprobe.ProbeTLS(context.Background(), hybridAddr, netprobe.TLSOptions{
		Scope:              sg,
		Timeout:            3 * time.Second,
		InsecureSkipVerify: true,
	}, cat, now)
	if err != nil {
		t.Fatalf("ProbeTLS hybrid: %v", err)
	}
	if hRes.Connection.NegotiatedKexID != "hybrid/x25519-mlkem768" || hRes.Connection.NegotiatedKexStatus != catalogue.StatusHybrid {
		t.Fatalf("expected hybrid X25519MLKEM768 negotiation, got %+v", hRes.Connection)
	}
	if hRes.Connection.EvidenceLevel != model.EvidenceObserved {
		t.Fatalf("expected observed evidence on default connection, got %q", hRes.Connection.EvidenceLevel)
	}
	if len(hRes.Connection.CertChain) != 1 || hRes.Connection.CertChain[0].PublicKeyAlgorithm != "ECDSA-P256" {
		t.Fatalf("expected 1 ECDSA-P256 cert in chain, got %+v", hRes.Connection.CertChain)
	}

	cRes, err := netprobe.ProbeTLS(context.Background(), classicalAddr, netprobe.TLSOptions{
		Scope:              sg,
		Timeout:            3 * time.Second,
		InsecureSkipVerify: true,
	}, cat, now)
	if err != nil {
		t.Fatalf("ProbeTLS classical: %v", err)
	}
	if cRes.Connection.NegotiatedKexStatus != catalogue.StatusVulnerable {
		t.Fatalf("expected classical server KEX status vulnerable, got %+v", cRes.Connection)
	}
	var sawTestedClassical bool
	for _, a := range cRes.Assets {
		if a.EvidenceLevel == model.EvidenceTested && a.CatalogueID == "kex/x25519" {
			sawTestedClassical = true
		}
	}
	if !sawTestedClassical {
		t.Fatal("expected tested evidence asset for classical X25519 probe")
	}
}

func TestProbeSSHMockKexInitServer(t *testing.T) {
	cat, err := catalogue.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	addr, stop := startMockSSHServer(t)
	defer stop()

	sg, err := netprobe.NewScopeGuard([]string{addr}, 0)
	if err != nil {
		t.Fatalf("NewScopeGuard: %v", err)
	}

	res, err := netprobe.ProbeSSH(context.Background(), addr, netprobe.SSHOptions{
		Scope:   sg,
		Timeout: 3 * time.Second,
	}, cat, now)
	if err != nil {
		t.Fatalf("ProbeSSH: %v", err)
	}
	if res.Connection.EvidenceLevel != model.EvidenceObserved {
		t.Fatalf("expected observed evidence, got %q", res.Connection.EvidenceLevel)
	}
	if res.Connection.NegotiatedKex != "mlkem768x25519-sha256" || res.Connection.NegotiatedKexStatus != catalogue.StatusHybrid {
		t.Fatalf("expected preferred hybrid SSH KEX, got %+v", res.Connection)
	}
	found := map[string]catalogue.Status{}
	for _, a := range res.Assets {
		if a.CatalogueID != "" {
			found[a.CatalogueID] = a.QuantumStatus
		}
	}
	if found["hybrid/ssh-mlkem768-x25519"] != catalogue.StatusHybrid {
		t.Errorf("missing hybrid/ssh-mlkem768-x25519 in SSH assets: %+v", found)
	}
	if found["hybrid/ssh-sntrup761-x25519"] != catalogue.StatusHybrid {
		t.Errorf("missing hybrid/ssh-sntrup761-x25519 in SSH assets: %+v", found)
	}
	if found["sig/ed25519"] != catalogue.StatusVulnerable {
		t.Errorf("missing sig/ed25519 in SSH assets: %+v", found)
	}
}

func makeSelfSignedTLSCert(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startTestTLSServer(t *testing.T, cfg *tls.Config) (string, func()) {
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

func startMockSSHServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	pkt := buildMockKexInitPacket(
		[]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
		[]string{"ssh-ed25519", "rsa-sha2-256"},
		[]string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		[]string{"hmac-sha2-256"},
	)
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

func buildMockKexInitPacket(kex, hostKeys, ciphers, macs []string) []byte {
	payload := make([]byte, 0, 256)
	payload = append(payload, 20)                  // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...) // cookie

	appendList := func(items []string) {
		s := strings.Join(items, ",")
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, s...)
	}
	appendList(kex)
	appendList(hostKeys)
	appendList(ciphers) // c2s
	appendList(ciphers) // s2c
	appendList(macs)    // c2s
	appendList(macs)    // s2c
	appendList([]string{"none"})
	appendList([]string{"none"})
	appendList(nil)
	appendList(nil)
	payload = append(payload, 0)          // first_kex_packet_follows
	payload = append(payload, 0, 0, 0, 0) // reserved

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

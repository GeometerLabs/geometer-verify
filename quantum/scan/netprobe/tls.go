// Package netprobe provides a pure-Go TLS live probe using crypto/tls to observe
// default handshake negotiation, test hybrid and classical key exchange groups
// individually, and extract peer certificate chain metadata.
package netprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/certs"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

// TLSOptions controls live TLS probing behavior.
type TLSOptions struct {
	Scope              *ScopeGuard
	Timeout            time.Duration
	ServerName         string
	InsecureSkipVerify bool
	RedactSubjects     bool
	SkipGroupProbes    bool
}

// TLSProbeResult holds the connection summary, classified assets, and warnings
// produced by probing a single TLS endpoint.
type TLSProbeResult struct {
	Connection model.Connection
	Assets     []model.Asset
	Warnings   []string
}

var probedTLSGroups = []tls.CurveID{
	tls.X25519MLKEM768,     // 4588
	tls.SecP256r1MLKEM768,  // 4587
	tls.SecP384r1MLKEM1024, // 4589
	tls.X25519,             // 29
	tls.CurveP256,          // 23
	tls.CurveP384,          // 24
}

// ProbeTLS connects to an allow-listed host:port over TLS, records the default
// negotiated parameters (evidence: observed), and tests individual hybrid and
// classical groups (evidence: tested).
func ProbeTLS(ctx context.Context, hostPort string, opts TLSOptions, cat *catalogue.Catalogue, at time.Time) (TLSProbeResult, error) {
	var res TLSProbeResult
	if err := opts.Scope.Check(hostPort); err != nil {
		return res, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}

	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		hostPort = net.JoinHostPort(host, "443")
	}
	serverName := opts.ServerName
	if serverName == "" && net.ParseIP(host) == nil {
		serverName = host
	}

	// 1. Default handshake (evidence level: observed).
	defaultCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		MinVersion:         tls.VersionTLS10,
	}
	state, err := dialTLS(ctx, hostPort, opts.Timeout, opts.Scope, defaultCfg)
	if err != nil {
		return res, fmt.Errorf("netprobe: tls handshake %s: %w", hostPort, err)
	}

	verName, verCatID := tlsVersionInfo(state.Version)
	kexCL, kexErr := cat.LookupTLSGroup(uint16(state.CurveID), at)
	if kexErr != nil {
		res.Warnings = append(res.Warnings, kexErr.Error())
	}
	kexName := curveIDName(state.CurveID)
	if state.CurveID == 0 {
		kexName = "RSA-KEX"
		if cl, err := cat.Lookup("kex/rsa-key-transport", at); err == nil {
			kexCL = cl
		}
	}

	cipherName := tls.CipherSuiteName(state.CipherSuite)
	conn := model.Connection{
		Source:              "tls",
		Target:              hostPort,
		Protocol:            "tls",
		ProtocolVersion:     verName,
		NegotiatedKex:       kexName,
		NegotiatedKexID:     kexCL.Algorithm.ID,
		NegotiatedKexStatus: kexCL.QuantumStatus,
		CipherSuite:         cipherName,
		EvidenceLevel:       model.EvidenceObserved,
	}

	// Emit observed protocol asset.
	if verCL, err := cat.Lookup(verCatID, at); err == nil {
		res.Assets = append(res.Assets, model.AssetFromClassification(verName, model.AssetProtocol, verCL, model.EvidenceObserved, "tls", model.Occurrence{
			Endpoint: hostPort,
			Symbol:   "tls.Version",
			Detail:   "negotiated TLS protocol version",
		}))
	}

	// Emit observed negotiated KEX asset.
	res.Assets = append(res.Assets, model.AssetFromClassification(kexName, model.AssetAlgorithm, kexCL, model.EvidenceObserved, "tls", model.Occurrence{
		Endpoint: hostPort,
		Symbol:   "tls.CurveID",
		Detail:   fmt.Sprintf("negotiated default key exchange (codepoint %d)", uint16(state.CurveID)),
	}))

	// Emit observed symmetric cipher from cipher suite.
	if symID := cipherSuiteToSymmetricID(cipherName); symID != "" {
		if symCL, err := cat.Lookup(symID, at); err == nil {
			res.Assets = append(res.Assets, model.AssetFromClassification(cipherName, model.AssetAlgorithm, symCL, model.EvidenceObserved, "tls", model.Occurrence{
				Endpoint: hostPort,
				Symbol:   "tls.CipherSuite",
				Detail:   "negotiated TLS cipher suite",
			}))
		}
	}

	// Analyze full peer certificate chain.
	for i, cert := range state.PeerCertificates {
		assets, ci, err := certs.AnalyzeX509Cert(cert, certs.Options{RedactSubjects: opts.RedactSubjects}, cat, at, model.Occurrence{
			Endpoint: hostPort,
			Symbol:   fmt.Sprintf("tls.PeerCertificates[%d]", i),
			Detail:   fmt.Sprintf("TLS peer certificate chain index %d", i),
		}, "tls")
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			continue
		}
		if i == 0 {
			conn.NegotiatedSig = ci.PublicKeyAlgorithm
		}
		conn.CertChain = append(conn.CertChain, ci)
		res.Assets = append(res.Assets, assets...)
	}

	// 2. Forced per-group probes (evidence level: tested).
	if !opts.SkipGroupProbes {
		for _, grp := range probedTLSGroups {
			grpName := curveIDName(grp)
			conn.OfferedGroups = append(conn.OfferedGroups, grpName)

			probeCfg := &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: opts.InsecureSkipVerify,
				MinVersion:         tls.VersionTLS12,
				CurvePreferences:   []tls.CurveID{grp},
			}
			// Hybrid groups require TLS 1.3.
			if grp == tls.X25519MLKEM768 || grp == tls.SecP256r1MLKEM768 || grp == tls.SecP384r1MLKEM1024 {
				probeCfg.MinVersion = tls.VersionTLS13
			}
			st, err := dialTLS(ctx, hostPort, opts.Timeout, opts.Scope, probeCfg)
			if err != nil {
				continue
			}
			if st.CurveID == grp {
				conn.SupportedGroups = append(conn.SupportedGroups, grpName)
				cl, clErr := cat.LookupTLSGroup(uint16(grp), at)
				if clErr != nil {
					res.Warnings = append(res.Warnings, clErr.Error())
					continue
				}
				res.Assets = append(res.Assets, model.AssetFromClassification(grpName, model.AssetAlgorithm, cl, model.EvidenceTested, "tls", model.Occurrence{
					Endpoint: hostPort,
					Symbol:   "tls.CurvePreferences.probe",
					Detail:   fmt.Sprintf("server accepted forced offer of %s (codepoint %d)", grpName, uint16(grp)),
				}))
			}
		}

		// Probe legacy TLS 1.0 / 1.1 acceptance (tested evidence).
		for _, legacy := range []struct {
			ver   uint16
			name  string
			catID string
		}{
			{tls.VersionTLS10, "TLS 1.0", "proto/tls-1.0"},
			{tls.VersionTLS11, "TLS 1.1", "proto/tls-1.1"},
		} {
			probeCfg := &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: opts.InsecureSkipVerify,
				MinVersion:         legacy.ver,
				MaxVersion:         legacy.ver,
			}
			if st, err := dialTLS(ctx, hostPort, opts.Timeout, opts.Scope, probeCfg); err == nil && st.Version == legacy.ver {
				if cl, clErr := cat.Lookup(legacy.catID, at); clErr == nil {
					res.Assets = append(res.Assets, model.AssetFromClassification(legacy.name, model.AssetProtocol, cl, model.EvidenceTested, "tls", model.Occurrence{
						Endpoint: hostPort,
						Symbol:   "tls.Version.probe",
						Detail:   "server accepted forced legacy " + legacy.name + " handshake",
					}))
				}
			}
		}
	}

	res.Connection = conn
	return res, nil
}

func dialTLS(ctx context.Context, hostPort string, timeout time.Duration, scope *ScopeGuard, cfg *tls.Config) (tls.ConnectionState, error) {
	if err := scope.Wait(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
	}
	rawConn, err := dialer.DialContext(probeCtx, "tcp", hostPort)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = rawConn.Close() }()

	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, fmt.Errorf("unexpected connection type %T", rawConn)
	}
	return tlsConn.ConnectionState(), nil
}

func tlsVersionInfo(v uint16) (name, catID string) {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0", "proto/tls-1.0"
	case tls.VersionTLS11:
		return "TLS 1.1", "proto/tls-1.1"
	case tls.VersionTLS12:
		return "TLS 1.2", "proto/tls-1.2"
	case tls.VersionTLS13:
		return "TLS 1.3", "proto/tls-1.3"
	default:
		return fmt.Sprintf("TLS 0x%04x", v), ""
	}
}

func curveIDName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "CurveP256"
	case tls.CurveP384:
		return "CurveP384"
	case tls.CurveP521:
		return "CurveP521"
	default:
		return id.String()
	}
}

func cipherSuiteToSymmetricID(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "AES_256_GCM"):
		return "sym/aes-256-gcm"
	case strings.Contains(u, "AES_128_GCM"):
		return "sym/aes-128-gcm"
	case strings.Contains(u, "CHACHA20_POLY1305"):
		return "sym/chacha20-poly1305"
	case strings.Contains(u, "3DES"):
		return "sym/3des"
	case strings.Contains(u, "RC4"):
		return "sym/rc4"
	case strings.Contains(u, "AES_256_CBC"):
		return "sym/aes-256-cbc"
	case strings.Contains(u, "AES_128_CBC"):
		return "sym/aes-128-cbc"
	default:
		return ""
	}
}

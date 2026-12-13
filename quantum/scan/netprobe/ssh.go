// Package netprobe provides a pure-Go SSH live probe that performs the RFC 4253
// version banner exchange and parses the server's binary SSH_MSG_KEXINIT packet
// (type 20) using only the Go standard library.
package netprobe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const (
	sshClientBanner     = "SSH-2.0-GeometerQuantumScan\r\n"
	sshMsgKexInit       = 20
	maxSSHPacketBytes   = 64 * 1024
	maxSSHBannerLines   = 32
	sshCookieBytes      = 16
	sshMinKexInitHeader = 1 + sshCookieBytes
)

// SSHOptions controls live SSH probing behavior.
type SSHOptions struct {
	Scope   *ScopeGuard
	Timeout time.Duration
}

// SSHKexInit holds the parsed name-lists from an RFC 4253 SSH_MSG_KEXINIT packet.
type SSHKexInit struct {
	ServerBanner          string
	KexAlgorithms         []string
	ServerHostKeyAlgos    []string
	EncryptionClientToSrv []string
	EncryptionSrvToClient []string
	MACClientToSrv        []string
	MACSrvToClient        []string
}

// SSHProbeResult holds the connection summary, parsed KEXINIT, classified assets,
// and warnings produced by probing a single SSH endpoint.
type SSHProbeResult struct {
	Connection model.Connection
	KexInit    SSHKexInit
	Assets     []model.Asset
	Warnings   []string
}

// ProbeSSH connects to an allow-listed SSH host:port, exchanges version banners,
// reads the server's SSH_MSG_KEXINIT binary packet, and classifies all advertised
// key exchange, host key, cipher, and MAC algorithms (evidence: observed).
func ProbeSSH(ctx context.Context, hostPort string, opts SSHOptions, cat *catalogue.Catalogue, at time.Time) (SSHProbeResult, error) {
	var res SSHProbeResult
	if err := opts.Scope.Check(hostPort); err != nil {
		return res, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		hostPort = net.JoinHostPort(hostPort, "22")
	}

	if err := opts.Scope.Wait(ctx); err != nil {
		return res, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: opts.Timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", hostPort)
	if err != nil {
		return res, fmt.Errorf("netprobe: ssh dial %s: %w", hostPort, err)
	}
	defer func() { _ = conn.Close() }()

	deadline, ok := probeCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(opts.Timeout)
	}
	_ = conn.SetDeadline(deadline)

	// Send client identification banner first (RFC 4253 allows simultaneous exchange).
	if _, err := io.WriteString(conn, sshClientBanner); err != nil {
		return res, fmt.Errorf("netprobe: ssh send banner: %w", err)
	}

	br := bufio.NewReaderSize(conn, 8192)
	serverBanner, err := readSSHBanner(br)
	if err != nil {
		return res, fmt.Errorf("netprobe: ssh read banner: %w", err)
	}

	payload, err := readSSHPacketPayload(br)
	if err != nil {
		return res, fmt.Errorf("netprobe: ssh read KEXINIT packet: %w", err)
	}

	kexInit, err := ParseKexInitPayload(payload)
	if err != nil {
		return res, fmt.Errorf("netprobe: ssh parse KEXINIT: %w", err)
	}
	kexInit.ServerBanner = serverBanner
	res.KexInit = kexInit

	enc := unionStrings(kexInit.EncryptionClientToSrv, kexInit.EncryptionSrvToClient)
	macs := unionStrings(kexInit.MACClientToSrv, kexInit.MACSrvToClient)

	preferredKex := ""
	preferredKexID := ""
	preferredKexStatus := catalogue.StatusUnknown
	if len(kexInit.KexAlgorithms) > 0 {
		preferredKex = kexInit.KexAlgorithms[0]
		if cl, err := cat.LookupSSHKex(preferredKex, at); err == nil {
			preferredKexID = cl.Algorithm.ID
			preferredKexStatus = cl.QuantumStatus
		}
	}

	res.Connection = model.Connection{
		Source:               "ssh",
		Target:               hostPort,
		Protocol:             "ssh",
		ProtocolVersion:      serverBanner,
		NegotiatedKex:        preferredKex,
		NegotiatedKexID:      preferredKexID,
		NegotiatedKexStatus:  preferredKexStatus,
		SupportedKex:         kexInit.KexAlgorithms,
		HostKeyAlgorithms:    kexInit.ServerHostKeyAlgos,
		EncryptionAlgorithms: enc,
		MACAlgorithms:        macs,
		EvidenceLevel:        model.EvidenceObserved,
	}

	// Emit SSH protocol asset.
	if cl, err := cat.Lookup("proto/ssh-2.0", at); err == nil {
		res.Assets = append(res.Assets, model.AssetFromClassification("SSH-2.0", model.AssetProtocol, cl, model.EvidenceObserved, "ssh", model.Occurrence{
			Endpoint: hostPort,
			Symbol:   "ssh.banner",
			Detail:   serverBanner,
		}))
	}

	// Classify each advertised algorithm from KEXINIT.
	for _, kex := range kexInit.KexAlgorithms {
		if strings.HasPrefix(kex, "ext-info-") || strings.HasPrefix(kex, "kex-strict-") {
			continue
		}
		cl, err := cat.LookupSSHKex(kex, at)
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			continue
		}
		if !cl.Found {
			if cl2, err2 := cat.Lookup(kex, at); err2 == nil {
				cl = cl2
			}
		}
		res.Assets = append(res.Assets, model.AssetFromClassification(kex, model.AssetAlgorithm, cl, model.EvidenceObserved, "ssh", model.Occurrence{
			Endpoint: hostPort,
			Symbol:   "ssh.kex_algorithms",
			Detail:   "advertised in SSH_MSG_KEXINIT",
		}))
	}

	for _, hk := range kexInit.ServerHostKeyAlgos {
		cl, err := cat.LookupSSHHostKey(hk, at)
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			continue
		}
		if !cl.Found {
			if cl2, err2 := cat.Lookup(hk, at); err2 == nil {
				cl = cl2
			}
		}
		res.Assets = append(res.Assets, model.AssetFromClassification(hk, model.AssetAlgorithm, cl, model.EvidenceObserved, "ssh", model.Occurrence{
			Endpoint: hostPort,
			Symbol:   "ssh.server_host_key_algorithms",
			Detail:   "advertised in SSH_MSG_KEXINIT",
		}))
	}

	for _, c := range enc {
		cl, err := cat.Lookup(c, at)
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			continue
		}
		res.Assets = append(res.Assets, model.AssetFromClassification(c, model.AssetAlgorithm, cl, model.EvidenceObserved, "ssh", model.Occurrence{
			Endpoint: hostPort,
			Symbol:   "ssh.encryption_algorithms",
			Detail:   "advertised in SSH_MSG_KEXINIT",
		}))
	}

	for _, m := range macs {
		cl, err := cat.Lookup(m, at)
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			continue
		}
		res.Assets = append(res.Assets, model.AssetFromClassification(m, model.AssetAlgorithm, cl, model.EvidenceObserved, "ssh", model.Occurrence{
			Endpoint: hostPort,
			Symbol:   "ssh.mac_algorithms",
			Detail:   "advertised in SSH_MSG_KEXINIT",
		}))
	}

	return res, nil
}

func readSSHBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < maxSSHBannerLines; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
		}
	}
	return "", errors.New("server did not send SSH identification string")
}

func readSSHPacketPayload(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := uint32(hdr[4])
	if pktLen < 2 || pktLen > maxSSHPacketBytes {
		return nil, fmt.Errorf("invalid SSH packet length %d", pktLen)
	}
	if padLen+1 >= pktLen {
		return nil, fmt.Errorf("invalid SSH padding length %d for packet length %d", padLen, pktLen)
	}
	bodyLen := pktLen - 1
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	payloadLen := bodyLen - padLen
	return body[:payloadLen], nil
}

// ParseKexInitPayload decodes an RFC 4253 Section 7.1 SSH_MSG_KEXINIT payload.
func ParseKexInitPayload(payload []byte) (SSHKexInit, error) {
	var out SSHKexInit
	if len(payload) < sshMinKexInitHeader {
		return out, fmt.Errorf("KEXINIT payload too short (%d bytes)", len(payload))
	}
	if payload[0] != sshMsgKexInit {
		return out, fmt.Errorf("expected SSH_MSG_KEXINIT (%d), got message type %d", sshMsgKexInit, payload[0])
	}
	rest := payload[sshMinKexInitHeader:]

	readNameList := func() ([]string, error) {
		if len(rest) < 4 {
			return nil, errors.New("truncated SSH name-list length")
		}
		n := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(len(rest)) < uint64(n) {
			return nil, errors.New("truncated SSH name-list body")
		}
		raw := string(rest[:n])
		rest = rest[n:]
		if raw == "" {
			return nil, nil
		}
		parts := strings.Split(raw, ",")
		clean := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				clean = append(clean, t)
			}
		}
		return clean, nil
	}

	var err error
	if out.KexAlgorithms, err = readNameList(); err != nil {
		return out, err
	}
	if out.ServerHostKeyAlgos, err = readNameList(); err != nil {
		return out, err
	}
	if out.EncryptionClientToSrv, err = readNameList(); err != nil {
		return out, err
	}
	if out.EncryptionSrvToClient, err = readNameList(); err != nil {
		return out, err
	}
	if out.MACClientToSrv, err = readNameList(); err != nil {
		return out, err
	}
	if out.MACSrvToClient, err = readNameList(); err != nil {
		return out, err
	}
	return out, nil
}

func unionStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	return out
}

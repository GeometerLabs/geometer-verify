// Package certs scans certificate, key, and keystore files (.pem, .crt, .cer,
// .der, .pub, .key, .jks, .p12, .pfx) and extracts cryptographic metadata using
// only the Go standard library.
// Private key material is strictly redacted: key bytes are never retained or emitted.
package certs

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const maxCertFileBytes = 4 * 1024 * 1024

// Options configures certificate and key scanning behavior.
type Options struct {
	RedactSubjects bool
}

// Result holds assets and warnings collected by the certificate scanner.
type Result struct {
	Assets   []model.Asset
	Warnings []string
}

var certExtensions = map[string]bool{
	".pem": true,
	".crt": true,
	".cer": true,
	".der": true,
	".pub": true,
	".key": true,
	".jks": true,
	".p12": true,
	".pfx": true,
}

// ScanPath walks root (file or directory) and inspects supported certificate and key files.
func ScanPath(root string, cat *catalogue.Catalogue, at time.Time, opts Options) (Result, error) {
	var res Result
	info, err := os.Stat(root)
	if err != nil {
		return res, fmt.Errorf("certs: stat %q: %w", root, err)
	}
	if !info.IsDir() {
		if err := scanFile(root, root, cat, at, opts, &res); err != nil {
			res.Warnings = append(res.Warnings, err.Error())
		}
		return res, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("certs: walk %s: %v", path, walkErr))
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".hg", ".svn":
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if !certExtensions[ext] {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		if err := scanFile(path, filepath.ToSlash(rel), cat, at, opts, &res); err != nil {
			res.Warnings = append(res.Warnings, err.Error())
		}
		return nil
	})
	return res, err
}

func scanFile(path, displayPath string, cat *catalogue.Catalogue, at time.Time, opts Options, res *Result) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("certs: stat %s: %w", displayPath, err)
	}
	if fi.Size() > maxCertFileBytes || fi.Size() == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("certs: read %s: %w", displayPath, err)
	}

	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".jks":
		jksRes, err := parseJKSWithOptions(data, displayPath, cat, at, opts)
		res.Assets = append(res.Assets, jksRes.Assets...)
		res.Warnings = append(res.Warnings, jksRes.Warnings...)
		return err
	case ".p12", ".pfx":
		p12Res, err := parsePKCS12WithOptions(data, displayPath, cat, at, opts)
		res.Assets = append(res.Assets, p12Res.Assets...)
		res.Warnings = append(res.Warnings, p12Res.Warnings...)
		return err
	case ".pub":
		if parseSSHPublicKeyFile(data, displayPath, cat, at, res) {
			return nil
		}
	}

	// Scan for PEM blocks first.
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		scanPEMData(data, displayPath, cat, at, opts, res)
		return nil
	}

	// Fallback: raw DER-encoded X.509 certificate (.der, .cer, .crt).
	if ext == ".der" || ext == ".cer" || ext == ".crt" {
		cert, err := x509.ParseCertificate(data)
		if err == nil {
			assets, _, err := AnalyzeX509Cert(cert, opts, cat, at, model.Occurrence{
				File:   displayPath,
				Line:   1,
				Symbol: "x509.Certificate",
				Detail: "DER certificate",
			}, "certs")
			if err != nil {
				return err
			}
			res.Assets = append(res.Assets, assets...)
			return nil
		}
	}

	// Fallback: check if a .key file contains raw private key markers without standard PEM decoding.
	if ext == ".key" {
		res.Warnings = append(res.Warnings, fmt.Sprintf("private key file detected and content redacted: %s", displayPath))
		asset := model.Asset{
			Name:               "private-key-file",
			AssetType:          model.AssetKeyMaterial,
			QuantumStatus:      catalogue.StatusUnknown,
			EvidenceLevel:      model.EvidenceObserved,
			Scanner:            "certs",
			PrivateKeyRedacted: true,
			Metadata:           map[string]string{"key_type": "unknown-private-key"},
			Occurrences: []model.Occurrence{
				{
					File:   displayPath,
					Line:   1,
					Symbol: "PRIVATE_KEY",
					Detail: "private key bytes redacted; metadata only",
				},
			},
		}
		asset.ID = asset.Fingerprint()
		res.Assets = append(res.Assets, asset)
	}
	return nil
}

func scanPEMData(data []byte, displayPath string, cat *catalogue.Catalogue, at time.Time, opts Options, res *Result) {
	rest := data
	decodedAny := false
	for len(rest) > 0 {
		blockStart := bytes.Index(rest, []byte("-----BEGIN "))
		if blockStart < 0 {
			break
		}
		lineNum := 1 + bytes.Count(data[:len(data)-len(rest)+blockStart], []byte("\n"))
		block, next := pem.Decode(rest)
		if block == nil {
			// Check raw header line in case PEM block is malformed/truncated private key.
			lineEnd := bytes.IndexByte(rest[blockStart:], '\n')
			var headerLine string
			if lineEnd > 0 {
				headerLine = string(rest[blockStart : blockStart+lineEnd])
			} else {
				headerLine = string(rest[blockStart:])
			}
			if isPrivateKeyHeader(headerLine) {
				recordRedactedPrivateKey(headerLine, displayPath, lineNum, cat, at, res)
			}
			break
		}
		decodedAny = true
		rest = next

		blockType := strings.ToUpper(strings.TrimSpace(block.Type))
		if isPrivateKeyHeader(blockType) {
			// Zero out decoded bytes immediately and never retain or log them.
			clear(block.Bytes)
			recordRedactedPrivateKey(blockType, displayPath, lineNum, cat, at, res)
			continue
		}

		switch blockType {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: failed to parse X.509 certificate in %s:%d: %v", displayPath, lineNum, err))
				continue
			}
			assets, _, err := AnalyzeX509Cert(cert, opts, cat, at, model.Occurrence{
				File:   displayPath,
				Line:   lineNum,
				Symbol: "x509.Certificate",
				Detail: fmt.Sprintf("PEM %s", block.Type),
			}, "certs")
			if err != nil {
				res.Warnings = append(res.Warnings, err.Error())
				continue
			}
			res.Assets = append(res.Assets, assets...)

		case "PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY":
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				if rsaPub, rsaErr := x509.ParsePKCS1PublicKey(block.Bytes); rsaErr == nil {
					pub = rsaPub
				} else {
					res.Warnings = append(res.Warnings, fmt.Sprintf("certs: failed to parse public key in %s:%d: %v", displayPath, lineNum, err))
					continue
				}
			}
			algID, name, bits := classifyPublicKey(pub, block.Bytes)
			cl, err := cat.Lookup(algID, at)
			if err != nil {
				res.Warnings = append(res.Warnings, err.Error())
				continue
			}
			asset := model.AssetFromClassification(name, model.AssetKeyMaterial, cl, model.EvidenceObserved, "certs", model.Occurrence{
				File:   displayPath,
				Line:   lineNum,
				Symbol: block.Type,
				Detail: fmt.Sprintf("public key (%d bits)", bits),
			})
			asset.KeySize = bits
			asset.ID = asset.Fingerprint()
			res.Assets = append(res.Assets, asset)
		}
	}
	if !decodedAny && bytes.Contains(bytes.ToUpper(data), []byte("PRIVATE KEY")) {
		recordRedactedPrivateKey("PRIVATE KEY", displayPath, 1, cat, at, res)
	}
}

func isPrivateKeyHeader(header string) bool {
	u := strings.ToUpper(header)
	return strings.Contains(u, "PRIVATE KEY")
}

func recordRedactedPrivateKey(header, displayPath string, lineNum int, cat *catalogue.Catalogue, at time.Time, res *Result) {
	keyType := "private-key"
	lookupName := ""
	u := strings.ToUpper(header)
	switch {
	case strings.Contains(u, "RSA"):
		keyType = "RSA PRIVATE KEY"
		lookupName = "sig/rsa-2048"
	case strings.Contains(u, "EC "):
		keyType = "EC PRIVATE KEY"
		lookupName = "sig/ecdsa-p256"
	case strings.Contains(u, "DSA"):
		keyType = "DSA PRIVATE KEY"
		lookupName = "sig/dsa"
	case strings.Contains(u, "OPENSSH"):
		keyType = "OPENSSH PRIVATE KEY"
	case strings.Contains(u, "ENCRYPTED"):
		keyType = "ENCRYPTED PRIVATE KEY"
	default:
		keyType = "PRIVATE KEY"
	}

	res.Warnings = append(res.Warnings, fmt.Sprintf("private key detected and redacted (%s): %s:%d (metadata only; key material never collected)", keyType, displayPath, lineNum))

	var cl catalogue.Classification
	if lookupName != "" {
		if c, err := cat.Lookup(lookupName, at); err == nil {
			cl = c
		}
	}
	if !cl.Found {
		cl = catalogue.Classification{
			Found:           false,
			QuantumStatus:   catalogue.StatusUnknown,
			ClassicalStatus: string(catalogue.StatusUnknown),
			EvaluatedAt:     at.UTC(),
		}
	}
	asset := model.AssetFromClassification(keyType, model.AssetKeyMaterial, cl, model.EvidenceObserved, "certs", model.Occurrence{
		File:   displayPath,
		Line:   lineNum,
		Symbol: keyType,
		Detail: "private key redacted; metadata only",
	})
	asset.PrivateKeyRedacted = true
	asset.Metadata = map[string]string{
		"key_type":             keyType,
		"private_key_redacted": "true",
	}
	asset.ID = asset.Fingerprint()
	res.Assets = append(res.Assets, asset)
}

// AnalyzeX509Cert extracts non-secret metadata and classified assets from a parsed
// X.509 certificate. Shared by both filesystem certificate scanning and live TLS probes.
func AnalyzeX509Cert(
	cert *x509.Certificate,
	opts Options,
	cat *catalogue.Catalogue,
	at time.Time,
	occ model.Occurrence,
	scanner string,
) ([]model.Asset, model.CertificateInfo, error) {
	sum := sha256.Sum256(cert.Raw)
	fpHex := hex.EncodeToString(sum[:])

	pubAlgID, pubAlgName, pubBits := classifyPublicKey(cert.PublicKey, cert.RawSubjectPublicKeyInfo)
	sigAlgID, sigAlgName := classifyX509SigAlg(cert.SignatureAlgorithm, cert.RawTBSCertificate)

	subjCN := cert.Subject.CommonName
	if subjCN == "" && len(cert.DNSNames) > 0 {
		subjCN = cert.DNSNames[0]
	}
	issuerCN := cert.Issuer.CommonName
	if opts.RedactSubjects {
		subjCN = "[redacted]"
		issuerCN = "[redacted]"
	}

	chainPos := "leaf"
	if cert.IsCA {
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			chainPos = "root"
		} else {
			chainPos = "intermediate"
		}
	}

	lifetimeDays := int(math.Round(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24.0))
	if lifetimeDays < 0 {
		lifetimeDays = 0
	}

	ci := model.CertificateInfo{
		SubjectCN:          subjCN,
		IssuerCN:           issuerCN,
		SerialNumber:       cert.SerialNumber.String(),
		PublicKeyAlgorithm: pubAlgName,
		PublicKeyBits:      pubBits,
		SignatureAlgorithm: sigAlgName,
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		TrustLifetimeDays:  lifetimeDays,
		SHA256Fingerprint:  fpHex,
		ChainPosition:      chainPos,
		IsCA:               cert.IsCA,
	}

	pubCL, err := cat.Lookup(pubAlgID, at)
	if err != nil {
		return nil, ci, err
	}

	certName := subjCN
	if certName == "" {
		certName = fmt.Sprintf("x509-%s", fpHex[:12])
	}
	certAsset := model.AssetFromClassification(certName, model.AssetCertificate, pubCL, model.EvidenceObserved, scanner, occ)
	certAsset.KeySize = pubBits
	certAsset.Certificate = &ci
	certAsset.Metadata = map[string]string{
		"chain_position":      chainPos,
		"signature_algorithm": sigAlgName,
	}
	certAsset.ID = certAsset.Fingerprint()

	assets := []model.Asset{certAsset}

	// Also emit the certificate's signature algorithm if distinct (for example SHA1WithRSA).
	if sigAlgID != "" && sigAlgID != pubAlgID {
		sigCL, err := cat.Lookup(sigAlgID, at)
		if err != nil {
			return nil, ci, err
		}
		sigOcc := occ
		sigOcc.Symbol = "x509.SignatureAlgorithm"
		sigOcc.Detail = fmt.Sprintf("certificate signature algorithm (%s)", sigAlgName)
		sigAsset := model.AssetFromClassification(sigAlgName, model.AssetAlgorithm, sigCL, model.EvidenceObserved, scanner, sigOcc)
		assets = append(assets, sigAsset)
	}

	return assets, ci, nil
}

type spkiHeader struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func classifyPublicKey(pub any, rawSPKI []byte) (catalogueID, displayName string, bits int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits = k.N.BitLen()
		switch {
		case bits < 2048:
			return "sig/rsa-1024", fmt.Sprintf("RSA-%d", bits), bits
		case bits < 3072:
			return "sig/rsa-2048", fmt.Sprintf("RSA-%d", bits), bits
		case bits < 4096:
			return "sig/rsa-3072", fmt.Sprintf("RSA-%d", bits), bits
		default:
			return "sig/rsa-4096", fmt.Sprintf("RSA-%d", bits), bits
		}
	case *ecdsa.PublicKey:
		bits = k.Curve.Params().BitSize
		switch bits {
		case 256:
			return "sig/ecdsa-p256", "ECDSA-P256", 256
		case 384:
			return "sig/ecdsa-p384", "ECDSA-P384", 384
		case 521:
			return "sig/ecdsa-p521", "ECDSA-P521", 521
		default:
			return "sig/ecdsa-p256", fmt.Sprintf("ECDSA-%d", bits), bits
		}
	case ed25519.PublicKey:
		return "sig/ed25519", "Ed25519", 256
	case *dsa.PublicKey:
		return "sig/dsa", "DSA", k.P.BitLen()
	}

	// Inspect SPKI OID for ML-DSA or other post-quantum / newer stdlib public keys.
	if len(rawSPKI) > 0 {
		var spki spkiHeader
		if _, err := asn1.Unmarshal(rawSPKI, &spki); err == nil {
			oid := spki.Algorithm.Algorithm.String()
			switch oid {
			case "2.16.840.1.101.3.4.3.17":
				return "sig/ml-dsa-44", "ML-DSA-44", 0
			case "2.16.840.1.101.3.4.3.18":
				return "sig/ml-dsa-65", "ML-DSA-65", 0
			case "2.16.840.1.101.3.4.3.19":
				return "sig/ml-dsa-87", "ML-DSA-87", 0
			case "1.3.101.113":
				return "sig/ed448", "Ed448", 456
			default:
				return oid, oid, 0
			}
		}
	}
	return "unknown", "UnknownPublicKey", 0
}

func classifyX509SigAlg(sa x509.SignatureAlgorithm, _ []byte) (catalogueID, displayName string) {
	name := sa.String()
	switch sa {
	case x509.MD5WithRSA:
		return "hash/md5", name
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return "hash/sha1", name
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS:
		return "sig/rsa-2048", name
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS:
		return "sig/rsa-3072", name
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS:
		return "sig/rsa-4096", name
	case x509.DSAWithSHA256:
		return "sig/dsa", name
	case x509.ECDSAWithSHA256:
		return "sig/ecdsa-p256", name
	case x509.ECDSAWithSHA384:
		return "sig/ecdsa-p384", name
	case x509.ECDSAWithSHA512:
		return "sig/ecdsa-p521", name
	case x509.PureEd25519:
		return "sig/ed25519", name
	}
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "MLDSA44") || strings.Contains(upper, "ML-DSA-44"):
		return "sig/ml-dsa-44", "ML-DSA-44"
	case strings.Contains(upper, "MLDSA65") || strings.Contains(upper, "ML-DSA-65"):
		return "sig/ml-dsa-65", "ML-DSA-65"
	case strings.Contains(upper, "MLDSA87") || strings.Contains(upper, "ML-DSA-87"):
		return "sig/ml-dsa-87", "ML-DSA-87"
	default:
		return name, name
	}
}

func parseSSHPublicKeyFile(data []byte, displayPath string, cat *catalogue.Catalogue, at time.Time, res *Result) bool {
	lines := strings.Split(string(data), "\n")
	found := false
	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		keyType := fields[0]
		if !isSSHPublicKeyType(keyType) {
			continue
		}
		found = true
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		bits := 0
		lookupID := keyType
		if err == nil && keyType == "ssh-rsa" {
			bits = sshRSABitLen(blob)
			switch {
			case bits > 0 && bits < 2048:
				lookupID = "sig/rsa-1024"
			case bits >= 4096:
				lookupID = "sig/rsa-4096"
			case bits >= 3072:
				lookupID = "sig/rsa-3072"
			default:
				lookupID = "sig/rsa-2048"
			}
		}
		cl, err := cat.Lookup(lookupID, at)
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			continue
		}
		if !cl.Found {
			if hk, hkErr := cat.LookupSSHHostKey(keyType, at); hkErr == nil && hk.Found {
				cl = hk
			}
		}
		detail := fmt.Sprintf("SSH public key %s", keyType)
		if bits > 0 {
			detail = fmt.Sprintf("SSH public key %s (%d bits)", keyType, bits)
		}
		asset := model.AssetFromClassification(keyType, model.AssetKeyMaterial, cl, model.EvidenceObserved, "certs", model.Occurrence{
			File:   displayPath,
			Line:   idx + 1,
			Symbol: keyType,
			Detail: detail,
		})
		asset.KeySize = bits
		asset.ID = asset.Fingerprint()
		res.Assets = append(res.Assets, asset)
	}
	return found
}

func isSSHPublicKeyType(t string) bool {
	switch t {
	case "ssh-rsa", "ssh-dss", "ssh-ed25519",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
		return true
	default:
		return false
	}
}

// sshRSABitLen extracts the modulus bit length from an RFC 4253 ssh-rsa public key blob.
func sshRSABitLen(blob []byte) int {
	readStr := func(b []byte) ([]byte, []byte, bool) {
		if len(b) < 4 {
			return nil, nil, false
		}
		n := binary.BigEndian.Uint32(b[:4])
		if uint64(len(b)-4) < uint64(n) {
			return nil, nil, false
		}
		return b[4 : 4+n], b[4+n:], true
	}
	alg, rest, ok := readStr(blob)
	if !ok || string(alg) != "ssh-rsa" {
		return 0
	}
	_, rest, ok = readStr(rest) // e
	if !ok {
		return 0
	}
	nBytes, _, ok := readStr(rest) // n (mpint)
	if !ok || len(nBytes) == 0 {
		return 0
	}
	// Strip leading zero sign byte in SSH mpint encoding.
	for len(nBytes) > 0 && nBytes[0] == 0 {
		nBytes = nBytes[1:]
	}
	if len(nBytes) == 0 {
		return 0
	}
	msb := nBytes[0]
	topBits := 0
	for msb > 0 {
		topBits++
		msb >>= 1
	}
	return (len(nBytes)-1)*8 + topBits
}

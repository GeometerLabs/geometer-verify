// keystore.go implements Go-stdlib-only metadata inspection for Java KeyStore
// (.jks) and PKCS#12 (.p12 / .pfx) containers.
//
// Private key prohibition: encrypted or unencrypted private key blobs are NEVER
// decrypted, stored, logged, or emitted. JKS protectedPrivateKey blobs and
// PKCS#12 keyBag / pkcs8ShroudedKeyBag / encryptedContent payloads are zeroed
// in memory and skipped immediately; only X.509 certificate chains and
// non-secret container metadata (such as PKCS#12 MAC digest OIDs) are analyzed.
package certs

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const (
	jksMagic         uint32 = 0xFEEDFEED
	jksTagPrivateKey uint32 = 1
	jksTagTrusted    uint32 = 2
	maxJKSEntries           = 10000
	maxJKSCertChain         = 128

	oidPKCS7Data          = "1.2.840.113549.1.7.1"
	oidPKCS7EncryptedData = "1.2.840.113549.1.7.6"

	oidPKCS12KeyBag         = "1.2.840.113549.1.12.10.1.1"
	oidPKCS12ShroudedKeyBag = "1.2.840.113549.1.12.10.1.2"
	oidPKCS12CertBag        = "1.2.840.113549.1.12.10.1.3"
	oidPKCS12X509Cert       = "1.2.840.113549.1.9.22.1"
	oidPKCS9FriendlyName    = "1.2.840.113549.1.9.20"
)

type jksCursor struct {
	buf []byte
	off int
}

func (c *jksCursor) remaining() int {
	return len(c.buf) - c.off
}

func (c *jksCursor) readUint16() (uint16, error) {
	if c.remaining() < 2 {
		return 0, fmt.Errorf("unexpected EOF reading uint16 at offset %d", c.off)
	}
	v := binary.BigEndian.Uint16(c.buf[c.off : c.off+2])
	c.off += 2
	return v, nil
}

func (c *jksCursor) readUint32() (uint32, error) {
	if c.remaining() < 4 {
		return 0, fmt.Errorf("unexpected EOF reading uint32 at offset %d", c.off)
	}
	v := binary.BigEndian.Uint32(c.buf[c.off : c.off+4])
	c.off += 4
	return v, nil
}

func (c *jksCursor) readInt64() (int64, error) {
	if c.remaining() < 8 {
		return 0, fmt.Errorf("unexpected EOF reading int64 at offset %d", c.off)
	}
	v := int64(binary.BigEndian.Uint64(c.buf[c.off : c.off+8]))
	c.off += 8
	return v, nil
}

func (c *jksCursor) readUTF() (string, error) {
	n, err := c.readUint16()
	if err != nil {
		return "", err
	}
	if c.remaining() < int(n) {
		return "", fmt.Errorf("unexpected EOF reading UTF string of length %d at offset %d", n, c.off)
	}
	s := string(c.buf[c.off : c.off+int(n)])
	c.off += int(n)
	return s, nil
}

func (c *jksCursor) readBytes(n uint32) ([]byte, error) {
	if uint64(n) > uint64(c.remaining()) {
		return nil, fmt.Errorf("unexpected EOF reading %d bytes at offset %d", n, c.off)
	}
	end := c.off + int(n)
	b := c.buf[c.off:end]
	c.off = end
	return b, nil
}

// skipAndZero advances past n bytes while zeroing them in place so private key
// blobs are scrubbed immediately and never retained.
func (c *jksCursor) skipAndZero(n uint32) error {
	if uint64(n) > uint64(c.remaining()) {
		return fmt.Errorf("unexpected EOF skipping %d bytes at offset %d", n, c.off)
	}
	end := c.off + int(n)
	clear(c.buf[c.off:end])
	c.off = end
	return nil
}

// parseJKS parses a Java KeyStore (JKS) v1/v2 binary archive using only Go stdlib.
// Protected private key blobs in Tag 1 entries are zeroed and discarded immediately;
// only public X.509 certificate chains and Tag 2 trusted certificates are classified.
func parseJKS(data []byte, displayPath string, cat *catalogue.Catalogue, at time.Time) (Result, error) {
	return parseJKSWithOptions(data, displayPath, cat, at, Options{})
}

func parseJKSWithOptions(data []byte, displayPath string, cat *catalogue.Catalogue, at time.Time, opts Options) (Result, error) {
	var res Result
	if len(data) < 12 {
		return res, fmt.Errorf("certs: JKS file %s is too short (%d bytes)", displayPath, len(data))
	}
	cur := &jksCursor{buf: data}

	magic, err := cur.readUint32()
	if err != nil {
		return res, fmt.Errorf("certs: JKS %s: %w", displayPath, err)
	}
	if magic != jksMagic {
		return res, fmt.Errorf("certs: %s is not a valid JKS keystore (magic 0x%08x, want 0x%08x)", displayPath, magic, jksMagic)
	}

	version, err := cur.readUint32()
	if err != nil {
		return res, fmt.Errorf("certs: JKS %s: %w", displayPath, err)
	}
	if version != 1 && version != 2 {
		return res, fmt.Errorf("certs: JKS %s has unsupported version %d", displayPath, version)
	}

	entryCount, err := cur.readUint32()
	if err != nil {
		return res, fmt.Errorf("certs: JKS %s: %w", displayPath, err)
	}
	if entryCount > maxJKSEntries {
		return res, fmt.Errorf("certs: JKS %s declares %d entries (exceeds limit %d)", displayPath, entryCount, maxJKSEntries)
	}

	for entryIdx := uint32(0); entryIdx < entryCount; entryIdx++ {
		tag, err := cur.readUint32()
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s truncated at entry %d: %v", displayPath, entryIdx, err))
			break
		}

		switch tag {
		case jksTagPrivateKey:
			alias, err := cur.readUTF()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %d alias: %v", displayPath, entryIdx, err))
				return res, nil
			}
			tsMillis, err := cur.readInt64()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q timestamp: %v", displayPath, alias, err))
				return res, nil
			}
			keyLen, err := cur.readUint32()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q private key length: %v", displayPath, alias, err))
				return res, nil
			}
			// Zero and skip encrypted private key material immediately without retaining it.
			if err := cur.skipAndZero(keyLen); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q truncated private key blob: %v", displayPath, alias, err))
				return res, nil
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("private key entry detected and redacted in JKS keystore (alias %q): %s (encrypted private key blob skipped and zeroed; only certificate chain inspected)", alias, displayPath))

			certCount, err := cur.readUint32()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert count: %v", displayPath, alias, err))
				return res, nil
			}
			if certCount > maxJKSCertChain {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q declares %d certs (exceeds limit %d)", displayPath, alias, certCount, maxJKSCertChain))
				return res, nil
			}

			parsedCerts := 0
			for ci := uint32(0); ci < certCount; ci++ {
				certType := "X.509"
				if version == 2 {
					certType, err = cur.readUTF()
					if err != nil {
						res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert[%d] type: %v", displayPath, alias, ci, err))
						return res, nil
					}
				}
				certLen, err := cur.readUint32()
				if err != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert[%d] length: %v", displayPath, alias, ci, err))
					return res, nil
				}
				certBytes, err := cur.readBytes(certLen)
				if err != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert[%d] data: %v", displayPath, alias, ci, err))
					return res, nil
				}

				cert, err := x509.ParseCertificate(certBytes)
				if err != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert[%d] (%s) parse error: %v", displayPath, alias, ci, certType, err))
					continue
				}
				occ := model.Occurrence{
					File:   displayPath,
					Line:   int(entryIdx) + 1,
					Symbol: fmt.Sprintf("jks.privateKeyEntry[%s].cert[%d]", alias, ci),
					Detail: fmt.Sprintf("JKS v%d private-key entry certificate chain (alias %q, private key redacted)", version, alias),
				}
				assets, _, err := AnalyzeX509Cert(cert, opts, cat, at, occ, "certs")
				if err != nil {
					res.Warnings = append(res.Warnings, err.Error())
					continue
				}
				parsedCerts++
				for idx := range assets {
					if assets[idx].Metadata == nil {
						assets[idx].Metadata = make(map[string]string)
					}
					assets[idx].Metadata["keystore_format"] = "jks"
					assets[idx].Metadata["keystore_version"] = strconv.FormatUint(uint64(version), 10)
					assets[idx].Metadata["keystore_alias"] = alias
					assets[idx].Metadata["keystore_entry_type"] = "private_key"
					assets[idx].Metadata["private_key_redacted"] = "true"
					assets[idx].Metadata["chain_index"] = strconv.FormatUint(uint64(ci), 10)
					if tsMillis > 0 {
						assets[idx].Metadata["keystore_entry_timestamp"] = time.UnixMilli(tsMillis).UTC().Format(time.RFC3339)
					}
					if assets[idx].AssetType == model.AssetCertificate {
						assets[idx].PrivateKeyRedacted = true
					}
					assets[idx].ID = assets[idx].Fingerprint()
				}
				res.Assets = append(res.Assets, assets...)
			}

			if parsedCerts == 0 {
				asset := model.Asset{
					Name:               fmt.Sprintf("jks-private-key:%s", alias),
					AssetType:          model.AssetKeyMaterial,
					QuantumStatus:      catalogue.StatusUnknown,
					EvidenceLevel:      model.EvidenceObserved,
					Scanner:            "certs",
					PrivateKeyRedacted: true,
					Metadata: map[string]string{
						"keystore_format":      "jks",
						"keystore_version":     strconv.FormatUint(uint64(version), 10),
						"keystore_alias":       alias,
						"keystore_entry_type":  "private_key",
						"private_key_redacted": "true",
					},
					Occurrences: []model.Occurrence{
						{
							File:   displayPath,
							Line:   int(entryIdx) + 1,
							Symbol: fmt.Sprintf("jks.privateKeyEntry[%s]", alias),
							Detail: "JKS private key entry redacted; no parseable X.509 certificate chain",
						},
					},
				}
				asset.ID = asset.Fingerprint()
				res.Assets = append(res.Assets, asset)
			}

		case jksTagTrusted:
			alias, err := cur.readUTF()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %d alias: %v", displayPath, entryIdx, err))
				return res, nil
			}
			tsMillis, err := cur.readInt64()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q timestamp: %v", displayPath, alias, err))
				return res, nil
			}
			certType := "X.509"
			if version == 2 {
				certType, err = cur.readUTF()
				if err != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert type: %v", displayPath, alias, err))
					return res, nil
				}
			}
			certLen, err := cur.readUint32()
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert length: %v", displayPath, alias, err))
				return res, nil
			}
			certBytes, err := cur.readBytes(certLen)
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s entry %q cert data: %v", displayPath, alias, err))
				return res, nil
			}
			cert, err := x509.ParseCertificate(certBytes)
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s trusted cert %q (%s) parse error: %v", displayPath, alias, certType, err))
				continue
			}
			occ := model.Occurrence{
				File:   displayPath,
				Line:   int(entryIdx) + 1,
				Symbol: fmt.Sprintf("jks.trustedCertEntry[%s]", alias),
				Detail: fmt.Sprintf("JKS v%d trusted certificate entry (alias %q)", version, alias),
			}
			assets, _, err := AnalyzeX509Cert(cert, opts, cat, at, occ, "certs")
			if err != nil {
				res.Warnings = append(res.Warnings, err.Error())
				continue
			}
			for idx := range assets {
				if assets[idx].Metadata == nil {
					assets[idx].Metadata = make(map[string]string)
				}
				assets[idx].Metadata["keystore_format"] = "jks"
				assets[idx].Metadata["keystore_version"] = strconv.FormatUint(uint64(version), 10)
				assets[idx].Metadata["keystore_alias"] = alias
				assets[idx].Metadata["keystore_entry_type"] = "trusted_cert"
				if tsMillis > 0 {
					assets[idx].Metadata["keystore_entry_timestamp"] = time.UnixMilli(tsMillis).UTC().Format(time.RFC3339)
				}
				assets[idx].ID = assets[idx].Fingerprint()
			}
			res.Assets = append(res.Assets, assets...)

		default:
			res.Warnings = append(res.Warnings, fmt.Sprintf("certs: JKS %s encountered unknown entry tag %d at entry %d; stopping parse", displayPath, tag, entryIdx))
			return res, nil
		}
	}

	return res, nil
}

// ASN.1 structures for RFC 7292 PKCS#12 PFX metadata inspection.
type pkcs12PFX struct {
	Version  int
	AuthSafe pkcs12ContentInfo
	MacData  asn1.RawValue `asn1:"optional"`
}

type pkcs12ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type pkcs12MacData struct {
	Mac        pkcs12DigestInfo
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type pkcs12DigestInfo struct {
	DigestAlgorithm pkix.AlgorithmIdentifier
	Digest          []byte
}

type pkcs12SafeBag struct {
	BagID         asn1.ObjectIdentifier
	BagValue      asn1.RawValue     `asn1:"explicit,tag:0"`
	BagAttributes []pkcs12Attribute `asn1:"set,optional"`
}

type pkcs12Attribute struct {
	ID     asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type pkcs12CertBag struct {
	CertID    asn1.ObjectIdentifier
	CertValue asn1.RawValue `asn1:"explicit,tag:0"`
}

type pkcs12EncryptedData struct {
	Version              int
	EncryptedContentInfo pkcs12EncryptedContentInfo
}

type pkcs12EncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"optional,tag:0"`
}

// parsePKCS12 inspects a PKCS#12 (.p12/.pfx) ASN.1 PFX structure without
// passwords or private key extraction. It classifies MAC digest algorithms
// (flagging SHA-1/MD5 MACs as weak-now), parses any unencrypted X.509 certBags,
// scrubs and redacts any keyBags, and emits declared metadata plus warnings for
// encrypted safe bags.
func parsePKCS12(data []byte, displayPath string, cat *catalogue.Catalogue, at time.Time) (Result, error) {
	return parsePKCS12WithOptions(data, displayPath, cat, at, Options{})
}

func parsePKCS12WithOptions(data []byte, displayPath string, cat *catalogue.Catalogue, at time.Time, opts Options) (Result, error) {
	var res Result
	var pfx pkcs12PFX
	if _, err := asn1.Unmarshal(data, &pfx); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s ASN.1 parse failed (may use BER indefinite-length encoding or non-DER format): %v", displayPath, err))
		asset := model.Asset{
			Name:               "pkcs12-keystore",
			AssetType:          model.AssetKeyMaterial,
			QuantumStatus:      catalogue.StatusUnknown,
			EvidenceLevel:      model.EvidenceDeclared,
			Scanner:            "certs",
			PrivateKeyRedacted: true,
			Metadata: map[string]string{
				"keystore_format":      "pkcs12",
				"private_key_redacted": "true",
				"parse_note":           "ASN.1 DER parse failed; container not decrypted",
			},
			Occurrences: []model.Occurrence{
				{
					File:   displayPath,
					Line:   1,
					Symbol: "pkcs12.PFX",
					Detail: "PKCS#12 container detected; ASN.1 DER structure unreadable without decryption",
				},
			},
		}
		asset.ID = asset.Fingerprint()
		res.Assets = append(res.Assets, asset)
		return res, nil
	}

	if pfx.Version != 3 {
		return res, fmt.Errorf("certs: PKCS#12 %s has unsupported PFX version %d (want 3)", displayPath, pfx.Version)
	}

	meta := map[string]string{
		"keystore_format":      "pkcs12",
		"pfx_version":          strconv.Itoa(pfx.Version),
		"private_key_redacted": "true",
	}
	var weakContainer bool

	// Inspect optional MacData digest algorithm (e.g. SHA-1 / MD5 weak-now MACs).
	if len(pfx.MacData.FullBytes) > 0 {
		var mac pkcs12MacData
		if _, err := asn1.Unmarshal(pfx.MacData.FullBytes, &mac); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s MacData parse error: %v", displayPath, err))
		} else {
			macOID := mac.Mac.DigestAlgorithm.Algorithm.String()
			iters := mac.Iterations
			if iters <= 0 {
				iters = 1
			}
			algID, algLabel := classifyPKCS12DigestOID(macOID)
			meta["mac_oid"] = macOID
			meta["mac_algorithm"] = algLabel
			meta["mac_iterations"] = strconv.Itoa(iters)

			cl, err := cat.Lookup(algID, at)
			if err != nil {
				res.Warnings = append(res.Warnings, err.Error())
			} else {
				macAsset := model.AssetFromClassification(
					fmt.Sprintf("PKCS#12 MAC (%s)", algLabel),
					model.AssetAlgorithm,
					cl,
					model.EvidenceObserved,
					"certs",
					model.Occurrence{
						File:   displayPath,
						Line:   1,
						Symbol: "pkcs12.MacData.digestAlgorithm",
						Detail: fmt.Sprintf("PKCS#12 integrity MAC digest %s (OID %s, iterations=%d)", algLabel, macOID, iters),
					},
				)
				macAsset.Metadata = map[string]string{
					"keystore_format": "pkcs12",
					"mac_oid":         macOID,
					"mac_iterations":  strconv.Itoa(iters),
				}
				macAsset.ID = macAsset.Fingerprint()
				res.Assets = append(res.Assets, macAsset)

				if cl.QuantumStatus == catalogue.StatusWeakNow || cl.WeakNow {
					weakContainer = true
					res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s uses weak-now MAC digest %s (OID %s); re-export with SHA-256/PBES2", displayPath, algLabel, macOID))
				}
			}
		}
	}

	if pfx.AuthSafe.ContentType.String() != oidPKCS7Data {
		res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s authSafe has non-data OID %s; skipping decryption", displayPath, pfx.AuthSafe.ContentType.String()))
		meta["auth_safe_oid"] = pfx.AuthSafe.ContentType.String()
		emitPKCS12ContainerAsset(displayPath, meta, weakContainer, &res)
		return res, nil
	}

	var authSafeOctets []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &authSafeOctets); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s authSafe content unwrap error: %v", displayPath, err))
		emitPKCS12ContainerAsset(displayPath, meta, weakContainer, &res)
		return res, nil
	}

	var safeInfos []pkcs12ContentInfo
	if _, err := asn1.Unmarshal(authSafeOctets, &safeInfos); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s AuthenticatedSafe parse error: %v", displayPath, err))
		emitPKCS12ContainerAsset(displayPath, meta, weakContainer, &res)
		return res, nil
	}

	var (
		parsedCerts       int
		encryptedSafeBags int
		redactedKeyBags   int
		pbeAlgorithms     []string
	)

	for ciIdx, ci := range safeInfos {
		ct := ci.ContentType.String()
		switch ct {
		case oidPKCS7Data:
			var bagOctets []byte
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &bagOctets); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s safe[%d] data unwrap error: %v", displayPath, ciIdx, err))
				continue
			}
			var bags []pkcs12SafeBag
			if _, err := asn1.Unmarshal(bagOctets, &bags); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s safe[%d] SafeContents parse error: %v", displayPath, ciIdx, err))
				continue
			}
			for bagIdx, bag := range bags {
				bagOID := bag.BagID.String()
				switch bagOID {
				case oidPKCS12CertBag:
					var certBag pkcs12CertBag
					if _, err := asn1.Unmarshal(bag.BagValue.Bytes, &certBag); err != nil {
						res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s safe[%d].bag[%d] CertBag parse error: %v", displayPath, ciIdx, bagIdx, err))
						continue
					}
					if certBag.CertID.String() != oidPKCS12X509Cert {
						continue
					}
					var certDER []byte
					if _, err := asn1.Unmarshal(certBag.CertValue.Bytes, &certDER); err != nil {
						res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s safe[%d].bag[%d] X.509 octet unwrap error: %v", displayPath, ciIdx, bagIdx, err))
						continue
					}
					cert, err := x509.ParseCertificate(certDER)
					if err != nil {
						res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s safe[%d].bag[%d] X.509 parse error: %v", displayPath, ciIdx, bagIdx, err))
						continue
					}
					friendlyName := extractPKCS12FriendlyName(bag.BagAttributes)
					detail := "PKCS#12 unencrypted X.509 CertBag"
					if friendlyName != "" {
						detail = fmt.Sprintf("PKCS#12 unencrypted X.509 CertBag (friendlyName=%q)", friendlyName)
					}
					occ := model.Occurrence{
						File:   displayPath,
						Line:   ciIdx + 1,
						Symbol: fmt.Sprintf("pkcs12.safe[%d].certBag[%d]", ciIdx, bagIdx),
						Detail: detail,
					}
					assets, _, err := AnalyzeX509Cert(cert, opts, cat, at, occ, "certs")
					if err != nil {
						res.Warnings = append(res.Warnings, err.Error())
						continue
					}
					parsedCerts++
					for idx := range assets {
						if assets[idx].Metadata == nil {
							assets[idx].Metadata = make(map[string]string)
						}
						assets[idx].Metadata["keystore_format"] = "pkcs12"
						if friendlyName != "" {
							assets[idx].Metadata["friendly_name"] = friendlyName
						}
						assets[idx].ID = assets[idx].Fingerprint()
					}
					res.Assets = append(res.Assets, assets...)

				case oidPKCS12KeyBag, oidPKCS12ShroudedKeyBag:
					// Scrub private key bag bytes immediately and never extract or log them.
					clear(bag.BagValue.Bytes)
					clear(bag.BagValue.FullBytes)
					redactedKeyBags++
					res.Warnings = append(res.Warnings, fmt.Sprintf("private key bag (%s) detected and redacted in PKCS#12 %s (key material zeroed and never extracted)", bagOID, displayPath))
				}
			}

		case oidPKCS7EncryptedData:
			encryptedSafeBags++
			var enc pkcs12EncryptedData
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &enc); err == nil {
				// Scrub ciphertext bytes immediately; only inspect the PBE algorithm OID.
				clear(enc.EncryptedContentInfo.EncryptedContent.Bytes)
				clear(enc.EncryptedContentInfo.EncryptedContent.FullBytes)
				pbeOID := enc.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm.String()
				pbeAlgID, pbeLabel := classifyPKCS12PBEOID(pbeOID)
				if pbeLabel != "" {
					pbeAlgorithms = append(pbeAlgorithms, pbeLabel)
				}
				if pbeAlgID != "" {
					if cl, err := cat.Lookup(pbeAlgID, at); err == nil && cl.Found {
						pbeAsset := model.AssetFromClassification(
							fmt.Sprintf("PKCS#12 PBE (%s)", pbeLabel),
							model.AssetAlgorithm,
							cl,
							model.EvidenceObserved,
							"certs",
							model.Occurrence{
								File:   displayPath,
								Line:   ciIdx + 1,
								Symbol: "pkcs12.EncryptedData.contentEncryptionAlgorithm",
								Detail: fmt.Sprintf("PKCS#12 encrypted safe bag PBE algorithm %s (OID %s)", pbeLabel, pbeOID),
							},
						)
						pbeAsset.Metadata = map[string]string{
							"keystore_format": "pkcs12",
							"pbe_oid":         pbeOID,
						}
						pbeAsset.ID = pbeAsset.Fingerprint()
						res.Assets = append(res.Assets, pbeAsset)
						if cl.QuantumStatus == catalogue.StatusWeakNow || cl.WeakNow {
							weakContainer = true
						}
					}
				}
			} else {
				clear(ci.Content.Bytes)
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("certs: PKCS#12 %s contains encrypted safe bag (OID %s); container metadata recorded without decrypting or touching private keys", displayPath, oidPKCS7EncryptedData))
		}
	}

	if encryptedSafeBags > 0 || redactedKeyBags > 0 || parsedCerts == 0 {
		meta["encrypted_safe_bags"] = strconv.Itoa(encryptedSafeBags)
		meta["redacted_key_bags"] = strconv.Itoa(redactedKeyBags)
		meta["unencrypted_certs"] = strconv.Itoa(parsedCerts)
		if len(pbeAlgorithms) > 0 {
			meta["pbe_algorithms"] = strings.Join(pbeAlgorithms, ",")
		}
		emitPKCS12ContainerAsset(displayPath, meta, weakContainer, &res)
	}

	return res, nil
}

func emitPKCS12ContainerAsset(displayPath string, meta map[string]string, weakContainer bool, res *Result) {
	status := catalogue.StatusUnknown
	if weakContainer {
		status = catalogue.StatusWeakNow
	}
	detail := "PKCS#12 container metadata (private keys redacted; encrypted bags not decrypted)"
	if weakContainer {
		detail = "PKCS#12 container uses weak-now MAC/PBE algorithm (private keys redacted; encrypted bags not decrypted)"
	}
	asset := model.Asset{
		Name:               "pkcs12-keystore",
		AssetType:          model.AssetKeyMaterial,
		QuantumStatus:      status,
		WeakNow:            weakContainer,
		EvidenceLevel:      model.EvidenceDeclared,
		Scanner:            "certs",
		PrivateKeyRedacted: true,
		Metadata:           meta,
		Occurrences: []model.Occurrence{
			{
				File:   displayPath,
				Line:   1,
				Symbol: "pkcs12.PFX",
				Detail: detail,
			},
		},
	}
	asset.ID = asset.Fingerprint()
	res.Assets = append(res.Assets, asset)
}

func classifyPKCS12DigestOID(oid string) (catalogueID, label string) {
	switch oid {
	case "1.2.840.113549.2.5":
		return "hash/md5", "MD5"
	case "1.3.14.3.2.26":
		return "hash/sha1", "SHA-1"
	case "2.16.840.1.101.3.4.2.1":
		return "hash/sha256", "SHA-256"
	case "2.16.840.1.101.3.4.2.2":
		return "hash/sha384", "SHA-384"
	case "2.16.840.1.101.3.4.2.3":
		return "hash/sha512", "SHA-512"
	default:
		return oid, oid
	}
}

func classifyPKCS12PBEOID(oid string) (catalogueID, label string) {
	switch oid {
	case "1.2.840.113549.1.12.1.1":
		return "sym/rc4", "pbeWithSHA1And128BitRC4"
	case "1.2.840.113549.1.12.1.2":
		return "sym/rc4", "pbeWithSHA1And40BitRC4"
	case "1.2.840.113549.1.12.1.3":
		return "sym/3des", "pbeWithSHA1And3-KeyTripleDES-CBC"
	case "1.2.840.113549.1.12.1.4":
		return "sym/3des", "pbeWithSHA1And2-KeyTripleDES-CBC"
	case "1.2.840.113549.1.12.1.5":
		return "hash/sha1", "pbeWithSHA1And128BitRC2-CBC"
	case "1.2.840.113549.1.12.1.6":
		return "hash/sha1", "pbeWithSHA1And40BitRC2-CBC"
	case "1.2.840.113549.1.5.13":
		return "", "PBES2"
	default:
		return "", oid
	}
}

func extractPKCS12FriendlyName(attrs []pkcs12Attribute) string {
	for _, a := range attrs {
		if a.ID.String() != oidPKCS9FriendlyName {
			continue
		}
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(a.Values.Bytes, &raw); err != nil {
			continue
		}
		// ASN.1 BMPString (tag 30) is UTF-16BE.
		if raw.Tag == 30 && len(raw.Bytes)%2 == 0 {
			u16 := make([]uint16, len(raw.Bytes)/2)
			for i := range u16 {
				u16[i] = binary.BigEndian.Uint16(raw.Bytes[2*i : 2*i+2])
			}
			return strings.TrimRight(string(utf16.Decode(u16)), "\x00")
		}
		if len(raw.Bytes) > 0 {
			return strings.TrimRight(string(raw.Bytes), "\x00")
		}
	}
	return ""
}

// Package cbom serializes ScanResult inventories to deterministic CycloneDX 1.6
// and 1.7 CBOM JSON and re-imports CBOM documents back into classified ScanResults.
package cbom

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const (
	propCatalogueVersion   = "geometer:quantum:catalogue_version"
	propSourcesRun         = "geometer:quantum:sources_run"
	propCatalogueID        = "geometer:quantum:catalogue_id"
	propQuantumStatus      = "geometer:quantum:status"
	propClassicalStatus    = "geometer:quantum:classical_status"
	propWeakNow            = "geometer:quantum:weak_now"
	propEvidenceLevel      = "geometer:quantum:evidence_level"
	propScanner            = "geometer:quantum:scanner"
	propKeySize            = "geometer:quantum:key_size"
	propFamily             = "geometer:quantum:family"
	propBasis              = "geometer:quantum:basis"
	propSourceID           = "geometer:quantum:source_id"
	propLibSupportsPQC     = "geometer:quantum:library_supports_pqc"
	propCertPubKeyAlgo     = "geometer:quantum:cert_public_key_algorithm"
	propCertPubKeyBits     = "geometer:quantum:cert_public_key_bits"
	propCertSigAlgo        = "geometer:quantum:cert_signature_algorithm"
	propCertSHA256         = "geometer:quantum:cert_sha256"
	propCertChainPos       = "geometer:quantum:cert_chain_position"
	propCertSerial         = "geometer:quantum:cert_serial"
	propCertIsCA           = "geometer:quantum:cert_is_ca"
	propCertTrustDays      = "geometer:quantum:cert_trust_lifetime_days"
	propPrivateKeyRedacted = "geometer:quantum:private_key_redacted"
	propMetaPrefix         = "geometer:quantum:meta:"
	propConnPrefix         = "geometer:quantum:connection:"
	propWarningPrefix      = "geometer:quantum:warning:"
)

// WriteCBOM converts a ScanResult into deterministic CycloneDX 1.6 or 1.7 CBOM JSON.
func WriteCBOM(res model.ScanResult, specVersion string) ([]byte, error) {
	if specVersion == "" {
		specVersion = SpecVersion16
	}
	if specVersion != SpecVersion16 && specVersion != SpecVersion17 {
		return nil, fmt.Errorf("cbom: unsupported specVersion %q (want %q or %q)", specVersion, SpecVersion16, SpecVersion17)
	}

	assets := model.DeduplicateAssets(res.Assets)
	rootRef := "scope-root"
	scopeName := res.Scope
	if scopeName == "" {
		scopeName = "workspace"
	}

	var metaProps []Property
	if res.CatalogueVersion != "" {
		metaProps = append(metaProps, Property{Name: propCatalogueVersion, Value: res.CatalogueVersion})
	}
	if len(res.SourcesRun) > 0 {
		srcs := append([]string(nil), res.SourcesRun...)
		sort.Strings(srcs)
		metaProps = append(metaProps, Property{Name: propSourcesRun, Value: strings.Join(srcs, ",")})
	}
	for i, w := range res.Warnings {
		metaProps = append(metaProps, Property{Name: fmt.Sprintf("%s%03d", propWarningPrefix, i), Value: w})
	}
	for i, conn := range res.Connections {
		raw, err := json.Marshal(conn)
		if err == nil {
			metaProps = append(metaProps, Property{Name: fmt.Sprintf("%s%03d", propConnPrefix, i), Value: string(raw)})
		}
	}

	components := make([]Component, 0, len(assets))
	rootDepends := make([]string, 0, len(assets))

	for _, a := range assets {
		comp := assetToComponent(a)
		components = append(components, comp)
		rootDepends = append(rootDepends, comp.BOMRef)
	}
	sort.Strings(rootDepends)

	deps := []Dependency{
		{
			Ref:       rootRef,
			DependsOn: rootDepends,
		},
	}

	ts := ""
	if !res.ScannedAt.IsZero() {
		ts = res.ScannedAt.UTC().Format(time.RFC3339)
	}

	bom := BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: specVersion,
		Version:     1,
		Metadata: Metadata{
			Timestamp: ts,
			Tools: &Tools{
				Components: []ToolComponent{
					{
						Type:    "application",
						Author:  "Geometer Labs",
						Name:    "quantum-scan",
						Version: "0.1.0",
					},
				},
			},
			Component: &Component{
				BOMRef: rootRef,
				Type:   "application",
				Name:   scopeName,
			},
			Properties: metaProps,
		},
		Components:   components,
		Dependencies: deps,
	}

	bom.SerialNumber = deterministicSerial(bom)
	out, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("cbom: marshal json: %w", err)
	}
	return append(out, '\n'), nil
}

// ReadCBOM parses a CycloneDX 1.6 or 1.7 CBOM JSON document and re-classifies
// every component against cat at timestamp at.
func ReadCBOM(data []byte, cat *catalogue.Catalogue, at time.Time) (model.ScanResult, error) {
	if cat == nil {
		return model.ScanResult{}, errors.New("cbom: catalogue must not be nil")
	}
	var bom BOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return model.ScanResult{}, fmt.Errorf("cbom: parse json: %w", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		return model.ScanResult{}, fmt.Errorf("cbom: unsupported bomFormat %q", bom.BOMFormat)
	}
	if bom.SpecVersion != SpecVersion16 && bom.SpecVersion != SpecVersion17 {
		return model.ScanResult{}, fmt.Errorf("cbom: unsupported specVersion %q", bom.SpecVersion)
	}

	res := model.ScanResult{
		CatalogueVersion: cat.ContentHash(),
		ScannedAt:        at.UTC(),
	}
	if bom.Metadata.Component != nil && bom.Metadata.Component.Name != "" {
		res.Scope = bom.Metadata.Component.Name
	}
	if bom.Metadata.Timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp); err == nil {
			res.ScannedAt = parsed.UTC()
		}
	}

	for _, p := range bom.Metadata.Properties {
		switch {
		case p.Name == propCatalogueVersion && p.Value != "":
			res.CatalogueVersion = p.Value
		case p.Name == propSourcesRun && p.Value != "":
			res.SourcesRun = strings.Split(p.Value, ",")
		case strings.HasPrefix(p.Name, propWarningPrefix):
			res.Warnings = append(res.Warnings, p.Value)
		case strings.HasPrefix(p.Name, propConnPrefix):
			var conn model.Connection
			if err := json.Unmarshal([]byte(p.Value), &conn); err == nil {
				res.Connections = append(res.Connections, conn)
			}
		}
	}

	evalAt := at
	if evalAt.IsZero() {
		evalAt = res.ScannedAt
	}
	if evalAt.IsZero() {
		evalAt = time.Now().UTC()
	}

	assets := make([]model.Asset, 0, len(bom.Components))
	for _, comp := range bom.Components {
		a, err := componentToAsset(comp, cat, evalAt)
		if err != nil {
			return model.ScanResult{}, err
		}
		assets = append(assets, a)
	}

	res.Assets = model.DeduplicateAssets(assets)
	return res, nil
}

func assetToComponent(a model.Asset) Component {
	fp := a.Fingerprint()
	comp := Component{
		BOMRef: fp,
		Name:   a.Name,
	}

	props := []Property{
		{Name: propQuantumStatus, Value: string(a.QuantumStatus)},
		{Name: propEvidenceLevel, Value: string(a.EvidenceLevel)},
	}
	if a.CatalogueID != "" {
		props = append(props, Property{Name: propCatalogueID, Value: a.CatalogueID})
	}
	if a.ClassicalStatus != "" {
		props = append(props, Property{Name: propClassicalStatus, Value: a.ClassicalStatus})
	}
	if a.WeakNow {
		props = append(props, Property{Name: propWeakNow, Value: "true"})
	}
	if a.Scanner != "" {
		props = append(props, Property{Name: propScanner, Value: a.Scanner})
	}
	if a.KeySize > 0 {
		props = append(props, Property{Name: propKeySize, Value: strconv.Itoa(a.KeySize)})
	}
	if a.Family != "" {
		props = append(props, Property{Name: propFamily, Value: a.Family})
	}
	if a.Basis != "" {
		props = append(props, Property{Name: propBasis, Value: string(a.Basis)})
	}
	if a.SourceID != "" {
		props = append(props, Property{Name: propSourceID, Value: a.SourceID})
	}
	if a.PrivateKeyRedacted {
		props = append(props, Property{Name: propPrivateKeyRedacted, Value: "true"})
	}
	if len(a.Metadata) > 0 {
		keys := make([]string, 0, len(a.Metadata))
		for k := range a.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			props = append(props, Property{Name: propMetaPrefix + k, Value: a.Metadata[k]})
		}
	}

	switch a.AssetType {
	case model.AssetLibrary:
		comp.Type = "library"
		if a.LibraryName != "" {
			comp.Name = a.LibraryName
		}
		comp.Version = a.LibraryVersion
		if a.LibrarySupportsPQC {
			props = append(props, Property{Name: propLibSupportsPQC, Value: "true"})
		} else {
			props = append(props, Property{Name: propLibSupportsPQC, Value: "false"})
		}

	case model.AssetCertificate:
		comp.Type = "cryptographic-asset"
		cp := &CryptoProperties{
			AssetType: "certificate",
			OID:       a.OID,
			CertificateProperties: &CertificateProperties{
				CertificateFormat: "X.509",
			},
		}
		if a.Certificate != nil {
			cp.CertificateProperties.SubjectName = a.Certificate.SubjectCN
			cp.CertificateProperties.IssuerName = a.Certificate.IssuerCN
			if !a.Certificate.NotBefore.IsZero() {
				cp.CertificateProperties.NotValidBefore = a.Certificate.NotBefore.UTC().Format(time.RFC3339)
			}
			if !a.Certificate.NotAfter.IsZero() {
				cp.CertificateProperties.NotValidAfter = a.Certificate.NotAfter.UTC().Format(time.RFC3339)
			}
			cp.CertificateProperties.SignatureAlgorithmRef = a.Certificate.SignatureAlgorithm
			cp.CertificateProperties.SubjectPublicKeyRef = a.Certificate.PublicKeyAlgorithm
			if a.Certificate.PublicKeyAlgorithm != "" {
				props = append(props, Property{Name: propCertPubKeyAlgo, Value: a.Certificate.PublicKeyAlgorithm})
			}
			if a.Certificate.PublicKeyBits > 0 {
				props = append(props, Property{Name: propCertPubKeyBits, Value: strconv.Itoa(a.Certificate.PublicKeyBits)})
			}
			if a.Certificate.SignatureAlgorithm != "" {
				props = append(props, Property{Name: propCertSigAlgo, Value: a.Certificate.SignatureAlgorithm})
			}
			if a.Certificate.SHA256Fingerprint != "" {
				props = append(props, Property{Name: propCertSHA256, Value: a.Certificate.SHA256Fingerprint})
			}
			if a.Certificate.ChainPosition != "" {
				props = append(props, Property{Name: propCertChainPos, Value: a.Certificate.ChainPosition})
			}
			if a.Certificate.SerialNumber != "" {
				props = append(props, Property{Name: propCertSerial, Value: a.Certificate.SerialNumber})
			}
			if a.Certificate.IsCA {
				props = append(props, Property{Name: propCertIsCA, Value: "true"})
			}
			if a.Certificate.TrustLifetimeDays > 0 {
				props = append(props, Property{Name: propCertTrustDays, Value: strconv.Itoa(a.Certificate.TrustLifetimeDays)})
			}
		}
		comp.CryptoProperties = cp

	case model.AssetProtocol:
		comp.Type = "cryptographic-asset"
		protoType, protoVer := splitProtocolName(a.Name)
		comp.CryptoProperties = &CryptoProperties{
			AssetType: "protocol",
			OID:       a.OID,
			ProtocolProperties: &ProtocolProperties{
				Type:    protoType,
				Version: protoVer,
			},
		}

	case model.AssetKeyMaterial:
		comp.Type = "cryptographic-asset"
		matType := "public-key"
		if a.PrivateKeyRedacted {
			matType = "private-key"
		}
		comp.CryptoProperties = &CryptoProperties{
			AssetType: "related-crypto-material",
			OID:       a.OID,
			RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{
				Type:   matType,
				Size:   a.KeySize,
				Format: "metadata-only",
			},
		}

	default:
		comp.Type = "cryptographic-asset"
		comp.CryptoProperties = &CryptoProperties{
			AssetType: "algorithm",
			OID:       a.OID,
			AlgorithmProperties: &AlgorithmProperties{
				Primitive:                mapToCycloneDXPrimitive(a.Primitive),
				NISTQuantumSecurityLevel: a.NISTQuantumLevel,
			},
		}
		if a.KeySize > 0 {
			comp.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier = strconv.Itoa(a.KeySize)
		}
	}

	if len(a.Occurrences) > 0 {
		occs := make([]EvidenceOccurrence, 0, len(a.Occurrences))
		for _, o := range a.Occurrences {
			loc := o.File
			if loc == "" {
				loc = o.Endpoint
			} else if o.Endpoint != "" {
				loc = o.Endpoint + " (" + o.File + ")"
			}
			eo := EvidenceOccurrence{
				Location:          loc,
				Line:              o.Line,
				Offset:            o.Column,
				Symbol:            o.Symbol,
				AdditionalContext: o.Detail,
			}
			if o.File == "" && o.Endpoint != "" {
				eo.Location = "endpoint://" + o.Endpoint
			}
			occs = append(occs, eo)
		}
		comp.Evidence = &Evidence{Occurrences: occs}
	}

	sort.Slice(props, func(i, j int) bool {
		if props[i].Name != props[j].Name {
			return props[i].Name < props[j].Name
		}
		return props[i].Value < props[j].Value
	})
	comp.Properties = props
	return comp
}

func componentToAsset(comp Component, cat *catalogue.Catalogue, at time.Time) (model.Asset, error) {
	pm := make(map[string]string, len(comp.Properties))
	meta := make(map[string]string)
	for _, p := range comp.Properties {
		if strings.HasPrefix(p.Name, propMetaPrefix) {
			meta[strings.TrimPrefix(p.Name, propMetaPrefix)] = p.Value
		} else {
			pm[p.Name] = p.Value
		}
	}

	a := model.Asset{
		Name:          comp.Name,
		CatalogueID:   pm[propCatalogueID],
		Scanner:       pm[propScanner],
		Family:        pm[propFamily],
		EvidenceLevel: model.EvidenceLevel(pm[propEvidenceLevel]),
		Metadata:      meta,
	}
	if len(a.Metadata) == 0 {
		a.Metadata = nil
	}
	if a.EvidenceLevel == "" {
		a.EvidenceLevel = model.EvidenceDeclared
	}
	if ks, err := strconv.Atoi(pm[propKeySize]); err == nil && ks > 0 {
		a.KeySize = ks
	}
	if pm[propPrivateKeyRedacted] == "true" {
		a.PrivateKeyRedacted = true
	}

	if comp.Type == "library" {
		a.AssetType = model.AssetLibrary
		a.LibraryName = comp.Name
		a.LibraryVersion = comp.Version
		la, err := cat.LookupLibrary(comp.Name, comp.Version, at)
		if err != nil {
			return model.Asset{}, err
		}
		if la.Found {
			a.CatalogueID = "lib/" + la.Library.ID
			a.QuantumStatus = la.Status
			a.LibrarySupportsPQC = la.SupportsPQC
			a.Basis = la.Basis
			a.SourceID = la.SourceID
		} else {
			a.QuantumStatus = catalogue.Status(pm[propQuantumStatus])
			if a.QuantumStatus == "" {
				a.QuantumStatus = catalogue.StatusUnknown
			}
			a.LibrarySupportsPQC = pm[propLibSupportsPQC] == "true"
		}
	} else {
		// Determine AssetType from cryptoProperties.assetType.
		if comp.CryptoProperties != nil {
			a.OID = comp.CryptoProperties.OID
			switch comp.CryptoProperties.AssetType {
			case "certificate":
				a.AssetType = model.AssetCertificate
				a.Certificate = extractCertInfo(comp.CryptoProperties.CertificateProperties, pm)
			case "protocol":
				a.AssetType = model.AssetProtocol
			case "related-crypto-material":
				a.AssetType = model.AssetKeyMaterial
				if comp.CryptoProperties.RelatedCryptoMaterialProperties != nil {
					if a.KeySize == 0 {
						a.KeySize = comp.CryptoProperties.RelatedCryptoMaterialProperties.Size
					}
					if comp.CryptoProperties.RelatedCryptoMaterialProperties.Type == "private-key" {
						a.PrivateKeyRedacted = true
					}
				}
			default:
				a.AssetType = model.AssetAlgorithm
				if comp.CryptoProperties.AlgorithmProperties != nil && a.KeySize == 0 {
					if ks, err := strconv.Atoi(comp.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier); err == nil {
						a.KeySize = ks
					}
				}
			}
		} else {
			a.AssetType = model.AssetAlgorithm
		}

		// Re-classify against the catalogue using canonical ID, OID, or Name.
		cl, err := lookupComponent(cat, a.CatalogueID, a.OID, a.Name, at)
		if err != nil {
			return model.Asset{}, err
		}
		if cl.Found {
			a.CatalogueID = cl.Algorithm.ID
			a.Primitive = cl.Algorithm.Primitive
			a.Family = cl.Algorithm.Family
			if a.OID == "" && len(cl.Algorithm.OIDs) > 0 {
				a.OID = cl.Algorithm.OIDs[0]
			}
			a.QuantumStatus = cl.QuantumStatus
			a.ClassicalStatus = cl.ClassicalStatus
			a.WeakNow = cl.WeakNow
			a.NISTQuantumLevel = cl.NISTQuantumLevel
			a.Basis = cl.Basis
			a.SourceID = cl.SourceID
		} else {
			a.QuantumStatus = catalogue.StatusUnknown
			a.ClassicalStatus = string(catalogue.StatusUnknown)
			if pm[propWeakNow] == "true" {
				a.WeakNow = true
			}
		}
	}

	if comp.Evidence != nil {
		for _, eo := range comp.Evidence.Occurrences {
			occ := model.Occurrence{
				Line:   eo.Line,
				Column: eo.Offset,
				Symbol: eo.Symbol,
				Detail: eo.AdditionalContext,
			}
			if strings.HasPrefix(eo.Location, "endpoint://") {
				occ.Endpoint = strings.TrimPrefix(eo.Location, "endpoint://")
			} else {
				occ.File = eo.Location
			}
			a.Occurrences = append(a.Occurrences, occ)
		}
	}

	a.ID = a.Fingerprint()
	return a, nil
}

func lookupComponent(cat *catalogue.Catalogue, catID, oid, name string, at time.Time) (catalogue.Classification, error) {
	for _, candidate := range []string{catID, oid, name} {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		cl, err := cat.Lookup(candidate, at)
		if err != nil {
			return catalogue.Classification{}, err
		}
		if cl.Found {
			return cl, nil
		}
	}
	return catalogue.Classification{
		Found:           false,
		QuantumStatus:   catalogue.StatusUnknown,
		ClassicalStatus: string(catalogue.StatusUnknown),
		EvaluatedAt:     at.UTC(),
	}, nil
}

func extractCertInfo(cp *CertificateProperties, pm map[string]string) *model.CertificateInfo {
	ci := &model.CertificateInfo{
		PublicKeyAlgorithm: pm[propCertPubKeyAlgo],
		SignatureAlgorithm: pm[propCertSigAlgo],
		SHA256Fingerprint:  pm[propCertSHA256],
		ChainPosition:      pm[propCertChainPos],
		SerialNumber:       pm[propCertSerial],
		IsCA:               pm[propCertIsCA] == "true",
	}
	if bits, err := strconv.Atoi(pm[propCertPubKeyBits]); err == nil {
		ci.PublicKeyBits = bits
	}
	if days, err := strconv.Atoi(pm[propCertTrustDays]); err == nil {
		ci.TrustLifetimeDays = days
	}
	if cp != nil {
		ci.SubjectCN = cp.SubjectName
		ci.IssuerCN = cp.IssuerName
		if ci.PublicKeyAlgorithm == "" {
			ci.PublicKeyAlgorithm = cp.SubjectPublicKeyRef
		}
		if ci.SignatureAlgorithm == "" {
			ci.SignatureAlgorithm = cp.SignatureAlgorithmRef
		}
		if t, err := time.Parse(time.RFC3339, cp.NotValidBefore); err == nil {
			ci.NotBefore = t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, cp.NotValidAfter); err == nil {
			ci.NotAfter = t.UTC()
		}
	}
	return ci
}

func mapToCycloneDXPrimitive(p string) string {
	switch p {
	case "kex":
		return "key-agree"
	case "kem":
		return "kem"
	case "signature":
		return "signature"
	case "aead":
		return "ae"
	case "block-cipher":
		return "block-cipher"
	case "stream-cipher":
		return "stream-cipher"
	case "hash":
		return "hash"
	default:
		return "other"
	}
}

func splitProtocolName(name string) (string, string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(lower, "tls"):
		ver := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(lower, "tlsv"), "tls "), "tls"))
		return "tls", ver
	case strings.Contains(lower, "ssh"):
		ver := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(lower, "ssh-"), "ssh "), "ssh"))
		return "ssh", ver
	default:
		return "other", ""
	}
}

// deterministicSerial computes a deterministic RFC 4122 version-5-shaped URN UUID
// from the BOM contents so repeated runs on identical inputs emit identical CBOMs.
func deterministicSerial(b BOM) string {
	b.SerialNumber = ""
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

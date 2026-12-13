// Package model defines the shared cryptographic inventory types produced by all
// open-source Discover scanners and consumed by CBOM, table, JSON, and SARIF
// formatters as well as downstream enterprise planning and gating.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
)

// EvidenceLevel records how directly a cryptographic finding was observed,
// matching ADR-0030.
type EvidenceLevel string

const (
	EvidenceObserved EvidenceLevel = "observed"
	EvidenceTested   EvidenceLevel = "tested"
	EvidenceDeclared EvidenceLevel = "declared"
	EvidenceInferred EvidenceLevel = "inferred"
	EvidenceUnknown  EvidenceLevel = "unknown"
)

// AssetType aligns with CycloneDX CBOM cryptographic-asset types plus library tracking.
type AssetType string

const (
	AssetAlgorithm   AssetType = "algorithm"
	AssetCertificate AssetType = "certificate"
	AssetProtocol    AssetType = "protocol"
	AssetKeyMaterial AssetType = "related-crypto-material"
	AssetLibrary     AssetType = "library"
)

// Occurrence pinpoints where an asset was found in code, configuration, files,
// or network endpoints.
type Occurrence struct {
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Symbol   string `json:"symbol,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// CertificateInfo stores non-secret metadata extracted from X.509 certificates
// or SSH public keys. Private key bytes are never stored here.
type CertificateInfo struct {
	SubjectCN          string    `json:"subject_cn,omitempty"`
	IssuerCN           string    `json:"issuer_cn,omitempty"`
	SerialNumber       string    `json:"serial_number,omitempty"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm,omitempty"`
	PublicKeyBits      int       `json:"public_key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm,omitempty"`
	NotBefore          time.Time `json:"not_before,omitempty"`
	NotAfter           time.Time `json:"not_after,omitempty"`
	TrustLifetimeDays  int       `json:"trust_lifetime_days,omitempty"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint,omitempty"`
	ChainPosition      string    `json:"chain_position,omitempty"`
	IsCA               bool      `json:"is_ca,omitempty"`
}

// Asset represents a single classified cryptographic asset discovered by a scanner.
type Asset struct {
	ID                 string            `json:"id"`
	CatalogueID        string            `json:"catalogue_id,omitempty"`
	Name               string            `json:"name"`
	AssetType          AssetType         `json:"asset_type"`
	Primitive          string            `json:"primitive,omitempty"`
	Family             string            `json:"family,omitempty"`
	OID                string            `json:"oid,omitempty"`
	QuantumStatus      catalogue.Status  `json:"quantum_status"`
	ClassicalStatus    string            `json:"classical_status,omitempty"`
	WeakNow            bool              `json:"weak_now,omitempty"`
	NISTQuantumLevel   int               `json:"nist_quantum_level,omitempty"`
	Basis              catalogue.Basis   `json:"basis,omitempty"`
	SourceID           string            `json:"source_id,omitempty"`
	EvidenceLevel      EvidenceLevel     `json:"evidence_level"`
	Scanner            string            `json:"scanner,omitempty"`
	KeySize            int               `json:"key_size,omitempty"`
	LibraryName        string            `json:"library_name,omitempty"`
	LibraryVersion     string            `json:"library_version,omitempty"`
	LibrarySupportsPQC bool              `json:"library_supports_pqc,omitempty"`
	Certificate        *CertificateInfo  `json:"certificate,omitempty"`
	PrivateKeyRedacted bool              `json:"private_key_redacted,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	Occurrences        []Occurrence      `json:"occurrences,omitempty"`
}

// Fingerprint computes a stable, deterministic identifier for the asset based on
// its canonical identity fields. It is used to deduplicate occurrences across
// scanners and as the stable key for downstream Gate baselines and CBOM bom-ref.
func (a Asset) Fingerprint() string {
	h := sha256.New()
	writePart := func(k, v string) {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{'='})
		_, _ = h.Write([]byte(v))
		_, _ = h.Write([]byte{0})
	}
	writePart("asset_type", string(a.AssetType))
	if a.CatalogueID != "" {
		writePart("catalogue_id", a.CatalogueID)
	} else {
		writePart("name", strings.ToLower(strings.TrimSpace(a.Name)))
	}
	if a.KeySize > 0 {
		writePart("key_size", strconv.Itoa(a.KeySize))
	}
	if a.LibraryName != "" {
		writePart("library_name", strings.ToLower(strings.TrimSpace(a.LibraryName)))
		writePart("library_version", strings.TrimSpace(a.LibraryVersion))
	}
	if a.Certificate != nil && a.Certificate.SHA256Fingerprint != "" {
		writePart("cert_sha256", strings.ToLower(strings.TrimSpace(a.Certificate.SHA256Fingerprint)))
	}
	if a.PrivateKeyRedacted {
		writePart("private_key_redacted", "true")
		writePart("name", strings.ToLower(strings.TrimSpace(a.Name)))
	}
	return "fp-" + hex.EncodeToString(h.Sum(nil))[:24]
}

// Connection records a live TLS or SSH network probe observation against a named target.
type Connection struct {
	Source               string            `json:"source"`
	Target               string            `json:"target"`
	Protocol             string            `json:"protocol"`
	ProtocolVersion      string            `json:"protocol_version,omitempty"`
	NegotiatedKex        string            `json:"negotiated_kex,omitempty"`
	NegotiatedKexID      string            `json:"negotiated_kex_id,omitempty"`
	NegotiatedKexStatus  catalogue.Status  `json:"negotiated_kex_status,omitempty"`
	NegotiatedSig        string            `json:"negotiated_sig,omitempty"`
	CipherSuite          string            `json:"cipher_suite,omitempty"`
	OfferedGroups        []string          `json:"offered_groups,omitempty"`
	SupportedGroups      []string          `json:"supported_groups,omitempty"`
	SupportedKex         []string          `json:"supported_kex,omitempty"`
	HostKeyAlgorithms    []string          `json:"host_key_algorithms,omitempty"`
	EncryptionAlgorithms []string          `json:"encryption_algorithms,omitempty"`
	MACAlgorithms        []string          `json:"mac_algorithms,omitempty"`
	CertChain            []CertificateInfo `json:"cert_chain,omitempty"`
	EvidenceLevel        EvidenceLevel     `json:"evidence_level"`
}

// ScanResult is the top-level inventory produced by Runner or imported from a CBOM.
type ScanResult struct {
	Scope            string       `json:"scope"`
	CatalogueVersion string       `json:"catalogue_version"`
	ScannedAt        time.Time    `json:"scanned_at"`
	SourcesRun       []string     `json:"sources_run,omitempty"`
	Assets           []Asset      `json:"assets"`
	Connections      []Connection `json:"connections,omitempty"`
	Warnings         []string     `json:"warnings,omitempty"`
	Errors           []string     `json:"errors,omitempty"`
}

// AssetFromClassification builds a base Asset populated from a catalogue Classification.
func AssetFromClassification(
	name string,
	assetType AssetType,
	cl catalogue.Classification,
	evidence EvidenceLevel,
	scanner string,
	occ Occurrence,
) Asset {
	a := Asset{
		Name:             name,
		AssetType:        assetType,
		QuantumStatus:    cl.QuantumStatus,
		ClassicalStatus:  cl.ClassicalStatus,
		WeakNow:          cl.WeakNow,
		NISTQuantumLevel: cl.NISTQuantumLevel,
		Basis:            cl.Basis,
		SourceID:         cl.SourceID,
		EvidenceLevel:    evidence,
		Scanner:          scanner,
		Occurrences:      []Occurrence{occ},
	}
	if cl.Found {
		a.CatalogueID = cl.Algorithm.ID
		a.Primitive = cl.Algorithm.Primitive
		a.Family = cl.Algorithm.Family
		if len(cl.Algorithm.OIDs) > 0 {
			a.OID = cl.Algorithm.OIDs[0]
		}
		if a.Name == "" {
			if len(cl.Algorithm.Names) > 0 {
				a.Name = cl.Algorithm.Names[0]
			} else {
				a.Name = cl.Algorithm.ID
			}
		}
	}
	if a.QuantumStatus == "" {
		a.QuantumStatus = catalogue.StatusUnknown
	}
	if a.EvidenceLevel == "" {
		a.EvidenceLevel = EvidenceUnknown
	}
	a.ID = a.Fingerprint()
	return a
}

// EvidenceRank returns a higher number for stronger evidence levels so merging
// duplicate assets retains the highest-confidence observation.
func EvidenceRank(e EvidenceLevel) int {
	switch e {
	case EvidenceObserved:
		return 5
	case EvidenceTested:
		return 4
	case EvidenceDeclared:
		return 3
	case EvidenceInferred:
		return 2
	default:
		return 1
	}
}

// DeduplicateAssets merges assets sharing the same deterministic Fingerprint,
// deduplicating occurrences and sorting results deterministically.
func DeduplicateAssets(assets []Asset) []Asset {
	byFP := make(map[string]Asset, len(assets))
	for _, a := range assets {
		fp := a.Fingerprint()
		a.ID = fp
		existing, ok := byFP[fp]
		if !ok {
			existing = a
			existing.Occurrences = dedupeOccurrences(a.Occurrences)
			byFP[fp] = existing
			continue
		}
		if EvidenceRank(a.EvidenceLevel) > EvidenceRank(existing.EvidenceLevel) {
			existing.EvidenceLevel = a.EvidenceLevel
		}
		if existing.OID == "" && a.OID != "" {
			existing.OID = a.OID
		}
		if existing.Certificate == nil && a.Certificate != nil {
			existing.Certificate = a.Certificate
		}
		if len(a.Metadata) > 0 {
			if existing.Metadata == nil {
				existing.Metadata = make(map[string]string, len(a.Metadata))
			}
			for k, v := range a.Metadata {
				if _, exists := existing.Metadata[k]; !exists {
					existing.Metadata[k] = v
				}
			}
		}
		existing.Occurrences = dedupeOccurrences(append(existing.Occurrences, a.Occurrences...))
		byFP[fp] = existing
	}

	out := make([]Asset, 0, len(byFP))
	for _, a := range byFP {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AssetType != out[j].AssetType {
			return out[i].AssetType < out[j].AssetType
		}
		if out[i].CatalogueID != out[j].CatalogueID {
			return out[i].CatalogueID < out[j].CatalogueID
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func dedupeOccurrences(in []Occurrence) []Occurrence {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]Occurrence, len(in))
	for _, o := range in {
		key := fmt.Sprintf("%s|%d|%d|%s|%s|%s", o.File, o.Line, o.Column, o.Endpoint, o.Symbol, o.Detail)
		seen[key] = o
	}
	out := make([]Occurrence, 0, len(seen))
	for _, o := range seen {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Column != out[j].Column {
			return out[i].Column < out[j].Column
		}
		if out[i].Symbol != out[j].Symbol {
			return out[i].Symbol < out[j].Symbol
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}

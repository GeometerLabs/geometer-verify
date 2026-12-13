// Package cbom implements CycloneDX 1.6 and 1.7 Cryptography Bill of Materials
// (CBOM) serialization and deserialization using only the Go standard library.
package cbom

// SupportedSpecVersions lists the CycloneDX CBOM versions supported by this package.
const (
	SpecVersion16 = "1.6"
	SpecVersion17 = "1.7"
)

// BOM is the top-level CycloneDX 1.6 / 1.7 Cryptography Bill of Materials document.
type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

// Metadata describes when and how the CBOM was generated and the scanned scope.
type Metadata struct {
	Timestamp  string     `json:"timestamp,omitempty"`
	Tools      *Tools     `json:"tools,omitempty"`
	Component  *Component `json:"component,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// Tools uses the CycloneDX 1.5+ tools.components structure.
type Tools struct {
	Components []ToolComponent `json:"components,omitempty"`
}

// ToolComponent identifies the scanner tool that produced the BOM.
type ToolComponent struct {
	Type    string `json:"type"`
	Author  string `json:"author,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Component represents either a cryptographic asset or a software library/application.
type Component struct {
	BOMRef           string            `json:"bom-ref,omitempty"`
	Type             string            `json:"type"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

// CryptoProperties holds CycloneDX 1.6/1.7 cryptographic-asset metadata.
type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	OID                             string                           `json:"oid,omitempty"`
}

// AlgorithmProperties describes a cryptographic algorithm per CycloneDX CBOM.
type AlgorithmProperties struct {
	Primitive                string   `json:"primitive,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Curve                    string   `json:"curve,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	ImplementationPlatform   string   `json:"implementationPlatform,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	Padding                  string   `json:"padding,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   int      `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel,omitempty"`
}

// CertificateProperties describes an X.509 or SSH certificate asset (never private keys).
type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	CertificateExtension  string `json:"certificateExtension,omitempty"`
}

// ProtocolProperties describes a network cryptographic protocol (TLS, SSH).
type ProtocolProperties struct {
	Type           string        `json:"type,omitempty"`
	Version        string        `json:"version,omitempty"`
	CipherSuites   []CipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string      `json:"cryptoRefArray,omitempty"`
}

// CipherSuite describes a protocol cipher suite entry inside ProtocolProperties.
type CipherSuite struct {
	Name        string   `json:"name,omitempty"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

// RelatedCryptoMaterialProperties describes key material metadata (never private key values).
type RelatedCryptoMaterialProperties struct {
	Type           string `json:"type,omitempty"`
	ID             string `json:"id,omitempty"`
	State          string `json:"state,omitempty"`
	AlgorithmRef   string `json:"algorithmRef,omitempty"`
	CreationDate   string `json:"creationDate,omitempty"`
	ExpirationDate string `json:"expirationDate,omitempty"`
	Size           int    `json:"size,omitempty"`
	Format         string `json:"format,omitempty"`
}

// Evidence lists concrete occurrences where a component was discovered.
type Evidence struct {
	Occurrences []EvidenceOccurrence `json:"occurrences,omitempty"`
}

// EvidenceOccurrence records one source location or network endpoint observation.
type EvidenceOccurrence struct {
	Location          string `json:"location,omitempty"`
	Line              int    `json:"line,omitempty"`
	Offset            int    `json:"offset,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

// Dependency links a component bom-ref to the bom-refs it depends on.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Property is a name/value extension pair in CycloneDX.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

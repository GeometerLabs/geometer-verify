// Package catalogue loads and queries the dated, sourced cryptographic
// algorithm and library catalogue defined in docs/catalogue.md and ADR-0029.
// All classification rules live in JSON data files rather than code.
package catalogue

import "time"

// Status is the quantum or classical classification status word from docs/catalogue.md.
type Status string

const (
	StatusVulnerable Status = "vulnerable"
	StatusHybrid     Status = "hybrid"
	StatusSafe       Status = "safe"
	StatusReduced    Status = "reduced"
	StatusPending    Status = "pending"
	StatusWeakNow    Status = "weak-now"
	StatusUnknown    Status = "unknown"
)

// ValidQuantumStatus reports whether s is one of the allowed status words.
func ValidQuantumStatus(s Status) bool {
	switch s {
	case StatusVulnerable, StatusHybrid, StatusSafe, StatusReduced, StatusPending, StatusWeakNow, StatusUnknown:
		return true
	default:
		return false
	}
}

// StatusWording returns the exact report wording from docs/catalogue.md.
func StatusWording(s Status) string {
	switch s {
	case StatusVulnerable:
		return "Quantum-vulnerable"
	case StatusHybrid:
		return "Quantum-safe (hybrid)"
	case StatusSafe:
		return "Quantum-safe"
	case StatusReduced:
		return "Keep for now; prefer 256-bit for long-lived data"
	case StatusPending:
		return "Not yet standardised"
	case StatusWeakNow:
		return "Weak today: fix first"
	default:
		return "Unknown algorithm"
	}
}

// Basis records why a catalogue fact is held.
type Basis string

const (
	BasisPublished Basis = "published"
	BasisObserved  Basis = "observed"
	BasisAssumed   Basis = "assumed"
)

// ValidBasis reports whether b is a valid catalogue basis.
func ValidBasis(b Basis) bool {
	switch b {
	case BasisPublished, BasisObserved, BasisAssumed:
		return true
	default:
		return false
	}
}

// Source records the provenance of catalogue facts.
type Source struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	Retrieved string `json:"retrieved"`
	Note      string `json:"note"`
}

// Window represents a half-open dated validity interval [From, To).
// An empty To string means the window is open-ended.
type Window struct {
	From   string `json:"from"`
	To     string `json:"to,omitempty"`
	Value  string `json:"value"`
	Basis  Basis  `json:"basis"`
	Source string `json:"source"`

	fromTime time.Time
	toTime   time.Time
	hasTo    bool
}

// Codepoints maps protocol wire identifiers to a canonical algorithm entry.
type Codepoints struct {
	TLSGroup   []uint16 `json:"tls_group,omitempty"`
	TLSSig     []uint16 `json:"tls_sig,omitempty"`
	SSHKex     []string `json:"ssh_kex,omitempty"`
	SSHHostKey []string `json:"ssh_hostkey,omitempty"`
}

// Algorithm is one canonical entry in data/algorithms.json.
type Algorithm struct {
	ID               string     `json:"id"`
	Family           string     `json:"family"`
	Primitive        string     `json:"primitive"`
	Names            []string   `json:"names"`
	OIDs             []string   `json:"oids"`
	Codepoints       Codepoints `json:"codepoints"`
	NISTQuantumLevel int        `json:"nist_quantum_level"`
	Quantum          []Window   `json:"quantum"`
	Classical        []Window   `json:"classical"`
	Replaces         []string   `json:"replaces"`
	Notes            string     `json:"notes"`
}

// LibrarySupport records a dated library version milestone that adds PQC or hybrid support.
type LibrarySupport struct {
	From           string   `json:"from"`
	To             string   `json:"to,omitempty"`
	MinVersion     string   `json:"min_version"`
	Algorithms     []string `json:"algorithms"`
	DefaultEnabled []string `json:"default_enabled,omitempty"`
	Basis          Basis    `json:"basis"`
	Source         string   `json:"source"`
	Notes          string   `json:"notes"`

	fromTime time.Time
	toTime   time.Time
	hasTo    bool
}

// LibraryEntry is one library or runtime record in data/libraries.json.
type LibraryEntry struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Aliases   []string         `json:"aliases"`
	Ecosystem string           `json:"ecosystem"`
	Support   []LibrarySupport `json:"support"`
}

// Classification is the result of evaluating an algorithm entry at a point in time.
type Classification struct {
	Found            bool
	Algorithm        Algorithm
	QuantumStatus    Status
	ClassicalStatus  string
	WeakNow          bool
	Basis            Basis
	SourceID         string
	Source           Source
	EvaluatedAt      time.Time
	NISTQuantumLevel int
}

// LibraryAssessment is the result of evaluating a library and version against dated facts.
type LibraryAssessment struct {
	Found               bool
	Library             LibraryEntry
	DetectedVersion     string
	SupportsPQC         bool
	SupportsHybrid      bool
	SupportedAlgorithms []string
	DefaultEnabled      []string
	MissingMinVersion   string
	Status              Status
	Basis               Basis
	SourceID            string
	Notes               string
	EvaluatedAt         time.Time
}

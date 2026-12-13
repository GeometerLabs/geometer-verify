// Package catalogue loads, validates, and indexes the embedded or external JSON
// catalogue files so every scanner classifies findings deterministically against
// dated, sourced windows without hard-coding cryptographic policy in Go code.
package catalogue

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed data/*.json
var defaultDataFS embed.FS

// ErrOutsideWindow is returned when a known catalogue entry is queried at a
// timestamp that does not fall inside any of its dated [from, to) windows.
var ErrOutsideWindow = errors.New("catalogue lookup outside all dated windows")

type sourcesFile struct {
	Sources []Source `json:"sources"`
}

type algorithmsFile struct {
	Algorithms []Algorithm `json:"algorithms"`
}

type librariesFile struct {
	Libraries []LibraryEntry `json:"libraries"`
}

// Catalogue holds validated algorithm, library, and source data with fast lookup indices.
type Catalogue struct {
	contentHash string
	sources     map[string]Source
	algorithms  []Algorithm
	byID        map[string]int
	byName      map[string]int
	byOID       map[string]int
	byTLSGroup  map[uint16]int
	byTLSSig    map[uint16]int
	bySSHKex    map[string]int
	bySSHHost   map[string]int

	libraries  []LibraryEntry
	libByID    map[string]int
	libByAlias map[string]int
}

// LoadDefault loads the embedded algorithm, library, and source catalogue.
func LoadDefault() (*Catalogue, error) {
	sub, err := fs.Sub(defaultDataFS, "data")
	if err != nil {
		return nil, fmt.Errorf("catalogue: open embedded data: %w", err)
	}
	return loadFromFS(sub)
}

// LoadFromDir loads a catalogue from a directory containing sources.json,
// algorithms.json, and libraries.json.
func LoadFromDir(dir string) (*Catalogue, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("catalogue: resolve dir %q: %w", dir, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("catalogue: stat %q: %w", abs, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("catalogue: %q is not a directory", abs)
	}
	return loadFromFS(os.DirFS(abs))
}

func loadFromFS(fsys fs.FS) (*Catalogue, error) {
	files := []string{"sources.json", "algorithms.json", "libraries.json"}
	raw := make(map[string][]byte, len(files))
	hasher := sha256.New()
	for _, name := range files {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("catalogue: read %s: %w", name, err)
		}
		raw[name] = b
		_, _ = hasher.Write([]byte(name))
		_, _ = hasher.Write([]byte{0})
		_, _ = hasher.Write(b)
		_, _ = hasher.Write([]byte{0})
	}

	var sf sourcesFile
	if err := json.Unmarshal(raw["sources.json"], &sf); err != nil {
		return nil, fmt.Errorf("catalogue: parse sources.json: %w", err)
	}
	var af algorithmsFile
	if err := json.Unmarshal(raw["algorithms.json"], &af); err != nil {
		return nil, fmt.Errorf("catalogue: parse algorithms.json: %w", err)
	}
	var lf librariesFile
	if err := json.Unmarshal(raw["libraries.json"], &lf); err != nil {
		return nil, fmt.Errorf("catalogue: parse libraries.json: %w", err)
	}

	c := &Catalogue{
		contentHash: "sha256:" + hex.EncodeToString(hasher.Sum(nil)),
		sources:     make(map[string]Source, len(sf.Sources)),
		algorithms:  af.Algorithms,
		byID:        make(map[string]int, len(af.Algorithms)),
		byName:      make(map[string]int, len(af.Algorithms)*4),
		byOID:       make(map[string]int, len(af.Algorithms)),
		byTLSGroup:  make(map[uint16]int),
		byTLSSig:    make(map[uint16]int),
		bySSHKex:    make(map[string]int),
		bySSHHost:   make(map[string]int),
		libraries:   lf.Libraries,
		libByID:     make(map[string]int, len(lf.Libraries)),
		libByAlias:  make(map[string]int, len(lf.Libraries)*3),
	}

	for _, s := range sf.Sources {
		if s.ID == "" {
			return nil, errors.New("catalogue: source with empty id")
		}
		if _, dup := c.sources[s.ID]; dup {
			return nil, fmt.Errorf("catalogue: duplicate source id %q", s.ID)
		}
		c.sources[s.ID] = s
	}

	for i := range c.algorithms {
		alg := &c.algorithms[i]
		if alg.ID == "" {
			return nil, fmt.Errorf("catalogue: algorithm at index %d has empty id", i)
		}
		if _, dup := c.byID[alg.ID]; dup {
			return nil, fmt.Errorf("catalogue: duplicate algorithm id %q", alg.ID)
		}
		if err := c.validateWindows(alg.ID, "quantum", alg.Quantum, true); err != nil {
			return nil, err
		}
		if err := c.validateWindows(alg.ID, "classical", alg.Classical, false); err != nil {
			return nil, err
		}
		c.byID[alg.ID] = i
		c.byName[normalizeKey(alg.ID)] = i
		for _, n := range alg.Names {
			key := normalizeKey(n)
			if key != "" {
				c.byName[key] = i
			}
		}
		for _, oid := range alg.OIDs {
			oid = strings.TrimSpace(oid)
			if oid != "" {
				c.byOID[oid] = i
			}
		}
		for _, code := range alg.Codepoints.TLSGroup {
			c.byTLSGroup[code] = i
		}
		for _, code := range alg.Codepoints.TLSSig {
			c.byTLSSig[code] = i
		}
		for _, kex := range alg.Codepoints.SSHKex {
			c.bySSHKex[strings.ToLower(strings.TrimSpace(kex))] = i
		}
		for _, hk := range alg.Codepoints.SSHHostKey {
			c.bySSHHost[strings.ToLower(strings.TrimSpace(hk))] = i
		}
	}

	for i := range c.libraries {
		lib := &c.libraries[i]
		if lib.ID == "" {
			return nil, fmt.Errorf("catalogue: library at index %d has empty id", i)
		}
		if _, dup := c.libByID[lib.ID]; dup {
			return nil, fmt.Errorf("catalogue: duplicate library id %q", lib.ID)
		}
		if len(lib.Support) == 0 {
			return nil, fmt.Errorf("catalogue: library %q has no support windows", lib.ID)
		}
		for j := range lib.Support {
			sup := &lib.Support[j]
			if err := c.validateLibrarySupport(lib.ID, sup); err != nil {
				return nil, err
			}
		}
		c.libByID[lib.ID] = i
		c.libByAlias[normalizeKey(lib.ID)] = i
		c.libByAlias[normalizeKey(lib.Name)] = i
		for _, a := range lib.Aliases {
			c.libByAlias[normalizeKey(a)] = i
		}
	}

	return c, nil
}

func (c *Catalogue) validateWindows(entryID, field string, windows []Window, checkQuantumStatus bool) error {
	if len(windows) == 0 {
		return fmt.Errorf("catalogue: %s has no %s windows", entryID, field)
	}
	for i := range windows {
		w := &windows[i]
		from, err := parseDate(w.From)
		if err != nil {
			return fmt.Errorf("catalogue: %s %s[%d] invalid from date %q: %w", entryID, field, i, w.From, err)
		}
		w.fromTime = from
		if w.To != "" {
			to, err := parseDate(w.To)
			if err != nil {
				return fmt.Errorf("catalogue: %s %s[%d] invalid to date %q: %w", entryID, field, i, w.To, err)
			}
			if !to.After(from) {
				return fmt.Errorf("catalogue: %s %s[%d] to date %q must be after from date %q", entryID, field, i, w.To, w.From)
			}
			w.toTime = to
			w.hasTo = true
		}
		if !ValidBasis(w.Basis) {
			return fmt.Errorf("catalogue: %s %s[%d] invalid basis %q", entryID, field, i, w.Basis)
		}
		if _, ok := c.sources[w.Source]; !ok {
			return fmt.Errorf("catalogue: %s %s[%d] unknown source %q", entryID, field, i, w.Source)
		}
		if checkQuantumStatus && !ValidQuantumStatus(Status(w.Value)) {
			return fmt.Errorf("catalogue: %s %s[%d] invalid status word %q", entryID, field, i, w.Value)
		}
	}
	// Verify windows do not overlap.
	sorted := make([]Window, len(windows))
	copy(sorted, windows)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].fromTime.Before(sorted[j].fromTime)
	})
	for i := 1; i < len(sorted); i++ {
		prev := sorted[i-1]
		curr := sorted[i]
		if !prev.hasTo || curr.fromTime.Before(prev.toTime) {
			return fmt.Errorf("catalogue: %s %s windows overlap at %s", entryID, field, curr.From)
		}
	}
	return nil
}

func (c *Catalogue) validateLibrarySupport(libID string, sup *LibrarySupport) error {
	from, err := parseDate(sup.From)
	if err != nil {
		return fmt.Errorf("catalogue: library %s invalid from date %q: %w", libID, sup.From, err)
	}
	sup.fromTime = from
	if sup.To != "" {
		to, err := parseDate(sup.To)
		if err != nil {
			return fmt.Errorf("catalogue: library %s invalid to date %q: %w", libID, sup.To, err)
		}
		if !to.After(from) {
			return fmt.Errorf("catalogue: library %s to date %q must be after from date %q", libID, sup.To, sup.From)
		}
		sup.toTime = to
		sup.hasTo = true
	}
	if !ValidBasis(sup.Basis) {
		return fmt.Errorf("catalogue: library %s invalid basis %q", libID, sup.Basis)
	}
	if _, ok := c.sources[sup.Source]; !ok {
		return fmt.Errorf("catalogue: library %s unknown source %q", libID, sup.Source)
	}
	for _, algID := range sup.Algorithms {
		if _, ok := c.byID[algID]; !ok {
			return fmt.Errorf("catalogue: library %s references unknown algorithm %q", libID, algID)
		}
	}
	return nil
}

// ContentHash returns the deterministic SHA-256 content hash of the catalogue files.
func (c *Catalogue) ContentHash() string {
	return c.contentHash
}

// Algorithm returns the canonical Algorithm record by ID.
func (c *Catalogue) Algorithm(id string) (Algorithm, bool) {
	idx, ok := c.byID[id]
	if !ok {
		return Algorithm{}, false
	}
	return c.algorithms[idx], true
}

// Algorithms returns a copy of all algorithms in the catalogue.
func (c *Catalogue) Algorithms() []Algorithm {
	out := make([]Algorithm, len(c.algorithms))
	copy(out, c.algorithms)
	return out
}

// Sources returns a copy of the source registry.
func (c *Catalogue) Sources() map[string]Source {
	out := make(map[string]Source, len(c.sources))
	for k, v := range c.sources {
		out[k] = v
	}
	return out
}

// Lookup resolves a canonical ID, alias, or OID and evaluates its dated windows at at.
// If the identifier is not in the catalogue, Found is false and QuantumStatus is StatusUnknown.
// If the identifier IS in the catalogue but at falls outside all windows, ErrOutsideWindow is returned.
func (c *Catalogue) Lookup(nameOrOIDOrID string, at time.Time) (Classification, error) {
	trimmed := strings.TrimSpace(nameOrOIDOrID)
	if trimmed == "" {
		return unknownClassification(at), nil
	}
	if idx, ok := c.byID[trimmed]; ok {
		return c.classifyIndex(idx, at)
	}
	if idx, ok := c.byOID[trimmed]; ok {
		return c.classifyIndex(idx, at)
	}
	if idx, ok := c.byName[normalizeKey(trimmed)]; ok {
		return c.classifyIndex(idx, at)
	}
	return unknownClassification(at), nil
}

// LookupTLSGroup resolves an IANA TLS NamedGroup codepoint at at.
func (c *Catalogue) LookupTLSGroup(code uint16, at time.Time) (Classification, error) {
	idx, ok := c.byTLSGroup[code]
	if !ok {
		return unknownClassification(at), nil
	}
	return c.classifyIndex(idx, at)
}

// LookupTLSSig resolves an IANA TLS SignatureScheme codepoint at at.
func (c *Catalogue) LookupTLSSig(code uint16, at time.Time) (Classification, error) {
	idx, ok := c.byTLSSig[code]
	if !ok {
		return unknownClassification(at), nil
	}
	return c.classifyIndex(idx, at)
}

// LookupSSHKex resolves an SSH key exchange algorithm name at at.
func (c *Catalogue) LookupSSHKex(name string, at time.Time) (Classification, error) {
	idx, ok := c.bySSHKex[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return unknownClassification(at), nil
	}
	return c.classifyIndex(idx, at)
}

// LookupSSHHostKey resolves an SSH host key algorithm name at at.
func (c *Catalogue) LookupSSHHostKey(name string, at time.Time) (Classification, error) {
	idx, ok := c.bySSHHost[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return unknownClassification(at), nil
	}
	return c.classifyIndex(idx, at)
}

// LookupLibrary evaluates a library/runtime and version against dated support facts at at.
// If the library is known but no support window applies at at, ErrOutsideWindow is returned.
func (c *Catalogue) LookupLibrary(name, version string, at time.Time) (LibraryAssessment, error) {
	key := normalizeKey(name)
	idx, ok := c.libByAlias[key]
	if !ok {
		return LibraryAssessment{
			Found:           false,
			DetectedVersion: version,
			Status:          StatusUnknown,
			EvaluatedAt:     at.UTC(),
		}, nil
	}
	lib := c.libraries[idx]
	atUTC := at.UTC()

	var active []LibrarySupport
	for _, sup := range lib.Support {
		if inWindow(atUTC, sup.fromTime, sup.toTime, sup.hasTo) {
			active = append(active, sup)
		}
	}
	if len(active) == 0 {
		return LibraryAssessment{}, fmt.Errorf("%w: library %q at %s", ErrOutsideWindow, lib.ID, atUTC.Format(time.RFC3339))
	}

	supportedSet := make(map[string]struct{})
	defaultSet := make(map[string]struct{})
	var earliestMinVersion string
	var matchedBasis Basis
	var matchedSource string
	var notes []string

	for _, sup := range active {
		if earliestMinVersion == "" || compareVersions(sup.MinVersion, earliestMinVersion) < 0 {
			earliestMinVersion = sup.MinVersion
		}
		if version != "" && compareVersions(version, sup.MinVersion) >= 0 {
			for _, a := range sup.Algorithms {
				supportedSet[a] = struct{}{}
			}
			for _, d := range sup.DefaultEnabled {
				defaultSet[d] = struct{}{}
			}
			matchedBasis = sup.Basis
			matchedSource = sup.Source
			notes = append(notes, sup.Notes)
		}
	}

	supported := mapKeysSorted(supportedSet)
	defaults := mapKeysSorted(defaultSet)
	supportsPQC := len(supported) > 0
	supportsHybrid := false
	for _, algID := range supported {
		if strings.HasPrefix(algID, "hybrid/") {
			supportsHybrid = true
			break
		}
	}

	status := StatusVulnerable
	if supportsHybrid {
		status = StatusHybrid
	} else if supportsPQC {
		status = StatusSafe
	} else if version == "" {
		status = StatusUnknown
	}

	if matchedBasis == "" {
		matchedBasis = active[0].Basis
		matchedSource = active[0].Source
	}
	noteText := strings.Join(notes, " ")
	if noteText == "" {
		noteText = fmt.Sprintf("%s %s is below minimum PQC-capable version %s.", lib.Name, version, earliestMinVersion)
	}

	return LibraryAssessment{
		Found:               true,
		Library:             lib,
		DetectedVersion:     version,
		SupportsPQC:         supportsPQC,
		SupportsHybrid:      supportsHybrid,
		SupportedAlgorithms: supported,
		DefaultEnabled:      defaults,
		MissingMinVersion:   earliestMinVersion,
		Status:              status,
		Basis:               matchedBasis,
		SourceID:            matchedSource,
		Notes:               noteText,
		EvaluatedAt:         atUTC,
	}, nil
}

func (c *Catalogue) classifyIndex(idx int, at time.Time) (Classification, error) {
	alg := c.algorithms[idx]
	atUTC := at.UTC()
	qw, ok := matchWindow(alg.Quantum, atUTC)
	if !ok {
		return Classification{}, fmt.Errorf("%w: algorithm %q quantum window at %s", ErrOutsideWindow, alg.ID, atUTC.Format(time.RFC3339))
	}
	cw, ok := matchWindow(alg.Classical, atUTC)
	if !ok {
		return Classification{}, fmt.Errorf("%w: algorithm %q classical window at %s", ErrOutsideWindow, alg.ID, atUTC.Format(time.RFC3339))
	}

	qStatus := Status(qw.Value)
	weakNow := qStatus == StatusWeakNow || cw.Value == string(StatusWeakNow)
	return Classification{
		Found:            true,
		Algorithm:        alg,
		QuantumStatus:    qStatus,
		ClassicalStatus:  cw.Value,
		WeakNow:          weakNow,
		Basis:            qw.Basis,
		SourceID:         qw.Source,
		Source:           c.sources[qw.Source],
		EvaluatedAt:      atUTC,
		NISTQuantumLevel: alg.NISTQuantumLevel,
	}, nil
}

func unknownClassification(at time.Time) Classification {
	return Classification{
		Found:           false,
		QuantumStatus:   StatusUnknown,
		ClassicalStatus: string(StatusUnknown),
		EvaluatedAt:     at.UTC(),
	}
}

func matchWindow(windows []Window, at time.Time) (Window, bool) {
	for _, w := range windows {
		if inWindow(at, w.fromTime, w.toTime, w.hasTo) {
			return w, true
		}
	}
	return Window{}, false
}

func inWindow(at, from, to time.Time, hasTo bool) bool {
	if at.Before(from) {
		return false
	}
	if hasTo && !at.Before(to) {
		return false
	}
	return true
}

func parseDate(s string) (time.Time, error) {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func normalizeKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	replacer := strings.NewReplacer("_", "-", " ", "-")
	return replacer.Replace(s)
}

func mapKeysSorted(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// compareVersions compares dot-separated numeric version strings such as "3.5.0",
// "1.24", "9.9p1", or "^24.0.0". Returns -1 if a < b, 0 if equal, +1 if a > b.
func compareVersions(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseVersionParts(v string) []int {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "vV^~>=<! ")
	// Strip prerelease/build suffix after space, comma, or hyphen.
	for _, sep := range []string{" ", ",", "-", "+"} {
		if idx := strings.Index(v, sep); idx >= 0 {
			v = v[:idx]
		}
	}
	// Handle OpenSSH portable suffix like 9.9p1 -> 9.9.1
	v = strings.ReplaceAll(v, "p", ".")
	v = strings.ReplaceAll(v, "P", ".")
	rawParts := strings.Split(v, ".")
	parts := make([]int, 0, len(rawParts))
	for _, p := range rawParts {
		digits := extractLeadingDigits(p)
		if digits == "" {
			continue
		}
		n, err := strconv.Atoi(digits)
		if err == nil {
			parts = append(parts, n)
		}
	}
	return parts
}

func extractLeadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

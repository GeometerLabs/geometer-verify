// Evidence pack builder and offline verifier for Geometer Quantum (ADR-0033).
// Packs commit to deterministic file contents under the `quantum:v1:` digest
// domain, carry dual Ed25519 + ML-DSA-65 signatures, and optionally embed and
// verify a tamper-evident history hash chain and checkpoint.
package prove

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
)

const (
	// PackFormatVersion identifies the Geometer Quantum dual-signed evidence pack format.
	PackFormatVersion = "quantum-pack/v1"

	// PackManifestFilename is the canonical filename for a pack's manifest.
	PackManifestFilename = "pack_manifest.json"

	// PackPublicKeyFilename is the canonical filename for an exported signing key bundle.
	PackPublicKeyFilename = "public_key.json"

	// PackHistoryCheckpointFilename is the standard filename for history checkpoint data.
	PackHistoryCheckpointFilename = "history_checkpoint.json"

	// PackHistoryChainFilename is the standard filename for a standalone history chain.
	PackHistoryChainFilename = "history_chain.json"
)

// PackManifest describes every file committed to an evidence pack, its
// canonical `quantum:v1:` pack digest, and its dual signature.
type PackManifest struct {
	FormatVersion     string             `json:"format_version"`
	PackID            string             `json:"pack_id"`
	Scope             string             `json:"scope"`
	CatalogueVersion  string             `json:"catalogue_version"`
	CreatedAt         time.Time          `json:"created_at"`
	CanonicalEncoding string             `json:"canonical_encoding"`
	Redacted          bool               `json:"redacted"`
	Files             []bundle.FileEntry `json:"files"`
	PackDigest        string             `json:"pack_digest"`
	Signature         *DualSignature     `json:"signature,omitempty"`
	PublicKey         *PublicKeyBundle   `json:"public_key,omitempty"`
}

// PackInput collects the artefacts to package into an evidence pack directory.
// Empty optional byte slices are omitted; ExtraFiles adds arbitrary named files
// using clean relative forward-slash paths.
type PackInput struct {
	PackID                string
	Scope                 string
	CatalogueVersion      string
	Redacted              bool
	CBOM                  []byte
	FindingsJSON          []byte
	PlanRunsJSON          []byte
	PolicyStateJSON       []byte
	ProvenanceJSON        []byte
	ExecutiveReport       []byte
	TechnicalReport       []byte
	HistoryCheckpointJSON []byte
	ExtraFiles            map[string][]byte
}

// PackVerifyReport summarises every integrity, signature, and history check
// performed by VerifyPack.
type PackVerifyReport struct {
	Valid            bool         `json:"valid"`
	PackID           string       `json:"pack_id"`
	Scope            string       `json:"scope"`
	CatalogueVersion string       `json:"catalogue_version"`
	Redacted         bool         `json:"redacted"`
	PackDigest       string       `json:"pack_digest"`
	FileCount        int          `json:"file_count"`
	Signed           bool         `json:"signed"`
	SelfSigned       bool         `json:"self_signed"`
	SignatureResult  VerifyResult `json:"signature_result"`
	HistoryVerified  bool         `json:"history_verified"`
	HistoryEntries   int          `json:"history_entries"`
	Warnings         []string     `json:"warnings,omitempty"`
	Errors           []string     `json:"errors,omitempty"`
}

// packManifestForDigest clears self-referential and envelope-level signing
// fields so PackDigest commits strictly to the pack metadata and file digests.
func packManifestForDigest(m PackManifest) PackManifest {
	m.PackDigest = ""
	m.Signature = nil
	m.PublicKey = nil
	return m
}

func computePackDigest(m PackManifest) (string, error) {
	return bundle.QuantumDigest(packManifestForDigest(m))
}

type packFileSpec struct {
	relPath   string
	mediaType string
	data      []byte
}

// BuildPack writes deterministic pack files into outDir, computes `quantum:v1:`
// file and pack digests, signs PackDigest with signer when non-nil, and writes
// pack_manifest.json (and public_key.json when signed).
func BuildPack(outDir string, in PackInput, signer *KeyPair, now time.Time) (PackManifest, error) {
	if outDir == "" {
		return PackManifest{}, errors.New("prove: build pack: outDir must not be empty")
	}
	if in.PackID == "" {
		return PackManifest{}, errors.New("prove: build pack: pack_id must not be empty")
	}
	if in.Scope == "" {
		return PackManifest{}, errors.New("prove: build pack: scope must not be empty")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	if signer != nil {
		if err := validatePrivateKeyPair(signer); err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: invalid signer: %w", err)
		}
	}

	candidates := []packFileSpec{
		{relPath: "cbom.json", mediaType: "application/vnd.cyclonedx+json", data: in.CBOM},
		{relPath: "findings.json", mediaType: "application/json", data: in.FindingsJSON},
		{relPath: "plan_runs.json", mediaType: "application/json", data: in.PlanRunsJSON},
		{relPath: "policy_state.json", mediaType: "application/json", data: in.PolicyStateJSON},
		{relPath: "provenance.json", mediaType: "application/json", data: in.ProvenanceJSON},
		{relPath: "executive_report.md", mediaType: "text/markdown", data: in.ExecutiveReport},
		{relPath: "technical_report.md", mediaType: "text/markdown", data: in.TechnicalReport},
		{relPath: PackHistoryCheckpointFilename, mediaType: "application/json", data: in.HistoryCheckpointJSON},
	}

	seen := make(map[string]struct{})
	var specs []packFileSpec
	for _, c := range candidates {
		if len(c.data) == 0 {
			continue
		}
		seen[c.relPath] = struct{}{}
		specs = append(specs, c)
	}

	extraPaths := make([]string, 0, len(in.ExtraFiles))
	for rel := range in.ExtraFiles {
		extraPaths = append(extraPaths, rel)
	}
	sort.Strings(extraPaths)

	for _, rel := range extraPaths {
		if err := validatePackRelPath(rel); err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: invalid extra file path %q: %w", rel, err)
		}
		if _, dup := seen[rel]; dup {
			return PackManifest{}, fmt.Errorf("prove: build pack: extra file %q collides with an existing pack file", rel)
		}
		seen[rel] = struct{}{}
		specs = append(specs, packFileSpec{
			relPath:   rel,
			mediaType: inferMediaType(rel),
			data:      in.ExtraFiles[rel],
		})
	}

	sort.Slice(specs, func(i, j int) bool { return specs[i].relPath < specs[j].relPath })

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return PackManifest{}, fmt.Errorf("prove: build pack: create outDir: %w", err)
	}

	entries := make([]bundle.FileEntry, 0, len(specs))
	for _, sp := range specs {
		diskPath := filepath.Join(outDir, filepath.FromSlash(sp.relPath))
		if err := os.MkdirAll(filepath.Dir(diskPath), 0o755); err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: create dir for %s: %w", sp.relPath, err)
		}
		if err := os.WriteFile(diskPath, sp.data, 0o644); err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: write %s: %w", sp.relPath, err)
		}
		entries = append(entries, bundle.FileEntry{
			Path:      sp.relPath,
			SHA256:    bundle.QuantumDigestBytes(sp.data),
			MediaType: sp.mediaType,
		})
	}

	manifest := PackManifest{
		FormatVersion:     PackFormatVersion,
		PackID:            in.PackID,
		Scope:             in.Scope,
		CatalogueVersion:  in.CatalogueVersion,
		CreatedAt:         now,
		CanonicalEncoding: bundle.CanonicalEncodingJCS,
		Redacted:          in.Redacted,
		Files:             entries,
	}
	packDigest, err := computePackDigest(manifest)
	if err != nil {
		return PackManifest{}, fmt.Errorf("prove: build pack: compute pack digest: %w", err)
	}
	manifest.PackDigest = packDigest

	if signer != nil {
		sig, err := SignDigest(signer, packDigest, now)
		if err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: sign pack: %w", err)
		}
		pub := signer.PublicBundle()
		manifest.Signature = &sig
		manifest.PublicKey = &pub

		pubRaw, err := json.MarshalIndent(pub, "", "  ")
		if err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: marshal public key: %w", err)
		}
		pubRaw = append(pubRaw, '\n')
		if err := os.WriteFile(filepath.Join(outDir, PackPublicKeyFilename), pubRaw, 0o644); err != nil {
			return PackManifest{}, fmt.Errorf("prove: build pack: write %s: %w", PackPublicKeyFilename, err)
		}
	}

	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return PackManifest{}, fmt.Errorf("prove: build pack: marshal manifest: %w", err)
	}
	manifestRaw = append(manifestRaw, '\n')
	if err := os.WriteFile(filepath.Join(outDir, PackManifestFilename), manifestRaw, 0o644); err != nil {
		return PackManifest{}, fmt.Errorf("prove: build pack: write %s: %w", PackManifestFilename, err)
	}

	return manifest, nil
}

// VerifyPack offline-verifies an evidence pack directory against pack_manifest.json:
//   - recomputes every listed file's `quantum:v1:` digest and the overall PackDigest,
//   - rejects missing, tampered, duplicate, or unexpected extra files on disk,
//   - verifies the dual Ed25519 + ML-DSA-65 signature against trustedKey (or
//     against the embedded public key, flagging SelfSigned=true),
//   - verifies history_chain.json and/or history_checkpoint.json when present.
//
// VerifyPack returns a non-nil error only when packDir or pack_manifest.json
// cannot be read or decoded; integrity, signature, and history failures are
// recorded in PackVerifyReport (Valid=false, Errors populated).
func VerifyPack(packDir string, trustedKey *PublicKeyBundle, opts VerifyOptions) (PackVerifyReport, error) {
	var rep PackVerifyReport

	manifestFile, err := bundle.OpenRegularFile(packDir, PackManifestFilename)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("read %s: %v", PackManifestFilename, err))
		return rep, fmt.Errorf("prove: verify pack: read %s: %w", PackManifestFilename, err)
	}
	manifestRaw, err := io.ReadAll(manifestFile)
	_ = manifestFile.Close()
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("read %s: %v", PackManifestFilename, err))
		return rep, fmt.Errorf("prove: verify pack: read %s: %w", PackManifestFilename, err)
	}

	var m PackManifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("parse %s: %v", PackManifestFilename, err))
		return rep, fmt.Errorf("prove: verify pack: parse %s: %w", PackManifestFilename, err)
	}

	rep.PackID = m.PackID
	rep.Scope = m.Scope
	rep.CatalogueVersion = m.CatalogueVersion
	rep.Redacted = m.Redacted
	rep.PackDigest = m.PackDigest
	rep.FileCount = len(m.Files)

	if m.FormatVersion != PackFormatVersion {
		rep.Errors = append(rep.Errors, fmt.Sprintf("unsupported pack format_version %q (want %q)", m.FormatVersion, PackFormatVersion))
	}
	if m.CanonicalEncoding != bundle.CanonicalEncodingJCS {
		rep.Errors = append(rep.Errors, fmt.Sprintf("unsupported canonical_encoding %q (want %q)", m.CanonicalEncoding, bundle.CanonicalEncodingJCS))
	}

	// 1. Recompute PackDigest from manifest metadata and file entries.
	wantPackDigest, err := computePackDigest(m)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("recompute pack_digest: %v", err))
	} else if wantPackDigest != m.PackDigest {
		rep.Errors = append(rep.Errors, fmt.Sprintf("pack_digest mismatch: manifest says %s, recomputed %s", m.PackDigest, wantPackDigest))
	}

	// 2. Verify every listed file exists, is a regular file with no symlink
	// components, and matches its quantum:v1: digest. Stream-hash files to keep
	// memory usage bounded; retain only history_chain.json and
	// history_checkpoint.json in memory for step 6.
	expectedFiles := make(map[string]struct{}, len(m.Files))
	var chainRaw, cpRaw []byte
	var hasChain, hasCP bool
	for _, f := range m.Files {
		if err := validatePackRelPath(f.Path); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("invalid file path in manifest %q: %v", f.Path, err))
			continue
		}
		if _, dup := expectedFiles[f.Path]; dup {
			rep.Errors = append(rep.Errors, fmt.Sprintf("duplicate file entry in manifest: %s", f.Path))
			continue
		}
		expectedFiles[f.Path] = struct{}{}

		file, err := bundle.OpenRegularFile(packDir, f.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				rep.Errors = append(rep.Errors, fmt.Sprintf("file listed in manifest is missing on disk: %s", f.Path))
			} else {
				rep.Errors = append(rep.Errors, fmt.Sprintf("read listed file %s: %v", f.Path, err))
			}
			continue
		}

		var gotDigest string
		var retained []byte
		if f.Path == PackHistoryChainFilename || f.Path == PackHistoryCheckpointFilename {
			retained, err = io.ReadAll(file)
			_ = file.Close()
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("read listed file %s: %v", f.Path, err))
				continue
			}
			gotDigest = bundle.QuantumDigestBytes(retained)
		} else {
			gotDigest, err = bundle.QuantumDigestReader(file)
			_ = file.Close()
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("hash listed file %s: %v", f.Path, err))
				continue
			}
		}

		if gotDigest != f.SHA256 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("file digest mismatch for %s: manifest says %s, recomputed %s", f.Path, f.SHA256, gotDigest))
			continue
		}
		switch f.Path {
		case PackHistoryChainFilename:
			chainRaw, hasChain = retained, true
		case PackHistoryCheckpointFilename:
			cpRaw, hasCP = retained, true
		}
	}

	// 3. Walk disk to reject symlinks, non-regular files, and unexpected extra files.
	if err := filepath.WalkDir(packDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == packDir {
			return nil
		}
		rel, relErr := filepath.Rel(packDir, p)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("symlink not permitted in pack directory: %s", relSlash))
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			rep.Errors = append(rep.Errors, fmt.Sprintf("non-regular file not permitted in pack directory: %s", relSlash))
			return nil
		}
		if relSlash == PackManifestFilename || relSlash == PackPublicKeyFilename {
			return nil
		}
		if _, ok := expectedFiles[relSlash]; !ok {
			rep.Errors = append(rep.Errors, fmt.Sprintf("unexpected extra file on disk not listed in manifest: %s", relSlash))
		}
		return nil
	}); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("walk pack directory: %v", err))
	}

	// 4. Inspect optional public_key.json sidecar if present on disk.
	var diskPubKey *PublicKeyBundle
	if pubFile, err := bundle.OpenRegularFile(packDir, PackPublicKeyFilename); err == nil {
		pubRaw, readErr := io.ReadAll(pubFile)
		_ = pubFile.Close()
		if readErr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("read %s: %v", PackPublicKeyFilename, readErr))
		} else {
			var parsed PublicKeyBundle
			if err := json.Unmarshal(pubRaw, &parsed); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("parse %s: %v", PackPublicKeyFilename, err))
			} else {
				diskPubKey = &parsed
				if m.PublicKey != nil && !publicKeyBundlesEqual(*m.PublicKey, parsed) {
					rep.Errors = append(rep.Errors, fmt.Sprintf("%s does not match public_key embedded in %s", PackPublicKeyFilename, PackManifestFilename))
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		rep.Errors = append(rep.Errors, fmt.Sprintf("read %s: %v", PackPublicKeyFilename, err))
	}

	// 5. Verify dual signature.
	var verificationKey *PublicKeyBundle
	if m.Signature == nil {
		rep.Signed = false
		if trustedKey != nil {
			rep.Errors = append(rep.Errors, "pack is unsigned, but a trusted verification key was provided")
		} else {
			rep.Errors = append(rep.Errors, "pack is unsigned")
		}
	} else {
		rep.Signed = true
		switch {
		case trustedKey != nil:
			cp := *trustedKey
			verificationKey = &cp
			rep.SelfSigned = false
		case m.PublicKey != nil:
			cp := *m.PublicKey
			verificationKey = &cp
			rep.SelfSigned = true
			rep.Warnings = append(rep.Warnings, "pack verified against embedded public key (self-signed; pin a trusted public key for external verification)")
		case diskPubKey != nil:
			cp := *diskPubKey
			verificationKey = &cp
			rep.SelfSigned = true
			rep.Warnings = append(rep.Warnings, "pack verified against sidecar public_key.json (self-signed; pin a trusted public key for external verification)")
		default:
			rep.Errors = append(rep.Errors, "pack is signed but no trusted key or embedded public key is available")
		}

		if verificationKey != nil {
			sigRes := VerifySignature(*verificationKey, m.PackDigest, *m.Signature, opts)
			rep.SignatureResult = sigRes
			rep.Warnings = append(rep.Warnings, sigRes.Warnings...)
			rep.Errors = append(rep.Errors, sigRes.Errors...)
		}
	}

	// 6. Verify embedded history chain and/or checkpoint when present.
	if hasChain || hasCP {
		entriesCount, err := verifyPackHistory(chainRaw, hasChain, cpRaw, hasCP, verificationKey, opts)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("history verification failed: %v", err))
		} else {
			rep.HistoryVerified = true
			rep.HistoryEntries = entriesCount
		}
	}

	rep.Valid = len(rep.Errors) == 0 && rep.Signed && rep.SignatureResult.Valid
	return rep, nil
}

func verifyPackHistory(chainRaw []byte, hasChain bool, cpRaw []byte, hasCP bool, pub *PublicKeyBundle, opts VerifyOptions) (int, error) {
	var entries []ChainEntry
	var cp *Checkpoint

	if hasChain {
		parsedEntries, parsedCP, err := decodeHistoryFile(chainRaw)
		if err != nil {
			return 0, fmt.Errorf("decode %s: %w", PackHistoryChainFilename, err)
		}
		entries = parsedEntries
		if parsedCP != nil {
			cp = parsedCP
		}
	}

	if hasCP {
		parsedEntries, parsedCP, err := decodeHistoryFile(cpRaw)
		if err != nil {
			return 0, fmt.Errorf("decode %s: %w", PackHistoryCheckpointFilename, err)
		}
		if len(parsedEntries) > 0 && len(entries) == 0 {
			entries = parsedEntries
		}
		if parsedCP != nil {
			cp = parsedCP
		}
	}

	if len(entries) > 0 {
		if err := VerifyChain(entries, cp, pub, opts); err != nil {
			return 0, err
		}
		return len(entries), nil
	}

	if cp != nil {
		if pub == nil {
			return 0, errors.New("history checkpoint present but no public key available for verification")
		}
		if err := VerifyCheckpoint(*cp, *pub, opts); err != nil {
			return 0, err
		}
		return cp.EntryCount, nil
	}

	return 0, errors.New("history file contained neither chain entries nor a checkpoint")
}

// decodeHistoryFile accepts three JSON shapes:
//   - a JSON array of ChainEntry
//   - a HistoryBundle object (`{"entries": [...], "checkpoint": {...}}`)
//   - a standalone Checkpoint object (`{"seq": ..., "latest_hash": ..., "signature": {...}}`)
func decodeHistoryFile(raw []byte) ([]ChainEntry, *Checkpoint, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil, errors.New("empty history JSON")
	}
	if strings.HasPrefix(trimmed, "[") {
		var entries []ChainEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, nil, err
		}
		return entries, nil, nil
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, nil, err
	}
	if _, hasEntries := probe["entries"]; hasEntries {
		var hb HistoryBundle
		if err := json.Unmarshal(raw, &hb); err != nil {
			return nil, nil, err
		}
		return hb.Entries, hb.Checkpoint, nil
	}
	if _, hasLatest := probe["latest_hash"]; hasLatest {
		var cp Checkpoint
		if err := json.Unmarshal(raw, &cp); err != nil {
			return nil, nil, err
		}
		return nil, &cp, nil
	}
	return nil, nil, errors.New("unrecognised history JSON structure")
}

func validatePackRelPath(rel string) error {
	if err := bundle.ValidateRelPath(rel); err != nil {
		return err
	}
	if rel == PackManifestFilename || rel == PackPublicKeyFilename {
		return fmt.Errorf("reserved pack metadata filename %q", rel)
	}
	return nil
}

func inferMediaType(rel string) string {
	switch strings.ToLower(path.Ext(rel)) {
	case ".json":
		return "application/json"
	case ".md":
		return "text/markdown"
	case ".html", ".htm":
		return "text/html"
	case ".txt", ".log":
		return "text/plain"
	case ".yaml", ".yml":
		return "application/yaml"
	default:
		return "application/octet-stream"
	}
}

func publicKeyBundlesEqual(a, b PublicKeyBundle) bool {
	return a.KeyID == b.KeyID &&
		a.Ed25519PublicKeyB64 == b.Ed25519PublicKeyB64 &&
		a.MLDSA65PublicKeyB64 == b.MLDSA65PublicKeyB64 &&
		a.Label == b.Label &&
		a.RotatedFrom == b.RotatedFrom &&
		a.CreatedAt.Equal(b.CreatedAt)
}

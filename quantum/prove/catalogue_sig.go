// Dual-signed offline catalogue update bundle format.
// Air-gapped sites verify Ed25519 + ML-DSA-65
// signatures and file content hashes before importing a catalogue update.
package prove

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
)

// CatalogueUpdateFormatVersion identifies the signed offline catalogue update bundle format.
const CatalogueUpdateFormatVersion = "quantum-catalogue-update/v1"

// SignedCatalogueUpdate is a self-contained, dual-signed algorithm catalogue
// release bundle for offline/air-gapped import.
type SignedCatalogueUpdate struct {
	FormatVersion string            `json:"format_version"`
	Version       string            `json:"version"`
	PublishedAt   time.Time         `json:"published_at"`
	ContentHash   string            `json:"content_hash"`
	Files         map[string][]byte `json:"files"`
	Signature     DualSignature     `json:"signature"`
}

type catalogueFileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type catalogueHashPayload struct {
	FormatVersion string                `json:"format_version"`
	Version       string                `json:"version"`
	PublishedAt   time.Time             `json:"published_at"`
	Files         []catalogueFileDigest `json:"files"`
}

func validateCatalogueFilePath(rel string) error {
	if rel == "" {
		return errors.New("empty catalogue file path")
	}
	if strings.Contains(rel, "\\") || strings.HasPrefix(rel, "/") {
		return fmt.Errorf("invalid catalogue file path %q", rel)
	}
	cleaned := path.Clean(rel)
	if cleaned != rel || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("catalogue file path %q traverses parent directory", rel)
	}
	return nil
}

// ComputeCatalogueContentHash computes the deterministic `quantum:v1:` digest
// covering the format version, release version, publish timestamp, and every
// file path and byte content in files.
func ComputeCatalogueContentHash(formatVersion, version string, publishedAt time.Time, files map[string][]byte) (string, error) {
	if version == "" {
		return "", errors.New("prove: catalogue version must not be empty")
	}
	if len(files) == 0 {
		return "", errors.New("prove: catalogue update must include at least one file")
	}

	paths := make([]string, 0, len(files))
	for rel := range files {
		if err := validateCatalogueFilePath(rel); err != nil {
			return "", fmt.Errorf("prove: %w", err)
		}
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	digests := make([]catalogueFileDigest, 0, len(paths))
	for _, rel := range paths {
		digests = append(digests, catalogueFileDigest{
			Path:   rel,
			SHA256: bundle.QuantumDigestBytes(files[rel]),
		})
	}

	payload := catalogueHashPayload{
		FormatVersion: formatVersion,
		Version:       version,
		PublishedAt:   publishedAt.UTC(),
		Files:         digests,
	}
	return bundle.QuantumDigest(payload)
}

// SignCatalogueUpdate builds and dual-signs a SignedCatalogueUpdate bundle
// using kp.
func SignCatalogueUpdate(kp *KeyPair, version string, files map[string][]byte, publishedAt time.Time) (SignedCatalogueUpdate, error) {
	if err := validatePrivateKeyPair(kp); err != nil {
		return SignedCatalogueUpdate{}, fmt.Errorf("prove: sign catalogue update: %w", err)
	}
	if publishedAt.IsZero() {
		publishedAt = time.Now().UTC()
	} else {
		publishedAt = publishedAt.UTC()
	}

	contentHash, err := ComputeCatalogueContentHash(CatalogueUpdateFormatVersion, version, publishedAt, files)
	if err != nil {
		return SignedCatalogueUpdate{}, fmt.Errorf("prove: sign catalogue update: %w", err)
	}

	sig, err := SignDigest(kp, contentHash, publishedAt)
	if err != nil {
		return SignedCatalogueUpdate{}, fmt.Errorf("prove: sign catalogue update: %w", err)
	}

	filesCopy := make(map[string][]byte, len(files))
	for k, v := range files {
		cp := make([]byte, len(v))
		copy(cp, v)
		filesCopy[k] = cp
	}

	return SignedCatalogueUpdate{
		FormatVersion: CatalogueUpdateFormatVersion,
		Version:       version,
		PublishedAt:   publishedAt,
		ContentHash:   contentHash,
		Files:         filesCopy,
		Signature:     sig,
	}, nil
}

// VerifyCatalogueUpdate verifies the format, file content hash, and dual
// signature of u against pub. It returns a non-nil error if any check fails.
func VerifyCatalogueUpdate(u SignedCatalogueUpdate, pub PublicKeyBundle, opts VerifyOptions) (VerifyResult, error) {
	var res VerifyResult
	if u.FormatVersion != CatalogueUpdateFormatVersion {
		err := fmt.Errorf("prove: unsupported catalogue update format %q (want %q)", u.FormatVersion, CatalogueUpdateFormatVersion)
		res.Errors = append(res.Errors, err.Error())
		return res, err
	}
	wantHash, err := ComputeCatalogueContentHash(u.FormatVersion, u.Version, u.PublishedAt, u.Files)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, err
	}
	if u.ContentHash != wantHash {
		err := fmt.Errorf("prove: catalogue content_hash mismatch: bundle says %s, recomputed %s", u.ContentHash, wantHash)
		res.Errors = append(res.Errors, err.Error())
		return res, err
	}

	res = VerifySignature(pub, u.ContentHash, u.Signature, opts)
	if !res.Valid {
		return res, fmt.Errorf("prove: catalogue update signature invalid: %v", res.Errors)
	}
	return res, nil
}

// VerifyCatalogueUpdateBytes unmarshals raw JSON into a SignedCatalogueUpdate
// and verifies it against pub.
func VerifyCatalogueUpdateBytes(raw []byte, pub PublicKeyBundle, opts VerifyOptions) (SignedCatalogueUpdate, VerifyResult, error) {
	var u SignedCatalogueUpdate
	if err := json.Unmarshal(raw, &u); err != nil {
		return SignedCatalogueUpdate{}, VerifyResult{Errors: []string{err.Error()}}, fmt.Errorf("prove: parse catalogue update: %w", err)
	}
	res, err := VerifyCatalogueUpdate(u, pub, opts)
	return u, res, err
}

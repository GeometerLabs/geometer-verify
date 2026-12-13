package bundle

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// FileEntry is one file's identity within a bundle manifest.
type FileEntry struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	MediaType string `json:"media_type"`
}

// Manifest is the Phase-A bundle manifest. This is NOT the Phase I
// EvidenceBundle: no signatures, no Merkle log, no timestamp authority — see
// the package doc comment in jcs.go (RFC 8785 JCS canonical encoding).
type Manifest struct {
	BundleID          string      `json:"bundle_id"`
	CreatedAt         time.Time   `json:"created_at"`
	CanonicalEncoding string      `json:"canonical_encoding"`
	Files             []FileEntry `json:"files"`
	BundleDigest      string      `json:"bundle_digest"`
}

// CanonicalEncodingJCS is the only canonical_encoding value Phase A emits or
// accepts (ADR-0003).
const CanonicalEncodingJCS = "jcs"

// manifestForDigest returns a copy of m with BundleDigest cleared, so the
// digest is computed over "everything except itself" — the standard
// self-referential-digest pattern: compute over the zero-valued field, then
// fill it in.
func manifestForDigest(m Manifest) Manifest {
	m.BundleDigest = ""
	return m
}

// computeBundleDigest computes the referenced-object-closure digest: it
// covers the manifest's own canonical bytes *and*, transitively, every listed
// file's digest (each FileEntry.SHA256 is itself a value inside those
// canonical bytes) — so changing any referenced file's digest changes
// BundleDigest even though file contents are not rehashed into one blob.
func computeBundleDigest(m Manifest) (string, error) {
	return Digest(manifestForDigest(m))
}

// BuildManifest computes each file's digest (DigestBytes over its raw
// contents), sorts entries by path for determinism, and returns a Manifest
// with BundleDigest set.
func BuildManifest(bundleID string, createdAt time.Time, files []FileEntry) (Manifest, error) {
	sorted := make([]FileEntry, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	m := Manifest{
		BundleID:          bundleID,
		CreatedAt:         createdAt,
		CanonicalEncoding: CanonicalEncodingJCS,
		Files:             sorted,
	}
	digest, err := computeBundleDigest(m)
	if err != nil {
		return Manifest{}, fmt.Errorf("bundle: compute bundle digest: %w", err)
	}
	m.BundleDigest = digest
	return m, nil
}

// FileEntryFromDisk builds a FileEntry by reading path's contents and hashing
// them with DigestBytes. relPath is the path recorded in the manifest
// (typically relative to the bundle root); path is where to actually read
// the bytes from.
func FileEntryFromDisk(relPath, diskPath, mediaType string) (FileEntry, error) {
	data, err := os.ReadFile(diskPath)
	if err != nil {
		return FileEntry{}, fmt.Errorf("bundle: read %s: %w", diskPath, err)
	}
	return FileEntry{
		Path:      relPath,
		SHA256:    DigestBytes(data),
		MediaType: mediaType,
	}, nil
}

// VerifyManifest recomputes m.BundleDigest and every listed file's digest
// against the contents on disk under root, returning a non-nil error
// describing the first mismatch found. This is the core of "independently
// verifiable" — trust-verify calls this with no network access.
func VerifyManifest(root string, m Manifest) error {
	wantDigest, err := computeBundleDigest(m)
	if err != nil {
		return fmt.Errorf("bundle: recompute bundle digest: %w", err)
	}
	if wantDigest != m.BundleDigest {
		return fmt.Errorf("bundle: manifest bundle_digest mismatch: manifest says %s, recomputed %s", m.BundleDigest, wantDigest)
	}

	for _, f := range m.Files {
		diskPath := filepath.Join(root, filepath.FromSlash(f.Path))
		data, err := os.ReadFile(diskPath)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("bundle: file listed in manifest is missing on disk: %s", f.Path)
			}
			return fmt.Errorf("bundle: read %s: %w", diskPath, err)
		}
		got := DigestBytes(data)
		if got != f.SHA256 {
			return fmt.Errorf("bundle: digest mismatch for %s: manifest says %s, recomputed %s", f.Path, f.SHA256, got)
		}
	}
	return nil
}

// WalkFiles lists every regular file under root (used by callers building a
// FileEntry list from a directory tree), returning paths relative to root
// with forward slashes, sorted.
func WalkFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

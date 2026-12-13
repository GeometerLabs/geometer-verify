package bundle

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestBundle(t *testing.T) (root string, manifest Manifest) {
	t.Helper()
	root = t.TempDir()

	scenarioPath := filepath.Join(root, "scenario.json")
	resultsPath := filepath.Join(root, "results.json")
	if err := os.WriteFile(scenarioPath, []byte(`{"scenario_id":"example"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resultsPath, []byte(`[{"result_type":"unknown"}]`), 0o644); err != nil {
		t.Fatal(err)
	}

	scenarioEntry, err := FileEntryFromDisk("scenario.json", scenarioPath, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	resultsEntry, err := FileEntryFromDisk("results.json", resultsPath, "application/json")
	if err != nil {
		t.Fatal(err)
	}

	m, err := BuildManifest("bundle-0001", time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC), []FileEntry{scenarioEntry, resultsEntry})
	if err != nil {
		t.Fatal(err)
	}
	return root, m
}

func TestBuildAndVerifyManifestRoundTrip(t *testing.T) {
	root, m := writeTestBundle(t)
	if err := VerifyManifest(root, m); err != nil {
		t.Fatalf("VerifyManifest on an untouched bundle should succeed: %v", err)
	}
}

func TestVerifyManifestDetectsFileTampering(t *testing.T) {
	root, m := writeTestBundle(t)

	if err := os.WriteFile(filepath.Join(root, "scenario.json"), []byte(`{"scenario_id":"tampered"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := VerifyManifest(root, m); err == nil {
		t.Error("expected VerifyManifest to detect a tampered file, got nil error")
	}
}

func TestVerifyManifestDetectsMissingFile(t *testing.T) {
	root, m := writeTestBundle(t)

	if err := os.Remove(filepath.Join(root, "results.json")); err != nil {
		t.Fatal(err)
	}

	if err := VerifyManifest(root, m); err == nil {
		t.Error("expected VerifyManifest to detect a missing file, got nil error")
	}
}

func TestVerifyManifestDetectsManifestDigestTampering(t *testing.T) {
	root, m := writeTestBundle(t)

	// Tamper with a listed digest directly, without touching the file on
	// disk — this must be caught by the bundle_digest cross-check (the
	// referenced-object closure), not just the per-file digest loop.
	tampered := m
	tampered.Files = append([]FileEntry{}, m.Files...)
	tampered.Files[0].SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"

	if err := VerifyManifest(root, tampered); err == nil {
		t.Error("expected VerifyManifest to detect a manifest whose bundle_digest no longer matches its files, got nil error")
	}
}

func TestBuildManifestIsDeterministicRegardlessOfInputOrder(t *testing.T) {
	root, _ := writeTestBundle(t)
	scenarioEntry, err := FileEntryFromDisk("scenario.json", filepath.Join(root, "scenario.json"), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	resultsEntry, err := FileEntryFromDisk("results.json", filepath.Join(root, "results.json"), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)

	m1, err := BuildManifest("bundle-order-test", createdAt, []FileEntry{scenarioEntry, resultsEntry})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := BuildManifest("bundle-order-test", createdAt, []FileEntry{resultsEntry, scenarioEntry})
	if err != nil {
		t.Fatal(err)
	}
	if m1.BundleDigest != m2.BundleDigest {
		t.Errorf("BundleDigest depends on input file order: %s vs %s", m1.BundleDigest, m2.BundleDigest)
	}
}

func TestVerifyManifestRejectsPathTraversalAndBadPaths(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "bundle")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.txt")
	outsideData := []byte("secret-outside")
	if err := os.WriteFile(outside, outsideData, 0o644); err != nil {
		t.Fatal(err)
	}

	badPaths := []string{
		"../../etc/passwd",
		"../outside.txt",
		"/etc/passwd",
		`a\b.json`,
		"sub/../scenario.json",
		"bad\x00name.json",
		"bad\nname.json",
		"",
		".",
	}
	createdAt := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	for _, p := range badPaths {
		m, err := BuildManifest("bundle-bad-path", createdAt, []FileEntry{
			{Path: p, SHA256: DigestBytes(outsideData), MediaType: "text/plain"},
		})
		if err != nil {
			t.Fatalf("BuildManifest(%q): %v", p, err)
		}
		if err := VerifyManifest(root, m); err == nil {
			t.Errorf("expected VerifyManifest to reject bad path %q, got nil", p)
		}
	}
}

func TestVerifyManifestRejectsSymlinksAndWalkFilesSkipsThem(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "bundle")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(parent, "outside_dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	secretData := []byte("outside-secret")
	if err := os.WriteFile(outsideFile, secretData, 0o644); err != nil {
		t.Fatal(err)
	}

	// Regular file inside bundle.
	if err := os.WriteFile(filepath.Join(root, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Leaf symlink inside bundle.
	if err := os.Symlink(outsideFile, filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	// Directory symlink inside bundle.
	if err := os.Symlink(outsideDir, filepath.Join(root, "linked_dir")); err != nil {
		t.Fatal(err)
	}

	createdAt := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)

	// 1. Leaf symlink must be rejected.
	mLeaf, err := BuildManifest("bundle-leaf-sym", createdAt, []FileEntry{
		{Path: "link.txt", SHA256: DigestBytes(secretData), MediaType: "text/plain"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(root, mLeaf); err == nil {
		t.Error("expected VerifyManifest to reject leaf symlink, got nil")
	}

	// 2. Parent directory symlink must be rejected.
	mDir, err := BuildManifest("bundle-dir-sym", createdAt, []FileEntry{
		{Path: "linked_dir/secret.txt", SHA256: DigestBytes(secretData), MediaType: "text/plain"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(root, mDir); err == nil {
		t.Error("expected VerifyManifest to reject file through directory symlink, got nil")
	}

	// 3. WalkFiles must skip symlinks and list only regular files.
	files, err := WalkFiles(root)
	if err != nil {
		t.Fatalf("WalkFiles: %v", err)
	}
	if len(files) != 1 || files[0] != "ok.txt" {
		t.Errorf("WalkFiles returned %v, want [ok.txt]", files)
	}
}

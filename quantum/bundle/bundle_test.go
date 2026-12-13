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

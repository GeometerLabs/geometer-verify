// Comprehensive tamper-detection tests for evidence pack building and offline
// verification: 1-byte file tampering across all pack artefacts, manifest
// tampering, removed/extra files, wrong key, Ed25519-only policy, and embedded
// history chain verification.
package prove

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
)

func buildSamplePack(t *testing.T, kp *KeyPair) (string, PackManifest) {
	t.Helper()
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	var historyRaw []byte
	if kp != nil {
		entries, cp := buildTestHistory(t, kp)
		hb := HistoryBundle{Entries: entries, Checkpoint: &cp}
		raw, err := json.MarshalIndent(hb, "", "  ")
		if err != nil {
			t.Fatalf("marshal HistoryBundle: %v", err)
		}
		historyRaw = raw
	}

	outDir := filepath.Join(t.TempDir(), "pack")
	manifest, err := BuildPack(outDir, PackInput{
		PackID:                "pack-2026-12-06-001",
		Scope:                 "payments-prod",
		CatalogueVersion:      "2026.12.0",
		Redacted:              true,
		CBOM:                  []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`),
		FindingsJSON:          []byte(`{"findings":[{"claim":"finding","algorithm":"rsa-2048"}]}`),
		PlanRunsJSON:          []byte(`{"runs":[{"claim":"proved_for_model","steps":3}]}`),
		PolicyStateJSON:       []byte(`{"policy":"cnsa-2.0","exceptions":[]}`),
		ProvenanceJSON:        []byte(`{"scanner_version":"0.1.0","catalogue_version":"2026.12.0"}`),
		ExecutiveReport:       []byte("# Executive Report\n\nSummary of quantum-vulnerable assets.\n"),
		TechnicalReport:       []byte("# Technical Report\n\nDetailed findings and evidence levels.\n"),
		HistoryCheckpointJSON: historyRaw,
		ExtraFiles: map[string][]byte{
			"notes/audit.txt": []byte("redacted host labels applied\n"),
		},
	}, kp, now)
	if err != nil {
		t.Fatalf("BuildPack: %v", err)
	}
	return outDir, manifest
}

func TestBuildAndVerifyPackValidAndSelfSigned(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("pack-signer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()

	packDir, manifest := buildSamplePack(t, kp)
	if manifest.FormatVersion != PackFormatVersion {
		t.Fatalf("FormatVersion = %q, want %q", manifest.FormatVersion, PackFormatVersion)
	}

	// Verify with pinned trusted public key.
	rep, err := VerifyPack(packDir, &pub, VerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyPack: %v", err)
	}
	if !rep.Valid || !rep.Signed || rep.SelfSigned || !rep.HistoryVerified {
		t.Fatalf("unexpected report for valid pinned pack: %+v", rep)
	}
	if rep.HistoryEntries != 5 {
		t.Fatalf("HistoryEntries = %d, want 5", rep.HistoryEntries)
	}
	if len(rep.Warnings) != 0 || len(rep.Errors) != 0 {
		t.Fatalf("unexpected warnings/errors: %+v", rep)
	}

	// Verify without pinned key (self-signed mode): valid, flagged SelfSigned with warning.
	selfRep, err := VerifyPack(packDir, nil, VerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyPack self-signed: %v", err)
	}
	if !selfRep.Valid || !selfRep.SelfSigned {
		t.Fatalf("expected valid self-signed report, got %+v", selfRep)
	}
	if len(selfRep.Warnings) == 0 {
		t.Fatal("expected self-signed warning when no trustedKey is pinned")
	}
}

func TestVerifyPackOneByteTamperEveryFile(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("tamper-test", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()

	baseDir, manifest := buildSamplePack(t, kp)

	for _, f := range manifest.Files {
		t.Run("tamper_"+f.Path, func(t *testing.T) {
			copyDir := copyPackDir(t, baseDir)
			target := filepath.Join(copyDir, filepath.FromSlash(f.Path))
			raw, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("read %s: %v", f.Path, err)
			}
			raw[len(raw)/2] ^= 0x01
			if err := os.WriteFile(target, raw, 0o644); err != nil {
				t.Fatalf("write tampered %s: %v", f.Path, err)
			}

			rep, err := VerifyPack(copyDir, &pub, VerifyOptions{})
			if err != nil {
				t.Fatalf("VerifyPack unexpected I/O error: %v", err)
			}
			if rep.Valid {
				t.Fatalf("expected 1-byte tamper in %s to fail verification", f.Path)
			}
		})
	}
}

func TestVerifyPackManifestRemovedExtraWrongKeyAndClassicalOnly(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("pack-signer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()
	baseDir, _ := buildSamplePack(t, kp)

	// 1. 1-byte tamper in pack_manifest.json (changing scope character).
	t.Run("tamper_manifest", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		mPath := filepath.Join(dir, PackManifestFilename)
		raw, err := os.ReadFile(mPath)
		if err != nil {
			t.Fatalf("read manifest: %v", err)
		}
		tampered := strings.Replace(string(raw), "payments-prod", "payments-pr0d", 1)
		if tampered == string(raw) {
			t.Fatal("failed to mutate manifest")
		}
		if err := os.WriteFile(mPath, []byte(tampered), 0o644); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected manifest tamper to fail verification")
		}
	})

	// 2. Tampered public_key.json sidecar.
	t.Run("tamper_public_key_sidecar", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		pPath := filepath.Join(dir, PackPublicKeyFilename)
		raw, err := os.ReadFile(pPath)
		if err != nil {
			t.Fatalf("read public_key.json: %v", err)
		}
		tampered := strings.Replace(string(raw), "pack-signer", "evil-signer", 1)
		if err := os.WriteFile(pPath, []byte(tampered), 0o644); err != nil {
			t.Fatalf("write public_key.json: %v", err)
		}
		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected tampered public_key.json sidecar to fail verification")
		}
	})

	// 3. Removed file on disk.
	t.Run("removed_file", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		if err := os.Remove(filepath.Join(dir, "findings.json")); err != nil {
			t.Fatalf("remove findings.json: %v", err)
		}
		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected removed file to fail verification")
		}
	})

	// 3. Extra unexpected file added to pack directory.
	t.Run("extra_file", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		if err := os.WriteFile(filepath.Join(dir, "injected.txt"), []byte("unlisted"), 0o644); err != nil {
			t.Fatalf("write extra file: %v", err)
		}
		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected unexpected extra file to fail verification")
		}
	})

	// 4. Wrong trusted public key.
	t.Run("wrong_public_key", func(t *testing.T) {
		otherKP, err := GenerateKeyPair("other", now)
		if err != nil {
			t.Fatalf("GenerateKeyPair other: %v", err)
		}
		otherPub := otherKP.PublicBundle()
		rep, err := VerifyPack(baseDir, &otherPub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected wrong public key to fail verification")
		}
	})

	// 5. Unsigned pack.
	t.Run("unsigned_pack", func(t *testing.T) {
		unsignedDir, _ := buildSamplePack(t, nil)
		rep, err := VerifyPack(unsignedDir, nil, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack: %v", err)
		}
		if rep.Valid || rep.Signed {
			t.Fatalf("expected unsigned pack to be invalid, got %+v", rep)
		}
	})

	// 6. Ed25519-only pack: rejected by default, accepted with warning under AcceptClassicalOnly.
	t.Run("classical_only_pack", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		mPath := filepath.Join(dir, PackManifestFilename)
		raw, err := os.ReadFile(mPath)
		if err != nil {
			t.Fatalf("read manifest: %v", err)
		}
		var m PackManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal manifest: %v", err)
		}
		m.Signature.MLDSA65SigB64 = ""
		m.Signature.AlgorithmSuite = AlgorithmSuiteClassicalOnly
		updated, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatalf("marshal manifest: %v", err)
		}
		if err := os.WriteFile(mPath, updated, 0o644); err != nil {
			t.Fatalf("write manifest: %v", err)
		}

		// Default rejects.
		repDefault, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack default: %v", err)
		}
		if repDefault.Valid {
			t.Fatal("expected Ed25519-only pack to fail default verification")
		}

		// AcceptClassicalOnly accepts with warning.
		repClassical, err := VerifyPack(dir, &pub, VerifyOptions{AcceptClassicalOnly: true})
		if err != nil {
			t.Fatalf("VerifyPack classical: %v", err)
		}
		if !repClassical.Valid {
			t.Fatalf("expected Ed25519-only pack to verify under AcceptClassicalOnly, errors=%v", repClassical.Errors)
		}
		hasWarning := false
		for _, w := range repClassical.Warnings {
			if w == ClassicalOnlyWarning {
				hasWarning = true
			}
		}
		if !hasWarning {
			t.Fatalf("expected ClassicalOnlyWarning, got %v", repClassical.Warnings)
		}
	})

	// 7. Separate history_chain.json + history_checkpoint.json and tampered chain detection.
	t.Run("separate_history_files_and_tamper", func(t *testing.T) {
		entries, cp := buildTestHistory(t, kp)
		chainRaw, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			t.Fatalf("marshal entries: %v", err)
		}
		cpRaw, err := json.MarshalIndent(cp, "", "  ")
		if err != nil {
			t.Fatalf("marshal cp: %v", err)
		}

		goodDir := filepath.Join(t.TempDir(), "sep-good")
		if _, err := BuildPack(goodDir, PackInput{
			PackID:                "pack-sep-1",
			Scope:                 "payments-prod",
			CatalogueVersion:      "2026.12.0",
			FindingsJSON:          []byte(`{"findings":[]}`),
			HistoryCheckpointJSON: cpRaw,
			ExtraFiles: map[string][]byte{
				PackHistoryChainFilename: chainRaw,
			},
		}, kp, now); err != nil {
			t.Fatalf("BuildPack sep-good: %v", err)
		}
		rep, err := VerifyPack(goodDir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack sep-good: %v", err)
		}
		if !rep.Valid || !rep.HistoryVerified || rep.HistoryEntries != 5 {
			t.Fatalf("expected valid separate history pack, got %+v", rep)
		}

		// Build a freshly signed pack whose embedded history chain had an entry removed!
		brokenEntries := append([]ChainEntry(nil), entries[:2]...)
		brokenEntries = append(brokenEntries, entries[3:]...)
		brokenRaw, err := json.MarshalIndent(brokenEntries, "", "  ")
		if err != nil {
			t.Fatalf("marshal broken entries: %v", err)
		}
		badDir := filepath.Join(t.TempDir(), "sep-bad")
		if _, err := BuildPack(badDir, PackInput{
			PackID:                "pack-sep-bad",
			Scope:                 "payments-prod",
			CatalogueVersion:      "2026.12.0",
			FindingsJSON:          []byte(`{"findings":[]}`),
			HistoryCheckpointJSON: cpRaw,
			ExtraFiles: map[string][]byte{
				PackHistoryChainFilename: brokenRaw,
			},
		}, kp, now); err != nil {
			t.Fatalf("BuildPack sep-bad: %v", err)
		}
		badRep, err := VerifyPack(badDir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack sep-bad: %v", err)
		}
		if badRep.Valid || badRep.HistoryVerified {
			t.Fatalf("expected broken history chain inside signed pack to be rejected, got %+v", badRep)
		}
	})
}

func copyPackDir(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "copy")
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copyPackDir: %v", err)
	}
	return dst
}

func TestVerifyPackRejectsPathTraversalAndSymlinks(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 30, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("pack-sec", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicBundle()
	baseDir, _ := buildSamplePack(t, kp)

	// 1. Path traversal entry ("../../etc/passwd") in a signed pack_manifest.json must be rejected.
	t.Run("path_traversal_in_manifest", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		mPath := filepath.Join(dir, PackManifestFilename)
		raw, err := os.ReadFile(mPath)
		if err != nil {
			t.Fatalf("read manifest: %v", err)
		}
		var m PackManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal manifest: %v", err)
		}
		m.Files = append(m.Files, bundle.FileEntry{
			Path:      "../../etc/passwd",
			SHA256:    bundle.QuantumDigestBytes([]byte("root:x:0:0")),
			MediaType: "text/plain",
		})
		digest, err := computePackDigest(m)
		if err != nil {
			t.Fatalf("computePackDigest: %v", err)
		}
		m.PackDigest = digest
		sig, err := SignDigest(kp, digest, now)
		if err != nil {
			t.Fatalf("SignDigest: %v", err)
		}
		m.Signature = &sig
		updated, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatalf("marshal manifest: %v", err)
		}
		if err := os.WriteFile(mPath, updated, 0o644); err != nil {
			t.Fatalf("write manifest: %v", err)
		}

		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack unexpected I/O error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected VerifyPack to reject path traversal entry in pack_manifest.json")
		}
		if !strings.Contains(strings.Join(rep.Errors, "; "), "invalid file path") {
			t.Fatalf("expected invalid file path error, got %v", rep.Errors)
		}
	})

	// 2. Listed file replaced with a symlink to identical content outside the pack dir must be rejected.
	t.Run("symlink_listed_file", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		findingsPath := filepath.Join(dir, "findings.json")
		content, err := os.ReadFile(findingsPath)
		if err != nil {
			t.Fatalf("read findings.json: %v", err)
		}
		outside := filepath.Join(t.TempDir(), "findings-target.json")
		if err := os.WriteFile(outside, content, 0o644); err != nil {
			t.Fatalf("write outside target: %v", err)
		}
		if err := os.Remove(findingsPath); err != nil {
			t.Fatalf("remove findings.json: %v", err)
		}
		if err := os.Symlink(outside, findingsPath); err != nil {
			t.Fatalf("symlink findings.json: %v", err)
		}

		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack unexpected error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected VerifyPack to reject symlinked listed file")
		}
		if !strings.Contains(strings.Join(rep.Errors, "; "), "symlink") {
			t.Fatalf("expected symlink error, got %v", rep.Errors)
		}
	})

	// 3. Parent directory component replaced with a symlink must be rejected.
	t.Run("symlink_parent_dir", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		auditPath := filepath.Join(dir, "notes", "audit.txt")
		content, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read notes/audit.txt: %v", err)
		}
		outsideNotes := filepath.Join(t.TempDir(), "outside-notes")
		if err := os.MkdirAll(outsideNotes, 0o755); err != nil {
			t.Fatalf("mkdir outsideNotes: %v", err)
		}
		if err := os.WriteFile(filepath.Join(outsideNotes, "audit.txt"), content, 0o644); err != nil {
			t.Fatalf("write outside audit.txt: %v", err)
		}
		if err := os.RemoveAll(filepath.Join(dir, "notes")); err != nil {
			t.Fatalf("remove notes dir: %v", err)
		}
		if err := os.Symlink(outsideNotes, filepath.Join(dir, "notes")); err != nil {
			t.Fatalf("symlink notes dir: %v", err)
		}

		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack unexpected error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected VerifyPack to reject symlinked parent directory")
		}
		if !strings.Contains(strings.Join(rep.Errors, "; "), "symlink") {
			t.Fatalf("expected symlink error, got %v", rep.Errors)
		}
	})

	// 4. Unlisted extra symlink inside pack directory must be rejected.
	t.Run("unlisted_symlink", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		outside := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
			t.Fatalf("write outside file: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "evil_link.txt")); err != nil {
			t.Fatalf("create unlisted symlink: %v", err)
		}

		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyPack unexpected error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected VerifyPack to reject unlisted symlink in pack directory")
		}
		if !strings.Contains(strings.Join(rep.Errors, "; "), "symlink") {
			t.Fatalf("expected symlink error, got %v", rep.Errors)
		}
	})

	// 5. Symlinked pack_manifest.json must be rejected.
	t.Run("symlink_manifest", func(t *testing.T) {
		dir := copyPackDir(t, baseDir)
		mPath := filepath.Join(dir, PackManifestFilename)
		content, err := os.ReadFile(mPath)
		if err != nil {
			t.Fatalf("read manifest: %v", err)
		}
		outside := filepath.Join(t.TempDir(), "manifest.json")
		if err := os.WriteFile(outside, content, 0o644); err != nil {
			t.Fatalf("write outside manifest: %v", err)
		}
		if err := os.Remove(mPath); err != nil {
			t.Fatalf("remove manifest: %v", err)
		}
		if err := os.Symlink(outside, mPath); err != nil {
			t.Fatalf("symlink manifest: %v", err)
		}

		rep, err := VerifyPack(dir, &pub, VerifyOptions{})
		if err == nil || rep.Valid {
			t.Fatalf("expected VerifyPack to reject symlinked pack_manifest.json, got rep=%+v err=%v", rep, err)
		}
	})
}

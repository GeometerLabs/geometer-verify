package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
	"github.com/GeometerLabs/geometer-verify/quantum/prove"
)

func buildQuantumTestHistory(t *testing.T, kp *prove.KeyPair, now time.Time) ([]prove.ChainEntry, prove.Checkpoint) {
	t.Helper()
	specs := []struct {
		kind    string
		author  string
		summary string
		payload string
	}{
		{prove.KindScanSnapshot, "scanner-bot", "initial inventory scan", "quantum:v1:01"},
		{prove.KindPolicyChange, "alice@example.com", "enabled cnsa-2.0 policy", "quantum:v1:02"},
		{prove.KindBaselineChange, "bob@example.com", "accepted legacy baseline", "quantum:v1:03"},
		{prove.KindExceptionChange, "alice@example.com", "time-bounded exception exp-1", "quantum:v1:04"},
	}

	var entries []prove.ChainEntry
	var prev *prove.ChainEntry
	for i, sp := range specs {
		e, err := prove.AppendEntry(prev, prove.ChainEntry{
			Timestamp:     now.Add(time.Duration(i) * time.Minute),
			Scope:         "payments-prod",
			Kind:          sp.kind,
			Author:        sp.author,
			Summary:       sp.summary,
			PayloadDigest: sp.payload,
		})
		if err != nil {
			t.Fatalf("AppendEntry[%d]: %v", i, err)
		}
		entries = append(entries, e)
		last := entries[len(entries)-1]
		prev = &last
	}

	cp, err := prove.SignCheckpoint(kp, entries, "payments-prod", now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("SignCheckpoint: %v", err)
	}
	return entries, cp
}

func buildQuantumTestPack(t *testing.T, kp *prove.KeyPair, includeHistory bool) (packDir string, trustedKeyPath string, manifest prove.PackManifest) {
	t.Helper()
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	var historyRaw []byte
	if kp != nil && includeHistory {
		entries, cp := buildQuantumTestHistory(t, kp, now)
		hb := prove.HistoryBundle{Entries: entries, Checkpoint: &cp}
		raw, err := json.MarshalIndent(hb, "", "  ")
		if err != nil {
			t.Fatalf("marshal HistoryBundle: %v", err)
		}
		historyRaw = raw
	}

	root := t.TempDir()
	packDir = filepath.Join(root, "pack")
	var err error
	manifest, err = prove.BuildPack(packDir, prove.PackInput{
		PackID:                "pack-2026-12-06-verify-test",
		Scope:                 "payments-prod",
		CatalogueVersion:      "2026.12.0",
		Redacted:              true,
		CBOM:                  []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"tls-gateway","algorithm":"rsa-2048"}]}`),
		FindingsJSON:          []byte(`{"findings":[{"claim":"finding","algorithm":"rsa-2048","asset":"tls-gateway"}]}`),
		PlanRunsJSON:          []byte(`{"runs":[{"claim":"proved_for_model","steps":3}]}`),
		PolicyStateJSON:       []byte(`{"policy":"cnsa-2.0","exceptions":[]}`),
		ProvenanceJSON:        []byte(`{"scanner_version":"0.1.0","catalogue_version":"2026.12.0"}`),
		ExecutiveReport:       []byte("# Executive Report\n\nQuantum transition evidence summary.\n"),
		TechnicalReport:       []byte("# Technical Report\n\nDetailed CBOM and verification results.\n"),
		HistoryCheckpointJSON: historyRaw,
	}, kp, now)
	if err != nil {
		t.Fatalf("BuildPack: %v", err)
	}

	if kp != nil {
		trustedKeyPath = writePublicKeyFile(t, root, "trusted_key.json", kp.PublicBundle())
	}
	return packDir, trustedKeyPath, manifest
}

func buildLegacyManifestBundle(t *testing.T) string {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	payload := []byte(`{"id":"bundle-1"}`)
	if err := os.WriteFile(filepath.Join(dir, "artifact.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := bundle.BuildManifest("bundle-1", now, []bundle.FileEntry{
		{Path: "artifact.json", MediaType: "application/json", SHA256: bundle.DigestBytes(payload)},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writePublicKeyFile(t *testing.T, dir, name string, pub prove.PublicKeyBundle) string {
	t.Helper()
	raw, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write public key %s: %v", p, err)
	}
	return p
}

func copyDirRecursive(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "pack-copy")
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
		t.Fatalf("copyDirRecursive: %v", err)
	}
	return dst
}

func assertNoForbiddenWords(t *testing.T, output string) {
	t.Helper()
	lower := strings.ToLower(output)
	if strings.Contains(lower, "quantum-proof") {
		t.Fatalf("output contains forbidden term %q:\n%s", "quantum-proof", output)
	}
	for _, field := range strings.FieldsFunc(lower, func(r rune) bool {
		return (r < 'a' || r > 'z') && r != '-'
	}) {
		if field == "pass" || field == "passed" || field == "passing" {
			t.Fatalf("output contains forbidden word %q:\n%s", field, output)
		}
	}
}

func TestRunVerifyQuantumPackPinnedAndSelfSigned(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	kp, err := prove.GenerateKeyPair("ci-release-signer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	packDir, trustedKeyPath, _ := buildQuantumTestPack(t, kp, true)

	// 1. Pinned --trusted-key verification.
	if err := runVerify([]string{"--trusted-key", trustedKeyPath, packDir}); err != nil {
		t.Fatalf("runVerify pinned: %v", err)
	}

	var pinnedBuf bytes.Buffer
	if err := runVerifyWithOutput([]string{"--trusted-key", trustedKeyPath, packDir}, &pinnedBuf); err != nil {
		t.Fatalf("runVerifyWithOutput pinned: %v", err)
	}
	pinnedOut := pinnedBuf.String()
	assertNoForbiddenWords(t, pinnedOut)
	for _, want := range []string{
		"OK  pack_digest and every listed file digest match (quantum:v1)",
		"OK  Ed25519 signature valid",
		"OK  ML-DSA-65 signature valid (dual quantum-safe signature)",
		"OK  history hash chain and checkpoint verified (4 entries)",
	} {
		if !strings.Contains(pinnedOut, want) {
			t.Fatalf("pinned output missing %q:\n%s", want, pinnedOut)
		}
	}
	if strings.Contains(pinnedOut, "WARN") {
		t.Fatalf("unexpected WARN in pinned dual-signed output:\n%s", pinnedOut)
	}

	// 2. Self-signed verification (no --trusted-key).
	var selfBuf bytes.Buffer
	if err := runVerifyWithOutput([]string{packDir}, &selfBuf); err != nil {
		t.Fatalf("runVerifyWithOutput self-signed: %v", err)
	}
	selfOut := selfBuf.String()
	assertNoForbiddenWords(t, selfOut)
	if !strings.Contains(selfOut, "WARN  ") || !strings.Contains(selfOut, "self-signed") {
		t.Fatalf("expected self-signed WARN without --trusted-key:\n%s", selfOut)
	}

	// 3. --json output for pinned verification.
	var jsonBuf bytes.Buffer
	if err := runVerifyWithOutput([]string{"--trusted-key", trustedKeyPath, "--json", packDir}, &jsonBuf); err != nil {
		t.Fatalf("runVerifyWithOutput json: %v", err)
	}
	var rep prove.PackVerifyReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal --json output: %v\nraw:\n%s", err, jsonBuf.String())
	}
	if !rep.Valid || !rep.Signed || rep.SelfSigned || !rep.SignatureResult.Ed25519Valid || !rep.SignatureResult.MLDSA65Valid || !rep.HistoryVerified || rep.HistoryEntries != 4 {
		t.Fatalf("unexpected JSON report: %+v", rep)
	}

	// 4. Pack without history chain does not claim history was verified.
	noHistDir, noHistKey, _ := buildQuantumTestPack(t, kp, false)
	var noHistBuf bytes.Buffer
	if err := runVerifyWithOutput([]string{"--trusted-key", noHistKey, noHistDir}, &noHistBuf); err != nil {
		t.Fatalf("runVerifyWithOutput no history: %v", err)
	}
	if strings.Contains(noHistBuf.String(), "history hash chain") {
		t.Fatalf("expected no history line when history is absent:\n%s", noHistBuf.String())
	}
}

func TestRunVerifyQuantumPackTamperSuite(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	kp, err := prove.GenerateKeyPair("exit-signer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	basePackDir, trustedKeyPath, _ := buildQuantumTestPack(t, kp, true)

	t.Run("one_byte_tamper_cbom", func(t *testing.T) {
		dir := copyDirRecursive(t, basePackDir)
		cbomPath := filepath.Join(dir, "cbom.json")
		raw, err := os.ReadFile(cbomPath)
		if err != nil {
			t.Fatalf("read cbom.json: %v", err)
		}
		raw[len(raw)/2] ^= 0x01
		if err := os.WriteFile(cbomPath, raw, 0o644); err != nil {
			t.Fatalf("write cbom.json: %v", err)
		}
		err = runVerify([]string{"--trusted-key", trustedKeyPath, dir})
		if err == nil || !strings.Contains(err.Error(), "cbom.json") {
			t.Fatalf("expected cbom.json tamper rejection, got: %v", err)
		}
	})

	t.Run("one_byte_tamper_manifest_metadata", func(t *testing.T) {
		dir := copyDirRecursive(t, basePackDir)
		manifestPath := filepath.Join(dir, prove.PackManifestFilename)
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatalf("read pack_manifest.json: %v", err)
		}
		mutated := strings.Replace(string(raw), "payments-prod", "payments-pr0d", 1)
		if mutated == string(raw) {
			t.Fatal("failed to apply tamper to pack_manifest.json")
		}
		if err := os.WriteFile(manifestPath, []byte(mutated), 0o644); err != nil {
			t.Fatalf("write pack_manifest.json: %v", err)
		}
		err = runVerify([]string{"--trusted-key", trustedKeyPath, dir})
		if err == nil || !strings.Contains(err.Error(), "pack_digest") {
			t.Fatalf("expected pack_digest tamper rejection, got: %v", err)
		}
	})

	t.Run("removed_file", func(t *testing.T) {
		dir := copyDirRecursive(t, basePackDir)
		if err := os.Remove(filepath.Join(dir, "findings.json")); err != nil {
			t.Fatalf("remove findings.json: %v", err)
		}
		err := runVerify([]string{"--trusted-key", trustedKeyPath, dir})
		if err == nil || !strings.Contains(err.Error(), "findings.json") {
			t.Fatalf("expected missing findings.json rejection, got: %v", err)
		}
	})

	t.Run("extra_file", func(t *testing.T) {
		dir := copyDirRecursive(t, basePackDir)
		if err := os.WriteFile(filepath.Join(dir, "unlisted.txt"), []byte("injected"), 0o644); err != nil {
			t.Fatalf("write unlisted.txt: %v", err)
		}
		err := runVerify([]string{"--trusted-key", trustedKeyPath, dir})
		if err == nil || !strings.Contains(err.Error(), "unlisted.txt") {
			t.Fatalf("expected extra unlisted.txt rejection, got: %v", err)
		}
	})

	t.Run("wrong_trusted_key", func(t *testing.T) {
		otherKP, err := prove.GenerateKeyPair("wrong-signer", now)
		if err != nil {
			t.Fatalf("GenerateKeyPair other: %v", err)
		}
		wrongKeyPath := writePublicKeyFile(t, t.TempDir(), "wrong_key.json", otherKP.PublicBundle())
		err = runVerify([]string{"--trusted-key", wrongKeyPath, basePackDir})
		if err == nil || (!strings.Contains(err.Error(), "key_id mismatch") && !strings.Contains(err.Error(), "signature verification failed")) {
			t.Fatalf("expected wrong key rejection, got: %v", err)
		}
	})

	t.Run("unsigned_pack", func(t *testing.T) {
		unsignedDir, _, _ := buildQuantumTestPack(t, nil, false)
		err := runVerify([]string{unsignedDir})
		if err == nil || !strings.Contains(err.Error(), "unsigned") {
			t.Fatalf("expected unsigned pack rejection, got: %v", err)
		}
	})

	t.Run("ed25519_only_pack", func(t *testing.T) {
		dir := copyDirRecursive(t, basePackDir)
		manifestPath := filepath.Join(dir, prove.PackManifestFilename)
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatalf("read pack_manifest.json: %v", err)
		}
		var m prove.PackManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal pack_manifest.json: %v", err)
		}
		m.Signature.MLDSA65SigB64 = ""
		m.Signature.AlgorithmSuite = prove.AlgorithmSuiteClassicalOnly
		updated, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatalf("marshal pack_manifest.json: %v", err)
		}
		if err := os.WriteFile(manifestPath, updated, 0o644); err != nil {
			t.Fatalf("write pack_manifest.json: %v", err)
		}

		if err := runVerify([]string{"--trusted-key", trustedKeyPath, dir}); err == nil {
			t.Fatal("expected Ed25519-only pack to be rejected by default")
		}
		var outBuf bytes.Buffer
		if err := runVerifyWithOutput([]string{"--trusted-key", trustedKeyPath, "--accept-classical-only", dir}, &outBuf); err != nil {
			t.Fatalf("runVerifyWithOutput classical-only: %v", err)
		}
		out := outBuf.String()
		assertNoForbiddenWords(t, out)
		if !strings.Contains(out, "OK  Ed25519 signature valid") {
			t.Fatalf("expected Ed25519 OK line:\n%s", out)
		}
		if strings.Contains(out, "OK  ML-DSA-65 signature valid") {
			t.Fatalf("must not print ML-DSA-65 OK line for Ed25519-only pack:\n%s", out)
		}
		if !strings.Contains(out, "WARN  "+prove.ClassicalOnlyWarning) {
			t.Fatalf("expected ClassicalOnlyWarning in output:\n%s", out)
		}
	})

	t.Run("tampered_history_chain_entry", func(t *testing.T) {
		entries, cp := buildQuantumTestHistory(t, kp, now)
		entries[1].Summary = "tampered policy summary"
		hb := prove.HistoryBundle{Entries: entries, Checkpoint: &cp}
		tamperedHistoryRaw, err := json.MarshalIndent(hb, "", "  ")
		if err != nil {
			t.Fatalf("marshal tampered HistoryBundle: %v", err)
		}

		tamperedDir := filepath.Join(t.TempDir(), "pack-tampered-history")
		if _, err := prove.BuildPack(tamperedDir, prove.PackInput{
			PackID:                "pack-tampered-history",
			Scope:                 "payments-prod",
			CatalogueVersion:      "2026.12.0",
			CBOM:                  []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`),
			HistoryCheckpointJSON: tamperedHistoryRaw,
		}, kp, now); err != nil {
			t.Fatalf("BuildPack tampered history: %v", err)
		}

		err = runVerify([]string{"--trusted-key", trustedKeyPath, tamperedDir})
		if err == nil || !strings.Contains(err.Error(), "history verification failed") {
			t.Fatalf("expected history verification failure, got: %v", err)
		}
	})

	t.Run("json_output_on_failure", func(t *testing.T) {
		dir := copyDirRecursive(t, basePackDir)
		if err := os.Remove(filepath.Join(dir, "cbom.json")); err != nil {
			t.Fatalf("remove cbom.json: %v", err)
		}
		var jsonBuf bytes.Buffer
		err := runVerifyWithOutput([]string{"--trusted-key", trustedKeyPath, "--json", dir}, &jsonBuf)
		if err == nil {
			t.Fatal("expected --json failure for missing cbom.json")
		}
		var rep prove.PackVerifyReport
		if unmarshalErr := json.Unmarshal(jsonBuf.Bytes(), &rep); unmarshalErr != nil {
			t.Fatalf("unmarshal failure JSON: %v\nraw:\n%s", unmarshalErr, jsonBuf.String())
		}
		if rep.Valid || len(rep.Errors) == 0 {
			t.Fatalf("expected Valid=false with Errors in failure JSON report: %+v", rep)
		}
	})

	t.Run("manifest_bundle_ok_and_rejects_trusted_key", func(t *testing.T) {
		legacyDir := buildLegacyManifestBundle(t)
		if err := runVerify([]string{legacyDir}); err != nil {
			t.Fatalf("expected valid manifest.json bundle to verify, got: %v", err)
		}
		if err := runVerify([]string{"--trusted-key", trustedKeyPath, legacyDir}); err == nil {
			t.Fatal("expected legacy manifest.json bundle to reject --trusted-key")
		}
	})
}

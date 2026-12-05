// Tests for the standalone geometer-markets-verify CLI flags and exit codes.

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/markets/internal/attest"
)

func buildCLIFixture(t *testing.T) (string, string) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubHex, _ := attest.PubKeyHex(pub)
	t0 := time.Date(2026, 4, 6, 5, 0, 0, 0, time.UTC)

	manifest, err := attest.NewManifest("cli_acct", attest.Live, t0, pub)
	if err != nil {
		t.Fatal(err)
	}
	e1, err := attest.NewRecordEntry(manifest.ChainID, 1, attest.ZeroHashHex, attest.KindCashFlow, t0.Add(time.Second), 0, attest.CashFlowPayload{
		FlowID: "cf-1", FlowType: "deposit", Amount: "1000", Currency: "INR", Reference: "ref-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp1, err := attest.SignCheckpoint(attest.CheckpointBody{
		V:                  attest.MarketsVersion,
		CheckpointSeq:      1,
		ChainID:            manifest.ChainID,
		FromSeq:            1,
		ToSeq:              1,
		EntryCount:         1,
		HeadHash:           e1.EntryHash,
		PrevCheckpointHash: attest.ZeroHashHex,
		TS:                 attest.FormatTimestamp(t0.Add(time.Minute)),
		Reason:             attest.ReasonDailyClose,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "segments"), 0o700)
	mRaw, _ := attest.MarshalCanonical(manifest)
	eRaw, _ := attest.MarshalCanonical(e1)
	cRaw, _ := attest.MarshalCanonical(cp1)
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), mRaw, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "segments", "2026-04-06.jsonl"), append(eRaw, '\n'), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "checkpoints.jsonl"), append(cRaw, '\n'), 0o600)
	return dir, pubHex
}

func TestCLIVerifyExitCodesAndJSON(t *testing.T) {
	dir, pubHex := buildCLIFixture(t)

	// Valid run with --expect-key and --json -> exit 0.
	var out, errOut bytes.Buffer
	code := run([]string{"--expect-key", pubHex, "--json", dir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s stdout=%s)", code, errOut.String(), out.String())
	}
	var res attest.VerifyResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || !res.ChainValid || res.TotalEntries != 1 {
		t.Fatalf("unexpected json output: %s (err=%v)", out.String(), err)
	}

	// Valid human-readable output -> exit 0.
	out.Reset()
	errOut.Reset()
	code = run([]string{"--expect-key", pubHex, dir}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "PASS: chain_valid=true") {
		t.Fatalf("human output: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}

	// Missing path -> exit 2.
	out.Reset()
	errOut.Reset()
	if code := run([]string{filepath.Join(t.TempDir(), "missing")}, &out, &errOut); code != 2 {
		t.Fatalf("missing target: got exit %d, want 2", code)
	}

	// Usage error (no args) -> exit 2.
	out.Reset()
	errOut.Reset()
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("no args: got exit %d, want 2", code)
	}

	// --require-anchored without verified anchor -> exit 1.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--require-anchored", dir}, &out, &errOut); code != 1 {
		t.Fatalf("--require-anchored unanchored: got exit %d, want 1", code)
	}

	// Truncated key pin -> exit 1.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--expect-key", pubHex[:16], dir}, &out, &errOut); code != 1 {
		t.Fatalf("truncated key pin: got exit %d, want 1", code)
	}
}

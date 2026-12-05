// Comprehensive directory, archive-security, and tamper-detection tests for
// package verify (ADR 005 Section 8 and Phase 1 Crash Scenario 12).

package verify

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GeometerLabs/geometer-verify/markets/internal/attest"
)

func testKey(seedByte byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
	return priv.Public().(ed25519.PublicKey), priv
}

type fixtureChain struct {
	dir        string
	bundlePath string
	manifest   attest.Manifest
	entries    []attest.RecordEntry
	cps        []attest.SignedCheckpoint
	pub1       ed25519.PublicKey
	priv1      ed25519.PrivateKey
	pub2       ed25519.PublicKey
	priv2      ed25519.PrivateKey
}

func buildFixtureDir(t *testing.T, withRotation bool) fixtureChain {
	t.Helper()
	pub1, priv1 := testKey(0x41)
	pub2, priv2 := testKey(0x42)
	pub2Hex, _ := attest.PubKeyHex(pub2)

	baseTime := time.Date(2026, 4, 6, 4, 0, 0, 0, time.UTC)
	manifest, err := attest.NewManifest("acct_verify_1", attest.Live, baseTime, pub1)
	if err != nil {
		t.Fatal(err)
	}

	e1, err := attest.NewRecordEntry(manifest.ChainID, 1, attest.ZeroHashHex, attest.KindCashFlow, baseTime.Add(time.Second), 0, attest.CashFlowPayload{
		FlowID: "cf-1", FlowType: "deposit", Amount: "100000", Currency: "INR", Reference: "NEFT-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := attest.NewRecordEntry(manifest.ChainID, 2, e1.EntryHash, attest.KindDecision, baseTime.Add(2*time.Second), 5, attest.DecisionPayload{
		DecisionID:    "dec-1",
		Action:        "place",
		StrategyID:    "strat-1",
		KeyID:         "bot_1",
		Outcome:       "approved",
		LimitsVersion: 1,
		LimitsHash:    strings.Repeat("c", 64),
		RefusalCodes:  []string{},
		ClientOrderID: "co-1",
		OrderRequest: &attest.OrderRequestPayload{
			Instrument: "NSE:SBIN",
			Segment:    "NSE_EQ",
			Side:       "BUY",
			OrderType:  "LIMIT",
			Product:    "CNC",
			Quantity:   "20",
			Price:      "780.5",
			Validity:   "DAY",
			ReduceOnly: false,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Third entry on the next UTC day to test multi-segment continuity.
	day2Time := baseTime.Add(24 * time.Hour)
	e3, err := attest.NewRecordEntry(manifest.ChainID, 3, e2.EntryHash, attest.KindStopSwitch, day2Time, 0, attest.StopSwitchPayload{
		Scope:    "global",
		Target:   "",
		PrevMode: "normal",
		NewMode:  "no_new_risk",
		Actor:    "human_cli",
		Reason:   "end of test",
	})
	if err != nil {
		t.Fatal(err)
	}
	entries := []attest.RecordEntry{e1, e2, e3}

	var cps []attest.SignedCheckpoint
	cp1Reason := attest.ReasonDailyClose
	var nextPub, nextID string
	signerForCP2 := priv1
	if withRotation {
		cp1Reason = attest.ReasonKeyRotation
		nextPub = pub2Hex
		nextID = attest.DisplayKeyID(pub2)
		signerForCP2 = priv2
	}

	cp1, err := attest.SignCheckpoint(attest.CheckpointBody{
		V:                  attest.MarketsVersion,
		CheckpointSeq:      1,
		ChainID:            manifest.ChainID,
		FromSeq:            1,
		ToSeq:              2,
		EntryCount:         2,
		HeadHash:           e2.EntryHash,
		PrevCheckpointHash: attest.ZeroHashHex,
		TS:                 attest.FormatTimestamp(baseTime.Add(time.Minute)),
		Reason:             cp1Reason,
		NextSignerPubKey:   nextPub,
		NextSignerKeyID:    nextID,
	}, priv1)
	if err != nil {
		t.Fatal(err)
	}
	cp1Hash, _ := attest.CheckpointHashHex(cp1.Body())
	cp2, err := attest.SignCheckpoint(attest.CheckpointBody{
		V:                  attest.MarketsVersion,
		CheckpointSeq:      2,
		ChainID:            manifest.ChainID,
		FromSeq:            3,
		ToSeq:              3,
		EntryCount:         1,
		HeadHash:           e3.EntryHash,
		PrevCheckpointHash: cp1Hash,
		TS:                 attest.FormatTimestamp(day2Time.Add(time.Minute)),
		Reason:             attest.ReasonDailyClose,
	}, signerForCP2)
	if err != nil {
		t.Fatal(err)
	}
	cps = []attest.SignedCheckpoint{cp1, cp2}

	dir := t.TempDir()
	mustWriteCanonical(t, filepath.Join(dir, "manifest.json"), manifest, false)
	if err := os.MkdirAll(filepath.Join(dir, "segments"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "anchors"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Write day 1 segment (entries 1..2) and day 2 segment (entry 3).
	var day1Buf, day2Buf, cpBuf bytes.Buffer
	for _, e := range entries[:2] {
		b, err := attest.MarshalCanonical(e)
		if err != nil {
			t.Fatal(err)
		}
		day1Buf.Write(b)
		day1Buf.WriteByte('\n')
	}
	b3, err := attest.MarshalCanonical(e3)
	if err != nil {
		t.Fatal(err)
	}
	day2Buf.Write(b3)
	day2Buf.WriteByte('\n')

	for _, cp := range cps {
		b, err := attest.MarshalCanonical(cp)
		if err != nil {
			t.Fatal(err)
		}
		cpBuf.Write(b)
		cpBuf.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "segments", "2026-04-06.jsonl"), day1Buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "segments", "2026-04-07.jsonl"), day2Buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// Empty 0-byte midnight rollover segment is allowed per ADR 005 Section 1.5.
	if err := os.WriteFile(filepath.Join(dir, "segments", "2026-04-08.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "checkpoints.jsonl"), cpBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	bundlePath := filepath.Join(t.TempDir(), "record.tar.gz")
	packDirToTarGz(t, dir, bundlePath)

	return fixtureChain{
		dir:        dir,
		bundlePath: bundlePath,
		manifest:   manifest,
		entries:    entries,
		cps:        cps,
		pub1:       pub1,
		priv1:      priv1,
		pub2:       pub2,
		priv2:      priv2,
	}
}

func mustWriteCanonical(t *testing.T, path string, v any, newline bool) {
	t.Helper()
	b, err := attest.MarshalCanonical(v)
	if err != nil {
		t.Fatal(err)
	}
	if newline {
		b = append(b, '\n')
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func packDirToTarGz(t *testing.T, dir, outPath string) {
	t.Helper()
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	addFile := func(rel string) {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     rel,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}

	addFile("manifest.json")
	addFile("checkpoints.jsonl")
	for _, rel := range []string{"segments/2026-04-06.jsonl", "segments/2026-04-07.jsonl", "segments/2026-04-08.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err == nil {
			addFile(rel)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyDirAndBundleValid(t *testing.T) {
	fx := buildFixtureDir(t, false)
	pubHex, _ := attest.PubKeyHex(fx.pub1)

	resDir, err := VerifyDir(fx.dir, attest.VerifyOptions{ExpectKey: pubHex})
	if err != nil {
		t.Fatalf("VerifyDir failed: %v", err)
	}
	if !resDir.ChainValid || resDir.TotalEntries != 3 || resDir.TotalCheckpoints != 2 {
		t.Fatalf("unexpected VerifyDir result: %+v", resDir)
	}

	resBundle, err := VerifyBundle(fx.bundlePath, attest.VerifyOptions{ExpectKey: pubHex})
	if err != nil {
		t.Fatalf("VerifyBundle failed: %v", err)
	}
	if !resBundle.ChainValid || resBundle.TotalEntries != 3 || resBundle.LastEntryHash != resDir.LastEntryHash {
		t.Fatalf("unexpected VerifyBundle result: %+v", resBundle)
	}
}

func TestVerifyTamperingFails(t *testing.T) {
	t.Run("single byte flip in segment", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		segPath := filepath.Join(fx.dir, "segments", "2026-04-06.jsonl")
		b, _ := os.ReadFile(segPath)
		b = bytes.Replace(b, []byte("NEFT-1"), []byte("NEFT-2"), 1)
		_ = os.WriteFile(segPath, b, 0o600)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); err == nil || ExitCode(err) != 1 {
			t.Fatalf("1-byte flip: err=%v exit=%d, want exit 1", err, ExitCode(err))
		}
	})

	t.Run("removed entry", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		segPath := filepath.Join(fx.dir, "segments", "2026-04-06.jsonl")
		b, _ := os.ReadFile(segPath)
		lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
		_ = os.WriteFile(segPath, append(lines[1], '\n'), 0o600)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); err == nil || ExitCode(err) != 1 {
			t.Fatalf("removed entry: err=%v exit=%d, want exit 1", err, ExitCode(err))
		}
	})

	t.Run("extra unknown field in entry", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		segPath := filepath.Join(fx.dir, "segments", "2026-04-06.jsonl")
		b, _ := os.ReadFile(segPath)
		// Insert sorted unknown field "zz_extra":1 before closing '}' of first line.
		idx := bytes.IndexByte(b, '\n')
		tampered := append([]byte{}, b[:idx-1]...)
		tampered = append(tampered, []byte(`,"zz_extra":1}`)...)
		tampered = append(tampered, b[idx:]...)
		_ = os.WriteFile(segPath, tampered, 0o600)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); err == nil || ExitCode(err) != 1 {
			t.Fatalf("unknown field: err=%v exit=%d, want exit 1", err, ExitCode(err))
		}
	})

	t.Run("float injection in payload", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		segPath := filepath.Join(fx.dir, "segments", "2026-04-06.jsonl")
		b, _ := os.ReadFile(segPath)
		b = bytes.Replace(b, []byte(`"amount":"100000"`), []byte(`"amount":100000.5`), 1)
		_ = os.WriteFile(segPath, b, 0o600)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); !errors.Is(err, attest.ErrCanonicalJSON) {
			t.Fatalf("float injection: got %v, want ErrCanonicalJSON", err)
		}
	})

	t.Run("wrong key pin", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		otherHex, _ := attest.PubKeyHex(fx.pub2)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{ExpectKey: otherHex}); !errors.Is(err, attest.ErrKeyPinMismatch) {
			t.Fatalf("wrong key pin: got %v, want ErrKeyPinMismatch", err)
		}
	})

	t.Run("empty checkpoints.jsonl fails by default and warns with AllowUncheckpointedTail", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		_ = os.WriteFile(filepath.Join(fx.dir, "checkpoints.jsonl"), nil, 0o600)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); !errors.Is(err, attest.ErrUncheckpointedTail) {
			t.Fatalf("empty checkpoints: got %v, want ErrUncheckpointedTail", err)
		}
		res, err := VerifyDir(fx.dir, attest.VerifyOptions{AllowUncheckpointedTail: true})
		if err != nil || !res.UncheckpointedTail || len(res.Warnings) == 0 {
			t.Fatalf("AllowUncheckpointedTail: res=%+v err=%v", res, err)
		}
	})

	t.Run("stripped checkpoints.jsonl file fails by default", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		_ = os.Remove(filepath.Join(fx.dir, "checkpoints.jsonl"))
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); !errors.Is(err, attest.ErrUncheckpointedTail) {
			t.Fatalf("removed checkpoints.jsonl: got %v, want ErrUncheckpointedTail", err)
		}
	})

	t.Run("unexpected stray file in dir rejected", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		_ = os.WriteFile(filepath.Join(fx.dir, "stray.txt"), []byte("nope"), 0o600)
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); !errors.Is(err, ErrArchiveSecurity) {
			t.Fatalf("stray file: got %v, want ErrArchiveSecurity", err)
		}
	})

	t.Run("symlink inside dir rejected", func(t *testing.T) {
		fx := buildFixtureDir(t, false)
		_ = os.Symlink(filepath.Join(fx.dir, "manifest.json"), filepath.Join(fx.dir, "segments", "2026-04-09.jsonl"))
		if _, err := VerifyDir(fx.dir, attest.VerifyOptions{}); !errors.Is(err, ErrArchiveSecurity) {
			t.Fatalf("symlink in segments: got %v, want ErrArchiveSecurity", err)
		}
	})
}

func TestKeyRotationDirAndBundle(t *testing.T) {
	fx := buildFixtureDir(t, true)
	pub1Hex, _ := attest.PubKeyHex(fx.pub1)
	pub2Hex, _ := attest.PubKeyHex(fx.pub2)

	res, err := VerifyBundle(fx.bundlePath, attest.VerifyOptions{
		ExpectInitialKey: pub1Hex,
		ExpectActiveKey:  pub2Hex,
	})
	if err != nil {
		t.Fatalf("rotated bundle failed: %v", err)
	}
	if len(res.KeyRotations) != 1 || res.ActiveSignerPubKey != pub2Hex || res.InitialSignerPubKey != pub1Hex {
		t.Fatalf("unexpected rotation result: %+v", res)
	}
	// Wrong initial pin fails.
	if _, err := VerifyBundle(fx.bundlePath, attest.VerifyOptions{ExpectInitialKey: pub2Hex}); !errors.Is(err, attest.ErrKeyPinMismatch) {
		t.Fatalf("wrong initial key: got %v, want ErrKeyPinMismatch", err)
	}
	// Wrong active pin fails.
	if _, err := VerifyBundle(fx.bundlePath, attest.VerifyOptions{ExpectActiveKey: pub1Hex}); !errors.Is(err, attest.ErrKeyPinMismatch) {
		t.Fatalf("wrong active key: got %v, want ErrKeyPinMismatch", err)
	}
}

func makeRawTarGz(t *testing.T, entries []struct {
	hdr  tar.Header
	body []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMaliciousBundlesRejected(t *testing.T) {
	fx := buildFixtureDir(t, false)
	manifestBytes, _ := os.ReadFile(filepath.Join(fx.dir, "manifest.json"))

	cases := map[string][]struct {
		hdr  tar.Header
		body []byte
	}{
		"tar-slip dotdot": {
			{hdr: tar.Header{Name: "../manifest.json", Mode: 0o644}, body: manifestBytes},
		},
		"absolute path": {
			{hdr: tar.Header{Name: "/manifest.json", Mode: 0o644}, body: manifestBytes},
		},
		"backslash path": {
			{hdr: tar.Header{Name: `segments\2026-04-06.jsonl`, Mode: 0o644}, body: nil},
		},
		"leading dot-slash": {
			{hdr: tar.Header{Name: "./manifest.json", Mode: 0o644}, body: manifestBytes},
		},
		"symlink entry": {
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
			{hdr: tar.Header{Name: "segments/2026-04-06.jsonl", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}},
		},
		"hardlink entry": {
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
			{hdr: tar.Header{Name: "segments/2026-04-06.jsonl", Typeflag: tar.TypeLink, Linkname: "manifest.json"}},
		},
		"duplicate entry": {
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
		},
		"unexpected file": {
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
			{hdr: tar.Header{Name: "evil.txt", Mode: 0o644}, body: []byte("boo")},
		},
		"zero-padded anchor filename": {
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
			{hdr: tar.Header{Name: "anchors/checkpoint-01.ots", Mode: 0o644}, body: []byte("x")},
		},
		"oversize ots file": {
			{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: manifestBytes},
			{hdr: tar.Header{Name: "anchors/checkpoint-1.ots", Mode: 0o644}, body: make([]byte, MaxOTSBytes+1)},
		},
	}

	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			raw := makeRawTarGz(t, entries)
			if _, err := VerifyBundleReader(bytes.NewReader(raw), attest.VerifyOptions{}); !errors.Is(err, ErrArchiveSecurity) {
				t.Fatalf("%s: got err=%v, want ErrArchiveSecurity", name, err)
			}
		})
	}

	// Verify ExitCode mapping: missing path -> exit 2, unsupported version -> exit 2.
	if _, err := VerifyDir(filepath.Join(t.TempDir(), "does-not-exist"), attest.VerifyOptions{}); ExitCode(err) != 2 {
		t.Fatalf("missing dir exit code = %d, want 2 (err=%v)", ExitCode(err), err)
	}
	badManifest := bytes.Replace(manifestBytes, []byte(attest.MarketsVersion), []byte("geometer-markets-attest/99"), 1)
	rawV99 := makeRawTarGz(t, []struct {
		hdr  tar.Header
		body []byte
	}{{hdr: tar.Header{Name: "manifest.json", Mode: 0o644}, body: badManifest}})
	if _, err := VerifyBundleReader(bytes.NewReader(rawV99), attest.VerifyOptions{}); ExitCode(err) != 2 {
		t.Fatalf("unsupported version exit code = %d, want 2 (err=%v)", ExitCode(err), err)
	}
}

func TestCountingLimitReader(t *testing.T) {
	r := &countingLimitReader{r: bytes.NewReader(make([]byte, 100)), limit: 50}
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	if !errors.Is(err, errDecompressionLimit) || n != 51 {
		t.Fatalf("countingLimitReader: n=%d err=%v, want 51 and errDecompressionLimit", n, err)
	}
	// Quick sanity on hex encoding import usage.
	_ = hex.EncodeToString(buf[:1])
}

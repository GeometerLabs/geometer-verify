// Deterministic offline chain verification for Geometer Markets signed records
// (ADR 005 Sections 6, 7, and 8). Pure stdlib + core/attest/opentimestamps.

package attest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/markets/internal/attest/opentimestamps"
)

// Verification sentinel errors for programmatic inspection and CLI exit-code mapping.
var (
	ErrUncheckpointedTail = errors.New("attest: uncheckpointed tail entries")
	ErrTailTruncated      = errors.New("attest: tail truncation detected")
	ErrKeyPinMismatch     = errors.New("attest: signing key does not match pinned key")
	ErrAnchorRequired     = errors.New("attest: required Bitcoin anchor missing or unverified")
	ErrAnchorPinMismatch  = errors.New("attest: checkpoint does not match expected anchor pin")
)

// AnchorTier is the explicit 3-tier OpenTimestamps anchor verification status (ADR 005 Section 6.5).
type AnchorTier string

const (
	AnchorVerified          AnchorTier = "ANCHORED_VERIFIED"
	AnchorUnverifiedHeaders AnchorTier = "ANCHORED_UNVERIFIED_HEADERS"
	AnchorTierPending       AnchorTier = "PENDING"
)

// VerifyError reports a structured integrity or format failure with exact location.
type VerifyError struct {
	Code          string
	Seq           uint64
	CheckpointSeq uint64
	Segment       string
	Message       string
	Err           error
}

func (e *VerifyError) Error() string {
	var loc []string
	if e.Segment != "" {
		loc = append(loc, "segment="+e.Segment)
	}
	if e.Seq > 0 {
		loc = append(loc, fmt.Sprintf("seq=%d", e.Seq))
	}
	if e.CheckpointSeq > 0 {
		loc = append(loc, fmt.Sprintf("checkpoint_seq=%d", e.CheckpointSeq))
	}
	if len(loc) > 0 {
		return fmt.Sprintf("[%s] (%s) %s", e.Code, strings.Join(loc, ", "), e.Message)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *VerifyError) Unwrap() error { return e.Err }

func verifyErr(code string, base error, seq, cpSeq uint64, seg, format string, args ...any) *VerifyError {
	return &VerifyError{
		Code:          code,
		Seq:           seq,
		CheckpointSeq: cpSeq,
		Segment:       seg,
		Message:       fmt.Sprintf(format, args...),
		Err:           base,
	}
}

// ExpectedAnchor pins a specific checkpoint sequence number to an expected head_hash
// (CLI flag --expect-anchor <seq>:<head_hash>).
type ExpectedAnchor struct {
	CheckpointSeq uint64
	HeadHash      string
}

// ParseExpectedAnchor parses "<seq>:<64-hex>" into an ExpectedAnchor.
func ParseExpectedAnchor(s string) (ExpectedAnchor, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return ExpectedAnchor{}, fmt.Errorf("%w: expected <checkpoint_seq>:<64-hex>, got %q", ErrInvalid, s)
	}
	seq, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || seq < 1 {
		return ExpectedAnchor{}, fmt.Errorf("%w: invalid checkpoint_seq in %q", ErrInvalid, s)
	}
	if err := ValidateHexLower(parts[1], 64); err != nil {
		return ExpectedAnchor{}, fmt.Errorf("%w: invalid head_hash in %q", ErrInvalid, s)
	}
	return ExpectedAnchor{CheckpointSeq: seq, HeadHash: parts[1]}, nil
}

// VerifyOptions controls optional verification policies and external witnesses.
type VerifyOptions struct {
	// AllowUncheckpointedTail permits a non-empty chain with zero checkpoints
	// or trailing entries beyond the last checkpoint, emitting a warning instead
	// of failing. Tail truncation (entries < last_checkpoint.to_seq) always fails.
	AllowUncheckpointedTail bool

	// RequireAnchored fails unless every daily_close checkpoint has an OTS proof
	// with status ANCHORED_VERIFIED (and at least one daily_close checkpoint exists).
	RequireAnchored bool

	// Full 256-bit key pins (64-hex raw public key or "sha256:<64-hex>").
	ExpectKey        string // pins both initial and active key (no unpinned rotation)
	ExpectInitialKey string // pins manifest.signer_pub_key
	ExpectActiveKey  string // pins final active key after all key rotations

	// External witness pins (--expect-anchor <checkpoint_seq>:<head_hash>).
	ExpectAnchors []ExpectedAnchor

	// Optional Bitcoin block headers (height -> 80-byte raw header) used to
	// promote Bitcoin OTS attestations to ANCHORED_VERIFIED offline.
	BitcoinHeaders map[uint64][]byte

	// Optional pinned Bitcoin checkpoint block (height and big-endian block hash hex).
	// When set, every verified header must chain back to this pinned block via
	// prev_block_hash with valid PoW at every step.
	PinnedBitcoinHeight uint64
	PinnedBitcoinHash   string
}

// KeyRotationEvent records a verified key_rotation checkpoint.
type KeyRotationEvent struct {
	CheckpointSeq uint64 `json:"checkpoint_seq"`
	TS            string `json:"ts"`
	OldPubKey     string `json:"old_pub_key"`
	NewPubKey     string `json:"new_pub_key"`
}

// CheckpointAnchorReport describes the verified OTS anchor status of one checkpoint.
type CheckpointAnchorReport struct {
	CheckpointSeq   uint64     `json:"checkpoint_seq"`
	Status          AnchorTier `json:"status"`
	BitcoinBlocks   []uint64   `json:"bitcoin_blocks,omitempty"`
	MerkleRootsHex  []string   `json:"merkle_roots_hex,omitempty"` // standard big-endian display hex
	PendingCalendar []string   `json:"pending_calendars,omitempty"`
}

// VerifyResult summarizes a passing chain verification.
type VerifyResult struct {
	ChainValid             bool                     `json:"chain_valid"`
	AccountID              string                   `json:"account_id"`
	Mode                   Mode                     `json:"mode"`
	ChainID                string                   `json:"chain_id"`
	TotalEntries           uint64                   `json:"total_entries"`
	TotalCheckpoints       uint64                   `json:"total_checkpoints"`
	LastEntrySeq           uint64                   `json:"last_entry_seq"`
	LastEntryHash          string                   `json:"last_entry_hash,omitempty"`
	LastCheckpointSeq      uint64                   `json:"last_checkpoint_seq"`
	LastCheckpointToSeq    uint64                   `json:"last_checkpoint_to_seq"`
	LastCheckpointHeadHash string                   `json:"last_checkpoint_head_hash,omitempty"`
	InitialSignerPubKey    string                   `json:"initial_signer_pub_key"`
	ActiveSignerPubKey     string                   `json:"active_signer_pub_key"`
	KeyRotations           []KeyRotationEvent       `json:"key_rotations,omitempty"`
	UncheckpointedTail     bool                     `json:"uncheckpointed_tail"`
	UncheckpointedFrom     uint64                   `json:"uncheckpointed_from,omitempty"`
	UncheckpointedTo       uint64                   `json:"uncheckpointed_to,omitempty"`
	Anchored               bool                     `json:"anchored"`
	Anchors                []CheckpointAnchorReport `json:"anchors,omitempty"`
	Warnings               []string                 `json:"warnings,omitempty"`
}

// RawSegment holds the UTC calendar date ("YYYY-MM-DD") and raw JSONL lines of one segment file.
type RawSegment struct {
	Date  string   // "YYYY-MM-DD" from filename segments/<YYYY-MM-DD>.jsonl
	Lines [][]byte // individual lines with trailing '\n' stripped
}

// VerifyRawChain performs full ADR 005 verification directly over raw wire bytes:
//   - Byte-level canonical JSON, DisallowUnknownFields, and round-trip canonical checks
//   - Segment filename date == entry ts UTC date and contiguous seq 1..N
//   - All 9 typed payload schemas
//   - Domain-separated entry hash linkage and timestamp monotonicity
//   - Sequential Ed25519 checkpoint chain, active-key tracking, and key rotation
//   - Checkpoint coverage and tail-truncation detection
//   - Full 256-bit key pinning and external anchor pinning
//   - Hardened OTS anchor parsing, opcode/size bounds, and 3-tier anchor reporting
func VerifyRawChain(manifestRaw []byte, segments []RawSegment, checkpointsRaw [][]byte, anchors map[uint64][]byte, opts VerifyOptions) (*VerifyResult, error) {
	// Validate caller-supplied key pins upfront.
	var pinKey, pinInitial, pinActive *KeyPin
	if opts.ExpectKey != "" {
		p, err := ParseKeyPin(opts.ExpectKey)
		if err != nil {
			return nil, verifyErr("INVALID_KEY_PIN", err, 0, 0, "", "invalid --expect-key: %v", err)
		}
		pinKey = &p
	}
	if opts.ExpectInitialKey != "" {
		p, err := ParseKeyPin(opts.ExpectInitialKey)
		if err != nil {
			return nil, verifyErr("INVALID_KEY_PIN", err, 0, 0, "", "invalid --expect-initial-key: %v", err)
		}
		pinInitial = &p
	}
	if opts.ExpectActiveKey != "" {
		p, err := ParseKeyPin(opts.ExpectActiveKey)
		if err != nil {
			return nil, verifyErr("INVALID_KEY_PIN", err, 0, 0, "", "invalid --expect-active-key: %v", err)
		}
		pinActive = &p
	}

	// Step 1: Parse and validate manifest.json.
	var manifest Manifest
	if err := UnmarshalStrict(manifestRaw, &manifest); err != nil {
		return nil, verifyErr("MANIFEST_INVALID", err, 0, 0, "", "manifest.json: %v", err)
	}
	if err := manifest.Validate(); err != nil {
		code := "MANIFEST_INVALID"
		if errors.Is(err, ErrUnsupportedVersion) {
			code = "UNSUPPORTED_VERSION"
		}
		return nil, verifyErr(code, err, 0, 0, "", "manifest.json: %v", err)
	}
	if err := AssertCanonicalRoundTrip(manifestRaw, manifest); err != nil {
		return nil, verifyErr("MANIFEST_NON_CANONICAL", err, 0, 0, "", "manifest.json: %v", err)
	}
	if pinInitial != nil && !pinInitial.Matches(manifest.SignerPubKey) {
		return nil, verifyErr("INITIAL_KEY_MISMATCH", ErrKeyPinMismatch, 0, 0, "",
			"manifest signer_pub_key %s does not match pinned initial key %s", manifest.SignerPubKey, opts.ExpectInitialKey)
	}

	// Step 2: Stream segments in ascending lexicographical filename order.
	entryHashes := make([]string, 1) // 1-indexed: entryHashes[seq] = entry_hash
	entryHashes[0] = ZeroHashHex
	entryTimes := make([]time.Time, 1)

	var expectedSeq uint64 = 1
	var prevHash = ZeroHashHex
	var prevTS time.Time
	var prevSegDate string

	for _, seg := range segments {
		if prevSegDate != "" && seg.Date <= prevSegDate {
			return nil, verifyErr("SEGMENT_ORDER", ErrBrokenChain, expectedSeq, 0, seg.Date,
				"segments must be strictly ascending: %s after %s", seg.Date, prevSegDate)
		}
		prevSegDate = seg.Date
		for _, line := range seg.Lines {
			var e RecordEntry
			if err := UnmarshalStrict(line, &e); err != nil {
				return nil, verifyErr("ENTRY_NON_CANONICAL", err, expectedSeq, 0, seg.Date,
					"entry failed strict canonical JSON decode: %v", err)
			}
			if e.V != MarketsVersion {
				return nil, verifyErr("UNSUPPORTED_VERSION", ErrUnsupportedVersion, expectedSeq, 0, seg.Date,
					"unsupported entry version %q", e.V)
			}
			if e.ChainID != manifest.ChainID {
				return nil, verifyErr("CHAIN_ID_MISMATCH", ErrBrokenChain, expectedSeq, 0, seg.Date,
					"entry chain_id %s does not match manifest chain_id %s", e.ChainID, manifest.ChainID)
			}
			if e.Seq != expectedSeq {
				return nil, verifyErr("SEQ_GAP", ErrBrokenChain, expectedSeq, 0, seg.Date,
					"expected seq %d, got %d", expectedSeq, e.Seq)
			}
			if e.PrevHash != prevHash {
				return nil, verifyErr("PREV_HASH_MISMATCH", ErrBrokenChain, e.Seq, 0, seg.Date,
					"prev_hash %s does not match expected %s", e.PrevHash, prevHash)
			}
			ts, err := ParseTimestamp(e.TS)
			if err != nil {
				return nil, verifyErr("TIMESTAMP_INVALID", err, e.Seq, 0, seg.Date, "%v", err)
			}
			if seg.Date != "" && e.TS[:10] != seg.Date {
				return nil, verifyErr("SEGMENT_DATE_MISMATCH", ErrInvalid, e.Seq, 0, seg.Date,
					"entry UTC date %s does not match segment %s", e.TS[:10], seg.Date)
			}
			if expectedSeq > 1 && ts.Before(prevTS) {
				return nil, verifyErr("TIMESTAMP_REGRESSION", ErrBrokenChain, e.Seq, 0, seg.Date,
					"timestamp %s precedes previous entry %s", e.TS, FormatTimestamp(prevTS))
			}
			if _, err := DecodeAndValidatePayload(e.Kind, e.Payload); err != nil {
				return nil, verifyErr("PAYLOAD_INVALID", err, e.Seq, 0, seg.Date,
					"invalid %q payload: %v", e.Kind, err)
			}
			if err := AssertCanonicalRoundTrip(line, e); err != nil {
				return nil, verifyErr("ENTRY_NON_CANONICAL", err, e.Seq, 0, seg.Date,
					"entry wire bytes do not match canonical encoding: %v", err)
			}
			wantHash, err := EntryHash(e.ChainID, e.Seq, e.PrevHash, e.ClockSkewMS, e.Kind, e.TS, e.Payload)
			if err != nil {
				return nil, verifyErr("ENTRY_HASH_ERROR", err, e.Seq, 0, seg.Date, "%v", err)
			}
			if e.EntryHash != wantHash {
				return nil, verifyErr("ENTRY_HASH_MISMATCH", ErrBrokenChain, e.Seq, 0, seg.Date,
					"entry_hash %s does not match computed %s", e.EntryHash, wantHash)
			}
			entryHashes = append(entryHashes, e.EntryHash)
			entryTimes = append(entryTimes, ts)
			prevHash = e.EntryHash
			prevTS = ts
			expectedSeq++
		}
	}

	totalEntries := expectedSeq - 1

	// Step 3: Stream checkpoints sequentially.
	activePubKey := manifest.SignerPubKey
	prevCPHash := ZeroHashHex
	var prevCPToSeq uint64
	var prevCPHeadHash = ZeroHashHex
	var prevCPTS time.Time
	var expectedCPSeq uint64 = 1

	cpHashes := make(map[uint64][32]byte, len(checkpointsRaw))
	cpRecords := make(map[uint64]SignedCheckpoint, len(checkpointsRaw))
	var dailyCloseSeqs []uint64
	var keyRotations []KeyRotationEvent

	for _, rawCP := range checkpointsRaw {
		var cp SignedCheckpoint
		if err := UnmarshalStrict(rawCP, &cp); err != nil {
			return nil, verifyErr("CHECKPOINT_NON_CANONICAL", err, 0, expectedCPSeq, "",
				"checkpoint failed strict canonical JSON decode: %v", err)
		}
		if cp.V != MarketsVersion {
			return nil, verifyErr("UNSUPPORTED_VERSION", ErrUnsupportedVersion, 0, expectedCPSeq, "",
				"unsupported checkpoint version %q", cp.V)
		}
		if err := cp.Body().Validate(); err != nil {
			return nil, verifyErr("CHECKPOINT_INVALID", err, 0, expectedCPSeq, "", "%v", err)
		}
		if err := AssertCanonicalRoundTrip(rawCP, cp); err != nil {
			return nil, verifyErr("CHECKPOINT_NON_CANONICAL", err, 0, expectedCPSeq, "",
				"checkpoint wire bytes do not match canonical encoding: %v", err)
		}
		if cp.ChainID != manifest.ChainID {
			return nil, verifyErr("CHECKPOINT_CHAIN_MISMATCH", ErrInvalid, 0, expectedCPSeq, "",
				"checkpoint chain_id %s does not match manifest %s", cp.ChainID, manifest.ChainID)
		}
		if cp.CheckpointSeq != expectedCPSeq {
			return nil, verifyErr("CHECKPOINT_SEQ_GAP", ErrCheckpointGap, 0, expectedCPSeq, "",
				"expected checkpoint_seq %d, got %d", expectedCPSeq, cp.CheckpointSeq)
		}
		if cp.PrevCheckpointHash != prevCPHash {
			return nil, verifyErr("CHECKPOINT_LINK_BROKEN", ErrCheckpointGap, 0, cp.CheckpointSeq, "",
				"prev_checkpoint_hash %s does not match expected %s", cp.PrevCheckpointHash, prevCPHash)
		}

		// Sequence coverage and head_hash invariants (ADR 005 Section 5.4).
		if cp.EntryCount == 0 {
			if cp.CheckpointSeq == 1 {
				if cp.FromSeq != 0 || cp.ToSeq != 0 || cp.HeadHash != ZeroHashHex {
					return nil, verifyErr("CHECKPOINT_HEARTBEAT_INVALID", ErrCheckpointGap, 0, cp.CheckpointSeq, "",
						"initial empty heartbeat must have from_seq=0, to_seq=0, head_hash=0..0")
				}
			} else {
				if cp.FromSeq != prevCPToSeq || cp.ToSeq != prevCPToSeq || cp.HeadHash != prevCPHeadHash {
					return nil, verifyErr("CHECKPOINT_HEARTBEAT_INVALID", ErrCheckpointGap, 0, cp.CheckpointSeq, "",
						"empty heartbeat must match previous checkpoint to_seq=%d and head_hash", prevCPToSeq)
				}
			}
		} else {
			wantFrom := prevCPToSeq + 1
			wantTo := wantFrom + cp.EntryCount - 1
			if cp.FromSeq != wantFrom || cp.ToSeq != wantTo {
				return nil, verifyErr("CHECKPOINT_RANGE_INVALID", ErrCheckpointGap, 0, cp.CheckpointSeq, "",
					"expected range [%d..%d] (count=%d), got [%d..%d]", wantFrom, wantTo, cp.EntryCount, cp.FromSeq, cp.ToSeq)
			}
			if cp.ToSeq > totalEntries {
				return nil, verifyErr("TAIL_TRUNCATED", ErrTailTruncated, totalEntries, cp.CheckpointSeq, "",
					"checkpoint covers up to seq %d, but chain only has %d entries", cp.ToSeq, totalEntries)
			}
			if cp.HeadHash != entryHashes[cp.ToSeq] {
				return nil, verifyErr("CHECKPOINT_HEAD_MISMATCH", ErrHeadMismatch, cp.ToSeq, cp.CheckpointSeq, "",
					"checkpoint head_hash %s does not match entry %d hash %s", cp.HeadHash, cp.ToSeq, entryHashes[cp.ToSeq])
			}
		}

		// Timestamp monotonicity invariants (ADR 005 Section 5.4).
		cpTS, err := ParseTimestamp(cp.TS)
		if err != nil {
			return nil, verifyErr("CHECKPOINT_TIMESTAMP_INVALID", err, 0, cp.CheckpointSeq, "", "%v", err)
		}
		if expectedCPSeq > 1 && cpTS.Before(prevCPTS) {
			return nil, verifyErr("CHECKPOINT_TIMESTAMP_REGRESSION", ErrBrokenChain, 0, cp.CheckpointSeq, "",
				"checkpoint timestamp %s precedes previous checkpoint %s", cp.TS, FormatTimestamp(prevCPTS))
		}
		if cp.ToSeq > 0 {
			if cp.ToSeq > totalEntries {
				return nil, verifyErr("TAIL_TRUNCATED", ErrTailTruncated, totalEntries, cp.CheckpointSeq, "",
					"checkpoint covers up to seq %d, but chain only has %d entries", cp.ToSeq, totalEntries)
			}
			if cpTS.Before(entryTimes[cp.ToSeq]) {
				return nil, verifyErr("CHECKPOINT_BEFORE_ENTRY", ErrBrokenChain, cp.ToSeq, cp.CheckpointSeq, "",
					"checkpoint timestamp %s precedes entry %d timestamp %s", cp.TS, cp.ToSeq, FormatTimestamp(entryTimes[cp.ToSeq]))
			}
		}

		// Strict RFC 8032 Ed25519 signature and active-key equality verification.
		if err := VerifyCheckpointSignatureStrict(cp, activePubKey); err != nil {
			code := "BAD_SIGNATURE"
			if errors.Is(err, ErrUnknownKey) {
				code = "WRONG_SIGNER_KEY"
			}
			return nil, verifyErr(code, err, 0, cp.CheckpointSeq, "", "%v", err)
		}

		cpHashBytes, err := CheckpointHash(cp.Body())
		if err != nil {
			return nil, verifyErr("CHECKPOINT_HASH_ERROR", err, 0, cp.CheckpointSeq, "", "%v", err)
		}
		cpHashes[cp.CheckpointSeq] = cpHashBytes
		cpRecords[cp.CheckpointSeq] = cp
		if cp.Reason == ReasonDailyClose {
			dailyCloseSeqs = append(dailyCloseSeqs, cp.CheckpointSeq)
		}

		// Advance active key only AFTER verifying the key_rotation checkpoint.
		if cp.Reason == ReasonKeyRotation {
			keyRotations = append(keyRotations, KeyRotationEvent{
				CheckpointSeq: cp.CheckpointSeq,
				TS:            cp.TS,
				OldPubKey:     activePubKey,
				NewPubKey:     cp.NextSignerPubKey,
			})
			activePubKey = cp.NextSignerPubKey
		}

		prevCPHash = hex.EncodeToString(cpHashBytes[:])
		prevCPToSeq = cp.ToSeq
		prevCPHeadHash = cp.HeadHash
		prevCPTS = cpTS
		expectedCPSeq++
	}

	totalCheckpoints := expectedCPSeq - 1

	// Step 4: Enforce checkpoint coverage and tail-truncation detection (ADR 005 Section 8.4).
	res := &VerifyResult{
		ChainValid:          true,
		AccountID:           manifest.AccountID,
		Mode:                manifest.Mode,
		ChainID:             manifest.ChainID,
		TotalEntries:        totalEntries,
		TotalCheckpoints:    totalCheckpoints,
		LastEntrySeq:        totalEntries,
		LastCheckpointSeq:   totalCheckpoints,
		LastCheckpointToSeq: prevCPToSeq,
		InitialSignerPubKey: manifest.SignerPubKey,
		ActiveSignerPubKey:  activePubKey,
		KeyRotations:        keyRotations,
	}
	if totalEntries > 0 {
		res.LastEntryHash = entryHashes[totalEntries]
	}
	if totalCheckpoints > 0 {
		res.LastCheckpointHeadHash = prevCPHeadHash
	}

	if totalEntries < prevCPToSeq {
		return nil, verifyErr("TAIL_TRUNCATED", ErrTailTruncated, totalEntries, totalCheckpoints, "",
			"chain has %d entries but last checkpoint covers through seq %d", totalEntries, prevCPToSeq)
	}
	if totalEntries > 0 && totalCheckpoints == 0 {
		if !opts.AllowUncheckpointedTail {
			return nil, verifyErr("NO_CHECKPOINTS", ErrUncheckpointedTail, totalEntries, 0, "",
				"non-empty chain (%d entries) has 0 verified checkpoints (pass --allow-uncheckpointed-tail to inspect)", totalEntries)
		}
		res.UncheckpointedTail = true
		res.UncheckpointedFrom = 1
		res.UncheckpointedTo = totalEntries
		res.Warnings = append(res.Warnings, fmt.Sprintf("UNCHECKPOINTED TAIL: entries 1..%d have no signed checkpoint", totalEntries))
	} else if totalEntries > prevCPToSeq {
		if !opts.AllowUncheckpointedTail {
			return nil, verifyErr("UNCHECKPOINTED_TAIL", ErrUncheckpointedTail, totalEntries, totalCheckpoints, "",
				"entries %d..%d are not covered by any signed checkpoint (pass --allow-uncheckpointed-tail to inspect)", prevCPToSeq+1, totalEntries)
		}
		res.UncheckpointedTail = true
		res.UncheckpointedFrom = prevCPToSeq + 1
		res.UncheckpointedTo = totalEntries
		res.Warnings = append(res.Warnings, fmt.Sprintf("UNCHECKPOINTED TAIL: entries %d..%d are beyond last checkpoint %d", prevCPToSeq+1, totalEntries, totalCheckpoints))
	}

	// Step 5: Enforce key-pinning flags and external witness anchor pins (ADR 005 Section 8.5).
	if pinActive != nil && !pinActive.Matches(activePubKey) {
		return nil, verifyErr("ACTIVE_KEY_MISMATCH", ErrKeyPinMismatch, 0, totalCheckpoints, "",
			"active signer_pub_key %s does not match pinned active key %s", activePubKey, opts.ExpectActiveKey)
	}
	if pinKey != nil {
		if !pinKey.Matches(manifest.SignerPubKey) || !pinKey.Matches(activePubKey) {
			if manifest.SignerPubKey != activePubKey {
				return nil, verifyErr("KEY_PIN_MISMATCH", ErrKeyPinMismatch, 0, totalCheckpoints, "",
					"chain rotated keys from %s to %s; use --expect-initial-key and --expect-active-key to pin across rotations",
					manifest.SignerPubKey, activePubKey)
			}
			return nil, verifyErr("KEY_PIN_MISMATCH", ErrKeyPinMismatch, 0, totalCheckpoints, "",
				"chain key %s does not match pinned key %s", activePubKey, opts.ExpectKey)
		}
	}
	for _, exp := range opts.ExpectAnchors {
		cp, ok := cpRecords[exp.CheckpointSeq]
		if !ok {
			return nil, verifyErr("ANCHOR_PIN_MISSING", ErrAnchorPinMismatch, 0, exp.CheckpointSeq, "",
				"expected checkpoint %d not found in chain", exp.CheckpointSeq)
		}
		if cp.HeadHash != exp.HeadHash {
			return nil, verifyErr("ANCHOR_PIN_MISMATCH", ErrAnchorPinMismatch, 0, exp.CheckpointSeq, "",
				"checkpoint %d head_hash %s does not match pinned %s", exp.CheckpointSeq, cp.HeadHash, exp.HeadHash)
		}
	}

	// Step 6: Verify OpenTimestamps anchors under ADR 005 Section 6 bounds.
	anchorSeqs := make([]uint64, 0, len(anchors))
	for seq := range anchors {
		anchorSeqs = append(anchorSeqs, seq)
	}
	sort.Slice(anchorSeqs, func(i, j int) bool { return anchorSeqs[i] < anchorSeqs[j] })

	anchorStatusBySeq := make(map[uint64]AnchorTier, len(anchorSeqs))
	for _, seq := range anchorSeqs {
		cpHash, ok := cpHashes[seq]
		if !ok {
			return nil, verifyErr("STRAY_ANCHOR", ErrBadAnchor, 0, seq, "",
				"anchor file references nonexistent checkpoint %d", seq)
		}
		rep, err := verifyOTSAnchor(seq, cpHash, anchors[seq], opts)
		if err != nil {
			return nil, err
		}
		res.Anchors = append(res.Anchors, rep)
		anchorStatusBySeq[seq] = rep.Status
	}

	allDailyVerified := len(dailyCloseSeqs) > 0
	for _, seq := range dailyCloseSeqs {
		if anchorStatusBySeq[seq] != AnchorVerified {
			allDailyVerified = false
			break
		}
	}
	res.Anchored = allDailyVerified

	if opts.RequireAnchored {
		if len(dailyCloseSeqs) == 0 {
			return nil, verifyErr("ANCHOR_REQUIRED", ErrAnchorRequired, 0, 0, "",
				"--require-anchored failed: chain has no daily_close checkpoints")
		}
		for _, seq := range dailyCloseSeqs {
			st, ok := anchorStatusBySeq[seq]
			if !ok {
				return nil, verifyErr("ANCHOR_REQUIRED", ErrAnchorRequired, 0, seq, "",
					"--require-anchored failed: daily_close checkpoint %d has no OTS anchor", seq)
			}
			if st != AnchorVerified {
				return nil, verifyErr("ANCHOR_REQUIRED", ErrAnchorRequired, 0, seq, "",
					"--require-anchored failed: daily_close checkpoint %d anchor status is %s (need %s)", seq, st, AnchorVerified)
			}
		}
	}

	return res, nil
}

// verifyOTSAnchor verifies one raw .ots proof against cpHash under ADR 005 Section 6 rules.
func verifyOTSAnchor(cpSeq uint64, cpHash [32]byte, otsBytes []byte, opts VerifyOptions) (CheckpointAnchorReport, error) {
	proof, err := opentimestamps.ParseProofStrict(otsBytes)
	if err != nil {
		return CheckpointAnchorReport{}, verifyErr("OTS_INVALID", fmt.Errorf("%w: %v", ErrBadAnchor, err), 0, cpSeq, "",
			"checkpoint %d OTS proof rejected: %v", cpSeq, err)
	}
	commitments, err := proof.Check(cpHash)
	if err != nil {
		return CheckpointAnchorReport{}, verifyErr("OTS_MISMATCH", fmt.Errorf("%w: %v", ErrBadAnchor, err), 0, cpSeq, "",
			"checkpoint %d OTS proof does not match checkpoint_hash: %v", cpSeq, err)
	}

	rep := CheckpointAnchorReport{
		CheckpointSeq: cpSeq,
		Status:        AnchorTierPending,
	}
	hasBitcoin := false
	hasVerifiedBitcoin := false
	for _, c := range commitments {
		switch c.Attestation.Kind {
		case opentimestamps.Pending:
			rep.PendingCalendar = append(rep.PendingCalendar, c.Attestation.Calendar)
		case opentimestamps.Bitcoin:
			hasBitcoin = true
			rep.BitcoinBlocks = append(rep.BitcoinBlocks, c.Attestation.Height)
			// Internal little-endian commitment -> reverse to standard big-endian display hex.
			rep.MerkleRootsHex = append(rep.MerkleRootsHex, hex.EncodeToString(opentimestamps.ReverseBytes(c.Message)))

			if hdr, ok := opts.BitcoinHeaders[c.Attestation.Height]; ok {
				if err := verifyBitcoinHeaderInclusion(c.Attestation.Height, hdr, c.Message, opts); err != nil {
					return CheckpointAnchorReport{}, verifyErr("BITCOIN_HEADER_INVALID", fmt.Errorf("%w: %v", ErrBadAnchor, err), 0, cpSeq, "",
						"checkpoint %d block %d verification failed: %v", cpSeq, c.Attestation.Height, err)
				}
				hasVerifiedBitcoin = true
			}
		}
	}
	sort.Strings(rep.PendingCalendar)
	sort.Slice(rep.BitcoinBlocks, func(i, j int) bool { return rep.BitcoinBlocks[i] < rep.BitcoinBlocks[j] })

	switch {
	case hasVerifiedBitcoin:
		rep.Status = AnchorVerified
	case hasBitcoin:
		rep.Status = AnchorUnverifiedHeaders
	case len(rep.PendingCalendar) > 0:
		rep.Status = AnchorTierPending
	default:
		return CheckpointAnchorReport{}, verifyErr("OTS_NO_ATTESTATION", ErrBadAnchor, 0, cpSeq, "",
			"checkpoint %d OTS proof contains neither Bitcoin nor pending calendar attestations", cpSeq)
	}
	return rep, nil
}

// verifyBitcoinHeaderInclusion checks PoW, merkle root inclusion, and optional
// header-chain linkage back to a pinned Bitcoin checkpoint block.
func verifyBitcoinHeaderInclusion(height uint64, header, expectedMerkleLE []byte, opts VerifyOptions) error {
	if _, err := opentimestamps.VerifyBitcoinHeaderPoW(header); err != nil {
		return err
	}
	rootLE, err := opentimestamps.BlockMerkleRoot(header)
	if err != nil {
		return err
	}
	if !bytes.Equal(rootLE, expectedMerkleLE) {
		return fmt.Errorf("merkle root mismatch: proof=%x header=%x", expectedMerkleLE, rootLE)
	}
	if opts.PinnedBitcoinHash == "" && opts.PinnedBitcoinHeight == 0 {
		return nil
	}
	if height < opts.PinnedBitcoinHeight {
		return fmt.Errorf("attested block %d precedes pinned checkpoint block %d", height, opts.PinnedBitcoinHeight)
	}
	// Walk backward from height to PinnedBitcoinHeight verifying PoW and prev_block_hash linkage.
	curHeight := height
	curHdr := header
	for curHeight > opts.PinnedBitcoinHeight {
		prevHashLE, err := opentimestamps.BitcoinHeaderPrevHash(curHdr)
		if err != nil {
			return err
		}
		parentHdr, ok := opts.BitcoinHeaders[curHeight-1]
		if !ok {
			return fmt.Errorf("missing Bitcoin header for height %d to link back to pinned block %d", curHeight-1, opts.PinnedBitcoinHeight)
		}
		parentHashLE, err := opentimestamps.VerifyBitcoinHeaderPoW(parentHdr)
		if err != nil {
			return fmt.Errorf("block %d PoW failed: %w", curHeight-1, err)
		}
		if !bytes.Equal(prevHashLE, parentHashLE[:]) {
			return fmt.Errorf("block %d prev_block_hash does not match block %d hash", curHeight, curHeight-1)
		}
		curHeight--
		curHdr = parentHdr
	}
	if opts.PinnedBitcoinHash != "" {
		pinnedHashLE, err := opentimestamps.VerifyBitcoinHeaderPoW(curHdr)
		if err != nil {
			return fmt.Errorf("pinned block %d PoW failed: %w", opts.PinnedBitcoinHeight, err)
		}
		gotBE := hex.EncodeToString(opentimestamps.ReverseBytes(pinnedHashLE[:]))
		if !strings.EqualFold(gotBE, opts.PinnedBitcoinHash) {
			return fmt.Errorf("pinned block %d hash %s does not match expected %s", opts.PinnedBitcoinHeight, gotBE, opts.PinnedBitcoinHash)
		}
	}
	return nil
}

// VerifyChain verifies an in-memory Manifest, slice of RecordEntry, slice of
// SignedCheckpoint, and optional map of checkpoint_seq -> OTS proof bytes.
// Entries are grouped into virtual segments by their UTC date and canonicalized
// before running the exact same verification logic as VerifyRawChain.
func VerifyChain(manifest Manifest, entries []RecordEntry, checkpoints []SignedCheckpoint, anchors map[uint64][]byte, opts VerifyOptions) (*VerifyResult, error) {
	manifestRaw, err := MarshalCanonical(manifest)
	if err != nil {
		return nil, verifyErr("MANIFEST_NON_CANONICAL", err, 0, 0, "", "manifest: %v", err)
	}

	var segments []RawSegment
	for i, e := range entries {
		raw, err := MarshalCanonical(e)
		if err != nil {
			return nil, verifyErr("ENTRY_NON_CANONICAL", err, uint64(i+1), 0, "", "entry %d: %v", i+1, err)
		}
		date := ""
		if len(e.TS) >= 10 {
			date = e.TS[:10]
		}
		if len(segments) == 0 || segments[len(segments)-1].Date != date {
			segments = append(segments, RawSegment{Date: date})
		}
		segments[len(segments)-1].Lines = append(segments[len(segments)-1].Lines, raw)
	}

	checkpointsRaw := make([][]byte, 0, len(checkpoints))
	for i, cp := range checkpoints {
		raw, err := MarshalCanonical(cp)
		if err != nil {
			return nil, verifyErr("CHECKPOINT_NON_CANONICAL", err, 0, uint64(i+1), "", "checkpoint %d: %v", i+1, err)
		}
		checkpointsRaw = append(checkpointsRaw, raw)
	}

	return VerifyRawChain(manifestRaw, segments, checkpointsRaw, anchors, opts)
}

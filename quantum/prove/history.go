// Tamper-evident append-only hash chain and dual-signed checkpoints for
// Geometer Quantum scan snapshots, key rotations, and policy/baseline/exception
// changes (dual-signed history hash chain).
package prove

import (
	"errors"
	"fmt"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
)

const (
	// KindScanSnapshot records an immutable scan snapshot digest in the chain.
	KindScanSnapshot = "scan_snapshot"
	// KindPolicyChange records a policy modification with author and summary.
	KindPolicyChange = "policy_change"
	// KindBaselineChange records a baseline modification with author and summary.
	KindBaselineChange = "baseline_change"
	// KindExceptionChange records an exception creation, update, or expiry.
	KindExceptionChange = "exception_change"
	// KindKeyRotation records a dual-signed signing key rotation.
	KindKeyRotation = "key_rotation"
	// KindCheckpoint records a periodic signed chain checkpoint.
	KindCheckpoint = "checkpoint"
)

// ChainEntry is a single tamper-evident record in an append-only history hash
// chain. EntryHash links every field (including PrevHash) under quantum:v1:.
type ChainEntry struct {
	Seq           uint64    `json:"seq"`
	Timestamp     time.Time `json:"timestamp"`
	Scope         string    `json:"scope"`
	Kind          string    `json:"kind"`
	Author        string    `json:"author"`
	Summary       string    `json:"summary"`
	PayloadDigest string    `json:"payload_digest"`
	PrevHash      string    `json:"prev_hash"`
	EntryHash     string    `json:"entry_hash"`
}

// Checkpoint is a dual-signed commitment to a prefix of a history hash chain,
// preventing silent truncation, removal, or rewriting of prior entries.
type Checkpoint struct {
	Seq        uint64        `json:"seq"`
	LatestHash string        `json:"latest_hash"`
	EntryCount int           `json:"entry_count"`
	Scope      string        `json:"scope"`
	CreatedAt  time.Time     `json:"created_at"`
	Signature  DualSignature `json:"signature"`
}

// HistoryBundle bundles a chain's entries together with an optional signed
// checkpoint for inclusion inside an evidence pack.
type HistoryBundle struct {
	Entries    []ChainEntry `json:"entries"`
	Checkpoint *Checkpoint  `json:"checkpoint,omitempty"`
}

// ValidChainKind reports whether kind is one of the defined history entry kinds.
func ValidChainKind(kind string) bool {
	switch kind {
	case KindScanSnapshot,
		KindPolicyChange,
		KindBaselineChange,
		KindExceptionChange,
		KindKeyRotation,
		KindCheckpoint:
		return true
	default:
		return false
	}
}

func chainEntryForDigest(e ChainEntry) ChainEntry {
	e.EntryHash = ""
	return e
}

func computeChainEntryHash(e ChainEntry) (string, error) {
	return bundle.QuantumDigest(chainEntryForDigest(e))
}

// AppendEntry links entry onto prev (or starts a new chain at Seq=1 when prev
// is nil) and computes EntryHash using bundle.QuantumDigest.
func AppendEntry(prev *ChainEntry, entry ChainEntry) (ChainEntry, error) {
	if !ValidChainKind(entry.Kind) {
		return ChainEntry{}, fmt.Errorf("prove: invalid history entry kind %q", entry.Kind)
	}
	if entry.Timestamp.IsZero() {
		return ChainEntry{}, errors.New("prove: history entry timestamp must not be zero")
	}
	entry.Timestamp = entry.Timestamp.UTC()

	if prev == nil {
		entry.Seq = 1
		entry.PrevHash = ""
	} else {
		if prev.Seq == 0 || prev.EntryHash == "" {
			return ChainEntry{}, errors.New("prove: previous history entry is uninitialised")
		}
		entry.Seq = prev.Seq + 1
		entry.PrevHash = prev.EntryHash
	}

	hash, err := computeChainEntryHash(entry)
	if err != nil {
		return ChainEntry{}, fmt.Errorf("prove: compute history entry hash: %w", err)
	}
	entry.EntryHash = hash
	return entry, nil
}

func checkpointForDigest(cp Checkpoint) Checkpoint {
	cp.Signature = DualSignature{}
	return cp
}

func computeCheckpointDigest(cp Checkpoint) (string, error) {
	return bundle.QuantumDigest(checkpointForDigest(cp))
}

// SignCheckpoint verifies that entries form a valid hash chain and returns a
// Checkpoint dual-signed by kp over the chain's tip and length.
func SignCheckpoint(kp *KeyPair, entries []ChainEntry, scope string, now time.Time) (Checkpoint, error) {
	if kp == nil {
		return Checkpoint{}, errors.New("prove: sign checkpoint: key pair is nil")
	}
	if len(entries) == 0 {
		return Checkpoint{}, errors.New("prove: sign checkpoint: entries must not be empty")
	}
	if err := VerifyChain(entries, nil, nil, VerifyOptions{}); err != nil {
		return Checkpoint{}, fmt.Errorf("prove: sign checkpoint: chain invalid: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	last := entries[len(entries)-1]
	cp := Checkpoint{
		Seq:        last.Seq,
		LatestHash: last.EntryHash,
		EntryCount: len(entries),
		Scope:      scope,
		CreatedAt:  now,
	}
	digest, err := computeCheckpointDigest(cp)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("prove: compute checkpoint digest: %w", err)
	}
	sig, err := SignDigest(kp, digest, now)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("prove: sign checkpoint digest: %w", err)
	}
	cp.Signature = sig
	return cp, nil
}

// VerifyCheckpoint verifies a standalone Checkpoint's dual signature against pub.
func VerifyCheckpoint(cp Checkpoint, pub PublicKeyBundle, opts VerifyOptions) error {
	if cp.Seq == 0 || cp.EntryCount <= 0 || cp.LatestHash == "" {
		return errors.New("prove: checkpoint has empty seq, entry_count, or latest_hash")
	}
	digest, err := computeCheckpointDigest(cp)
	if err != nil {
		return fmt.Errorf("prove: recompute checkpoint digest: %w", err)
	}
	res := VerifySignature(pub, digest, cp.Signature, opts)
	if !res.Valid {
		return fmt.Errorf("prove: checkpoint signature invalid: %v", res.Errors)
	}
	return nil
}

// VerifyChain checks every entry in entries for sequential numbering, valid
// kinds, intact PrevHash links, and matching EntryHash digests. When checkpoint
// is non-nil, it also verifies that the chain matches the checkpoint's count,
// sequence number, and tip hash, and verifies the checkpoint's signature
// against pub.
func VerifyChain(entries []ChainEntry, checkpoint *Checkpoint, pub *PublicKeyBundle, opts VerifyOptions) error {
	if len(entries) == 0 {
		if checkpoint != nil {
			return fmt.Errorf("prove: history chain is empty but checkpoint expects %d entries (seq=%d)", checkpoint.EntryCount, checkpoint.Seq)
		}
		return nil
	}

	for i, e := range entries {
		wantSeq := uint64(i + 1)
		if e.Seq != wantSeq {
			return fmt.Errorf("prove: history entry %d has seq=%d (expected %d)", i, e.Seq, wantSeq)
		}
		if !ValidChainKind(e.Kind) {
			return fmt.Errorf("prove: history entry seq=%d has invalid kind %q", e.Seq, e.Kind)
		}
		if e.Timestamp.IsZero() {
			return fmt.Errorf("prove: history entry seq=%d has zero timestamp", e.Seq)
		}
		if i == 0 {
			if e.PrevHash != "" {
				return fmt.Errorf("prove: genesis history entry seq=1 must have empty prev_hash, got %q", e.PrevHash)
			}
		} else {
			wantPrev := entries[i-1].EntryHash
			if e.PrevHash != wantPrev {
				return fmt.Errorf("prove: history entry seq=%d prev_hash mismatch: got %q, want %q", e.Seq, e.PrevHash, wantPrev)
			}
		}

		wantHash, err := computeChainEntryHash(e)
		if err != nil {
			return fmt.Errorf("prove: recompute hash for history entry seq=%d: %w", e.Seq, err)
		}
		if e.EntryHash != wantHash {
			return fmt.Errorf("prove: history entry seq=%d entry_hash mismatch: got %q, recomputed %q", e.Seq, e.EntryHash, wantHash)
		}
	}

	if checkpoint != nil {
		last := entries[len(entries)-1]
		if checkpoint.EntryCount != len(entries) {
			return fmt.Errorf("prove: checkpoint entry_count mismatch: checkpoint says %d, chain has %d", checkpoint.EntryCount, len(entries))
		}
		if checkpoint.Seq != last.Seq {
			return fmt.Errorf("prove: checkpoint seq mismatch: checkpoint says %d, chain tip is %d", checkpoint.Seq, last.Seq)
		}
		if checkpoint.LatestHash != last.EntryHash {
			return fmt.Errorf("prove: checkpoint latest_hash mismatch: checkpoint says %q, chain tip is %q", checkpoint.LatestHash, last.EntryHash)
		}
		if pub == nil {
			return errors.New("prove: checkpoint present but no public key provided for verification")
		}
		if err := VerifyCheckpoint(*checkpoint, *pub, opts); err != nil {
			return err
		}
	}

	return nil
}

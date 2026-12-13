// Ported from markets/core/attest/attest.go, 6 Dec 2026; changes: domain
// prefix updated to "geometer-commerce-attest/1", chain identity adapted for
// merchant stores, and trading reports replaced with commerce event payloads.

// Package attest builds and verifies tamper-evident, Ed25519-signed hash chains
// for Geometer Commerce checkout, mandate, policy, payment, and dispute records.
//
// Architectural boundary: pure Go stdlib only, zero I/O, zero wall-clock calls,
// zero randomness (Ed25519 signing is deterministic; keys are generated outside core).
package attest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Version names the hashing and statement format. It is part of every hash so
// records from another domain or version can never be confused with this one.
const Version = "geometer-commerce-attest/1"

// Mode indicates whether a chain records live merchant traffic or shadow/simulation traffic.
type Mode string

const (
	ModeLive   Mode = "live"
	ModeShadow Mode = "shadow"
)

// Verification errors reported with the entry or checkpoint where verification failed.
var (
	ErrInvalid         = errors.New("attest: invalid record")
	ErrBrokenChain     = errors.New("attest: broken chain")
	ErrBadSignature    = errors.New("attest: bad signature")
	ErrCheckpointGap   = errors.New("attest: checkpoints do not cover the chain contiguously")
	ErrHeadMismatch    = errors.New("attest: checkpoint head does not match the chain")
	ErrUnknownKey      = errors.New("attest: checkpoint signed by an unknown key")
	ErrDuplicateEvent  = errors.New("attest: event recorded twice")
	ErrDisputeMismatch = errors.New("attest: dispute pack evidence mismatch")
)

// Chain identifies one merchant storefront audit chain in a single mode.
type Chain struct {
	ID       string `json:"id"`
	StoreID  string `json:"store_id"`
	Merchant string `json:"merchant"`
	Mode     Mode   `json:"mode"`
}

// Validate checks the chain's identity.
func (c Chain) Validate() error {
	if c.ID == "" || c.StoreID == "" || c.Merchant == "" {
		return fmt.Errorf("%w: chain requires id, store_id and merchant", ErrInvalid)
	}
	if c.Mode != ModeLive && c.Mode != ModeShadow {
		return fmt.Errorf("%w: chain mode %q is neither live nor shadow", ErrInvalid, c.Mode)
	}
	return nil
}

// Genesis is the hash every chain starts from, committing to store identity and mode.
func (c Chain) Genesis() Hash {
	return digest("genesis", mustJSON(c))
}

// Hash is a SHA-256 digest written as lower-case hex.
type Hash [sha256.Size]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// IsZero reports whether h is all zero bytes.
func (h Hash) IsZero() bool { return h == (Hash{}) }

// MarshalText writes the hash as hex.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText reads a 64-character hex hash.
func (h *Hash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != sha256.Size {
		return fmt.Errorf("%w: hash %q is not 64 hex digits", ErrInvalid, text)
	}
	copy(h[:], b)
	return nil
}

// DigestBytes computes a domain-separated SHA-256 digest over label and parts.
func DigestBytes(label string, parts ...[]byte) Hash {
	return digest(label, parts...)
}

// Entry is one link in the hash chain.
type Entry struct {
	Seq      uint64    `json:"seq"`
	Prev     Hash      `json:"prev"`
	Recorded time.Time `json:"recorded"`
	Event    Event     `json:"event"`
	Hash     Hash      `json:"hash"`
}

func entryHash(seq uint64, prev Hash, recorded time.Time, ev Event) Hash {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seq)
	stamp, err := recorded.UTC().MarshalText()
	if err != nil {
		panic(err)
	}
	return digest("entry", buf[:], prev[:], stamp, mustJSON(ev))
}

// Recorder appends commerce events to a chain in sequence.
type Recorder struct {
	chain        Chain
	head         Hash
	seq          uint64
	seen         map[string]bool
	lastRecorded time.Time
	pending      uint64
	pendingFrom  time.Time
	pendingLast  time.Time
}

// NewRecorder starts or resumes a chain from its history.
func NewRecorder(chain Chain, history []Entry, checkpointedThrough uint64) (*Recorder, error) {
	if err := chain.Validate(); err != nil {
		return nil, err
	}
	heads, err := verifyEntries(chain, history)
	if err != nil {
		return nil, err
	}
	if checkpointedThrough > uint64(len(history)) {
		return nil, fmt.Errorf("%w: checkpoints cover entry %d but history has %d", ErrCheckpointGap, checkpointedThrough, len(history))
	}
	r := &Recorder{
		chain: chain,
		head:  heads[len(history)],
		seq:   uint64(len(history)),
		seen:  make(map[string]bool, len(history)),
	}
	for _, e := range history {
		key, _ := e.Event.Key()
		r.seen[key] = true
		r.lastRecorded = e.Recorded
		if e.Seq > checkpointedThrough {
			r.notePending(e.Recorded)
		}
	}
	return r, nil
}

func (r *Recorder) notePending(t time.Time) {
	if r.pending == 0 || t.Before(r.pendingFrom) {
		r.pendingFrom = t
	}
	if r.pending == 0 || t.After(r.pendingLast) {
		r.pendingLast = t
	}
	r.pending++
}

// Append adds one commerce event at recorded time (UTC, non-decreasing).
func (r *Recorder) Append(ev Event, recorded time.Time) (Entry, error) {
	key, err := ev.Key()
	if err != nil {
		return Entry{}, err
	}
	if r.seen[key] {
		return Entry{}, fmt.Errorf("%w: %s", ErrDuplicateEvent, key)
	}
	if recorded.IsZero() || recorded.Before(r.lastRecorded) {
		return Entry{}, fmt.Errorf("%w: recorded at %s, before previous entry at %s", ErrInvalid,
			recorded.UTC().Format(time.RFC3339Nano), r.lastRecorded.UTC().Format(time.RFC3339Nano))
	}
	entry := Entry{
		Seq:      r.seq + 1,
		Prev:     r.head,
		Recorded: recorded.UTC(),
		Event:    ev,
	}
	entry.Hash = entryHash(entry.Seq, entry.Prev, entry.Recorded, entry.Event)
	r.seq = entry.Seq
	r.head = entry.Hash
	r.seen[key] = true
	r.lastRecorded = entry.Recorded
	r.notePending(entry.Recorded)
	return entry, nil
}

// Head returns the current sequence number and head hash.
func (r *Recorder) Head() (uint64, Hash) { return r.seq, r.head }

// Statement is what a checkpoint signs: chain identity, period [From, To), sequence span and head hash.
type Statement struct {
	Version  string    `json:"version"`
	Chain    Chain     `json:"chain"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	FirstSeq uint64    `json:"first_seq"`
	LastSeq  uint64    `json:"last_seq"`
	Head     Hash      `json:"head"`
	Previous Hash      `json:"previous"`
}

// Digest is the statement's domain-separated hash (what Ed25519 signs).
func (s Statement) Digest() Hash { return digest("statement", mustJSON(s)) }

// Anchor is an optional public timestamping receipt (for example OpenTimestamps).
type Anchor struct {
	Service string `json:"service"`
	Digest  Hash   `json:"digest"`
	Receipt []byte `json:"receipt"`
}

// Checkpoint is a signed statement over a contiguous chain range.
type Checkpoint struct {
	Statement Statement `json:"statement"`
	KeyID     string    `json:"key_id"`
	Signature []byte    `json:"signature"`
	Anchors   []Anchor  `json:"anchors,omitempty"`
}

// KeyID returns the hex SHA-256 fingerprint of an Ed25519 public key.
func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])
}

// Sign creates a signed checkpoint covering [from, to) up to the recorder's current head.
func Sign(r *Recorder, previous *Checkpoint, from, to time.Time, key ed25519.PrivateKey) (Checkpoint, error) {
	if !to.After(from) {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint period must end after it starts", ErrInvalid)
	}
	statement := Statement{
		Version:  Version,
		Chain:    r.chain,
		From:     from.UTC(),
		To:       to.UTC(),
		FirstSeq: 1,
		LastSeq:  r.seq,
		Head:     r.head,
		Previous: r.chain.Genesis(),
	}
	if previous != nil {
		if !previous.Statement.To.Equal(statement.From) {
			return Checkpoint{}, fmt.Errorf("%w: period starts at %s but previous ended at %s", ErrCheckpointGap, statement.From, previous.Statement.To)
		}
		statement.FirstSeq = previous.Statement.LastSeq + 1
		statement.Previous = previous.Statement.Digest()
	}
	if statement.LastSeq-(statement.FirstSeq-1) != r.pending {
		return Checkpoint{}, fmt.Errorf("%w: recorder holds %d entries since last checkpoint, previous ends at %d of %d",
			ErrCheckpointGap, r.pending, statement.FirstSeq-1, r.seq)
	}
	if r.pending > 0 && (r.pendingFrom.Before(statement.From) || !r.pendingLast.Before(statement.To)) {
		return Checkpoint{}, fmt.Errorf("%w: pending entries [%s, %s] lie outside [%s, %s)", ErrInvalid,
			r.pendingFrom.Format(time.RFC3339Nano), r.pendingLast.Format(time.RFC3339Nano),
			statement.From.Format(time.RFC3339), statement.To.Format(time.RFC3339))
	}
	d := statement.Digest()
	r.pending = 0
	pub := key.Public().(ed25519.PublicKey)
	return Checkpoint{
		Statement: statement,
		KeyID:     KeyID(pub),
		Signature: ed25519.Sign(key, d[:]),
	}, nil
}

// Verify checks an entire chain: every entry hash, uniqueness, monotonic timestamps,
// checkpoint contiguity, head hashes, and Ed25519 signatures against trusted keys.
func Verify(chain Chain, entries []Entry, checkpoints []Checkpoint, keys map[string]ed25519.PublicKey) error {
	if err := chain.Validate(); err != nil {
		return err
	}
	heads, err := verifyEntries(chain, entries)
	if err != nil {
		return err
	}
	previous := chain.Genesis()
	var next uint64 = 1
	var end time.Time
	for i, c := range checkpoints {
		s := c.Statement
		where := fmt.Sprintf("checkpoint %d", i+1)
		if s.Version != Version || s.Chain != chain {
			return fmt.Errorf("%w: %s belongs to another chain or format", ErrInvalid, where)
		}
		if s.Previous != previous {
			return fmt.Errorf("%w: %s does not follow the one before it", ErrCheckpointGap, where)
		}
		if i > 0 && !s.From.Equal(end) {
			return fmt.Errorf("%w: %s starts at %s, not %s", ErrCheckpointGap, where, s.From, end)
		}
		if s.FirstSeq != next || s.LastSeq+1 < s.FirstSeq || s.LastSeq > uint64(len(entries)) {
			return fmt.Errorf("%w: %s covers entries %d to %d, expected start %d", ErrCheckpointGap, where, s.FirstSeq, s.LastSeq, next)
		}
		if heads[s.LastSeq] != s.Head {
			return fmt.Errorf("%w: %s claims head %s at entry %d", ErrHeadMismatch, where, s.Head, s.LastSeq)
		}
		for seq := s.FirstSeq; seq <= s.LastSeq; seq++ {
			at := entries[seq-1].Recorded
			if at.Before(s.From) || !at.Before(s.To) {
				return fmt.Errorf("%w: entry %d at %s lies outside %s period", ErrInvalid, seq, at.Format(time.RFC3339Nano), where)
			}
		}
		public, ok := keys[c.KeyID]
		if !ok {
			return fmt.Errorf("%w: %s, key %s", ErrUnknownKey, where, c.KeyID)
		}
		d := s.Digest()
		if !ed25519.Verify(public, d[:], c.Signature) {
			return fmt.Errorf("%w: %s", ErrBadSignature, where)
		}
		for _, a := range c.Anchors {
			if a.Digest != d {
				return fmt.Errorf("%w: %s has anchor for another statement", ErrInvalid, where)
			}
		}
		previous, next, end = d, s.LastSeq+1, s.To
	}
	return nil
}

func verifyEntries(chain Chain, entries []Entry) ([]Hash, error) {
	heads := make([]Hash, len(entries)+1)
	heads[0] = chain.Genesis()
	seen := make(map[string]bool, len(entries))
	for i, e := range entries {
		seq := uint64(i + 1)
		if e.Seq != seq {
			return nil, fmt.Errorf("%w: entry %d has sequence %d", ErrBrokenChain, seq, e.Seq)
		}
		if e.Prev != heads[i] {
			return nil, fmt.Errorf("%w: entry %d does not follow entry %d", ErrBrokenChain, seq, i)
		}
		key, err := e.Event.Key()
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", seq, err)
		}
		if seen[key] {
			return nil, fmt.Errorf("entry %d: %w: %s", seq, ErrDuplicateEvent, key)
		}
		seen[key] = true
		if e.Recorded.IsZero() || (i > 0 && e.Recorded.Before(entries[i-1].Recorded)) {
			return nil, fmt.Errorf("%w: entry %d is recorded before entry %d", ErrInvalid, seq, i)
		}
		if want := entryHash(e.Seq, e.Prev, e.Recorded, e.Event); e.Hash != want {
			return nil, fmt.Errorf("%w: entry %d content does not match its hash", ErrBrokenChain, seq)
		}
		heads[i+1] = e.Hash
	}
	return heads, nil
}

func digest(label string, parts ...[]byte) Hash {
	h := sha256.New()
	h.Write([]byte(Version))
	h.Write([]byte{0})
	h.Write([]byte(label))
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	var out Hash
	h.Sum(out[:0])
	return out
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

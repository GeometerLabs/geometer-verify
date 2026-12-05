// Geometer Markets signed-record chain types, domain-separated hashing,
// manifest, entry envelope, and strict RFC 8032 Ed25519 checkpoint signing
// and verification (ADR 005 Sections 1, 3, and 5).

package attest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Format and domain-separation constants per ADR 005.
const (
	MarketsVersion = "geometer-markets-attest/1"

	// Backtest is the third chain mode alongside Live and Paper.
	Backtest Mode = "backtest"

	ZeroHashHex = "0000000000000000000000000000000000000000000000000000000000000000"

	domainChainID    = "geometer-markets-chain/1"
	domainKeyID      = "geometer-markets-key/1"
	domainEntry      = "geometer-markets-attest/1/entry"
	domainCheckpoint = "geometer-markets-attest/1/checkpoint"
)

// ErrUnsupportedVersion is returned when a record's format version is not MarketsVersion.
var ErrUnsupportedVersion = errors.New("attest: unsupported record version")

var accountIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidateAccountID enforces ADR 005 Section 1.2: ^[a-z0-9][a-z0-9_-]{0,63}$.
func ValidateAccountID(accountID string) error {
	if !accountIDRE.MatchString(accountID) {
		return fmt.Errorf("%w: account_id %q must match ^[a-z0-9][a-z0-9_-]{0,63}$", ErrInvalid, accountID)
	}
	return nil
}

// ValidateMode checks that mode is one of live, paper, or backtest.
func ValidateMode(mode Mode) error {
	switch mode {
	case Live, Paper, Backtest:
		return nil
	default:
		return fmt.Errorf("%w: invalid mode %q (must be live, paper, or backtest)", ErrInvalid, mode)
	}
}

// ChainID computes the deterministic 64-char lowercase hex chain identifier:
//
//	SHA-256("geometer-markets-chain/1\x00" || utf8(account_id) || "\x00" || utf8(mode))
func ChainID(accountID string, mode Mode) (string, error) {
	if err := ValidateAccountID(accountID); err != nil {
		return "", err
	}
	if err := ValidateMode(mode); err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(domainChainID))
	h.Write([]byte{0x00})
	h.Write([]byte(accountID))
	h.Write([]byte{0x00})
	h.Write([]byte(mode))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Ed25519 curve constants initialized deterministically for RFC 8032 strictness.
var (
	ed25519P *big.Int
	ed25519L *big.Int
	ed25519D *big.Int
)

func init() {
	// p = 2^255 - 19
	ed25519P = new(big.Int).Lsh(big.NewInt(1), 255)
	ed25519P.Sub(ed25519P, big.NewInt(19))

	// L = 2^252 + 27742317777372353535851937790883648493
	ed25519L = new(big.Int).Lsh(big.NewInt(1), 252)
	lLow, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	ed25519L.Add(ed25519L, lLow)

	// d = -121665 * inv(121666) mod p
	num := big.NewInt(-121665)
	num.Mod(num, ed25519P)
	denInv := new(big.Int).ModInverse(big.NewInt(121666), ed25519P)
	ed25519D = new(big.Int).Mul(num, denInv)
	ed25519D.Mod(ed25519D, ed25519P)
}

func bigIntFromLE(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

// decodeCanonicalEdwardsPoint verifies that b is a canonical RFC 8032
// compressed Ed25519 point encoding (y < p, point lies on -x^2+y^2 = 1+d*x^2*y^2,
// and if x == 0 then sign bit == 0).
func decodeCanonicalEdwardsPoint(b []byte) (x, y *big.Int, err error) {
	if len(b) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("%w: expected 32-byte Ed25519 point, got %d", ErrInvalid, len(b))
	}
	sign := (b[31] >> 7) & 1
	var yBytes [32]byte
	copy(yBytes[:], b)
	yBytes[31] &^= 0x80
	y = bigIntFromLE(yBytes[:])
	if y.Cmp(ed25519P) >= 0 {
		return nil, nil, fmt.Errorf("%w: non-canonical Ed25519 point encoding (y >= p)", ErrInvalid)
	}
	// x^2 = (y^2 - 1) / (d*y^2 + 1) mod p
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, ed25519P)

	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, ed25519P)

	v := new(big.Int).Mul(ed25519D, y2)
	v.Add(v, big.NewInt(1))
	v.Mod(v, ed25519P)

	vInv := new(big.Int).ModInverse(v, ed25519P)
	if vInv == nil {
		return nil, nil, fmt.Errorf("%w: degenerate Ed25519 point encoding", ErrInvalid)
	}
	x2 := new(big.Int).Mul(u, vInv)
	x2.Mod(x2, ed25519P)

	x = new(big.Int).ModSqrt(x2, ed25519P)
	if x == nil {
		return nil, nil, fmt.Errorf("%w: Ed25519 point not on curve", ErrInvalid)
	}
	if x.Sign() == 0 && sign == 1 {
		return nil, nil, fmt.Errorf("%w: non-canonical Ed25519 negative-zero x coordinate", ErrInvalid)
	}
	if x.Bit(0) != uint(sign) {
		x.Sub(ed25519P, x)
		x.Mod(x, ed25519P)
	}
	return x, y, nil
}

func edwardsDouble(x, y *big.Int) (nx, ny *big.Int) {
	// For a = -1:
	// x' = (2*x*y) / (1 + d*x^2*y^2)
	// y' = (y^2 + x^2) / (1 - d*x^2*y^2)
	x2 := new(big.Int).Mul(x, x)
	x2.Mod(x2, ed25519P)
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, ed25519P)
	xy := new(big.Int).Mul(x, y)
	xy.Mod(xy, ed25519P)

	dx2y2 := new(big.Int).Mul(ed25519D, x2)
	dx2y2.Mod(dx2y2, ed25519P)
	dx2y2.Mul(dx2y2, y2)
	dx2y2.Mod(dx2y2, ed25519P)

	numX := new(big.Int).Add(xy, xy)
	numX.Mod(numX, ed25519P)
	denX := new(big.Int).Add(big.NewInt(1), dx2y2)
	denX.Mod(denX, ed25519P)
	denXInv := new(big.Int).ModInverse(denX, ed25519P)
	nx = new(big.Int).Mul(numX, denXInv)
	nx.Mod(nx, ed25519P)

	numY := new(big.Int).Add(y2, x2)
	numY.Mod(numY, ed25519P)
	denY := new(big.Int).Sub(big.NewInt(1), dx2y2)
	denY.Mod(denY, ed25519P)
	denYInv := new(big.Int).ModInverse(denY, ed25519P)
	ny = new(big.Int).Mul(numY, denYInv)
	ny.Mod(ny, ed25519P)
	return nx, ny
}

// ValidateEd25519PublicKey verifies that pub is a canonical 32-byte Ed25519
// public key on the curve and not a small-order (torsion) point.
func ValidateEd25519PublicKey(pub []byte) error {
	x, y, err := decodeCanonicalEdwardsPoint(pub)
	if err != nil {
		return err
	}
	// Reject small-order points (order dividing 8): compute 8*P and reject identity (0, 1).
	px, py := x, y
	for i := 0; i < 3; i++ {
		px, py = edwardsDouble(px, py)
	}
	if px.Sign() == 0 && py.Cmp(big.NewInt(1)) == 0 {
		return fmt.Errorf("%w: Ed25519 public key is a small-order point", ErrInvalid)
	}
	return nil
}

// PubKeyHex validates pub and returns its 64-char lowercase hex encoding.
func PubKeyHex(pub ed25519.PublicKey) (string, error) {
	if err := ValidateEd25519PublicKey(pub); err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

// ParsePubKeyHex parses a 64-char lowercase hex string and validates it as a
// canonical non-small-order Ed25519 public key.
func ParsePubKeyHex(s string) (ed25519.PublicKey, error) {
	if err := ValidateHexLower(s, 64); err != nil {
		return nil, fmt.Errorf("signer_pub_key: %w", err)
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("signer_pub_key: %w: %v", ErrInvalid, err)
	}
	if err := ValidateEd25519PublicKey(raw); err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}

func pubKeyDomainSHA256(pub ed25519.PublicKey) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(domainKeyID))
	h.Write([]byte{0x00})
	h.Write(pub)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// PubKeyDigest returns the full 256-bit key digest ("sha256:<64-hex>") of
// "geometer-markets-key/1\x00" || raw_pubkey_32bytes.
func PubKeyDigest(pub ed25519.PublicKey) string {
	sum := pubKeyDomainSHA256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DisplayKeyID returns the informational 16-hex display prefix of PubKeyDigest.
// Per ADR 005 Section 5.1, this is display-only and never accepted for key pinning.
func DisplayKeyID(pub ed25519.PublicKey) string {
	sum := pubKeyDomainSHA256(pub)
	return hex.EncodeToString(sum[:8])
}

// DisplayKeyIDFromHex parses a 64-hex Ed25519 public key and returns its 16-hex display ID.
func DisplayKeyIDFromHex(pubHex string) (string, error) {
	pub, err := ParsePubKeyHex(pubHex)
	if err != nil {
		return "", err
	}
	return DisplayKeyID(pub), nil
}

// KeyPin represents a validated full 256-bit Ed25519 public key pin, specified
// either as 64 lowercase hex characters (raw public key) or "sha256:<64-hex>".
type KeyPin struct {
	RawHex    string // set when pinned as raw 64-hex public key
	DigestHex string // set when pinned as "sha256:<64-hex>"
}

// ParseKeyPin strictly parses a full 256-bit key pin, rejecting truncated IDs.
func ParseKeyPin(pin string) (KeyPin, error) {
	if strings.HasPrefix(pin, "sha256:") {
		rest := strings.TrimPrefix(pin, "sha256:")
		if err := ValidateHexLower(rest, 64); err != nil {
			return KeyPin{}, fmt.Errorf("%w: key pin must be full 64-hex public key or sha256:<64-hex>, got %q", ErrInvalid, pin)
		}
		return KeyPin{DigestHex: "sha256:" + rest}, nil
	}
	if _, err := ParsePubKeyHex(pin); err != nil {
		return KeyPin{}, fmt.Errorf("%w: key pin must be a valid full 64-hex Ed25519 public key or sha256:<64-hex>, got %q", ErrInvalid, pin)
	}
	return KeyPin{RawHex: pin}, nil
}

// Matches returns true if this pin matches the given 64-hex Ed25519 public key.
func (k KeyPin) Matches(pubHex string) bool {
	if k.RawHex != "" {
		return k.RawHex == pubHex
	}
	if k.DigestHex != "" {
		pub, err := ParsePubKeyHex(pubHex)
		if err != nil {
			return false
		}
		return PubKeyDigest(pub) == k.DigestHex
	}
	return false
}

// Manifest is the immutable chain header stored in manifest.json (ADR 005 Section 1.5).
type Manifest struct {
	AccountID    string `json:"account_id"`
	ChainID      string `json:"chain_id"`
	CreatedAt    string `json:"created_at"`
	Mode         Mode   `json:"mode"`
	SignerKeyID  string `json:"signer_key_id"`
	SignerPubKey string `json:"signer_pub_key"`
	V            string `json:"v"`
}

// NewManifest builds and validates a new Manifest for (accountID, mode).
func NewManifest(accountID string, mode Mode, createdAt time.Time, initialPub ed25519.PublicKey) (Manifest, error) {
	chainID, err := ChainID(accountID, mode)
	if err != nil {
		return Manifest{}, err
	}
	pubHex, err := PubKeyHex(initialPub)
	if err != nil {
		return Manifest{}, err
	}
	m := Manifest{
		V:            MarketsVersion,
		ChainID:      chainID,
		AccountID:    accountID,
		Mode:         mode,
		CreatedAt:    FormatTimestamp(createdAt),
		SignerPubKey: pubHex,
		SignerKeyID:  DisplayKeyID(initialPub),
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Validate checks every invariant of Manifest.
func (m Manifest) Validate() error {
	if m.V != MarketsVersion {
		return fmt.Errorf("%w: manifest version %q (expected %q)", ErrUnsupportedVersion, m.V, MarketsVersion)
	}
	wantChainID, err := ChainID(m.AccountID, m.Mode)
	if err != nil {
		return err
	}
	if m.ChainID != wantChainID {
		return fmt.Errorf("%w: manifest chain_id %q does not match computed %q", ErrInvalid, m.ChainID, wantChainID)
	}
	if _, err := ParseTimestamp(m.CreatedAt); err != nil {
		return fmt.Errorf("manifest.created_at: %w", err)
	}
	pub, err := ParsePubKeyHex(m.SignerPubKey)
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if wantID := DisplayKeyID(pub); m.SignerKeyID != wantID {
		return fmt.Errorf("%w: manifest signer_key_id %q does not match signer_pub_key (%q)", ErrInvalid, m.SignerKeyID, wantID)
	}
	return nil
}

// RecordEntry is the outer envelope of every line in segments/YYYY-MM-DD.jsonl
// (ADR 005 Section 3).
type RecordEntry struct {
	ChainID     string          `json:"chain_id"`
	ClockSkewMS uint64          `json:"clock_skew_ms,omitempty"`
	EntryHash   string          `json:"entry_hash"`
	Kind        EntryKind       `json:"kind"`
	Payload     json.RawMessage `json:"payload"`
	PrevHash    string          `json:"prev_hash"`
	Seq         uint64          `json:"seq"`
	TS          string          `json:"ts"`
	V           string          `json:"v"`
}

// EntryHash computes the domain-separated SHA-256 entry hash per ADR 005 Section 3:
//
//	preimage =
//	    ASCII("geometer-markets-attest/1/entry")
//	 || 0x00
//	 || decode_hex(chain_id)              (32 bytes)
//	 || uint64_be(seq)                    (8 bytes)
//	 || decode_hex(prev_hash)             (32 bytes)
//	 || uint64_be(clock_skew_ms_or_0)     (8 bytes)
//	 || uint32_be(len(utf8(kind)))        (4 bytes)
//	 || utf8(kind)
//	 || uint32_be(len(utf8(ts)))          (4 bytes)
//	 || utf8(ts)
//	 || canonical_json_bytes(payload)
func EntryHash(chainID string, seq uint64, prevHash string, clockSkewMS uint64, kind EntryKind, ts string, canonicalPayload []byte) (string, error) {
	if err := ValidateHexLower(chainID, 64); err != nil {
		return "", fmt.Errorf("chain_id: %w", err)
	}
	if err := ValidateHexLower(prevHash, 64); err != nil {
		return "", fmt.Errorf("prev_hash: %w", err)
	}
	chainBytes, err := hex.DecodeString(chainID)
	if err != nil {
		return "", fmt.Errorf("chain_id: %w", err)
	}
	prevBytes, err := hex.DecodeString(prevHash)
	if err != nil {
		return "", fmt.Errorf("prev_hash: %w", err)
	}
	kindBytes := []byte(kind)
	tsBytes := []byte(ts)

	h := sha256.New()
	h.Write([]byte(domainEntry))
	h.Write([]byte{0x00})
	h.Write(chainBytes)

	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], seq)
	h.Write(u64[:])

	h.Write(prevBytes)

	binary.BigEndian.PutUint64(u64[:], clockSkewMS)
	h.Write(u64[:])

	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(kindBytes)))
	h.Write(u32[:])
	h.Write(kindBytes)

	binary.BigEndian.PutUint32(u32[:], uint32(len(tsBytes)))
	h.Write(u32[:])
	h.Write(tsBytes)

	h.Write(canonicalPayload)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// NewRecordEntry validates payload against kind, canonicalizes it, computes
// EntryHash, and returns a fully populated RecordEntry ready for serialization.
func NewRecordEntry(chainID string, seq uint64, prevHash string, kind EntryKind, ts time.Time, clockSkewMS uint64, payload any) (RecordEntry, error) {
	if seq < 1 || seq > MaxCanonicalInt {
		return RecordEntry{}, fmt.Errorf("%w: seq %d out of range [1, 2^53-1]", ErrInvalid, seq)
	}
	if clockSkewMS > MaxCanonicalInt {
		return RecordEntry{}, fmt.Errorf("%w: clock_skew_ms %d exceeds 2^53-1", ErrInvalid, clockSkewMS)
	}
	if ts.IsZero() {
		return RecordEntry{}, fmt.Errorf("%w: entry timestamp must not be zero", ErrInvalid)
	}
	canonicalPayload, err := MarshalCanonical(payload)
	if err != nil {
		return RecordEntry{}, fmt.Errorf("payload: %w", err)
	}
	if _, err := DecodeAndValidatePayload(kind, canonicalPayload); err != nil {
		return RecordEntry{}, err
	}
	tsStr := FormatTimestamp(ts)
	hash, err := EntryHash(chainID, seq, prevHash, clockSkewMS, kind, tsStr, canonicalPayload)
	if err != nil {
		return RecordEntry{}, err
	}
	return RecordEntry{
		V:           MarketsVersion,
		ChainID:     chainID,
		Seq:         seq,
		PrevHash:    prevHash,
		Kind:        kind,
		TS:          tsStr,
		ClockSkewMS: clockSkewMS,
		Payload:     json.RawMessage(canonicalPayload),
		EntryHash:   hash,
	}, nil
}

// CheckpointReason enumerates the valid trigger reasons for a checkpoint (ADR 005 Section 5.3).
type CheckpointReason string

const (
	ReasonDailyClose    CheckpointReason = "daily_close"
	ReasonStopSwitch    CheckpointReason = "stop_switch"
	ReasonLimitsChange  CheckpointReason = "limits_change"
	ReasonAddressChange CheckpointReason = "address_change"
	ReasonKeyRotation   CheckpointReason = "key_rotation"
	ReasonShutdown      CheckpointReason = "shutdown"
	ReasonManual        CheckpointReason = "manual"
)

// ValidateCheckpointReason checks that r is one of the 7 allowed checkpoint reasons.
func ValidateCheckpointReason(r CheckpointReason) error {
	switch r {
	case ReasonDailyClose, ReasonStopSwitch, ReasonLimitsChange,
		ReasonAddressChange, ReasonKeyRotation, ReasonShutdown, ReasonManual:
		return nil
	default:
		return fmt.Errorf("%w: invalid checkpoint reason %q", ErrInvalid, r)
	}
}

// CheckpointBody is the unsigned checkpoint object whose canonical JSON is signed.
type CheckpointBody struct {
	ChainID            string           `json:"chain_id"`
	CheckpointSeq      uint64           `json:"checkpoint_seq"`
	EntryCount         uint64           `json:"entry_count"`
	FromSeq            uint64           `json:"from_seq"`
	HeadHash           string           `json:"head_hash"`
	NextSignerKeyID    string           `json:"next_signer_key_id,omitempty"`
	NextSignerPubKey   string           `json:"next_signer_pub_key,omitempty"`
	PrevCheckpointHash string           `json:"prev_checkpoint_hash"`
	Reason             CheckpointReason `json:"reason"`
	SignerKeyID        string           `json:"signer_key_id"`
	SignerPubKey       string           `json:"signer_pub_key"`
	TS                 string           `json:"ts"`
	ToSeq              uint64           `json:"to_seq"`
	V                  string           `json:"v"`
}

// Validate checks standalone field-level invariants of CheckpointBody.
func (b CheckpointBody) Validate() error {
	if b.V != MarketsVersion {
		return fmt.Errorf("%w: checkpoint version %q (expected %q)", ErrUnsupportedVersion, b.V, MarketsVersion)
	}
	if b.CheckpointSeq < 1 || b.CheckpointSeq > MaxCanonicalInt {
		return fmt.Errorf("%w: checkpoint_seq %d out of range", ErrInvalid, b.CheckpointSeq)
	}
	if err := ValidateHexLower(b.ChainID, 64); err != nil {
		return fmt.Errorf("checkpoint.chain_id: %w", err)
	}
	if err := ValidateHexLower(b.HeadHash, 64); err != nil {
		return fmt.Errorf("checkpoint.head_hash: %w", err)
	}
	if err := ValidateHexLower(b.PrevCheckpointHash, 64); err != nil {
		return fmt.Errorf("checkpoint.prev_checkpoint_hash: %w", err)
	}
	if _, err := ParseTimestamp(b.TS); err != nil {
		return fmt.Errorf("checkpoint.ts: %w", err)
	}
	if err := ValidateCheckpointReason(b.Reason); err != nil {
		return err
	}
	pub, err := ParsePubKeyHex(b.SignerPubKey)
	if err != nil {
		return fmt.Errorf("checkpoint.signer_pub_key: %w", err)
	}
	if wantID := DisplayKeyID(pub); b.SignerKeyID != wantID {
		return fmt.Errorf("%w: checkpoint.signer_key_id %q does not match signer_pub_key (%q)", ErrInvalid, b.SignerKeyID, wantID)
	}
	if b.Reason == ReasonKeyRotation {
		if b.NextSignerPubKey == "" || b.NextSignerKeyID == "" {
			return fmt.Errorf("%w: key_rotation checkpoint requires next_signer_pub_key and next_signer_key_id", ErrInvalid)
		}
		nextPub, err := ParsePubKeyHex(b.NextSignerPubKey)
		if err != nil {
			return fmt.Errorf("checkpoint.next_signer_pub_key: %w", err)
		}
		if wantNextID := DisplayKeyID(nextPub); b.NextSignerKeyID != wantNextID {
			return fmt.Errorf("%w: checkpoint.next_signer_key_id %q does not match next_signer_pub_key (%q)", ErrInvalid, b.NextSignerKeyID, wantNextID)
		}
	} else {
		if b.NextSignerPubKey != "" || b.NextSignerKeyID != "" {
			return fmt.Errorf("%w: next_signer_pub_key/next_signer_key_id are forbidden unless reason is key_rotation", ErrInvalid)
		}
	}
	return nil
}

// SignedCheckpoint is one line of checkpoints.jsonl: all CheckpointBody fields
// plus the 128-char lowercase hex Ed25519 signature (ADR 005 Section 5.3).
type SignedCheckpoint struct {
	ChainID            string           `json:"chain_id"`
	CheckpointSeq      uint64           `json:"checkpoint_seq"`
	EntryCount         uint64           `json:"entry_count"`
	FromSeq            uint64           `json:"from_seq"`
	HeadHash           string           `json:"head_hash"`
	NextSignerKeyID    string           `json:"next_signer_key_id,omitempty"`
	NextSignerPubKey   string           `json:"next_signer_pub_key,omitempty"`
	PrevCheckpointHash string           `json:"prev_checkpoint_hash"`
	Reason             CheckpointReason `json:"reason"`
	Signature          string           `json:"signature"`
	SignerKeyID        string           `json:"signer_key_id"`
	SignerPubKey       string           `json:"signer_pub_key"`
	TS                 string           `json:"ts"`
	ToSeq              uint64           `json:"to_seq"`
	V                  string           `json:"v"`
}

// Body extracts the unsigned CheckpointBody from a SignedCheckpoint.
func (c SignedCheckpoint) Body() CheckpointBody {
	return CheckpointBody{
		V:                  c.V,
		CheckpointSeq:      c.CheckpointSeq,
		ChainID:            c.ChainID,
		FromSeq:            c.FromSeq,
		ToSeq:              c.ToSeq,
		EntryCount:         c.EntryCount,
		HeadHash:           c.HeadHash,
		PrevCheckpointHash: c.PrevCheckpointHash,
		TS:                 c.TS,
		Reason:             c.Reason,
		SignerPubKey:       c.SignerPubKey,
		SignerKeyID:        c.SignerKeyID,
		NextSignerPubKey:   c.NextSignerPubKey,
		NextSignerKeyID:    c.NextSignerKeyID,
	}
}

// CheckpointSigInput constructs the domain-separated signing input:
//
//	ASCII("geometer-markets-attest/1/checkpoint") || 0x00 || canonical_json_bytes(body)
func CheckpointSigInput(body CheckpointBody) ([]byte, error) {
	bodyBytes, err := MarshalCanonical(body)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(domainCheckpoint)+1+len(bodyBytes))
	out = append(out, []byte(domainCheckpoint)...)
	out = append(out, 0x00)
	out = append(out, bodyBytes...)
	return out, nil
}

// CheckpointHash computes SHA-256(sig_input) for chaining prev_checkpoint_hash
// and for OpenTimestamps anchoring.
func CheckpointHash(body CheckpointBody) ([sha256.Size]byte, error) {
	sigInput, err := CheckpointSigInput(body)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(sigInput), nil
}

// CheckpointHashHex returns the 64-char lowercase hex encoding of CheckpointHash.
func CheckpointHashHex(body CheckpointBody) (string, error) {
	sum, err := CheckpointHash(body)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

// SignCheckpoint signs body with priv using Ed25519 over CheckpointSigInput(body).
func SignCheckpoint(body CheckpointBody, priv ed25519.PrivateKey) (SignedCheckpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedCheckpoint{}, fmt.Errorf("%w: invalid Ed25519 private key length %d", ErrInvalid, len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubHex, err := PubKeyHex(pub)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	if body.V == "" {
		body.V = MarketsVersion
	}
	if body.SignerPubKey == "" {
		body.SignerPubKey = pubHex
	} else if body.SignerPubKey != pubHex {
		return SignedCheckpoint{}, fmt.Errorf("%w: checkpoint signer_pub_key does not match private key", ErrInvalid)
	}
	if body.SignerKeyID == "" {
		body.SignerKeyID = DisplayKeyID(pub)
	}
	if err := body.Validate(); err != nil {
		return SignedCheckpoint{}, err
	}
	sigInput, err := CheckpointSigInput(body)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	sig := ed25519.Sign(priv, sigInput)
	return SignedCheckpoint{
		V:                  body.V,
		CheckpointSeq:      body.CheckpointSeq,
		ChainID:            body.ChainID,
		FromSeq:            body.FromSeq,
		ToSeq:              body.ToSeq,
		EntryCount:         body.EntryCount,
		HeadHash:           body.HeadHash,
		PrevCheckpointHash: body.PrevCheckpointHash,
		TS:                 body.TS,
		Reason:             body.Reason,
		SignerPubKey:       body.SignerPubKey,
		SignerKeyID:        body.SignerKeyID,
		NextSignerPubKey:   body.NextSignerPubKey,
		NextSignerKeyID:    body.NextSignerKeyID,
		Signature:          hex.EncodeToString(sig),
	}, nil
}

// VerifyCheckpointSignatureStrict enforces strict RFC 8032 non-malleable
// Ed25519 verification:
//   - cp.SignerPubKey == expectedPubKeyHex (full 256-bit active-key match)
//   - lowercase 128-hex signature (64 bytes)
//   - canonical R point encoding (sig[0:32] on curve, y < p, canonical sign)
//   - strict S < L (non-malleable scalar)
//   - valid canonical non-small-order public key A
//   - ed25519.Verify(pub, sigInput, sig)
func VerifyCheckpointSignatureStrict(cp SignedCheckpoint, expectedPubKeyHex string) error {
	body := cp.Body()
	if err := body.Validate(); err != nil {
		return err
	}
	if cp.SignerPubKey != expectedPubKeyHex {
		return fmt.Errorf("%w: checkpoint %d signer_pub_key %s does not match active key %s",
			ErrUnknownKey, cp.CheckpointSeq, cp.SignerPubKey, expectedPubKeyHex)
	}
	pub, err := ParsePubKeyHex(cp.SignerPubKey)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if err := ValidateHexLower(cp.Signature, 128); err != nil {
		return fmt.Errorf("%w: checkpoint %d signature must be 128 lowercase hex chars", ErrBadSignature, cp.CheckpointSeq)
	}
	sigBytes, err := hex.DecodeString(cp.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: checkpoint %d invalid signature bytes", ErrBadSignature, cp.CheckpointSeq)
	}
	// Strict RFC 8032 R canonical point encoding check.
	if _, _, err := decodeCanonicalEdwardsPoint(sigBytes[:32]); err != nil {
		return fmt.Errorf("%w: checkpoint %d non-canonical R point: %v", ErrBadSignature, cp.CheckpointSeq, err)
	}
	// Strict RFC 8032 non-malleability check: 0 <= S < L.
	sVal := bigIntFromLE(sigBytes[32:64])
	if sVal.Cmp(ed25519L) >= 0 {
		return fmt.Errorf("%w: checkpoint %d malleable signature (S >= L)", ErrBadSignature, cp.CheckpointSeq)
	}
	sigInput, err := CheckpointSigInput(body)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, sigInput, sigBytes) {
		return fmt.Errorf("%w: checkpoint %d Ed25519 signature verification failed", ErrBadSignature, cp.CheckpointSeq)
	}
	return nil
}

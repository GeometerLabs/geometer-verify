// Package opentimestamps reads, rebuilds and writes the OpenTimestamps
// binary proof format (https://opentimestamps.org), the part a verifier
// needs: the operations that turn a digest into a commitment, and the
// attestations that say where the commitment was published.
//
// Invariants:
//   - Everything here is a pure function of bytes. Talking to a calendar is
//     the adapter's job (adapters/timestamping/opentimestamps).
//   - Only the operations calendars emit are understood: sha256, append and
//     prepend. A proof using another operation (sha1, ripemd160, keccak256,
//     reverse, hexlify) is refused as unsupported rather than guessed at.
//   - Parsing is strict: bounded depth, bounded sizes, no trailing bytes.
//     Marshalling is canonical (attestations and operations sorted), so
//     the same tree always has the same bytes; a proof written in another
//     order parses to the same tree and is rewritten canonically.
//   - A proof says nothing about the world until its attestation is checked
//     against the chain it names. Recomputing the commitment proves the
//     digest is in the commitment, not that the commitment is on Bitcoin.
package opentimestamps

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"
)

// Errors.
var (
	ErrFormat      = errors.New("opentimestamps: malformed proof")
	ErrUnsupported = errors.New("opentimestamps: unsupported operation")
	ErrMismatch    = errors.New("opentimestamps: proof does not match the digest")
)

// Limits, from the reference implementation.
const (
	maxMessage     = 4096 // longest intermediate message or operand
	maxDepth       = 256  // deepest chain of operations
	maxURI         = 1000
	maxProofBytes  = 1 << 20
	maxAttestation = 8192

	// Strict verifier bounds per ADR 005 Section 6.
	MaxStrictProofBytes = 65536 // 64 KiB max .ots file size
	MaxStrictBranches   = 64    // max branch count in proof tree
)

// Operation tags.
const (
	TagSHA256  byte = 0x08
	TagAppend  byte = 0xf0
	TagPrepend byte = 0xf1
	TagReverse byte = 0xf2
)

// headerMagic starts every detached proof file.
var headerMagic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

// Attestation tags, eight bytes each.
var (
	tagPending = [8]byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
	tagBitcoin = [8]byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
)

// Op is one step from a message to the next: sha256 (no argument), or
// append or prepend with an argument.
type Op struct {
	Tag byte
	Arg []byte
}

// Apply returns the message after the operation.
func (o Op) Apply(msg []byte) ([]byte, error) {
	var out []byte
	switch o.Tag {
	case TagSHA256:
		sum := sha256.Sum256(msg)
		return sum[:], nil
	case TagAppend:
		out = append(append(make([]byte, 0, len(msg)+len(o.Arg)), msg...), o.Arg...)
	case TagPrepend:
		out = append(append(make([]byte, 0, len(msg)+len(o.Arg)), o.Arg...), msg...)
	case TagReverse:
		out = ReverseBytes(msg)
	default:
		return nil, fmt.Errorf("%w: tag 0x%02x", ErrUnsupported, o.Tag)
	}
	if len(out) > maxMessage {
		return nil, fmt.Errorf("%w: a message grows past %d bytes", ErrFormat, maxMessage)
	}
	return out, nil
}

// Kind is what an attestation says.
type Kind int

// Kinds.
const (
	// Pending: a calendar promised to publish the commitment; Calendar is
	// where to ask for the upgrade.
	Pending Kind = iota + 1
	// Bitcoin: the commitment is the merkle root of block Height.
	Bitcoin
	// Other: a kind this package does not read (Litecoin, Ethereum, ...).
	Other
)

// Attestation is where a commitment was, or will be, published.
type Attestation struct {
	Kind     Kind
	Calendar string // Pending
	Height   uint64 // Bitcoin
	// Tag and Payload are kept for Other, so an unknown attestation is
	// carried through untouched.
	Tag     [8]byte
	Payload []byte
}

func (a Attestation) less(b Attestation) bool {
	if a.tag() != b.tag() {
		return bytes.Compare(a.tagBytes(), b.tagBytes()) < 0
	}
	switch a.Kind {
	case Pending:
		return a.Calendar < b.Calendar
	case Bitcoin:
		return a.Height < b.Height
	}
	return bytes.Compare(a.Payload, b.Payload) < 0
}

func (a Attestation) tag() [8]byte {
	switch a.Kind {
	case Pending:
		return tagPending
	case Bitcoin:
		return tagBitcoin
	}
	return a.Tag
}

func (a Attestation) tagBytes() []byte { t := a.tag(); return t[:] }

// Step is an operation and the node it leads to.
type Step struct {
	Op   Op
	Next *Node
}

// Node is a message in the proof tree: attestations made about the message
// itself and the operations that derive further messages from it.
type Node struct {
	Attestations []Attestation
	Steps        []Step
}

// Proof is a detached timestamp: the digest that was timestamped and the
// tree of operations from it.
type Proof struct {
	Digest [sha256.Size]byte
	Root   *Node
}

// reader reads the format's primitives.
type reader struct {
	b           []byte
	i           int
	branches    int
	maxBranches int
}

func (r *reader) byte() (byte, error) {
	if r.i >= len(r.b) {
		return 0, fmt.Errorf("%w: ends early", ErrFormat)
	}
	c := r.b[r.i]
	r.i++
	return c, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.i {
		return nil, fmt.Errorf("%w: ends early", ErrFormat)
	}
	out := r.b[r.i : r.i+n]
	r.i += n
	return out, nil
}

// varuint reads a little-endian base-128 integer.
func (r *reader) varuint() (uint64, error) {
	var v uint64
	for shift := uint(0); ; shift += 7 {
		if shift > 56 {
			return 0, fmt.Errorf("%w: integer too long", ErrFormat)
		}
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, nil
		}
	}
}

func (r *reader) varbytes(limit int) ([]byte, error) {
	n, err := r.varuint()
	if err != nil {
		return nil, err
	}
	if n > uint64(limit) {
		return nil, fmt.Errorf("%w: a field of %d bytes exceeds %d", ErrFormat, n, limit)
	}
	return r.bytes(int(n))
}

func appendVaruint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendVarbytes(b, data []byte) []byte {
	return append(appendVaruint(b, uint64(len(data))), data...)
}

// ParseFragment reads a serialized timestamp tree, as a calendar answers a
// submission or an upgrade: no header and no digest. The bytes must be
// exactly one tree.
func ParseFragment(b []byte) (*Node, error) {
	if len(b) > maxProofBytes {
		return nil, fmt.Errorf("%w: %d bytes is too large", ErrFormat, len(b))
	}
	r := &reader{b: b}
	n, err := r.node(0)
	if err != nil {
		return nil, err
	}
	if r.i != len(b) {
		return nil, fmt.Errorf("%w: %d bytes after the timestamp", ErrFormat, len(b)-r.i)
	}
	return n, nil
}

// node reads one tree. Each item is introduced by a tag byte; 0xff says
// another item follows, and the last item has no 0xff in front of it.
func (r *reader) node(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: operations nest deeper than %d", ErrFormat, maxDepth)
	}
	n := &Node{}
	for {
		tag, err := r.byte()
		if err != nil {
			return nil, err
		}
		more := tag == 0xff
		if more {
			r.branches++
			if r.maxBranches > 0 && r.branches > r.maxBranches {
				return nil, fmt.Errorf("%w: branch count exceeds %d", ErrFormat, r.maxBranches)
			}
			if tag, err = r.byte(); err != nil {
				return nil, err
			}
		}
		if tag == 0x00 {
			a, err := r.attestation()
			if err != nil {
				return nil, err
			}
			n.Attestations = append(n.Attestations, a)
		} else {
			op := Op{Tag: tag}
			switch tag {
			case TagSHA256, TagReverse:
			case TagAppend, TagPrepend:
				if op.Arg, err = r.varbytes(maxMessage); err != nil {
					return nil, err
				}
				if len(op.Arg) == 0 {
					return nil, fmt.Errorf("%w: an operation with an empty argument", ErrFormat)
				}
			default:
				return nil, fmt.Errorf("%w: tag 0x%02x", ErrUnsupported, tag)
			}
			next, err := r.node(depth + 1)
			if err != nil {
				return nil, err
			}
			n.Steps = append(n.Steps, Step{Op: op, Next: next})
		}
		if !more {
			return n, nil
		}
	}
}

func (r *reader) attestation() (Attestation, error) {
	tagBytes, err := r.bytes(8)
	if err != nil {
		return Attestation{}, err
	}
	var tag [8]byte
	copy(tag[:], tagBytes)
	payload, err := r.varbytes(maxAttestation)
	if err != nil {
		return Attestation{}, err
	}
	p := &reader{b: payload}
	switch tag {
	case tagPending:
		uri, err := p.varbytes(maxURI)
		if err != nil {
			return Attestation{}, err
		}
		if p.i != len(payload) || len(uri) == 0 || !validURI(uri) {
			return Attestation{}, fmt.Errorf("%w: pending attestation with a bad calendar address", ErrFormat)
		}
		return Attestation{Kind: Pending, Calendar: string(uri)}, nil
	case tagBitcoin:
		h, err := p.varuint()
		if err != nil || p.i != len(payload) {
			return Attestation{}, fmt.Errorf("%w: bitcoin attestation with a bad height", ErrFormat)
		}
		return Attestation{Kind: Bitcoin, Height: h}, nil
	}
	return Attestation{Kind: Other, Tag: tag, Payload: append([]byte(nil), payload...)}, nil
}

// validURI allows the characters the reference implementation allows in a
// calendar address.
func validURI(u []byte) bool {
	for _, c := range u {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_', c == '/', c == ':':
		default:
			return false
		}
	}
	return true
}

// Marshal writes the tree canonically. A node with no attestation and no
// step cannot be written.
func (n *Node) Marshal() ([]byte, error) { return n.marshal(nil, 0) }

type item struct {
	att  *Attestation
	step *Step
}

func (n *Node) marshal(b []byte, depth int) ([]byte, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: operations nest deeper than %d", ErrFormat, maxDepth)
	}
	atts := append([]Attestation(nil), n.Attestations...)
	sort.SliceStable(atts, func(i, j int) bool { return atts[i].less(atts[j]) })
	steps := append([]Step(nil), n.Steps...)
	sort.SliceStable(steps, func(i, j int) bool {
		if steps[i].Op.Tag != steps[j].Op.Tag {
			return steps[i].Op.Tag < steps[j].Op.Tag
		}
		return bytes.Compare(steps[i].Op.Arg, steps[j].Op.Arg) < 0
	})
	var items []item
	for i := range atts {
		items = append(items, item{att: &atts[i]})
	}
	for i := range steps {
		items = append(items, item{step: &steps[i]})
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: a timestamp with nothing in it", ErrFormat)
	}
	for i, it := range items {
		if i < len(items)-1 {
			b = append(b, 0xff)
		}
		if it.att != nil {
			var err error
			if b, err = it.att.marshal(append(b, 0x00)); err != nil {
				return nil, err
			}
			continue
		}
		b = append(b, it.step.Op.Tag)
		if it.step.Op.Tag != TagSHA256 && it.step.Op.Tag != TagReverse {
			b = appendVarbytes(b, it.step.Op.Arg)
		}
		var err error
		if b, err = it.step.Next.marshal(b, depth+1); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func (a Attestation) marshal(b []byte) ([]byte, error) {
	tag := a.tag()
	b = append(b, tag[:]...)
	switch a.Kind {
	case Pending:
		if len(a.Calendar) == 0 || len(a.Calendar) > maxURI || !validURI([]byte(a.Calendar)) {
			return nil, fmt.Errorf("%w: pending attestation with a bad calendar address", ErrFormat)
		}
		return appendVarbytes(b, appendVarbytes(nil, []byte(a.Calendar))), nil
	case Bitcoin:
		return appendVarbytes(b, appendVaruint(nil, a.Height)), nil
	}
	return appendVarbytes(b, a.Payload), nil
}

// Marshal writes the detached proof file: header, version 1, the file hash
// operation (sha256), the digest and the tree. It is the file the
// reference `ots` tool reads.
func (p Proof) Marshal() ([]byte, error) {
	if p.Root == nil {
		return nil, fmt.Errorf("%w: no timestamp", ErrFormat)
	}
	b := append([]byte(nil), headerMagic...)
	b = appendVaruint(b, 1)
	b = append(b, TagSHA256)
	b = append(b, p.Digest[:]...)
	return p.Root.marshal(b, 0)
}

// ParseProof reads a detached proof file.
func ParseProof(b []byte) (Proof, error) {
	return parseProof(b, maxProofBytes, 0)
}

// ParseProofStrict reads a detached proof file under ADR 005 Section 6 bounds:
// max 64 KiB file size, max 64 branches, max depth 256, max intermediate
// message 4096 bytes, and strictly SHA256/Append/Prepend/Reverse operations.
func ParseProofStrict(b []byte) (Proof, error) {
	return parseProof(b, MaxStrictProofBytes, MaxStrictBranches)
}

func parseProof(b []byte, maxBytes, maxBranches int) (Proof, error) {
	if len(b) > maxBytes {
		return Proof{}, fmt.Errorf("%w: %d bytes exceeds limit %d", ErrFormat, len(b), maxBytes)
	}
	r := &reader{b: b, branches: 1, maxBranches: maxBranches}
	magic, err := r.bytes(len(headerMagic))
	if err != nil || !bytes.Equal(magic, headerMagic) {
		return Proof{}, fmt.Errorf("%w: not an OpenTimestamps proof", ErrFormat)
	}
	if v, err := r.varuint(); err != nil || v != 1 {
		return Proof{}, fmt.Errorf("%w: unsupported proof version", ErrUnsupported)
	}
	op, err := r.byte()
	if err != nil {
		return Proof{}, err
	}
	if op != TagSHA256 {
		return Proof{}, fmt.Errorf("%w: the timestamped file was hashed with tag 0x%02x, not sha256", ErrUnsupported, op)
	}
	var p Proof
	d, err := r.bytes(sha256.Size)
	if err != nil {
		return Proof{}, err
	}
	copy(p.Digest[:], d)
	if p.Root, err = r.node(0); err != nil {
		return Proof{}, err
	}
	if r.i != len(b) {
		return Proof{}, fmt.Errorf("%w: %d bytes after the timestamp", ErrFormat, len(b)-r.i)
	}
	return p, nil
}

// Commitment is an attestation together with the message the operations
// derive at that point: what the attestation vouches for.
type Commitment struct {
	Attestation Attestation
	Message     []byte
}

// Commitments recomputes every message from the proof's digest and returns
// each attestation with the message it is made about, in tree order.
func (p Proof) Commitments() ([]Commitment, error) {
	var out []Commitment
	err := p.Root.walk(p.Digest[:], func(msg []byte, a Attestation) {
		out = append(out, Commitment{Attestation: a, Message: msg})
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: the proof attests nothing", ErrFormat)
	}
	return out, nil
}

func (n *Node) walk(msg []byte, visit func([]byte, Attestation)) error {
	for _, a := range n.Attestations {
		visit(msg, a)
	}
	for _, s := range n.Steps {
		next, err := s.Op.Apply(msg)
		if err != nil {
			return err
		}
		if err := s.Next.walk(next, visit); err != nil {
			return err
		}
	}
	return nil
}

// Check recomputes the proof's commitments from the digest it should
// cover and returns them. It fails with ErrMismatch if the proof is about
// another digest.
func (p Proof) Check(digest [sha256.Size]byte) ([]Commitment, error) {
	if p.Digest != digest {
		return nil, fmt.Errorf("%w: the proof covers %x, not %x", ErrMismatch, p.Digest, digest)
	}
	return p.Commitments()
}

// Replace swaps attestations for the subtree fn returns for them: for each
// attestation, fn gets the message it is about and returns nil to keep it
// or a tree to put in its place (the pending attestation is removed and the
// tree's attestations and steps join its node). It reports whether
// anything changed. fn may talk to a calendar; this package does not.
func (p Proof) Replace(fn func(msg []byte, a Attestation) (*Node, error)) (bool, error) {
	changed, err := p.Root.replace(p.Digest[:], fn)
	if err != nil {
		return false, err
	}
	return changed, nil
}

func (n *Node) replace(msg []byte, fn func([]byte, Attestation) (*Node, error)) (bool, error) {
	changed := false
	var keep []Attestation
	var add []*Node
	for _, a := range n.Attestations {
		sub, err := fn(msg, a)
		if err != nil {
			return false, err
		}
		if sub == nil {
			keep = append(keep, a)
			continue
		}
		add = append(add, sub)
		changed = true
	}
	n.Attestations = keep
	for _, sub := range add {
		n.Attestations = append(n.Attestations, sub.Attestations...)
		n.Steps = append(n.Steps, sub.Steps...)
	}
	// Descend only into the steps that existed before the merge, so a tree
	// just added is not offered again.
	for _, s := range n.Steps[:len(n.Steps)-countSteps(add)] {
		next, err := s.Op.Apply(msg)
		if err != nil {
			return false, err
		}
		c, err := s.Next.replace(next, fn)
		if err != nil {
			return false, err
		}
		changed = changed || c
	}
	return changed, nil
}

func countSteps(nodes []*Node) int {
	n := 0
	for _, x := range nodes {
		n += len(x.Steps)
	}
	return n
}

// BlockMerkleRoot reads the merkle root from an 80-byte Bitcoin block
// header, in the byte order the header stores it, which is the order the
// commitments are computed in.
func BlockMerkleRoot(header []byte) ([]byte, error) {
	if len(header) != 80 {
		return nil, fmt.Errorf("%w: a block header is 80 bytes, not %d", ErrFormat, len(header))
	}
	return header[36:68], nil
}

// ReverseBytes returns a fresh slice with the bytes of b in reverse order.
// Used both for OpReverse and for converting internal little-endian Bitcoin
// hashes/merkle roots into standard big-endian display order.
func ReverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

// BitcoinHeaderPrevHash returns the 32-byte previous block hash from an
// 80-byte Bitcoin block header in internal little-endian byte order.
func BitcoinHeaderPrevHash(header []byte) ([]byte, error) {
	if len(header) != 80 {
		return nil, fmt.Errorf("%w: a block header is 80 bytes, not %d", ErrFormat, len(header))
	}
	return header[4:36], nil
}

// BitcoinHeaderHash computes SHA256(SHA256(header)) in internal little-endian
// byte order (the order stored in the next block's prev_block_hash).
func BitcoinHeaderHash(header []byte) ([32]byte, error) {
	if len(header) != 80 {
		return [32]byte{}, fmt.Errorf("%w: a block header is 80 bytes, not %d", ErrFormat, len(header))
	}
	first := sha256.Sum256(header)
	return sha256.Sum256(first[:]), nil
}

// VerifyBitcoinHeaderPoW verifies that an 80-byte Bitcoin block header meets
// its compact nBits Proof-of-Work target (SHA256d(header) <= target(bits))
// and returns the internal little-endian block hash.
func VerifyBitcoinHeaderPoW(header []byte) ([32]byte, error) {
	hashLE, err := BitcoinHeaderHash(header)
	if err != nil {
		return [32]byte{}, err
	}
	bits := binary.LittleEndian.Uint32(header[72:76])
	exp := bits >> 24
	mant := bits & 0x007fffff
	if bits&0x00800000 != 0 || mant == 0 {
		return [32]byte{}, fmt.Errorf("%w: invalid compact target bits 0x%08x", ErrFormat, bits)
	}
	target := new(big.Int).SetUint64(uint64(mant))
	if exp <= 3 {
		target.Rsh(target, uint(8*(3-exp)))
	} else {
		if exp > 32 {
			return [32]byte{}, fmt.Errorf("%w: compact target exponent %d overflows 256 bits", ErrFormat, exp)
		}
		target.Lsh(target, uint(8*(exp-3)))
	}
	// Bitcoin compares the 256-bit unsigned integer value of the reversed
	// (big-endian) double-SHA256 hash against the target.
	hashVal := new(big.Int).SetBytes(ReverseBytes(hashLE[:]))
	if hashVal.Cmp(target) > 0 {
		return [32]byte{}, fmt.Errorf("%w: block header hash does not meet proof-of-work target", ErrMismatch)
	}
	return hashLE, nil
}

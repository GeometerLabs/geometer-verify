package opentimestamps

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// goldenFragment is a timestamp tree written out by hand from the format:
//
//	f0 02 0102                          append 01 02
//	08                                  sha256
//	ff 00 <bitcoin tag> 03 f7ef15       attestation: block 358391 (varuint f7 ef 15)
//	f1 02 6162                          prepend "ab"
//	00 <pending tag> 12 11 "https://a.example"   attestation: pending
const goldenFragment = "f0 02 0102 08" +
	"ff 00 0588960d73d71901 03 f7ef15" +
	"f1 02 6162" +
	"00 83dfe30d2ef90c8e 12 11 68747470733a2f2f612e6578616d706c65"

func TestGoldenFragmentParsesAndRecomputes(t *testing.T) {
	raw := mustHex(t, goldenFragment)
	root, err := ParseFragment(raw)
	if err != nil {
		t.Fatal(err)
	}
	var digest [32]byte
	for i := range digest {
		digest[i] = byte(i)
	}
	cs, err := Proof{Digest: digest, Root: root}.Commitments()
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("got %d commitments, want 2", len(cs))
	}
	afterAppend := append(append([]byte(nil), digest[:]...), 0x01, 0x02)
	hashed := sha256.Sum256(afterAppend)
	if cs[0].Attestation.Kind != Bitcoin || cs[0].Attestation.Height != 358391 || !bytes.Equal(cs[0].Message, hashed[:]) {
		t.Fatalf("bitcoin commitment %+v", cs[0])
	}
	want := append([]byte("ab"), hashed[:]...)
	if cs[1].Attestation.Kind != Pending || cs[1].Attestation.Calendar != "https://a.example" || !bytes.Equal(cs[1].Message, want) {
		t.Fatalf("pending commitment %+v", cs[1])
	}
	back, err := root.Marshal()
	if err != nil || !bytes.Equal(back, raw) {
		t.Fatalf("marshal = %x, %v; want the golden bytes %x", back, err, raw)
	}
}

func TestGoldenDetachedProof(t *testing.T) {
	var digest [32]byte
	for i := range digest {
		digest[i] = byte(i)
	}
	root, _ := ParseFragment(mustHex(t, goldenFragment))
	got, err := Proof{Digest: digest, Root: root}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// header magic, version 1, sha256 tag, digest, tree
	want := mustHex(t, "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401 08"+hex.EncodeToString(digest[:])+goldenFragment)
	if !bytes.Equal(got, want) {
		t.Fatalf("proof bytes\n got %x\nwant %x", got, want)
	}
	p, err := ParseProof(got)
	if err != nil || p.Digest != digest {
		t.Fatalf("parse: %+v, %v", p, err)
	}
	if _, err := p.Check(digest); err != nil {
		t.Fatal(err)
	}
	other := digest
	other[0] ^= 1
	if _, err := p.Check(other); !errors.Is(err, ErrMismatch) {
		t.Fatalf("a proof for another digest: %v", err)
	}
}

func TestVaruint(t *testing.T) {
	for v, want := range map[uint64]string{0: "00", 127: "7f", 128: "8001", 358391: "f7ef15", 1 << 32: "8080808010"} {
		got := appendVaruint(nil, v)
		if hex.EncodeToString(got) != want {
			t.Errorf("varuint(%d) = %x, want %s", v, got, want)
		}
		r := &reader{b: got}
		if back, err := r.varuint(); err != nil || back != v {
			t.Errorf("read back %d: %d, %v", v, back, err)
		}
	}
}

func TestMalformedAndUnsupported(t *testing.T) {
	cases := map[string]struct {
		hex string
		is  error
	}{
		"empty":             {"", ErrFormat},
		"truncated op":      {"f0 02 01", ErrFormat},
		"trailing byte":     {goldenFragment + "00", ErrFormat},
		"sha1 unsupported":  {"02 00 0588960d73d71901 01 01", ErrUnsupported},
		"empty argument":    {"f0 00 08 00 0588960d73d71901 01 01", ErrFormat},
		"missing last item": {"ff", ErrFormat},
		"bad pending uri":   {"00 83dfe30d2ef90c8e 03 02 6120", ErrFormat},
		"height overrun":    {"00 0588960d73d71901 02 f7 ef", ErrFormat},
	}
	for name, c := range cases {
		if _, err := ParseFragment(mustHex(t, c.hex)); !errors.Is(err, c.is) {
			t.Errorf("%s: got %v, want %v", name, err, c.is)
		}
	}
	deep := strings.Repeat("08", maxDepth+2) + "00 0588960d73d71901 01 01"
	if _, err := ParseFragment(mustHex(t, deep)); !errors.Is(err, ErrFormat) {
		t.Errorf("deep nesting: %v", err)
	}
	if _, err := ParseProof([]byte("not a proof")); !errors.Is(err, ErrFormat) {
		t.Errorf("bad header: %v", err)
	}
}

func TestUnknownAttestationIsCarried(t *testing.T) {
	raw := mustHex(t, "00 30fe8087b5c7ead7 02 aabb")
	n, err := ParseFragment(raw)
	if err != nil || n.Attestations[0].Kind != Other {
		t.Fatalf("%+v, %v", n, err)
	}
	if back, _ := n.Marshal(); !bytes.Equal(back, raw) {
		t.Fatalf("round trip %x", back)
	}
}

func TestCanonicalOrderOnMarshal(t *testing.T) {
	// Two steps given in reverse order are written sorted by tag.
	leaf := &Node{Attestations: []Attestation{{Kind: Bitcoin, Height: 1}}}
	n := &Node{Steps: []Step{{Op: Op{Tag: TagPrepend, Arg: []byte{2}}, Next: leaf}, {Op: Op{Tag: TagAppend, Arg: []byte{1}}, Next: leaf}}}
	got, err := n.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := mustHex(t, "ff f0 01 01 00 0588960d73d71901 01 01   f1 01 02 00 0588960d73d71901 01 01")
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func TestReplaceUpgradesPendingOnly(t *testing.T) {
	var digest [32]byte
	root, _ := ParseFragment(mustHex(t, goldenFragment))
	p := Proof{Digest: digest, Root: root}
	var asked []string
	changed, err := p.Replace(func(msg []byte, a Attestation) (*Node, error) {
		if a.Kind != Pending {
			return nil, nil
		}
		asked = append(asked, a.Calendar)
		return &Node{Steps: []Step{{Op: Op{Tag: TagAppend, Arg: []byte{9}}, Next: &Node{Attestations: []Attestation{{Kind: Bitcoin, Height: 7}}}}}}, nil
	})
	if err != nil || !changed || len(asked) != 1 {
		t.Fatalf("changed=%v asked=%v err=%v", changed, asked, err)
	}
	cs, err := p.Commitments()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Attestation.Kind == Pending {
			t.Fatal("the pending attestation should be gone")
		}
	}
	if len(cs) != 2 {
		t.Fatalf("got %d commitments, want the old bitcoin one and the new one", len(cs))
	}
}

func TestBlockMerkleRoot(t *testing.T) {
	h := make([]byte, 80)
	for i := range h {
		h[i] = byte(i)
	}
	r, err := BlockMerkleRoot(h)
	if err != nil || r[0] != 36 || r[31] != 67 {
		t.Fatalf("%x, %v", r, err)
	}
	if _, err := BlockMerkleRoot(h[:79]); err == nil {
		t.Fatal("a short header must be refused")
	}
}

func TestStrictProofBoundsAndReverse(t *testing.T) {
	var digest [32]byte
	for i := range digest {
		digest[i] = byte(i + 1)
	}
	// Reverse op (0xf2) is supported and recomputes cleanly.
	root := &Node{
		Steps: []Step{{
			Op: Op{Tag: TagReverse},
			Next: &Node{
				Steps: []Step{{
					Op:   Op{Tag: TagSHA256},
					Next: &Node{Attestations: []Attestation{{Kind: Bitcoin, Height: 900000}}},
				}},
			},
		}},
	}
	raw, err := Proof{Digest: digest, Root: root}.Marshal()
	if err != nil {
		t.Fatalf("marshal with Reverse: %v", err)
	}
	p, err := ParseProofStrict(raw)
	if err != nil {
		t.Fatalf("ParseProofStrict: %v", err)
	}
	cs, err := p.Check(digest)
	if err != nil || len(cs) != 1 {
		t.Fatalf("Check: %v, len=%d", err, len(cs))
	}
	want := sha256.Sum256(ReverseBytes(digest[:]))
	if !bytes.Equal(cs[0].Message, want[:]) {
		t.Fatalf("Reverse+SHA256 commitment = %x, want %x", cs[0].Message, want)
	}

	// Weak/unsupported opcodes: SHA1 (0x02), RIPEMD160 (0x03), KECCAK256 (0x67), Hexlify (0xf3).
	for name, opTag := range map[string]byte{
		"sha1":      0x02,
		"ripemd160": 0x03,
		"keccak256": 0x67,
		"hexlify":   0xf3,
	} {
		bad := append([]byte(nil), headerMagic...)
		bad = appendVaruint(bad, 1)
		bad = append(bad, TagSHA256)
		bad = append(bad, digest[:]...)
		bad = append(bad, opTag, 0x00)
		bad = append(bad, tagBitcoin[:]...)
		bad = append(bad, 0x01, 0x01)
		if _, err := ParseProofStrict(bad); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: got %v, want ErrUnsupported", name, err)
		}
	}

	// Over 64 KiB file size rejected by ParseProofStrict.
	oversize := make([]byte, MaxStrictProofBytes+1)
	if _, err := ParseProofStrict(oversize); !errors.Is(err, ErrFormat) {
		t.Errorf("oversize proof: got %v, want ErrFormat", err)
	}

	// Over 64 branches rejected by ParseProofStrict.
	var wide Node
	for i := 0; i < MaxStrictBranches+1; i++ {
		wide.Attestations = append(wide.Attestations, Attestation{Kind: Bitcoin, Height: uint64(i + 1)})
	}
	wideBytes, err := Proof{Digest: digest, Root: &wide}.Marshal()
	if err != nil {
		t.Fatalf("marshal wide proof: %v", err)
	}
	if _, err := ParseProofStrict(wideBytes); !errors.Is(err, ErrFormat) {
		t.Errorf("wide proof (%d branches): got %v, want ErrFormat", MaxStrictBranches+1, err)
	}
}

func TestBitcoinHeaderPoW(t *testing.T) {
	// Construct a synthetic 80-byte header with easy nBits (0x207fffff, regtest target)
	// and verify PoW passes, then tighten nBits to impossible target and verify it fails.
	hdr := make([]byte, 80)
	// nBits = 0x207fffff (little-endian: ff ff 7f 20) => target = 0x7fffff << (8*29)
	hdr[72], hdr[73], hdr[74], hdr[75] = 0xff, 0xff, 0x7f, 0x20
	// Find a nonce meeting the easy target (50% chance per nonce).
	found := false
	for nonce := uint32(0); nonce < 1000; nonce++ {
		hdr[76] = byte(nonce)
		hdr[77] = byte(nonce >> 8)
		if _, err := VerifyBitcoinHeaderPoW(hdr); err == nil {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("failed to find nonce for easy regtest target")
	}
	// Impossible difficulty (nBits = 0x03000001 -> target = 1).
	hdr[72], hdr[73], hdr[74], hdr[75] = 0x01, 0x00, 0x00, 0x03
	if _, err := VerifyBitcoinHeaderPoW(hdr); !errors.Is(err, ErrMismatch) {
		t.Fatalf("impossible PoW target: got %v, want ErrMismatch", err)
	}
}

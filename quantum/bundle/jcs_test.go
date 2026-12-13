package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCanonicalizeSortsKeys(t *testing.T) {
	got, err := Canonicalize([]byte(`{"b": 2, "a": 1, "c": 3}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":1,"b":2,"c":3}`
	if string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCanonicalizeIsIndependentOfSourceKeyOrder(t *testing.T) {
	a, err := Canonicalize([]byte(`{"x":1,"y":{"n":1,"m":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Canonicalize([]byte(`{"y":{"m":2,"n":1},"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Errorf("canonical forms differ by source key order:\n a: %s\n b: %s", a, b)
	}
}

func TestCanonicalizeIsIdempotent(t *testing.T) {
	first, err := Canonicalize([]byte(`{"b":2,"a":[3,2,1],"c":"hello\tworld"}`))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Canonicalize(first)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Errorf("canonicalization is not idempotent:\n first:  %s\n second: %s", first, second)
	}
}

func TestCanonicalizeRemovesInsignificantWhitespace(t *testing.T) {
	got, err := Canonicalize([]byte("{\n  \"a\" : 1,\n  \"b\" : [1,  2, 3]\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":1,"b":[1,2,3]}`
	if string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCanonicalizeStringEscaping(t *testing.T) {
	// Every input below is itself valid JSON text (raw, unescaped control
	// bytes inside a JSON string are illegal JSON, not merely
	// non-canonical), using backtick raw strings so Go applies no escape
	// processing of its own — the bytes in this source are the bytes fed
	// to Canonicalize.
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"quote and backslash", `"a\"b\\c"`, `"a\"b\\c"`},
		{"control char uses \\u escape", `"a\u0001b"`, `"a\u0001b"`},
		{"named escapes", `"a\tb\nc"`, `"a\tb\nc"`},
		{"non-ASCII passes through unescaped", `"héllo"`, `"héllo"`},
		{"does not HTML-escape angle brackets or ampersand", `"<a>&b"`, `"<a>&b"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCanonicalizeIntegerFormatting(t *testing.T) {
	cases := []struct{ input, want string }{
		{`0`, `0`},
		{`-0`, `0`},
		{`42`, `42`},
		{`-42`, `-42`},
		{`123456789012345678`, `123456789012345678`},
	}
	for _, tc := range cases {
		got, err := Canonicalize([]byte(tc.input))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("input %s: got %s, want %s", tc.input, got, tc.want)
		}
	}
}

func TestCanonicalizeRejectsTrailingData(t *testing.T) {
	if _, err := Canonicalize([]byte(`{"a":1} garbage`)); err == nil {
		t.Error("expected an error for trailing data after the JSON value")
	}
}

func TestDigestIsDeterministicAndOrderIndependent(t *testing.T) {
	d1, err := Digest(map[string]any{"a": 1, "b": 2})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Digest(map[string]any{"b": 2, "a": 1})
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Errorf("digest depends on map iteration/key order: %s vs %s", d1, d2)
	}

	d3, err := Digest(map[string]any{"a": 1, "b": 3})
	if err != nil {
		t.Fatal(err)
	}
	if d1 == d3 {
		t.Error("changing a value did not change the digest")
	}
}

func TestDigestUsesDomainSeparationPrefix(t *testing.T) {
	canonical, err := Canonicalize([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	withPrefix := DigestBytes(canonical)

	// Recomputing without going through the DomainPrefix must differ, proving
	// the prefix actually participates in the hash rather than being cosmetic.
	h := sha256Hex(canonical)
	if withPrefix == h {
		t.Error("digest is unaffected by DomainPrefix — domain separation is not actually enforced")
	}
}

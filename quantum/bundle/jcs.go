// Package bundle implements the Phase-A canonical encoder and bundle format
// (RFC 8785 JCS canonical encoding). It is explicitly NOT the Phase I
// EvidenceBundle: no signatures, no Merkle log, no timestamp authority.
package bundle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// Canonicalize produces the JCS (RFC 8785) canonical JSON encoding of data,
// which must already be valid JSON. Canonicalize is idempotent: canonicalizing
// already-canonical bytes returns the same bytes.
//
// Scope note: object keys are sorted by Go string (byte-wise UTF-8) order,
// which coincides with RFC 8785's UTF-16 code-unit order for all-ASCII keys
// — true of every field name this schema set uses. Number formatting follows
// RFC 8785 for integers exactly; for non-integral numbers it uses Go's
// shortest round-trippable decimal form rather than implementing the full
// ECMA-262 Number::toString state machine, since Phase A never hashes
// floating-point evidence (bounds, seeds, and counts are all integers). This
// is a deliberate, documented scope limit, not an oversight — revisit if a
// later phase needs to canonicalize floats.
func Canonicalize(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("bundle: decode for canonicalization: %w", err)
	}
	// Anything after the first value — a further well-formed token (err ==
	// nil) or malformed trailing bytes (a non-EOF error) — counts as
	// trailing data. Only a clean io.EOF means the value was the whole input.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("bundle: trailing data after JSON value")
	}

	var buf bytes.Buffer
	if err := encodeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeValue canonicalizes an already-decoded Go value (as produced by
// e.g. json.Unmarshal into `any`, or json.Marshal-then-decode of a typed
// struct). Numbers must be json.Number, float64, or an integer Go type.
func CanonicalizeValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("bundle: marshal for canonicalization: %w", err)
	}
	return Canonicalize(raw)
}

func encodeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		return encodeCanonicalNumber(buf, t)
	case float64:
		return encodeCanonicalNumber(buf, json.Number(strconv.FormatFloat(t, 'g', -1, 64)))
	case string:
		encodeCanonicalString(buf, t)
	case []any:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeCanonical(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := encodeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("bundle: cannot canonicalize value of type %T", v)
	}
	return nil
}

// encodeCanonicalString implements RFC 8785 section 3.2.2.2: printable
// characters other than U+0022 and U+005C are emitted as-is (including
// non-ASCII UTF-8 — no \uXXXX escaping of Unicode, unlike Go's default HTML-safe
// encoder), control characters use the shortest escape, everything else uses
// \u00XX.
func encodeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// encodeCanonicalNumber formats a JSON number per RFC 8785 3.2.2.3. Integers
// (no '.', 'e', or 'E' in the source and representable exactly) are emitted
// as plain decimal digits with no leading zeros or trailing point. This is
// the exact, tested path; non-integers fall back to Go's shortest
// round-trippable form (see the Canonicalize doc comment's scope note).
func encodeCanonicalNumber(buf *bytes.Buffer, n json.Number) error {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		bi, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return fmt.Errorf("bundle: malformed integer literal %q", s)
		}
		buf.WriteString(bi.String())
		return nil
	}
	f, err := n.Float64()
	if err != nil {
		return fmt.Errorf("bundle: malformed number literal %q: %w", s, err)
	}
	buf.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
	return nil
}

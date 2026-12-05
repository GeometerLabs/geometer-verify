// Canonical JSON serialization, strict byte-level canonical JSON validation,
// canonical base-10 decimal string validation, and fixed-precision UTC RFC 3339
// timestamp helpers for Geometer Markets signed records (ADR 005 Section 2).

package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxCanonicalInt is the maximum exact JSON integer allowed by ADR 005 (2^53 - 1).
const MaxCanonicalInt uint64 = (1 << 53) - 1

// ErrCanonicalJSON is returned when input violates ADR 005 canonical JSON rules.
var ErrCanonicalJSON = errors.New("attest: non-canonical JSON")

// decimalRE is the RE2-native equivalent of ADR 005's normative decimal regex
// (no leading '+', no '-0', no leading zeros except single '0', no trailing
// dot, no trailing fractional zeros, no scientific notation).
var decimalRE = regexp.MustCompile(`^(0|-?(0\.[0-9]*[1-9]|[1-9][0-9]*(\.[0-9]*[1-9])?))$`)

// canonicalKeyRE restricts all schema object keys to lowercase ASCII [a-z0-9_]+.
var canonicalKeyRE = regexp.MustCompile(`^[a-z0-9_]+$`)

// ValidateDecimalString checks that s matches the canonical base-10 decimal format.
func ValidateDecimalString(s string) error {
	if !decimalRE.MatchString(s) {
		return fmt.Errorf("%w: %q is not a canonical base-10 decimal string", ErrInvalid, s)
	}
	return nil
}

// ValidateHexLower checks that s has exact length n and consists solely of lowercase hex digits.
func ValidateHexLower(s string, n int) error {
	if len(s) != n {
		return fmt.Errorf("%w: expected %d lowercase hex characters, got %d", ErrInvalid, n, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w: invalid lowercase hex character %q at offset %d", ErrInvalid, c, i)
		}
	}
	return nil
}

// TimestampLayout is the exact UTC RFC 3339 format with fixed 9-digit nanoseconds.
const TimestampLayout = "2006-01-02T15:04:05.000000000Z"

// FormatTimestamp formats t as UTC RFC 3339 with fixed 9-digit nanoseconds and trailing Z.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(TimestampLayout)
}

// ParseTimestamp strictly parses a 30-character UTC RFC 3339 timestamp with
// fixed 9-digit nanoseconds and trailing Z (YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ).
func ParseTimestamp(s string) (time.Time, error) {
	if len(s) != len(TimestampLayout) || s[len(s)-1] != 'Z' || s[10] != 'T' || s[19] != '.' {
		return time.Time{}, fmt.Errorf("%w: timestamp %q must match YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ", ErrInvalid, s)
	}
	t, err := time.Parse(TimestampLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid timestamp %q: %v", ErrInvalid, s, err)
	}
	// Ensure exact round-trip (rejects leap-second or non-canonical forms).
	if FormatTimestamp(t) != s {
		return time.Time{}, fmt.Errorf("%w: non-canonical timestamp %q", ErrInvalid, s)
	}
	return t.UTC(), nil
}

// TimestampUTCDate returns the YYYY-MM-DD UTC calendar date prefix of a validated timestamp.
func TimestampUTCDate(ts string) (string, error) {
	if _, err := ParseTimestamp(ts); err != nil {
		return "", err
	}
	return ts[:10], nil
}

// MarshalCanonical serializes v into ADR 005 Section 2 canonical JSON:
//   - UTF-8 without BOM, zero insignificant whitespace
//   - All object keys match ^[a-z0-9_]+$, sorted in ascending lexicographical byte order, no duplicates
//   - No floating-point numbers, no negative numbers, integers in [0, 2^53 - 1]
//   - No JSON null anywhere
//   - Minimal string escaping with SetEscapeHTML(false) and literal non-ASCII UTF-8
func MarshalCanonical(v any) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
	}
	// json.Encoder appends a trailing '\n'; trim it before canonicalizing.
	src := bytes.TrimSuffix(raw.Bytes(), []byte("\n"))
	return canonicalizeJSONBytes(src)
}

// canonicalizeJSONBytes parses standard JSON bytes (from encoding/json) and
// re-emits them strictly in ADR 005 canonical form, rejecting floats, nulls,
// invalid keys, duplicate keys, and out-of-range integers.
func canonicalizeJSONBytes(src []byte) ([]byte, error) {
	if !utf8.Valid(src) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrCanonicalJSON)
	}
	if bytes.HasPrefix(src, []byte{0xef, 0xbb, 0xbf}) {
		return nil, fmt.Errorf("%w: UTF-8 BOM is forbidden", ErrCanonicalJSON)
	}
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	val, err := decodeCanonicalValue(dec)
	if err != nil {
		return nil, err
	}
	// Ensure no trailing tokens.
	if tok, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing token %v", ErrCanonicalJSON, tok)
	}
	var out bytes.Buffer
	if err := emitCanonicalValue(&out, val); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type canonicalObject struct {
	entries []canonicalKV
}

type canonicalKV struct {
	key string
	val any
}

func decodeCanonicalValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
	}
	return decodeCanonicalToken(dec, tok)
}

func decodeCanonicalToken(dec *json.Decoder, tok json.Token) (any, error) {
	switch t := tok.(type) {
	case nil:
		return nil, fmt.Errorf("%w: JSON null is forbidden", ErrCanonicalJSON)
	case bool:
		return t, nil
	case string:
		return t, nil
	case json.Number:
		n, err := parseCanonicalInt(string(t))
		if err != nil {
			return nil, err
		}
		return n, nil
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			var entries []canonicalKV
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: expected object key string", ErrCanonicalJSON)
				}
				if !canonicalKeyRE.MatchString(key) {
					return nil, fmt.Errorf("%w: key %q does not match [a-z0-9_]+", ErrCanonicalJSON, key)
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("%w: duplicate key %q", ErrCanonicalJSON, key)
				}
				seen[key] = struct{}{}
				val, err := decodeCanonicalValue(dec)
				if err != nil {
					return nil, err
				}
				entries = append(entries, canonicalKV{key: key, val: val})
			}
			// Consume closing '}'.
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, fmt.Errorf("%w: expected closing '}'", ErrCanonicalJSON)
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })
			return canonicalObject{entries: entries}, nil
		case '[':
			var arr []any
			for dec.More() {
				val, err := decodeCanonicalValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, fmt.Errorf("%w: expected closing ']'", ErrCanonicalJSON)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrCanonicalJSON, t)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported JSON token %T", ErrCanonicalJSON, tok)
	}
}

func parseCanonicalInt(s string) (uint64, error) {
	if len(s) == 0 {
		return 0, fmt.Errorf("%w: empty number", ErrCanonicalJSON)
	}
	if strings.ContainsAny(s, ".eE+-") {
		return 0, fmt.Errorf("%w: floating-point or signed JSON number %q is forbidden", ErrCanonicalJSON, s)
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("%w: leading zero in JSON integer %q", ErrCanonicalJSON, s)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid JSON integer %q", ErrCanonicalJSON, s)
	}
	if n > MaxCanonicalInt {
		return 0, fmt.Errorf("%w: integer %d exceeds 2^53-1", ErrCanonicalJSON, n)
	}
	return n, nil
}

func emitCanonicalValue(out *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case bool:
		if x {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case uint64:
		out.WriteString(strconv.FormatUint(x, 10))
	case string:
		emitCanonicalString(out, x)
	case []any:
		out.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := emitCanonicalValue(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case canonicalObject:
		out.WriteByte('{')
		for i, kv := range x.entries {
			if i > 0 {
				out.WriteByte(',')
			}
			emitCanonicalString(out, kv.key)
			out.WriteByte(':')
			if err := emitCanonicalValue(out, kv.val); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("%w: cannot emit %T", ErrCanonicalJSON, v)
	}
	return nil
}

// emitCanonicalString writes s with only mandatory JSON escapes (\", \\, \b,
// \f, \n, \r, \t, and lowercase \u00xx for other control bytes < 0x20).
// HTML characters (<, >, &) and non-ASCII UTF-8 are emitted literally.
func emitCanonicalString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x20 {
			switch b {
			case '\b':
				out.WriteString(`\b`)
			case '\f':
				out.WriteString(`\f`)
			case '\n':
				out.WriteString(`\n`)
			case '\r':
				out.WriteString(`\r`)
			case '\t':
				out.WriteString(`\t`)
			default:
				const hexDigits = "0123456789abcdef"
				out.WriteString(`\u00`)
				out.WriteByte(hexDigits[b>>4])
				out.WriteByte(hexDigits[b&0x0f])
			}
			i++
			continue
		}
		switch b {
		case '"':
			out.WriteString(`\"`)
			i++
		case '\\':
			out.WriteString(`\\`)
			i++
		default:
			r, size := utf8.DecodeRuneInString(s[i:])
			out.WriteRune(r)
			i += size
		}
	}
	out.WriteByte('"')
}

// ValidateCanonicalJSON checks at the byte level that raw already conforms to
// ADR 005 Section 2 canonical JSON (no BOM, no whitespace outside strings,
// sorted unique [a-z0-9_]+ keys, no floats/nulls, minimal escaping, valid UTF-8).
func ValidateCanonicalJSON(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty JSON", ErrCanonicalJSON)
	}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return fmt.Errorf("%w: UTF-8 BOM is forbidden", ErrCanonicalJSON)
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("%w: invalid UTF-8", ErrCanonicalJSON)
	}
	p := &strictParser{b: raw}
	if err := p.parseValue(0); err != nil {
		return err
	}
	if p.i != len(raw) {
		return fmt.Errorf("%w: trailing byte 0x%02x at offset %d", ErrCanonicalJSON, raw[p.i], p.i)
	}
	return nil
}

const maxJSONDepth = 64

type strictParser struct {
	b []byte
	i int
}

func (p *strictParser) parseValue(depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("%w: nesting exceeds %d", ErrCanonicalJSON, maxJSONDepth)
	}
	if p.i >= len(p.b) {
		return fmt.Errorf("%w: unexpected end of JSON", ErrCanonicalJSON)
	}
	c := p.b[p.i]
	switch {
	case c == '{':
		return p.parseObject(depth + 1)
	case c == '[':
		return p.parseArray(depth + 1)
	case c == '"':
		_, err := p.parseString()
		return err
	case c == 't':
		if p.i+4 <= len(p.b) && string(p.b[p.i:p.i+4]) == "true" {
			p.i += 4
			return nil
		}
		return fmt.Errorf("%w: invalid literal at offset %d", ErrCanonicalJSON, p.i)
	case c == 'f':
		if p.i+5 <= len(p.b) && string(p.b[p.i:p.i+5]) == "false" {
			p.i += 5
			return nil
		}
		return fmt.Errorf("%w: invalid literal at offset %d", ErrCanonicalJSON, p.i)
	case c == 'n':
		return fmt.Errorf("%w: JSON null is forbidden at offset %d", ErrCanonicalJSON, p.i)
	case c >= '0' && c <= '9':
		return p.parseInt()
	case c == '-':
		return fmt.Errorf("%w: negative JSON number is forbidden at offset %d", ErrCanonicalJSON, p.i)
	default:
		return fmt.Errorf("%w: unexpected byte 0x%02x at offset %d", ErrCanonicalJSON, c, p.i)
	}
}

func (p *strictParser) parseObject(depth int) error {
	p.i++ // consume '{'
	if p.i >= len(p.b) {
		return fmt.Errorf("%w: unterminated object", ErrCanonicalJSON)
	}
	if p.b[p.i] == '}' {
		p.i++
		return nil
	}
	var prevKey string
	first := true
	for {
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return fmt.Errorf("%w: expected object key at offset %d", ErrCanonicalJSON, p.i)
		}
		key, err := p.parseString()
		if err != nil {
			return err
		}
		if !canonicalKeyRE.MatchString(key) {
			return fmt.Errorf("%w: key %q does not match [a-z0-9_]+", ErrCanonicalJSON, key)
		}
		if !first {
			if key == prevKey {
				return fmt.Errorf("%w: duplicate key %q", ErrCanonicalJSON, key)
			}
			if key < prevKey {
				return fmt.Errorf("%w: unsorted key %q after %q", ErrCanonicalJSON, key, prevKey)
			}
		}
		prevKey = key
		first = false

		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return fmt.Errorf("%w: expected ':' after key %q at offset %d", ErrCanonicalJSON, key, p.i)
		}
		p.i++ // consume ':'
		if err := p.parseValue(depth); err != nil {
			return err
		}
		if p.i >= len(p.b) {
			return fmt.Errorf("%w: unterminated object", ErrCanonicalJSON)
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return nil
		default:
			return fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrCanonicalJSON, p.i)
		}
	}
}

func (p *strictParser) parseArray(depth int) error {
	p.i++ // consume '['
	if p.i >= len(p.b) {
		return fmt.Errorf("%w: unterminated array", ErrCanonicalJSON)
	}
	if p.b[p.i] == ']' {
		p.i++
		return nil
	}
	for {
		if err := p.parseValue(depth); err != nil {
			return err
		}
		if p.i >= len(p.b) {
			return fmt.Errorf("%w: unterminated array", ErrCanonicalJSON)
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return nil
		default:
			return fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrCanonicalJSON, p.i)
		}
	}
}

func (p *strictParser) parseString() (string, error) {
	p.i++ // consume opening '"'
	var buf strings.Builder
	for p.i < len(p.b) {
		c := p.b[p.i]
		if c == '"' {
			p.i++
			return buf.String(), nil
		}
		if c < 0x20 {
			return "", fmt.Errorf("%w: unescaped control byte 0x%02x in string at offset %d", ErrCanonicalJSON, c, p.i)
		}
		if c == '\\' {
			p.i++
			if p.i >= len(p.b) {
				return "", fmt.Errorf("%w: unterminated escape sequence", ErrCanonicalJSON)
			}
			esc := p.b[p.i]
			p.i++
			switch esc {
			case '"', '\\':
				buf.WriteByte(esc)
			case 'b':
				buf.WriteByte('\b')
			case 'f':
				buf.WriteByte('\f')
			case 'n':
				buf.WriteByte('\n')
			case 'r':
				buf.WriteByte('\r')
			case 't':
				buf.WriteByte('\t')
			case 'u':
				// Only lowercase \u00xx for control bytes < 0x20 not covered by \b\f\n\r\t.
				if p.i+4 > len(p.b) {
					return "", fmt.Errorf("%w: truncated \\u escape at offset %d", ErrCanonicalJSON, p.i)
				}
				hexStr := string(p.b[p.i : p.i+4])
				if err := ValidateHexLower(hexStr, 4); err != nil {
					return "", fmt.Errorf("%w: non-lowercase hex in \\u%s", ErrCanonicalJSON, hexStr)
				}
				code, err := strconv.ParseUint(hexStr, 16, 16)
				if err != nil {
					return "", fmt.Errorf("%w: invalid \\u%s", ErrCanonicalJSON, hexStr)
				}
				if code >= 0x20 || code == '\b' || code == '\f' || code == '\n' || code == '\r' || code == '\t' {
					return "", fmt.Errorf("%w: non-canonical escape \\u%s", ErrCanonicalJSON, hexStr)
				}
				buf.WriteByte(byte(code))
				p.i += 4
			default:
				return "", fmt.Errorf("%w: non-canonical or invalid escape \\%c at offset %d", ErrCanonicalJSON, esc, p.i-1)
			}
			continue
		}
		r, size := utf8.DecodeRune(p.b[p.i:])
		if r == utf8.RuneError && size == 1 {
			return "", fmt.Errorf("%w: invalid UTF-8 in string at offset %d", ErrCanonicalJSON, p.i)
		}
		buf.WriteRune(r)
		p.i += size
	}
	return "", fmt.Errorf("%w: unterminated string", ErrCanonicalJSON)
}

func (p *strictParser) parseInt() error {
	start := p.i
	if p.b[p.i] == '0' {
		p.i++
		if p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			return fmt.Errorf("%w: leading zero in number at offset %d", ErrCanonicalJSON, start)
		}
	} else {
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
	}
	// Reject floats ('.', 'e', 'E') immediately.
	if p.i < len(p.b) && (p.b[p.i] == '.' || p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		return fmt.Errorf("%w: floating-point JSON number is forbidden at offset %d", ErrCanonicalJSON, start)
	}
	numStr := string(p.b[start:p.i])
	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil || n > MaxCanonicalInt {
		return fmt.Errorf("%w: integer %q out of range [0, 2^53-1]", ErrCanonicalJSON, numStr)
	}
	return nil
}

// UnmarshalStrict validates raw as canonical JSON and decodes it into dst
// with DisallowUnknownFields() and no trailing data.
func UnmarshalStrict(raw []byte, dst any) error {
	if err := ValidateCanonicalJSON(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: trailing JSON data", ErrCanonicalJSON)
	}
	return nil
}

// AssertCanonicalRoundTrip verifies that re-encoding v canonically matches raw
// byte-for-byte. This catches omitted required zero/bool fields and explicitly
// encoded zero/empty optional fields.
func AssertCanonicalRoundTrip(raw []byte, v any) error {
	reencoded, err := MarshalCanonical(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(reencoded, raw) {
		return fmt.Errorf("%w: decoded object does not match canonical wire encoding", ErrCanonicalJSON)
	}
	return nil
}

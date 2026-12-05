// Package verify provides standalone, dependency-free offline verification for
// Geometer Markets signed-record directories and .tar.gz bundles (ADR 005 Section 8).
//
// This package imports only core/attest and the Go standard library so it can be
// exported directly as the public Apache-2.0 geometer-verify/markets module.
// Archives are stream-verified strictly in memory with zero disk extraction.
package verify

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/markets/internal/attest"
)

// Archive and file size limits per ADR 005 Section 8 (gzip-bomb defense).
const (
	MaxManifestBytes    int64 = 1 << 20   // 1 MiB
	MaxOTSBytes         int64 = 65536     // 64 KiB
	MaxSegmentBytes     int64 = 64 << 20  // 64 MiB
	MaxCheckpointsBytes int64 = 64 << 20  // 64 MiB
	MaxBundleBytes      int64 = 512 << 20 // 512 MiB total decompressed bytes
)

// Sentinel errors for distinguishing integrity/archive violations (exit 1)
// from I/O errors (exit 2).
var (
	ErrArchiveSecurity = errors.New("verify: archive security or layout violation")
	ErrIO              = errors.New("verify: I/O error")
)

var (
	segmentNameRE = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})\.jsonl$`)
	anchorNameRE  = regexp.MustCompile(`^checkpoint-([1-9][0-9]*)\.ots$`)
)

// ExitCode maps a verification error to the ADR 005 Section 8.7 CLI exit code:
//   - 0: PASS
//   - 1: Integrity, archive security, key pin, coverage, or anchor failure
//   - 2: Usage, I/O, or unsupported format-version error
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, ErrIO) || errors.Is(err, attest.ErrUnsupportedVersion) {
		return 2
	}
	return 1
}

// VerifyDir verifies a signed-record directory strictly against the ADR 005
// file allowlist and deterministic verification procedure.
func VerifyDir(dir string, opts attest.VerifyOptions) (*attest.VerifyResult, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: stat %s: %v", ErrIO, dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: chain root %s must not be a symlink", ErrArchiveSecurity, dir)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrIO, dir)
	}

	rootEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: read dir %s: %v", ErrIO, dir, err)
	}

	var hasManifest, hasCheckpoints, hasSegments, hasAnchors bool
	for _, d := range rootEntries {
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink %q is forbidden in chain directory", ErrArchiveSecurity, name)
		}
		switch name {
		case "manifest.json":
			if d.IsDir() {
				return nil, fmt.Errorf("%w: manifest.json must be a regular file", ErrArchiveSecurity)
			}
			hasManifest = true
		case "checkpoints.jsonl":
			if d.IsDir() {
				return nil, fmt.Errorf("%w: checkpoints.jsonl must be a regular file", ErrArchiveSecurity)
			}
			hasCheckpoints = true
		case "segments":
			if !d.IsDir() {
				return nil, fmt.Errorf("%w: segments must be a directory", ErrArchiveSecurity)
			}
			hasSegments = true
		case "anchors":
			if !d.IsDir() {
				return nil, fmt.Errorf("%w: anchors must be a directory", ErrArchiveSecurity)
			}
			hasAnchors = true
		default:
			return nil, fmt.Errorf("%w: unexpected entry %q in chain directory", ErrArchiveSecurity, name)
		}
	}

	if !hasManifest {
		return nil, fmt.Errorf("%w: missing manifest.json", ErrArchiveSecurity)
	}

	manifestRaw, err := readRegularFileBounded(filepath.Join(dir, "manifest.json"), MaxManifestBytes)
	if err != nil {
		return nil, err
	}

	var segments []attest.RawSegment
	if hasSegments {
		segDir := filepath.Join(dir, "segments")
		segEntries, err := os.ReadDir(segDir)
		if err != nil {
			return nil, fmt.Errorf("%w: read segments/: %v", ErrIO, err)
		}
		var names []string
		for _, d := range segEntries {
			if d.Type()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: symlink %q is forbidden in segments/", ErrArchiveSecurity, d.Name())
			}
			if d.IsDir() {
				return nil, fmt.Errorf("%w: unexpected subdirectory %q in segments/", ErrArchiveSecurity, d.Name())
			}
			if _, ok := parseSegmentDate(d.Name()); !ok {
				return nil, fmt.Errorf("%w: unexpected file %q in segments/", ErrArchiveSecurity, d.Name())
			}
			names = append(names, d.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			date, _ := parseSegmentDate(name)
			raw, err := readRegularFileBounded(filepath.Join(segDir, name), MaxSegmentBytes)
			if err != nil {
				return nil, err
			}
			lines, err := splitJSONLStrict("segments/"+name, raw)
			if err != nil {
				return nil, err
			}
			segments = append(segments, attest.RawSegment{Date: date, Lines: lines})
		}
	}

	var checkpointsRaw [][]byte
	if hasCheckpoints {
		raw, err := readRegularFileBounded(filepath.Join(dir, "checkpoints.jsonl"), MaxCheckpointsBytes)
		if err != nil {
			return nil, err
		}
		lines, err := splitJSONLStrict("checkpoints.jsonl", raw)
		if err != nil {
			return nil, err
		}
		checkpointsRaw = lines
	}

	anchors := make(map[uint64][]byte)
	if hasAnchors {
		ancDir := filepath.Join(dir, "anchors")
		ancEntries, err := os.ReadDir(ancDir)
		if err != nil {
			return nil, fmt.Errorf("%w: read anchors/: %v", ErrIO, err)
		}
		for _, d := range ancEntries {
			if d.Type()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: symlink %q is forbidden in anchors/", ErrArchiveSecurity, d.Name())
			}
			if d.IsDir() {
				return nil, fmt.Errorf("%w: unexpected subdirectory %q in anchors/", ErrArchiveSecurity, d.Name())
			}
			seq, ok := parseAnchorSeq(d.Name())
			if !ok {
				return nil, fmt.Errorf("%w: unexpected file %q in anchors/", ErrArchiveSecurity, d.Name())
			}
			raw, err := readRegularFileBounded(filepath.Join(ancDir, d.Name()), MaxOTSBytes)
			if err != nil {
				return nil, err
			}
			anchors[seq] = raw
		}
	}

	return attest.VerifyRawChain(manifestRaw, segments, checkpointsRaw, anchors, opts)
}

// VerifyBundle stream-verifies a .tar.gz signed-record bundle directly in
// memory without extracting any files to disk (ADR 005 Section 8).
func VerifyBundle(tarGzPath string, opts attest.VerifyOptions) (*attest.VerifyResult, error) {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return nil, fmt.Errorf("%w: open bundle %s: %v", ErrIO, tarGzPath, err)
	}
	defer f.Close()
	return VerifyBundleReader(f, opts)
}

// VerifyBundleReader stream-verifies a gzipped tar stream in memory with strict
// path allowlisting and decompression-bomb bounds.
func VerifyBundleReader(r io.Reader, opts attest.VerifyOptions) (*attest.VerifyResult, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip stream: %v", ErrArchiveSecurity, err)
	}
	defer gz.Close()

	bounded := &countingLimitReader{r: gz, limit: MaxBundleBytes}
	tr := tar.NewReader(bounded)

	seenFiles := make(map[string]struct{})
	seenDirs := make(map[string]struct{})

	var manifestRaw []byte
	var hasManifest bool
	var checkpointsRaw [][]byte
	segMap := make(map[string][][]byte)
	anchors := make(map[uint64][]byte)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errDecompressionLimit) {
				return nil, fmt.Errorf("%w: bundle exceeds maximum decompressed size (%d bytes)", ErrArchiveSecurity, MaxBundleBytes)
			}
			return nil, fmt.Errorf("%w: corrupt tar stream: %v", ErrArchiveSecurity, err)
		}

		name := hdr.Name
		if err := validateTarEntryPath(name); err != nil {
			return nil, err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			trimmed := strings.TrimSuffix(name, "/")
			if trimmed != "segments" && trimmed != "anchors" {
				return nil, fmt.Errorf("%w: unexpected directory %q in bundle", ErrArchiveSecurity, name)
			}
			if _, dup := seenDirs[trimmed]; dup {
				return nil, fmt.Errorf("%w: duplicate directory entry %q in bundle", ErrArchiveSecurity, name)
			}
			seenDirs[trimmed] = struct{}{}
			continue

		case tar.TypeReg:
			if _, dup := seenFiles[name]; dup {
				return nil, fmt.Errorf("%w: duplicate archive entry %q", ErrArchiveSecurity, name)
			}
			seenFiles[name] = struct{}{}

			switch {
			case name == "manifest.json":
				data, err := readTarEntryBounded(tr, hdr, MaxManifestBytes)
				if err != nil {
					return nil, err
				}
				manifestRaw = data
				hasManifest = true

			case name == "checkpoints.jsonl":
				data, err := readTarEntryBounded(tr, hdr, MaxCheckpointsBytes)
				if err != nil {
					return nil, err
				}
				lines, err := splitJSONLStrict("checkpoints.jsonl", data)
				if err != nil {
					return nil, err
				}
				checkpointsRaw = lines

			case strings.HasPrefix(name, "segments/"):
				base := strings.TrimPrefix(name, "segments/")
				if strings.Contains(base, "/") {
					return nil, fmt.Errorf("%w: nested path %q forbidden in bundle", ErrArchiveSecurity, name)
				}
				date, ok := parseSegmentDate(base)
				if !ok {
					return nil, fmt.Errorf("%w: unexpected file %q in bundle", ErrArchiveSecurity, name)
				}
				data, err := readTarEntryBounded(tr, hdr, MaxSegmentBytes)
				if err != nil {
					return nil, err
				}
				lines, err := splitJSONLStrict(name, data)
				if err != nil {
					return nil, err
				}
				segMap[date] = lines

			case strings.HasPrefix(name, "anchors/"):
				base := strings.TrimPrefix(name, "anchors/")
				if strings.Contains(base, "/") {
					return nil, fmt.Errorf("%w: nested path %q forbidden in bundle", ErrArchiveSecurity, name)
				}
				seq, ok := parseAnchorSeq(base)
				if !ok {
					return nil, fmt.Errorf("%w: unexpected file %q in bundle", ErrArchiveSecurity, name)
				}
				data, err := readTarEntryBounded(tr, hdr, MaxOTSBytes)
				if err != nil {
					return nil, err
				}
				anchors[seq] = data

			default:
				return nil, fmt.Errorf("%w: unexpected file %q in bundle", ErrArchiveSecurity, name)
			}

		default:
			return nil, fmt.Errorf("%w: forbidden tar entry type %q (%d) for %q", ErrArchiveSecurity, string(hdr.Typeflag), hdr.Typeflag, name)
		}
	}

	// Drain remaining bytes through the bounded gzip reader to verify gzip CRC
	// and guard against trailing decompression bombs.
	if _, err := io.Copy(io.Discard, bounded); err != nil {
		if errors.Is(err, errDecompressionLimit) {
			return nil, fmt.Errorf("%w: bundle exceeds maximum decompressed size (%d bytes)", ErrArchiveSecurity, MaxBundleBytes)
		}
		return nil, fmt.Errorf("%w: corrupt gzip trailer: %v", ErrArchiveSecurity, err)
	}

	if !hasManifest {
		return nil, fmt.Errorf("%w: bundle is missing manifest.json", ErrArchiveSecurity)
	}

	dates := make([]string, 0, len(segMap))
	for d := range segMap {
		dates = append(dates, d)
	}
	sort.Strings(dates)

	segments := make([]attest.RawSegment, 0, len(dates))
	for _, d := range dates {
		segments = append(segments, attest.RawSegment{Date: d, Lines: segMap[d]})
	}

	return attest.VerifyRawChain(manifestRaw, segments, checkpointsRaw, anchors, opts)
}

func validateTarEntryPath(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty tar entry path", ErrArchiveSecurity)
	}
	if strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("%w: NUL byte in tar entry path", ErrArchiveSecurity)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") || name == "." {
		return fmt.Errorf("%w: non-normalized or absolute path %q forbidden in bundle", ErrArchiveSecurity, name)
	}
	if strings.Contains(name, "\\") {
		return fmt.Errorf("%w: backslash in path %q forbidden in bundle", ErrArchiveSecurity, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("%w: path traversal component in %q forbidden in bundle", ErrArchiveSecurity, name)
		}
	}
	return nil
}

func parseSegmentDate(filename string) (string, bool) {
	m := segmentNameRE.FindStringSubmatch(filename)
	if m == nil {
		return "", false
	}
	t, err := time.Parse("2006-01-02", m[1])
	if err != nil || t.Format("2006-01-02") != m[1] {
		return "", false
	}
	return m[1], true
}

func parseAnchorSeq(filename string) (uint64, bool) {
	m := anchorNameRE.FindStringSubmatch(filename)
	if m == nil {
		return 0, false
	}
	seq, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || seq < 1 {
		return 0, false
	}
	return seq, true
}

func splitJSONLStrict(label string, raw []byte) ([][]byte, error) {
	if len(raw) == 0 {
		// Empty 0-byte segments (e.g. midnight rollover) and empty checkpoints.jsonl are allowed here;
		// VerifyRawChain enforces checkpoint coverage rules.
		return nil, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, fmt.Errorf("%w: %s is missing terminating newline (possible torn write)", attest.ErrCanonicalJSON, label)
	}
	trimmed := raw[:len(raw)-1]
	parts := bytes.Split(trimmed, []byte("\n"))
	lines := make([][]byte, 0, len(parts))
	for i, part := range parts {
		if len(part) == 0 {
			return nil, fmt.Errorf("%w: %s contains empty line at line %d", attest.ErrCanonicalJSON, label, i+1)
		}
		lines = append(lines, part)
	}
	return lines, nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat %s: %v", ErrIO, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s must be a regular file", ErrArchiveSecurity, filepath.Base(path))
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s size %d exceeds limit %d", ErrArchiveSecurity, filepath.Base(path), info.Size(), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrIO, path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrIO, path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds size limit %d", ErrArchiveSecurity, filepath.Base(path), maxBytes)
	}
	return data, nil
}

func readTarEntryBounded(tr *tar.Reader, hdr *tar.Header, maxBytes int64) ([]byte, error) {
	if hdr.Size < 0 || hdr.Size > maxBytes {
		return nil, fmt.Errorf("%w: %s size %d exceeds limit %d", ErrArchiveSecurity, hdr.Name, hdr.Size, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(tr, maxBytes+1))
	if err != nil {
		if errors.Is(err, errDecompressionLimit) {
			return nil, fmt.Errorf("%w: bundle exceeds maximum decompressed size (%d bytes)", ErrArchiveSecurity, MaxBundleBytes)
		}
		return nil, fmt.Errorf("%w: read %s from bundle: %v", ErrArchiveSecurity, hdr.Name, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds size limit %d", ErrArchiveSecurity, hdr.Name, maxBytes)
	}
	return data, nil
}

var errDecompressionLimit = errors.New("decompression limit exceeded")

type countingLimitReader struct {
	r     io.Reader
	read  int64
	limit int64
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.read > c.limit {
		return 0, errDecompressionLimit
	}
	remaining := c.limit - c.read + 1
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	if c.read > c.limit {
		return n, errDecompressionLimit
	}
	return n, err
}

// Command geometer-markets-verify is the standalone, dependency-free offline
// verifier for Geometer Markets signed-record directories and .tar.gz bundles
// (ADR 005 Section 8).
//
// Exit codes:
//   - 0: PASS (all hashes, sequences, signatures, coverage, key pins, and required anchors valid)
//   - 1: Integrity, archive security, coverage, key pin, or anchor failure
//   - 2: Usage, I/O, or unsupported format-version error
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/GeometerLabs/geometer-verify/markets/internal/attest"
	"github.com/GeometerLabs/geometer-verify/markets"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type anchorList []string

func (a *anchorList) String() string { return strings.Join(*a, ",") }
func (a *anchorList) Set(v string) error {
	*a = append(*a, v)
	return nil
}

type jsonErrorOutput struct {
	ChainValid bool   `json:"chain_valid"`
	Error      string `json:"error"`
	Code       string `json:"code,omitempty"`
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("geometer-markets-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	expectKey := fs.String("expect-key", "", "full 256-bit Ed25519 key pin (64-hex or sha256:<64-hex>)")
	expectInitialKey := fs.String("expect-initial-key", "", "full 256-bit initial Ed25519 key pin from manifest")
	expectActiveKey := fs.String("expect-active-key", "", "full 256-bit active Ed25519 key pin after rotations")
	allowUncheckpointed := fs.Bool("allow-uncheckpointed-tail", false, "allow non-empty chains with uncheckpointed tail entries (emits warning)")
	requireAnchored := fs.Bool("require-anchored", false, "fail unless every daily_close checkpoint is ANCHORED_VERIFIED")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON output")

	var expectAnchorFlags anchorList
	fs.Var(&expectAnchorFlags, "expect-anchor", "external witness pin <checkpoint_seq>:<head_hash> (repeatable)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: geometer-markets-verify [flags] <record-dir | bundle.tar.gz>\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}

	var anchors []attest.ExpectedAnchor
	for _, raw := range expectAnchorFlags {
		a, err := attest.ParseExpectedAnchor(raw)
		if err != nil {
			fmt.Fprintf(stderr, "invalid --expect-anchor %q: %v\n", raw, err)
			return 2
		}
		anchors = append(anchors, a)
	}

	target := fs.Arg(0)
	info, err := os.Lstat(target)
	if err != nil {
		return emitFailure(stdout, stderr, *jsonOut, fmt.Errorf("%w: %v", verify.ErrIO, err), 2)
	}

	opts := attest.VerifyOptions{
		AllowUncheckpointedTail: *allowUncheckpointed,
		RequireAnchored:         *requireAnchored,
		ExpectKey:               *expectKey,
		ExpectInitialKey:        *expectInitialKey,
		ExpectActiveKey:         *expectActiveKey,
		ExpectAnchors:           anchors,
	}

	var res *attest.VerifyResult
	if info.Mode()&os.ModeSymlink != 0 {
		err = fmt.Errorf("%w: target %s must not be a symlink", verify.ErrArchiveSecurity, target)
	} else if info.IsDir() {
		res, err = verify.VerifyDir(target, opts)
	} else if info.Mode().IsRegular() {
		res, err = verify.VerifyBundle(target, opts)
	} else {
		err = fmt.Errorf("%w: target %s must be a directory or regular .tar.gz file", verify.ErrIO, target)
	}

	if err != nil {
		return emitFailure(stdout, stderr, *jsonOut, err, verify.ExitCode(err))
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}

	printHumanResult(stdout, res)
	return 0
}

func emitFailure(stdout, stderr io.Writer, jsonOut bool, err error, code int) int {
	if jsonOut {
		out := jsonErrorOutput{
			ChainValid: false,
			Error:      err.Error(),
		}
		var ve *attest.VerifyError
		if errors.As(err, &ve) {
			out.Code = ve.Code
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return code
	}
	fmt.Fprintf(stderr, "FAIL: %v\n", err)
	return code
}

func printHumanResult(w io.Writer, res *attest.VerifyResult) {
	fmt.Fprintf(w, "PASS: chain_valid=true\n")
	fmt.Fprintf(w, "  account_id:          %s\n", res.AccountID)
	fmt.Fprintf(w, "  mode:                %s\n", res.Mode)
	fmt.Fprintf(w, "  chain_id:            %s\n", res.ChainID)
	fmt.Fprintf(w, "  entries:             %d\n", res.TotalEntries)
	fmt.Fprintf(w, "  checkpoints:         %d (covered through seq %d)\n", res.TotalCheckpoints, res.LastCheckpointToSeq)
	if res.LastEntryHash != "" {
		fmt.Fprintf(w, "  head_hash:           %s\n", res.LastEntryHash)
	}
	fmt.Fprintf(w, "  initial_signer_key:  %s\n", res.InitialSignerPubKey)
	fmt.Fprintf(w, "  active_signer_key:   %s\n", res.ActiveSignerPubKey)
	fmt.Fprintf(w, "  anchored:            %t\n", res.Anchored)
	for _, rot := range res.KeyRotations {
		fmt.Fprintf(w, "  KEY ROTATION at checkpoint %d (%s): %s -> %s\n",
			rot.CheckpointSeq, rot.TS, rot.OldPubKey, rot.NewPubKey)
	}
	for _, a := range res.Anchors {
		fmt.Fprintf(w, "  anchor checkpoint-%d: %s", a.CheckpointSeq, a.Status)
		if len(a.BitcoinBlocks) > 0 {
			fmt.Fprintf(w, " blocks=%v", a.BitcoinBlocks)
		}
		if len(a.PendingCalendar) > 0 {
			fmt.Fprintf(w, " calendars=%v", a.PendingCalendar)
		}
		fmt.Fprintln(w)
	}
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "  WARNING: %s\n", warn)
	}
}

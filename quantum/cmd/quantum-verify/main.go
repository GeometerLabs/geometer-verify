// Command quantum-verify is the standalone offline evidence-pack and bundle
// verifier for Geometer Quantum. It runs with zero network access, zero
// database drivers, and zero external Go dependencies (Go standard library
// only).
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
	"github.com/GeometerLabs/geometer-verify/quantum/prove"
)

// version is the release version of this binary.
const version = "0.1.0"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version" || os.Args[1] == "version") {
		fmt.Printf("quantum-verify %s\n", version)
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "verify" {
		usage()
		os.Exit(2)
	}
	if err := runVerify(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "quantum-verify: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `quantum-verify — standalone offline bundle and evidence-pack verifier

Usage (flags must precede positional arguments):
  quantum-verify verify [--trusted-key FILE] [--accept-classical-only] [--json] <pack-or-bundle-dir>
  quantum-verify --version
`)
}

func runVerify(args []string) error {
	return runVerifyWithOutput(args, os.Stdout)
}

func runVerifyWithOutput(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	trustedKeyPath := fs.String("trusted-key", "", "path to a pinned PublicKeyBundle JSON file for Quantum evidence-pack verification")
	acceptClassicalOnly := fs.Bool("accept-classical-only", false, "accept Ed25519-only Quantum evidence packs when ML-DSA-65 is absent (emits warning)")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: quantum-verify verify [--trusted-key FILE] [--accept-classical-only] [--json] <pack-or-bundle-dir>")
	}
	bundleDir := fs.Arg(0)

	// Auto-detect pack format: Geometer Quantum evidence packs carry
	// pack_manifest.json (quantum:v1: digests, dual Ed25519 + ML-DSA-65
	// signatures, and optional history hash chain and checkpoint).
	if _, err := os.Stat(filepath.Join(bundleDir, prove.PackManifestFilename)); err == nil {
		return runVerifyQuantumPack(bundleDir, *trustedKeyPath, *acceptClassicalOnly, *jsonOut, out)
	}

	if *trustedKeyPath != "" {
		return fmt.Errorf("--trusted-key requires a Quantum evidence pack (%s), but none was found in %s", prove.PackManifestFilename, bundleDir)
	}

	if *jsonOut {
		return runVerifyManifestBundleJSON(bundleDir, out)
	}
	return runVerifyManifestBundle(bundleDir, out)
}

// runVerifyQuantumPack verifies a Geometer Quantum dual-signed evidence pack
// (quantum:v1: digests, Ed25519 + ML-DSA-65 signatures, and optional history
// hash chain and checkpoint) completely offline.
func runVerifyQuantumPack(packDir, trustedKeyPath string, acceptClassicalOnly, jsonOut bool, out io.Writer) error {
	var trustedKey *prove.PublicKeyBundle
	if trustedKeyPath != "" {
		raw, err := os.ReadFile(trustedKeyPath)
		if err != nil {
			return fmt.Errorf("read trusted key %s: %w", trustedKeyPath, err)
		}
		var pub prove.PublicKeyBundle
		if err := json.Unmarshal(raw, &pub); err != nil {
			return fmt.Errorf("parse trusted key %s: %w", trustedKeyPath, err)
		}
		trustedKey = &pub
	}

	rep, err := prove.VerifyPack(packDir, trustedKey, prove.VerifyOptions{
		AcceptClassicalOnly: acceptClassicalOnly,
	})

	if jsonOut {
		encoded, marshalErr := json.MarshalIndent(rep, "", "  ")
		if marshalErr != nil {
			return fmt.Errorf("marshal verification report: %w", marshalErr)
		}
		encoded = append(encoded, '\n')
		if _, writeErr := out.Write(encoded); writeErr != nil {
			if err != nil {
				return err
			}
			return fmt.Errorf("write verification report: %w", writeErr)
		}
		if err != nil {
			return err
		}
		if !rep.Valid {
			return formatPackVerifyError(rep)
		}
		return nil
	}

	if err != nil {
		fmt.Fprintf(out, "FAIL  %v\n", err)
		return err
	}

	if !rep.Valid {
		for _, e := range rep.Errors {
			fmt.Fprintf(out, "FAIL  %s\n", e)
		}
		for _, w := range rep.Warnings {
			fmt.Fprintf(out, "WARN  %s\n", w)
		}
		if len(rep.Errors) == 0 {
			fmt.Fprintln(out, "FAIL  quantum evidence-pack verification failed")
		}
		return formatPackVerifyError(rep)
	}

	fmt.Fprintln(out, "OK  pack_digest and every listed file digest match (quantum:v1)")
	fmt.Fprintln(out, "OK  Ed25519 signature valid")
	if rep.SignatureResult.MLDSA65Valid {
		fmt.Fprintln(out, "OK  ML-DSA-65 signature valid (dual quantum-safe signature)")
	}
	if rep.HistoryVerified {
		fmt.Fprintf(out, "OK  history hash chain and checkpoint verified (%d entries)\n", rep.HistoryEntries)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(out, "WARN  %s\n", w)
	}
	return nil
}

func formatPackVerifyError(rep prove.PackVerifyReport) error {
	if len(rep.Errors) > 0 {
		return fmt.Errorf("quantum evidence-pack verification failed: %s", strings.Join(rep.Errors, "; "))
	}
	if !rep.Signed {
		return fmt.Errorf("quantum evidence-pack verification failed: pack is unsigned")
	}
	return fmt.Errorf("quantum evidence-pack verification failed")
}

type manifestBundleReport struct {
	Valid  bool     `json:"valid"`
	Format string   `json:"format"`
	Checks []string `json:"checks,omitempty"`
	Error  string   `json:"error,omitempty"`
}

func runVerifyManifestBundleJSON(bundleDir string, out io.Writer) error {
	var buf bytes.Buffer
	err := runVerifyManifestBundle(bundleDir, &buf)
	var checks []string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line != "" {
			checks = append(checks, line)
		}
	}
	rep := manifestBundleReport{
		Valid:  err == nil,
		Format: "manifest-bundle/v1",
		Checks: checks,
	}
	if err != nil {
		rep.Error = err.Error()
	}
	encoded, marshalErr := json.MarshalIndent(rep, "", "  ")
	if marshalErr != nil {
		return fmt.Errorf("marshal verification report: %w", marshalErr)
	}
	encoded = append(encoded, '\n')
	if _, writeErr := out.Write(encoded); writeErr != nil {
		if err != nil {
			return err
		}
		return fmt.Errorf("write verification report: %w", writeErr)
	}
	return err
}

func runVerifyManifestBundle(bundleDir string, out io.Writer) error {
	manifestRaw, err := os.ReadFile(filepath.Join(bundleDir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("read manifest.json: %w", err)
	}
	var manifest bundle.Manifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return fmt.Errorf("parse manifest.json: %w", err)
	}
	if err := bundle.VerifyManifest(bundleDir, manifest); err != nil {
		return fmt.Errorf("manifest verification failed: %w", err)
	}
	fmt.Fprintln(out, "OK  bundle_digest and every listed file digest match")
	return nil
}

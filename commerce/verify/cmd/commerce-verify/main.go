// Command commerce-verify verifies Geometer Commerce dispute packs and hash-chained
// sale records completely offline with zero network or third-party dependencies.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/GeometerLabs/geometer-verify/commerce/core/attest"
	"github.com/GeometerLabs/geometer-verify/commerce/verify"
)

// version is the release version of this download, set in source like the other Geometer binaries.
const version = "0.1.0"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	// Answer --version before flag parsing so a download can be identified without a record to check.
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version" || args[0] == "version") {
		fmt.Fprintf(stdout, "commerce-verify %s\n", version)
		return 0
	}
	fs := flag.NewFlagSet("commerce-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kind := fs.String("kind", "dispute", "record kind: dispute or chain")
	pubkeyHex := fs.String("pubkey", "", "optional trusted Ed25519 public key (64 hex chars)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: commerce-verify [-kind dispute|chain] [-pubkey <hex>] <file.json>")
		return 2
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "commerce-verify: %v\n", err)
		return 2
	}
	var trusted map[string]ed25519.PublicKey
	if *pubkeyHex != "" {
		raw, err := hex.DecodeString(*pubkeyHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			fmt.Fprintf(stderr, "commerce-verify: invalid -pubkey hex\n")
			return 2
		}
		pub := ed25519.PublicKey(raw)
		trusted = map[string]ed25519.PublicKey{attest.KeyID(pub): pub}
	}

	var res verify.Result
	switch *kind {
	case "dispute":
		res = verify.VerifyDisputePackJSON(data, trusted)
	case "chain":
		res = verify.VerifyChainRecordJSON(data, trusted)
	default:
		fmt.Fprintf(stderr, "commerce-verify: unknown -kind %q\n", *kind)
		return 2
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if !res.OK {
		return 1
	}
	return 0
}

// Command commerce-lint validates ACP product feeds (.jsonl/.jsonl.gz/.csv/.csv.gz)
// and UCP discovery profiles (/.well-known/ucp) offline with zero external dependencies.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/GeometerLabs/geometer-verify/commerce/lint"
)

// version is the release version of this download, set in source like the other Geometer binaries.
const version = "0.1.0"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	// Answer --version before flag parsing so a download can be identified without a record to check.
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version" || args[0] == "version") {
		fmt.Fprintf(stdout, "commerce-lint %s\n", version)
		return 0
	}
	fs := flag.NewFlagSet("commerce-lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kind := fs.String("kind", "acp-jsonl", "target kind: acp-jsonl, acp-csv, or ucp")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: commerce-lint [-kind acp-jsonl|acp-csv|ucp] <file>")
		return 2
	}
	path := fs.Arg(0)
	var (
		rep lint.Report
		err error
	)
	switch *kind {
	case "acp-jsonl":
		f, oerr := os.Open(path)
		if oerr != nil {
			fmt.Fprintf(stderr, "commerce-lint: %v\n", oerr)
			return 2
		}
		defer f.Close()
		rep, err = lint.LintACPJSONL(f, strings.HasSuffix(path, ".gz"))
	case "acp-csv":
		f, oerr := os.Open(path)
		if oerr != nil {
			fmt.Fprintf(stderr, "commerce-lint: %v\n", oerr)
			return 2
		}
		defer f.Close()
		rep, err = lint.LintACPCSV(f, strings.HasSuffix(path, ".gz"))
	case "ucp":
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			fmt.Fprintf(stderr, "commerce-lint: %v\n", rerr)
			return 2
		}
		rep, err = lint.LintUCPProfile(data)
	default:
		fmt.Fprintf(stderr, "commerce-lint: unknown -kind %q\n", *kind)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "commerce-lint: %v\n", err)
		return 2
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if !rep.OK() {
		return 1
	}
	return 0
}

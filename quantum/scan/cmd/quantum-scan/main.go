// Command quantum-scan is the open-source (Apache-2.0) command-line cryptographic
// scanner for Geometer Quantum (ADR-0035). It discovers cryptography across source
// code, dependencies, configuration files, certificates, and explicitly named TLS
// or SSH endpoints, emitting table, CycloneDX CBOM (1.6/1.7), JSON, or SARIF output.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/cbom"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/output"
)

// version is the release version of this download, set in source like the other Geometer binaries.
const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	// Answer --version before flag parsing so a download can be identified without a path to scan.
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version" || args[0] == "version") {
		fmt.Printf("quantum-scan %s\n", version)
		return 0
	}
	fs := flag.NewFlagSet("quantum-scan", flag.ContinueOnError)
	format := fs.String("format", "table", "Output format: table, cbom, json, or sarif")
	cbomVersion := fs.String("cbom-version", cbom.SpecVersion16, "CycloneDX CBOM spec version: 1.6 or 1.7")
	sourcesFlag := fs.String("sources", strings.Join(scan.AllSources, ","), "Comma-separated scanner sources: code,deps,config,certs,tls,ssh")
	quiet := fs.Bool("quiet", false, "Suppress the Geometer Quantum footer line in table output")
	catalogueDir := fs.String("catalogue-dir", "", "Optional directory containing custom sources.json, algorithms.json, and libraries.json")
	atFlag := fs.String("at", "", "Optional evaluation date (YYYY-MM-DD or RFC3339) for dated catalogue windows")
	redactSubjects := fs.Bool("redact-subjects", false, "Redact X.509 certificate subject and issuer common names")
	insecureTLS := fs.Bool("insecure-tls", false, "Skip TLS certificate chain verification during live probes (metadata is still collected)")
	timeout := fs.Duration("timeout", 5*time.Second, "Per-probe network timeout")
	outPath := fs.String("output", "", "Optional file path to write output instead of stdout")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: quantum-scan [flags] <path|host:port>...\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	targets := fs.Args()
	if len(targets) == 0 {
		targets = []string{"."}
	}

	var at time.Time
	if *atFlag != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, *atFlag); err != nil {
			if at, err = time.Parse("2006-01-02", *atFlag); err != nil {
				fmt.Fprintf(os.Stderr, "error: invalid --at value %q (expected YYYY-MM-DD or RFC3339)\n", *atFlag)
				return 2
			}
		}
	}

	var sources []string
	for _, s := range strings.Split(*sourcesFlag, ",") {
		if t := strings.TrimSpace(s); t != "" {
			sources = append(sources, t)
		}
	}

	runner, err := scan.NewRunner(scan.Options{
		Targets:            targets,
		Sources:            sources,
		CatalogueDir:       *catalogueDir,
		At:                 at,
		RedactSubjects:     *redactSubjects,
		InsecureSkipVerify: *insecureTLS,
		ProbeTimeout:       *timeout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	res, err := runner.Run(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	var outBytes []byte
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		outBytes = []byte(output.FormatTable(res, *quiet))
	case "cbom":
		outBytes, err = output.FormatCBOM(res, *cbomVersion)
	case "json":
		outBytes, err = output.FormatJSON(res)
	case "sarif":
		outBytes, err = output.FormatSARIF(res)
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported --format %q (expected table, cbom, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, outBytes, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "error: write output %s: %v\n", *outPath, err)
			return 1
		}
		return 0
	}
	_, _ = os.Stdout.Write(outBytes)
	return 0
}

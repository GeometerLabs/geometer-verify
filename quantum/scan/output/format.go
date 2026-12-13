// Package output renders ScanResult inventories into human-readable tables,
// CycloneDX 1.6/1.7 CBOM JSON, raw JSON, and SARIF 2.1.0 for code scanning.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/cbom"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const footerLine = "Plan migration order, gate CI regressions, and produce signed proof with Geometer Quantum (https://geometer.dev/quantum)."

// FormatTable renders a plain-language table with exact catalogue status words,
// evidence levels, and occurrences. When quiet is false, the final line names
// Geometer Quantum per ADR-0035.
func FormatTable(res model.ScanResult, quiet bool) string {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Scope: %s\n", res.Scope)
	fmt.Fprintf(&buf, "Catalogue: %s\n", res.CatalogueVersion)
	if len(res.SourcesRun) > 0 {
		fmt.Fprintf(&buf, "Sources: %s\n", strings.Join(res.SourcesRun, ", "))
	}
	fmt.Fprintln(&buf)

	tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tASSESSMENT\tTYPE\tASSET\tEVIDENCE\tLOCATION")
	fmt.Fprintln(tw, "------\t----------\t----\t-----\t--------\t--------")

	assets := model.DeduplicateAssets(res.Assets)
	sort.Slice(assets, func(i, j int) bool {
		ri, rj := statusSortRank(assets[i].QuantumStatus), statusSortRank(assets[j].QuantumStatus)
		if ri != rj {
			return ri < rj
		}
		if assets[i].Name != assets[j].Name {
			return assets[i].Name < assets[j].Name
		}
		return assets[i].ID < assets[j].ID
	})

	counts := map[catalogue.Status]int{}
	for _, a := range assets {
		counts[a.QuantumStatus]++
		loc := firstLocation(a.Occurrences)
		if len(a.Occurrences) > 1 {
			loc = fmt.Sprintf("%s (+%d)", loc, len(a.Occurrences)-1)
		}
		label := a.Name
		if a.AssetType == model.AssetLibrary && a.LibraryVersion != "" {
			label = fmt.Sprintf("%s@%s", a.LibraryName, a.LibraryVersion)
		}
		if a.PrivateKeyRedacted {
			label += " [private key redacted]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			a.QuantumStatus,
			catalogue.StatusWording(a.QuantumStatus),
			a.AssetType,
			label,
			a.EvidenceLevel,
			loc,
		)
	}
	_ = tw.Flush()

	if len(res.Connections) > 0 {
		fmt.Fprintln(&buf)
		fmt.Fprintln(&buf, "Live network probes:")
		ctw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
		fmt.Fprintln(ctw, "TARGET\tPROTOCOL\tNEGOTIATED KEX\tSTATUS\tEVIDENCE")
		for _, c := range res.Connections {
			fmt.Fprintf(ctw, "%s\t%s\t%s\t%s\t%s\n",
				c.Target, c.ProtocolVersion, c.NegotiatedKex, c.NegotiatedKexStatus, c.EvidenceLevel)
		}
		_ = ctw.Flush()
	}

	fmt.Fprintf(&buf, "\nSummary: %d assets (weak-now: %d, vulnerable: %d, reduced: %d, pending: %d, hybrid: %d, safe: %d, unknown: %d)\n",
		len(assets),
		counts[catalogue.StatusWeakNow],
		counts[catalogue.StatusVulnerable],
		counts[catalogue.StatusReduced],
		counts[catalogue.StatusPending],
		counts[catalogue.StatusHybrid],
		counts[catalogue.StatusSafe],
		counts[catalogue.StatusUnknown],
	)

	if len(res.Warnings) > 0 {
		fmt.Fprintf(&buf, "Warnings: %d\n", len(res.Warnings))
		for _, w := range res.Warnings {
			fmt.Fprintf(&buf, "  - %s\n", w)
		}
	}

	if !quiet {
		fmt.Fprintln(&buf)
		fmt.Fprintln(&buf, footerLine)
	}
	return buf.String()
}

// FormatJSON marshals ScanResult as indented deterministic JSON.
func FormatJSON(res model.ScanResult) ([]byte, error) {
	res.Assets = model.DeduplicateAssets(res.Assets)
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("output: marshal json: %w", err)
	}
	return append(b, '\n'), nil
}

// FormatCBOM marshals ScanResult as CycloneDX 1.6 or 1.7 CBOM JSON.
func FormatCBOM(res model.ScanResult, specVersion string) ([]byte, error) {
	return cbom.WriteCBOM(res, specVersion)
}

// SARIF 2.1.0 minimal schema structs.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessageText `json:"shortDescription"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string           `json:"ruleId"`
	Level      string           `json:"level"`
	Message    sarifMessageText `json:"message"`
	Locations  []sarifLocation  `json:"locations,omitempty"`
	Properties map[string]any   `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// FormatSARIF renders actionable findings as SARIF 2.1.0 JSON for CI code scanning.
func FormatSARIF(res model.ScanResult) ([]byte, error) {
	assets := model.DeduplicateAssets(res.Assets)
	ruleMap := make(map[string]sarifRule)
	var results []sarifResult

	for _, a := range assets {
		if a.QuantumStatus == catalogue.StatusSafe || a.QuantumStatus == catalogue.StatusHybrid {
			continue
		}
		ruleID := a.CatalogueID
		if ruleID == "" {
			ruleID = "unknown/" + strings.ToLower(strings.ReplaceAll(a.Name, " ", "-"))
		}
		if _, ok := ruleMap[ruleID]; !ok {
			ruleMap[ruleID] = sarifRule{
				ID:   ruleID,
				Name: a.Name,
				ShortDescription: sarifMessageText{
					Text: fmt.Sprintf("%s: %s (%s)", a.Name, catalogue.StatusWording(a.QuantumStatus), a.QuantumStatus),
				},
			}
		}

		level := sarifLevel(a.QuantumStatus)
		occs := a.Occurrences
		if len(occs) == 0 {
			occs = []model.Occurrence{{File: res.Scope}}
		}
		for _, occ := range occs {
			uri := occ.File
			if uri == "" {
				uri = occ.Endpoint
			}
			if uri == "" {
				uri = res.Scope
			}
			loc := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
				},
			}
			if occ.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{
					StartLine:   occ.Line,
					StartColumn: occ.Column,
				}
			}
			msg := fmt.Sprintf("%s (%s): %s [evidence: %s]", a.Name, a.QuantumStatus, catalogue.StatusWording(a.QuantumStatus), a.EvidenceLevel)
			if occ.Detail != "" {
				msg += " - " + occ.Detail
			}
			results = append(results, sarifResult{
				RuleID:    ruleID,
				Level:     level,
				Message:   sarifMessageText{Text: msg},
				Locations: []sarifLocation{loc},
				Properties: map[string]any{
					"fingerprint":      a.ID,
					"quantum_status":   a.QuantumStatus,
					"evidence_level":   a.EvidenceLevel,
					"catalogue_id":     a.CatalogueID,
					"catalogue_source": a.SourceID,
				},
			})
		}
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "quantum-scan",
						InformationURI: "https://geometer.dev/quantum",
						Version:        "0.1.0",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("output: marshal sarif: %w", err)
	}
	return append(b, '\n'), nil
}

func sarifLevel(s catalogue.Status) string {
	switch s {
	case catalogue.StatusWeakNow:
		return "error"
	case catalogue.StatusVulnerable:
		return "warning"
	default:
		return "note"
	}
}

func statusSortRank(s catalogue.Status) int {
	switch s {
	case catalogue.StatusWeakNow:
		return 1
	case catalogue.StatusVulnerable:
		return 2
	case catalogue.StatusReduced:
		return 3
	case catalogue.StatusPending:
		return 4
	case catalogue.StatusUnknown:
		return 5
	case catalogue.StatusHybrid:
		return 6
	case catalogue.StatusSafe:
		return 7
	default:
		return 8
	}
}

func firstLocation(occs []model.Occurrence) string {
	if len(occs) == 0 {
		return "-"
	}
	o := occs[0]
	if o.File != "" {
		if o.Line > 0 {
			return fmt.Sprintf("%s:%d", o.File, o.Line)
		}
		return o.File
	}
	if o.Endpoint != "" {
		return o.Endpoint
	}
	return "-"
}

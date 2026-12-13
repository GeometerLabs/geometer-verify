// Package scan orchestrates the open-source Discover scanners (code, deps,
// config, certs, tls, ssh) against filesystem paths and explicitly named network
// endpoints, classifying every finding against the dated algorithm catalogue.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/certs"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/code"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/config"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/deps"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/netprobe"
)

// AllSources lists every supported scanner source identifier.
var AllSources = []string{"code", "deps", "config", "certs", "tls", "ssh"}

// Options configures a Runner invocation.
type Options struct {
	Targets            []string
	Sources            []string
	Catalogue          *catalogue.Catalogue
	CatalogueDir       string
	At                 time.Time
	ScopeName          string
	RedactSubjects     bool
	InsecureSkipVerify bool
	ProbeTimeout       time.Duration
	ProbeMinInterval   time.Duration
}

// Runner executes selected Discover scanners and produces a deduplicated ScanResult.
type Runner struct {
	opts Options
	cat  *catalogue.Catalogue
}

// NewRunner validates options and loads the catalogue (embedded by default).
func NewRunner(opts Options) (*Runner, error) {
	cat := opts.Catalogue
	if cat == nil {
		var err error
		if opts.CatalogueDir != "" {
			cat, err = catalogue.LoadFromDir(opts.CatalogueDir)
		} else {
			cat, err = catalogue.LoadDefault()
		}
		if err != nil {
			return nil, err
		}
	}
	if opts.At.IsZero() {
		opts.At = time.Now().UTC()
	} else {
		opts.At = opts.At.UTC()
	}
	if len(opts.Targets) == 0 {
		opts.Targets = []string{"."}
	}
	if len(opts.Sources) == 0 {
		opts.Sources = append([]string(nil), AllSources...)
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = 5 * time.Second
	}
	if opts.ProbeMinInterval == 0 {
		opts.ProbeMinInterval = 50 * time.Millisecond
	}
	return &Runner{opts: opts, cat: cat}, nil
}

// Catalogue returns the loaded catalogue used by this Runner.
func (r *Runner) Catalogue() *catalogue.Catalogue {
	return r.cat
}

// Run executes all selected scanners over filesystem targets and explicitly named
// host:port network targets.
func (r *Runner) Run(ctx context.Context) (model.ScanResult, error) {
	sourceSet := make(map[string]bool, len(r.opts.Sources))
	for _, s := range r.opts.Sources {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			sourceSet[s] = true
		}
	}

	var pathTargets []string
	var tlsTargets []string
	var sshTargets []string
	var allowList []string

	for _, raw := range r.opts.Targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "tls://") {
			hp := strings.TrimPrefix(t, "tls://")
			tlsTargets = append(tlsTargets, hp)
			allowList = append(allowList, hp)
			continue
		}
		if strings.HasPrefix(t, "ssh://") {
			hp := strings.TrimPrefix(t, "ssh://")
			sshTargets = append(sshTargets, hp)
			allowList = append(allowList, hp)
			continue
		}
		if _, err := os.Stat(t); err == nil {
			pathTargets = append(pathTargets, t)
			continue
		}
		if looksLikeNetworkTarget(t) {
			// Validate single-target rule immediately (rejects CIDRs, ranges, wildcards).
			if _, err := netprobe.ValidateSingleTarget(t); err != nil {
				return model.ScanResult{}, err
			}
			allowList = append(allowList, t)
			_, port, _ := net.SplitHostPort(t)
			switch {
			case port == "22" && sourceSet["ssh"]:
				sshTargets = append(sshTargets, t)
			case sourceSet["tls"] && !sourceSet["ssh"]:
				tlsTargets = append(tlsTargets, t)
			case sourceSet["ssh"] && !sourceSet["tls"]:
				sshTargets = append(sshTargets, t)
			default:
				// Default host:port to TLS unless port is 22 or only ssh source was requested.
				tlsTargets = append(tlsTargets, t)
			}
			continue
		}
		// Non-existent path or invalid range syntax.
		if strings.Contains(t, "/") && isCIDROrRange(t) {
			return model.ScanResult{}, fmt.Errorf("%w: %q", netprobe.ErrScopeViolation, t)
		}
		return model.ScanResult{}, fmt.Errorf("scan: target %q does not exist as a file/directory and is not a valid host:port", t)
	}

	scopeName := r.opts.ScopeName
	if scopeName == "" {
		scopeName = strings.Join(r.opts.Targets, ",")
	}

	res := model.ScanResult{
		Scope:            scopeName,
		CatalogueVersion: r.cat.ContentHash(),
		ScannedAt:        r.opts.At,
	}

	sourcesUsed := make(map[string]bool)

	for _, p := range pathTargets {
		if sourceSet["code"] {
			sourcesUsed["code"] = true
			cr, err := code.ScanPath(p, r.cat, r.opts.At)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
			}
			res.Assets = append(res.Assets, cr.Assets...)
			res.Warnings = append(res.Warnings, cr.Warnings...)
		}
		if sourceSet["deps"] {
			sourcesUsed["deps"] = true
			dr, err := deps.ScanPath(p, r.cat, r.opts.At)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
			}
			res.Assets = append(res.Assets, dr.Assets...)
			res.Warnings = append(res.Warnings, dr.Warnings...)
		}
		if sourceSet["config"] {
			sourcesUsed["config"] = true
			cfgr, err := config.ScanPath(p, r.cat, r.opts.At)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
			}
			res.Assets = append(res.Assets, cfgr.Assets...)
			res.Warnings = append(res.Warnings, cfgr.Warnings...)
		}
		if sourceSet["certs"] {
			sourcesUsed["certs"] = true
			certr, err := certs.ScanPath(p, r.cat, r.opts.At, certs.Options{RedactSubjects: r.opts.RedactSubjects})
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
			}
			res.Assets = append(res.Assets, certr.Assets...)
			res.Warnings = append(res.Warnings, certr.Warnings...)
		}
	}

	if len(allowList) > 0 {
		sg, err := netprobe.NewScopeGuard(allowList, r.opts.ProbeMinInterval)
		if err != nil {
			return model.ScanResult{}, err
		}
		if sourceSet["tls"] {
			for _, hp := range tlsTargets {
				sourcesUsed["tls"] = true
				tr, err := netprobe.ProbeTLS(ctx, hp, netprobe.TLSOptions{
					Scope:              sg,
					Timeout:            r.opts.ProbeTimeout,
					InsecureSkipVerify: r.opts.InsecureSkipVerify,
					RedactSubjects:     r.opts.RedactSubjects,
				}, r.cat, r.opts.At)
				if err != nil {
					if errors.Is(err, netprobe.ErrScopeViolation) {
						return model.ScanResult{}, err
					}
					res.Errors = append(res.Errors, err.Error())
					continue
				}
				res.Connections = append(res.Connections, tr.Connection)
				res.Assets = append(res.Assets, tr.Assets...)
				res.Warnings = append(res.Warnings, tr.Warnings...)
			}
		}
		if sourceSet["ssh"] {
			for _, hp := range sshTargets {
				sourcesUsed["ssh"] = true
				sr, err := netprobe.ProbeSSH(ctx, hp, netprobe.SSHOptions{
					Scope:   sg,
					Timeout: r.opts.ProbeTimeout,
				}, r.cat, r.opts.At)
				if err != nil {
					if errors.Is(err, netprobe.ErrScopeViolation) {
						return model.ScanResult{}, err
					}
					res.Errors = append(res.Errors, err.Error())
					continue
				}
				res.Connections = append(res.Connections, sr.Connection)
				res.Assets = append(res.Assets, sr.Assets...)
				res.Warnings = append(res.Warnings, sr.Warnings...)
			}
		}
	}

	for s := range sourcesUsed {
		res.SourcesRun = append(res.SourcesRun, s)
	}
	sort.Strings(res.SourcesRun)
	sort.Strings(res.Warnings)
	sort.Strings(res.Errors)
	res.Assets = model.DeduplicateAssets(res.Assets)
	return res, nil
}

func looksLikeNetworkTarget(s string) bool {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return true
	}
	return false
}

func isCIDROrRange(s string) bool {
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	return strings.Contains(s, "*")
}

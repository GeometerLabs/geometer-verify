// Package netprobe enforces ADR-0035's strict single-target scope rule and rate
// limiting so the open-source scanner only probes explicitly allow-listed named
// hosts and rejects CIDR ranges, IP sweeps, and wildcards.
package netprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// ErrScopeViolation is returned when a target is not explicitly allow-listed or
// uses range/CIDR/wildcard syntax forbidden in the open-source scanner.
var ErrScopeViolation = errors.New("netprobe: target rejected by scope guard")

// ScopeGuard validates targets against an explicit allow-list and applies a
// minimum interval rate limit between probes.
type ScopeGuard struct {
	allow       map[string]struct{}
	minInterval time.Duration

	mu       sync.Mutex
	lastTick time.Time
}

// NewScopeGuard builds a ScopeGuard from explicit host:port (or host) targets.
// Any CIDR, range, or wildcard entry in allowList returns an error immediately.
func NewScopeGuard(allowList []string, minInterval time.Duration) (*ScopeGuard, error) {
	sg := &ScopeGuard{
		allow:       make(map[string]struct{}, len(allowList)),
		minInterval: minInterval,
	}
	for _, raw := range allowList {
		norm, err := ValidateSingleTarget(raw)
		if err != nil {
			return nil, err
		}
		sg.allow[norm] = struct{}{}
	}
	return sg, nil
}

// ValidateSingleTarget rejects CIDR blocks, IP ranges, and wildcard hostnames,
// returning a normalized lowercase target key.
func ValidateSingleTarget(target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("%w: empty target", ErrScopeViolation)
	}
	if strings.Contains(t, "/") {
		return "", fmt.Errorf("%w: CIDR range %q is not allowed in open scan/", ErrScopeViolation, t)
	}
	if strings.Contains(t, "*") || strings.Contains(t, "?") {
		return "", fmt.Errorf("%w: wildcard target %q is not allowed in open scan/", ErrScopeViolation, t)
	}
	if strings.Contains(t, ",") {
		return "", fmt.Errorf("%w: multi-target list %q must be passed individually", ErrScopeViolation, t)
	}
	host := t
	if h, _, err := net.SplitHostPort(t); err == nil {
		host = h
	}
	// Reject IPv4 range syntax such as 10.0.0.1-10.0.0.50 or 10.0.0.1-50.
	if looksLikeIPRange(host) {
		return "", fmt.Errorf("%w: IP range %q is not allowed in open scan/", ErrScopeViolation, t)
	}
	return strings.ToLower(t), nil
}

func looksLikeIPRange(host string) bool {
	if !strings.Contains(host, "-") {
		return false
	}
	parts := strings.Split(host, "-")
	if len(parts) != 2 {
		return false
	}
	if net.ParseIP(strings.TrimSpace(parts[0])) != nil {
		return true
	}
	return false
}

// Check verifies target is a valid single host and is explicitly present in the allow-list.
func (g *ScopeGuard) Check(target string) error {
	if g == nil {
		return fmt.Errorf("%w: no scope allow-list configured", ErrScopeViolation)
	}
	norm, err := ValidateSingleTarget(target)
	if err != nil {
		return err
	}
	if _, ok := g.allow[norm]; ok {
		return nil
	}
	// Also allow if host without port was explicitly allow-listed.
	if h, _, err := net.SplitHostPort(norm); err == nil {
		if _, ok := g.allow[strings.ToLower(h)]; ok {
			return nil
		}
	}
	return fmt.Errorf("%w: %q is not in allow-list", ErrScopeViolation, target)
}

// Wait enforces the rate limit between consecutive network probe connections.
func (g *ScopeGuard) Wait(ctx context.Context) error {
	if g == nil || g.minInterval <= 0 {
		return nil
	}
	g.mu.Lock()
	now := time.Now()
	var sleep time.Duration
	if !g.lastTick.IsZero() {
		next := g.lastTick.Add(g.minInterval)
		if next.After(now) {
			sleep = next.Sub(now)
			g.lastTick = next
		} else {
			g.lastTick = now
		}
	} else {
		g.lastTick = now
	}
	g.mu.Unlock()

	if sleep <= 0 {
		return nil
	}
	timer := time.NewTimer(sleep)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

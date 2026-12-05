// Package attest implements Geometer Markets' signed-record chain types,
// canonical JSON encoding, Ed25519 checkpoint signing, and offline
// verification (stdlib only).
package attest

import "errors"

// Mode identifies whether a chain records live, paper, or backtest trading.
type Mode string

// Chain modes.
const (
	Live  Mode = "live"
	Paper Mode = "paper"
)

// Sentinel errors reported by offline record verification.
var (
	ErrInvalid         = errors.New("attest: invalid record")
	ErrBrokenChain     = errors.New("attest: broken chain")
	ErrBadSignature    = errors.New("attest: bad signature")
	ErrCheckpointGap   = errors.New("attest: checkpoints do not cover the chain contiguously")
	ErrHeadMismatch    = errors.New("attest: checkpoint head does not match the chain")
	ErrUnknownKey      = errors.New("attest: checkpoint signed by an unknown key")
	ErrDuplicateReport = errors.New("attest: venue report recorded twice")
	ErrBadAnchor       = errors.New("attest: anchor receipt does not commit to the statement")
)

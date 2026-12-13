// Package verify provides standalone offline verification of Geometer Commerce
// hash-chained records and Chargeback & Mandate Dispute Packs.
//
// Architectural boundary: imports ONLY verify/..., core/attest, and Go stdlib.
// Zero network, zero database, zero third-party dependencies.
package verify

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/GeometerLabs/geometer-verify/commerce/core/attest"
)

// Result is the structured JSON output of an offline verification run.
type Result struct {
	OK          bool     `json:"ok"`
	Kind        string   `json:"kind"` // "dispute_pack" or "chain_record"
	OrderID     string   `json:"order_id,omitempty"`
	StoreID     string   `json:"store_id,omitempty"`
	Entries     int      `json:"entries"`
	Checkpoints int      `json:"checkpoints"`
	HeadHash    string   `json:"head_hash,omitempty"`
	Error       string   `json:"error,omitempty"`
	Boundaries  []string `json:"boundaries"`
}

// ChainRecord is a standalone exported chain record (entries + checkpoints + keys).
type ChainRecord struct {
	FormatVersion string              `json:"format_version"`
	Chain         attest.Chain        `json:"chain"`
	PublicKeys    map[string]string   `json:"public_keys"`
	Entries       []attest.Entry      `json:"entries"`
	Checkpoints   []attest.Checkpoint `json:"checkpoints"`
}

// VerifyDisputePackJSON verifies a JSON-encoded DisputePack offline.
// If trustedKeys is non-nil and non-empty, checkpoints must be signed by one of those keys.
func VerifyDisputePackJSON(data []byte, trustedKeys map[string]ed25519.PublicKey) Result {
	res := Result{
		Kind:       "dispute_pack",
		Boundaries: attest.DefaultBoundaries(),
	}
	var pack attest.DisputePack
	if err := json.Unmarshal(data, &pack); err != nil {
		res.Error = fmt.Sprintf("decode dispute pack: %v", err)
		return res
	}
	res.OrderID = pack.OrderID
	res.StoreID = pack.Chain.StoreID
	res.Entries = len(pack.Entries)
	res.Checkpoints = len(pack.Checkpoints)
	if len(pack.Entries) > 0 {
		res.HeadHash = pack.Entries[len(pack.Entries)-1].Hash.String()
	}
	if err := attest.VerifyDisputePack(pack, trustedKeys); err != nil {
		res.Error = err.Error()
		return res
	}
	res.OK = true
	return res
}

// VerifyChainRecordJSON verifies a JSON-encoded ChainRecord offline.
func VerifyChainRecordJSON(data []byte, trustedKeys map[string]ed25519.PublicKey) Result {
	res := Result{
		Kind:       "chain_record",
		Boundaries: attest.DefaultBoundaries(),
	}
	var rec ChainRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		res.Error = fmt.Sprintf("decode chain record: %v", err)
		return res
	}
	res.StoreID = rec.Chain.StoreID
	res.Entries = len(rec.Entries)
	res.Checkpoints = len(rec.Checkpoints)
	if len(rec.Entries) > 0 {
		res.HeadHash = rec.Entries[len(rec.Entries)-1].Hash.String()
	}
	if rec.FormatVersion != attest.Version {
		res.Error = fmt.Sprintf("unsupported format_version %q", rec.FormatVersion)
		return res
	}
	keys := trustedKeys
	if len(keys) == 0 {
		keys = make(map[string]ed25519.PublicKey, len(rec.PublicKeys))
		for id, hexPub := range rec.PublicKeys {
			raw, err := hex.DecodeString(hexPub)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				res.Error = fmt.Sprintf("invalid public key %s", id)
				return res
			}
			pub := ed25519.PublicKey(raw)
			if attest.KeyID(pub) != id {
				res.Error = fmt.Sprintf("key_id %s does not match SHA-256 of public key", id)
				return res
			}
			keys[id] = pub
		}
	}
	if err := attest.Verify(rec.Chain, rec.Entries, rec.Checkpoints, keys); err != nil {
		res.Error = err.Error()
		return res
	}
	res.OK = true
	return res
}

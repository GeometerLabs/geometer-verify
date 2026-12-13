package bundle

import (
	"crypto/sha256"
	"encoding/hex"
)

// DomainPrefix is prepended to canonical bytes before hashing (ADR-0003) so
// legacy Trust bundles remain verifiable alongside Geometer Quantum packs.
const DomainPrefix = "trust:v1:"

// QuantumDomainPrefix is prepended to canonical bytes for Geometer Quantum
// evidence packs, checkpoints, and catalogue manifests (ADR-0027, ADR-0033).
const QuantumDomainPrefix = "quantum:v1:"

// Digest returns the lowercase-hex SHA-256 digest of DomainPrefix followed by
// the JCS-canonical encoding of v.
func Digest(v any) (string, error) {
	canonical, err := CanonicalizeValue(v)
	if err != nil {
		return "", err
	}
	return DigestBytes(canonical), nil
}

// DigestBytes hashes raw bytes directly (e.g. a bundle's stored file
// contents, which are digested as committed rather than re-canonicalized)
// with the same domain-separation prefix as Digest.
func DigestBytes(raw []byte) string {
	h := sha256.New()
	h.Write([]byte(DomainPrefix))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// QuantumDigest returns the lowercase-hex SHA-256 digest of QuantumDomainPrefix
// followed by the JCS-canonical encoding of v.
func QuantumDigest(v any) (string, error) {
	canonical, err := CanonicalizeValue(v)
	if err != nil {
		return "", err
	}
	return QuantumDigestBytes(canonical), nil
}

// QuantumDigestBytes hashes raw bytes directly with QuantumDomainPrefix.
func QuantumDigestBytes(raw []byte) string {
	h := sha256.New()
	h.Write([]byte(QuantumDomainPrefix))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

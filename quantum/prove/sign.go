//go:build go1.27

// Dual Ed25519 + ML-DSA-65 signing and verification for Geometer Quantum
// digests (ADR-0033). Both algorithms sign the same domain-separated payload
// `quantum:v1:sig:<digest>`, and both signatures must verify by default.
package prove

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const (
	// AlgorithmSuiteDual is the default post-quantum + classical signature suite.
	AlgorithmSuiteDual = "Ed25519+ML-DSA-65"

	// AlgorithmSuiteClassicalOnly identifies legacy Ed25519-only signatures
	// accepted only when VerifyOptions.AcceptClassicalOnly is explicitly enabled.
	AlgorithmSuiteClassicalOnly = "Ed25519"

	// SignatureDomainPrefix is prepended to the hex digest before signing so
	// signatures cannot be replayed across domains.
	SignatureDomainPrefix = "quantum:v1:sig:"

	// ClassicalOnlyWarning is emitted when AcceptClassicalOnly permits a
	// signature without an ML-DSA-65 half.
	ClassicalOnlyWarning = "pack is NOT quantum-safe signed (Ed25519 only; ML-DSA-65 signature absent)"
)

// DualSignature holds classical Ed25519 and post-quantum ML-DSA-65 signatures
// computed over the same canonical digest.
type DualSignature struct {
	KeyID          string    `json:"key_id"`
	Digest         string    `json:"digest"`
	Ed25519SigB64  string    `json:"ed25519_sig_b64"`
	MLDSA65SigB64  string    `json:"mldsa65_sig_b64,omitempty"`
	SignedAt       time.Time `json:"signed_at"`
	AlgorithmSuite string    `json:"algorithm_suite"`
}

// VerifyOptions controls optional verification relaxations.
type VerifyOptions struct {
	// AcceptClassicalOnly permits verifying an Ed25519-only signature when no
	// ML-DSA-65 signature is present, emitting ClassicalOnlyWarning. If an
	// ML-DSA-65 signature IS present, it must still verify.
	AcceptClassicalOnly bool
}

// VerifyResult reports the outcome of verifying a DualSignature.
type VerifyResult struct {
	Valid        bool     `json:"valid"`
	Ed25519Valid bool     `json:"ed25519_valid"`
	MLDSA65Valid bool     `json:"mldsa65_valid"`
	Warnings     []string `json:"warnings,omitempty"`
	Errors       []string `json:"errors,omitempty"`
}

func signaturePayload(digest string) []byte {
	return []byte(SignatureDomainPrefix + digest)
}

// SignDigest signs the domain-separated payload `quantum:v1:sig:<digest>` with
// both the Ed25519 key and the ML-DSA-65 key in kp.
func SignDigest(kp *KeyPair, digest string, now time.Time) (DualSignature, error) {
	if err := validatePrivateKeyPair(kp); err != nil {
		return DualSignature{}, fmt.Errorf("prove: sign digest: %w", err)
	}
	if digest == "" {
		return DualSignature{}, errors.New("prove: sign digest: digest must not be empty")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	payload := signaturePayload(digest)
	edSig := ed25519.Sign(kp.Ed25519Private, payload)
	mldsaSig, err := kp.MLDSA65Private.Sign(rand.Reader, payload, nil)
	if err != nil {
		return DualSignature{}, fmt.Errorf("prove: mldsa65 sign: %w", err)
	}

	return DualSignature{
		KeyID:          kp.KeyID,
		Digest:         digest,
		Ed25519SigB64:  base64.StdEncoding.EncodeToString(edSig),
		MLDSA65SigB64:  base64.StdEncoding.EncodeToString(mldsaSig),
		SignedAt:       now,
		AlgorithmSuite: AlgorithmSuiteDual,
	}, nil
}

// VerifySignature verifies sig against pub and digest. By default both Ed25519
// and ML-DSA-65 signatures must be present and valid. When
// opts.AcceptClassicalOnly is true, an Ed25519-only signature (with empty
// MLDSA65SigB64) is accepted with ClassicalOnlyWarning.
func VerifySignature(pub PublicKeyBundle, digest string, sig DualSignature, opts VerifyOptions) VerifyResult {
	var res VerifyResult

	if digest == "" {
		res.Errors = append(res.Errors, "expected digest is empty")
		return res
	}
	if sig.Digest != digest {
		res.Errors = append(res.Errors, fmt.Sprintf("signature digest mismatch: signature covers %q, expected %q", sig.Digest, digest))
	}
	if pub.KeyID != "" && sig.KeyID != pub.KeyID {
		res.Errors = append(res.Errors, fmt.Sprintf("signature key_id mismatch: signature uses %q, verification key is %s", sig.KeyID, pub.KeyID))
	}

	mldsaAbsent := sig.MLDSA65SigB64 == ""
	requireMLDSAKey := !mldsaAbsent || !opts.AcceptClassicalOnly || sig.AlgorithmSuite != AlgorithmSuiteClassicalOnly

	edPub, mldsaPub, err := parsePublicKeys(pub, requireMLDSAKey)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	// Validate algorithm suite declaration.
	switch sig.AlgorithmSuite {
	case AlgorithmSuiteDual:
		if mldsaAbsent {
			res.Errors = append(res.Errors, fmt.Sprintf("algorithm_suite is %q but mldsa65_sig_b64 is missing (refusing downgrade)", sig.AlgorithmSuite))
		}
	case AlgorithmSuiteClassicalOnly:
		if !mldsaAbsent {
			res.Errors = append(res.Errors, fmt.Sprintf("algorithm_suite is %q but mldsa65_sig_b64 is present", sig.AlgorithmSuite))
		}
	case "":
		res.Errors = append(res.Errors, "signature algorithm_suite is empty")
	default:
		res.Errors = append(res.Errors, fmt.Sprintf("unsupported signature algorithm_suite %q", sig.AlgorithmSuite))
	}

	payload := signaturePayload(digest)

	// 1. Verify Ed25519 signature (always required).
	if sig.Ed25519SigB64 == "" {
		res.Errors = append(res.Errors, "Ed25519 signature is missing")
	} else {
		edSig, err := base64.StdEncoding.DecodeString(sig.Ed25519SigB64)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("decode Ed25519 signature: %v", err))
		} else if len(edSig) != ed25519.SignatureSize {
			res.Errors = append(res.Errors, fmt.Sprintf("invalid Ed25519 signature length %d (want %d)", len(edSig), ed25519.SignatureSize))
		} else if !ed25519.Verify(edPub, payload, edSig) {
			res.Errors = append(res.Errors, "Ed25519 signature verification failed")
		} else {
			res.Ed25519Valid = true
		}
	}

	// 2. Verify ML-DSA-65 signature (required by default; optional only when
	// absent, algorithm_suite is explicitly Ed25519, AND AcceptClassicalOnly is set).
	if mldsaAbsent {
		if opts.AcceptClassicalOnly && sig.AlgorithmSuite == AlgorithmSuiteClassicalOnly {
			res.Warnings = append(res.Warnings, ClassicalOnlyWarning)
			res.Valid = res.Ed25519Valid && len(res.Errors) == 0
			return res
		}
		if sig.AlgorithmSuite != AlgorithmSuiteDual {
			res.Errors = append(res.Errors, "ML-DSA-65 signature is missing; both Ed25519 and ML-DSA-65 signatures are required by default")
		}
		res.Valid = false
		return res
	}

	mldsaSig, err := base64.StdEncoding.DecodeString(sig.MLDSA65SigB64)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("decode ML-DSA-65 signature: %v", err))
	} else if mldsaPub == nil {
		res.Errors = append(res.Errors, "ML-DSA-65 public key is missing")
	} else if err := mldsa.Verify(mldsaPub, payload, mldsaSig, nil); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("ML-DSA-65 signature verification failed: %v", err))
	} else {
		res.MLDSA65Valid = true
	}

	res.Valid = res.Ed25519Valid && res.MLDSA65Valid && len(res.Errors) == 0
	return res
}

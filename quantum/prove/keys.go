//go:build go1.27

// Package prove implements Geometer Quantum's Phase 5 evidence integrity,
// dual Ed25519 + ML-DSA-65 signing, tamper-evident history hash chain,
// offline evidence-pack verification, and signed catalogue update verification
// (dual-signed evidence packs specification).
//
// Isolation invariant: this package is imported by the standalone offline
// verifier (cmd/quantum-verify) and must never import internal/evidence,
// network or
// database/sql.
package prove

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/bundle"
)

const (
	// KeyIDDomainPrefix separates key fingerprints from pack and bundle digests.
	KeyIDDomainPrefix = "quantum:v1:keyid:"

	// KeyFileFormatVersion identifies the encrypted signing key file envelope.
	KeyFileFormatVersion = "quantum-key/v1"

	// KeyFileKDF identifies the stdlib PBKDF2-HMAC-SHA256 key derivation function.
	KeyFileKDF = "pbkdf2-sha256"

	// KeyFileCipher identifies the AEAD cipher used to protect private keys at rest.
	KeyFileCipher = "aes-256-gcm"

	// defaultPBKDF2Iterations follows OWASP guidance for PBKDF2-HMAC-SHA256 while
	// remaining practical for CLI key operations. maxPBKDF2Iterations bounds
	// work on untrusted key files to prevent CPU exhaustion DoS.
	defaultPBKDF2Iterations = 310000
	minPBKDF2Iterations     = 100000
	maxPBKDF2Iterations     = 10_000_000
	keyFileSaltBytes        = 32
	keyFileAESKeyBytes      = 32
	keyFileAADPrefix        = "quantum:v1:keyfile:"
)

// KeyPair holds a dual classical (Ed25519) and post-quantum (ML-DSA-65)
// signing key pair generated locally on the operator's machine (ADR-0033).
type KeyPair struct {
	KeyID          string             `json:"key_id"`
	CreatedAt      time.Time          `json:"created_at"`
	Label          string             `json:"label,omitempty"`
	RotatedFrom    string             `json:"rotated_from,omitempty"`
	Ed25519Private ed25519.PrivateKey `json:"-"`
	Ed25519Public  ed25519.PublicKey  `json:"-"`
	MLDSA65Private *mldsa.PrivateKey  `json:"-"`
	MLDSA65Public  *mldsa.PublicKey   `json:"-"`
}

// PublicKeyBundle is the JSON-serializable export of both public keys for
// offline pack, checkpoint, licence, and catalogue verification.
type PublicKeyBundle struct {
	KeyID               string    `json:"key_id"`
	Ed25519PublicKeyB64 string    `json:"ed25519_public_key_b64"`
	MLDSA65PublicKeyB64 string    `json:"mldsa65_public_key_b64,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	Label               string    `json:"label,omitempty"`
	RotatedFrom         string    `json:"rotated_from,omitempty"`
}

// RotationRecord records a key rotation event signed by both the outgoing key
// (authorising succession) and the incoming key (proving possession).
type RotationRecord struct {
	OldKeyID        string          `json:"old_key_id"`
	NewKeyID        string          `json:"new_key_id"`
	NewPublicKey    PublicKeyBundle `json:"new_public_key"`
	RotatedAt       time.Time       `json:"rotated_at"`
	Label           string          `json:"label,omitempty"`
	RecordDigest    string          `json:"record_digest"`
	OldKeySignature DualSignature   `json:"old_key_signature"`
	NewKeySignature DualSignature   `json:"new_key_signature"`
}

// ComputeKeyID returns the deterministic SHA-256 hex fingerprint binding both
// the Ed25519 public key and the ML-DSA-65 public key with length-prefixed
// domain separation.
func ComputeKeyID(edPub ed25519.PublicKey, mldsaPub *mldsa.PublicKey) string {
	h := sha256.New()
	h.Write([]byte(KeyIDDomainPrefix))
	writeLengthPrefixed(h, edPub)
	if mldsaPub != nil {
		writeLengthPrefixed(h, mldsaPub.Bytes())
	} else {
		writeLengthPrefixed(h, nil)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeLengthPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	_, _ = h.Write(lenBuf[:])
	if len(b) > 0 {
		_, _ = h.Write(b)
	}
}

// PublicBundle exports the public halves and metadata of kp.
func (kp *KeyPair) PublicBundle() PublicKeyBundle {
	var mldsaB64 string
	if kp.MLDSA65Public != nil {
		mldsaB64 = base64.StdEncoding.EncodeToString(kp.MLDSA65Public.Bytes())
	}
	return PublicKeyBundle{
		KeyID:               kp.KeyID,
		Ed25519PublicKeyB64: base64.StdEncoding.EncodeToString(kp.Ed25519Public),
		MLDSA65PublicKeyB64: mldsaB64,
		CreatedAt:           kp.CreatedAt.UTC(),
		Label:               kp.Label,
		RotatedFrom:         kp.RotatedFrom,
	}
}

// Validate parses both public keys in b and checks that KeyID is non-empty and
// matches the recomputed dual-key fingerprint.
func (b PublicKeyBundle) Validate() error {
	if b.KeyID == "" {
		return errors.New("prove: key_id is empty")
	}
	_, _, err := parsePublicKeys(b, true)
	return err
}

func parsePublicKeys(b PublicKeyBundle, requireMLDSA bool) (ed25519.PublicKey, *mldsa.PublicKey, error) {
	if b.Ed25519PublicKeyB64 == "" {
		return nil, nil, errors.New("prove: ed25519_public_key_b64 is empty")
	}
	edRaw, err := base64.StdEncoding.DecodeString(b.Ed25519PublicKeyB64)
	if err != nil {
		return nil, nil, fmt.Errorf("prove: decode ed25519 public key: %w", err)
	}
	if len(edRaw) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("prove: invalid ed25519 public key length %d (want %d)", len(edRaw), ed25519.PublicKeySize)
	}
	edPub := ed25519.PublicKey(edRaw)

	var mldsaPub *mldsa.PublicKey
	if b.MLDSA65PublicKeyB64 == "" {
		if requireMLDSA {
			return nil, nil, errors.New("prove: mldsa65_public_key_b64 is empty")
		}
	} else {
		mldsaRaw, err := base64.StdEncoding.DecodeString(b.MLDSA65PublicKeyB64)
		if err != nil {
			return nil, nil, fmt.Errorf("prove: decode mldsa65 public key: %w", err)
		}
		mldsaPub, err = mldsa.NewPublicKey(mldsa.MLDSA65(), mldsaRaw)
		if err != nil {
			return nil, nil, fmt.Errorf("prove: parse mldsa65 public key: %w", err)
		}
	}

	if b.KeyID != "" {
		wantID := ComputeKeyID(edPub, mldsaPub)
		if b.KeyID != wantID {
			return nil, nil, fmt.Errorf("prove: key_id mismatch: bundle says %s, recomputed %s", b.KeyID, wantID)
		}
	}
	return edPub, mldsaPub, nil
}

// GenerateKeyPair creates a fresh Ed25519 + ML-DSA-65 signing key pair.
func GenerateKeyPair(label string, now time.Time) (*KeyPair, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("prove: generate ed25519 key: %w", err)
	}

	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("prove: generate mldsa65 key: %w", err)
	}
	mldsaPub := mldsaPriv.PublicKey()

	kp := &KeyPair{
		KeyID:          ComputeKeyID(edPub, mldsaPub),
		CreatedAt:      now,
		Label:          label,
		Ed25519Private: edPriv,
		Ed25519Public:  edPub,
		MLDSA65Private: mldsaPriv,
		MLDSA65Public:  mldsaPub,
	}
	return kp, nil
}

func rotationRecordForDigest(r RotationRecord) RotationRecord {
	r.RecordDigest = ""
	r.OldKeySignature = DualSignature{}
	r.NewKeySignature = DualSignature{}
	return r
}

// RotateKeyPair generates a replacement dual key pair linked to prev and emits
// a RotationRecord dual-signed by both prev and the newly generated key pair.
func RotateKeyPair(prev *KeyPair, label string, now time.Time) (*KeyPair, RotationRecord, error) {
	if prev == nil {
		return nil, RotationRecord{}, errors.New("prove: previous key pair is nil")
	}
	if err := validatePrivateKeyPair(prev); err != nil {
		return nil, RotationRecord{}, fmt.Errorf("prove: invalid previous key pair: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	next, err := GenerateKeyPair(label, now)
	if err != nil {
		return nil, RotationRecord{}, err
	}
	next.RotatedFrom = prev.KeyID

	rec := RotationRecord{
		OldKeyID:     prev.KeyID,
		NewKeyID:     next.KeyID,
		NewPublicKey: next.PublicBundle(),
		RotatedAt:    now,
		Label:        label,
	}
	digest, err := bundle.QuantumDigest(rotationRecordForDigest(rec))
	if err != nil {
		return nil, RotationRecord{}, fmt.Errorf("prove: compute rotation digest: %w", err)
	}
	rec.RecordDigest = digest

	oldSig, err := SignDigest(prev, digest, now)
	if err != nil {
		return nil, RotationRecord{}, fmt.Errorf("prove: sign rotation record with previous key: %w", err)
	}
	newSig, err := SignDigest(next, digest, now)
	if err != nil {
		return nil, RotationRecord{}, fmt.Errorf("prove: sign rotation record with new key: %w", err)
	}
	rec.OldKeySignature = oldSig
	rec.NewKeySignature = newSig

	return next, rec, nil
}

// VerifyRotationRecord verifies that rec is intact, links oldPub to
// rec.NewPublicKey, and carries valid dual signatures from both keys.
func VerifyRotationRecord(oldPub PublicKeyBundle, rec RotationRecord, opts VerifyOptions) error {
	if err := oldPub.Validate(); err != nil {
		return fmt.Errorf("prove: invalid old public key: %w", err)
	}
	if err := rec.NewPublicKey.Validate(); err != nil {
		return fmt.Errorf("prove: invalid new public key: %w", err)
	}
	if rec.OldKeyID == "" || rec.OldKeyID != oldPub.KeyID {
		return fmt.Errorf("prove: rotation old_key_id mismatch: record says %q, old key is %s", rec.OldKeyID, oldPub.KeyID)
	}
	if rec.NewKeyID == "" || rec.NewKeyID != rec.NewPublicKey.KeyID {
		return fmt.Errorf("prove: rotation new_key_id mismatch: record says %q, new key is %s", rec.NewKeyID, rec.NewPublicKey.KeyID)
	}
	if rec.NewPublicKey.RotatedFrom != oldPub.KeyID {
		return fmt.Errorf("prove: new public key rotated_from %q does not match old key %q", rec.NewPublicKey.RotatedFrom, oldPub.KeyID)
	}

	wantDigest, err := bundle.QuantumDigest(rotationRecordForDigest(rec))
	if err != nil {
		return fmt.Errorf("prove: recompute rotation digest: %w", err)
	}
	if rec.RecordDigest != wantDigest {
		return fmt.Errorf("prove: rotation record_digest mismatch: record says %s, recomputed %s", rec.RecordDigest, wantDigest)
	}

	oldRes := VerifySignature(oldPub, rec.RecordDigest, rec.OldKeySignature, opts)
	if !oldRes.Valid {
		return fmt.Errorf("prove: rotation old key signature invalid: %v", oldRes.Errors)
	}
	newRes := VerifySignature(rec.NewPublicKey, rec.RecordDigest, rec.NewKeySignature, opts)
	if !newRes.Valid {
		return fmt.Errorf("prove: rotation new key signature invalid: %v", newRes.Errors)
	}
	return nil
}

func validatePrivateKeyPair(kp *KeyPair) error {
	if kp == nil {
		return errors.New("key pair is nil")
	}
	if len(kp.Ed25519Private) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key length %d", len(kp.Ed25519Private))
	}
	if len(kp.Ed25519Public) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length %d", len(kp.Ed25519Public))
	}
	if kp.MLDSA65Private == nil || kp.MLDSA65Public == nil {
		return errors.New("mldsa65 key pair is incomplete")
	}
	wantID := ComputeKeyID(kp.Ed25519Public, kp.MLDSA65Public)
	if kp.KeyID != wantID {
		return fmt.Errorf("key_id mismatch: got %s, want %s", kp.KeyID, wantID)
	}
	return nil
}

type encryptedKeyFileEnvelope struct {
	FormatVersion string `json:"format_version"`
	KeyID         string `json:"key_id"`
	KDF           string `json:"kdf"`
	KDFIterations int    `json:"kdf_iterations"`
	SaltB64       string `json:"salt_b64"`
	Cipher        string `json:"cipher"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

type encryptedKeyPlaintext struct {
	KeyID          string    `json:"key_id"`
	CreatedAt      time.Time `json:"created_at"`
	Label          string    `json:"label,omitempty"`
	RotatedFrom    string    `json:"rotated_from,omitempty"`
	Ed25519SeedB64 string    `json:"ed25519_seed_b64"`
	MLDSA65SeedB64 string    `json:"mldsa65_seed_b64"`
}

// SaveEncryptedKeyFile encrypts kp with passphrase using PBKDF2-HMAC-SHA256
// and AES-256-GCM and writes it atomically to path with 0600 permissions.
func SaveEncryptedKeyFile(path string, kp *KeyPair, passphrase []byte) error {
	if err := validatePrivateKeyPair(kp); err != nil {
		return fmt.Errorf("prove: save encrypted key: %w", err)
	}
	if len(passphrase) == 0 {
		return errors.New("prove: save encrypted key: passphrase must not be empty")
	}

	edSeed := kp.Ed25519Private.Seed()
	mldsaSeed := kp.MLDSA65Private.Bytes()
	defer zeroBytes(edSeed)
	defer zeroBytes(mldsaSeed)

	plain := encryptedKeyPlaintext{
		KeyID:          kp.KeyID,
		CreatedAt:      kp.CreatedAt.UTC(),
		Label:          kp.Label,
		RotatedFrom:    kp.RotatedFrom,
		Ed25519SeedB64: base64.StdEncoding.EncodeToString(edSeed),
		MLDSA65SeedB64: base64.StdEncoding.EncodeToString(mldsaSeed),
	}
	plainBytes, err := json.Marshal(plain)
	if err != nil {
		return fmt.Errorf("prove: marshal key plaintext: %w", err)
	}
	defer zeroBytes(plainBytes)

	salt := make([]byte, keyFileSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("prove: generate salt: %w", err)
	}

	derivedKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, defaultPBKDF2Iterations, keyFileAESKeyBytes)
	if err != nil {
		return fmt.Errorf("prove: derive key encryption key: %w", err)
	}
	defer zeroBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return fmt.Errorf("prove: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("prove: create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("prove: generate GCM nonce: %w", err)
	}

	// FormatVersion and KeyID are explicitly authenticated via GCM AAD.
	// KDF, KDFIterations, and SaltB64 are cryptographically bound into the
	// PBKDF2-derived AES-256-GCM key, and Cipher is fixed to aes-256-gcm.
	// This AAD layout is preserved unchanged for quantum-key/v1 compatibility.
	aad := []byte(keyFileAADPrefix + KeyFileFormatVersion + ":" + kp.KeyID)
	ciphertext := gcm.Seal(nil, nonce, plainBytes, aad)

	env := encryptedKeyFileEnvelope{
		FormatVersion: KeyFileFormatVersion,
		KeyID:         kp.KeyID,
		KDF:           KeyFileKDF,
		KDFIterations: defaultPBKDF2Iterations,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		Cipher:        KeyFileCipher,
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("prove: marshal encrypted key envelope: %w", err)
	}
	encoded = append(encoded, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("prove: create key directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".quantum-key-*")
	if err != nil {
		return fmt.Errorf("prove: create temp key file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("prove: chmod temp key file: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("prove: write temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("prove: close temp key file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("prove: rename key file into place: %w", err)
	}
	cleanup = false
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("prove: set key file permissions: %w", err)
	}
	return nil
}

// LoadEncryptedKeyFile decrypts and reconstructs a KeyPair saved by
// SaveEncryptedKeyFile. It rejects wrong passphrases, tampered envelopes,
// and weak KDF parameters.
func LoadEncryptedKeyFile(path string, passphrase []byte) (*KeyPair, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("prove: load encrypted key: passphrase must not be empty")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("prove: read encrypted key file: %w", err)
	}
	var env encryptedKeyFileEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("prove: parse encrypted key file: %w", err)
	}
	if env.FormatVersion != KeyFileFormatVersion {
		return nil, fmt.Errorf("prove: unsupported key file format %q", env.FormatVersion)
	}
	if env.KeyID == "" {
		return nil, errors.New("prove: key file key_id is empty")
	}
	if env.KDF != KeyFileKDF {
		return nil, fmt.Errorf("prove: unsupported key file KDF %q", env.KDF)
	}
	if env.KDFIterations < minPBKDF2Iterations {
		return nil, fmt.Errorf("prove: key file KDF iterations %d below minimum %d", env.KDFIterations, minPBKDF2Iterations)
	}
	if env.KDFIterations > maxPBKDF2Iterations {
		return nil, fmt.Errorf("prove: key file KDF iterations %d exceeds maximum %d", env.KDFIterations, maxPBKDF2Iterations)
	}
	if env.Cipher != KeyFileCipher {
		return nil, fmt.Errorf("prove: unsupported key file cipher %q", env.Cipher)
	}

	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil || len(salt) < 16 {
		return nil, errors.New("prove: invalid key file salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("prove: decode key file nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return nil, fmt.Errorf("prove: decode key file ciphertext: %w", err)
	}

	derivedKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, env.KDFIterations, keyFileAESKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("prove: derive key decryption key: %w", err)
	}
	defer zeroBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("prove: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("prove: create GCM: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("prove: invalid GCM nonce length %d", len(nonce))
	}

	// FormatVersion and KeyID are authenticated via GCM AAD; KDF, KDFIterations,
	// and SaltB64 are bound through derivedKey, and Cipher is fixed to aes-256-gcm.
	aad := []byte(keyFileAADPrefix + env.FormatVersion + ":" + env.KeyID)
	plainBytes, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("prove: decrypt key file failed (wrong passphrase or tampered file)")
	}
	defer zeroBytes(plainBytes)

	var plain encryptedKeyPlaintext
	if err := json.Unmarshal(plainBytes, &plain); err != nil {
		return nil, fmt.Errorf("prove: decode decrypted key payload: %w", err)
	}

	edSeed, err := base64.StdEncoding.DecodeString(plain.Ed25519SeedB64)
	if err != nil || len(edSeed) != ed25519.SeedSize {
		return nil, errors.New("prove: invalid ed25519 seed in key file")
	}
	defer zeroBytes(edSeed)

	mldsaSeed, err := base64.StdEncoding.DecodeString(plain.MLDSA65SeedB64)
	if err != nil || len(mldsaSeed) != mldsa.PrivateKeySize {
		return nil, errors.New("prove: invalid mldsa65 seed in key file")
	}
	defer zeroBytes(mldsaSeed)

	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	mldsaPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mldsaSeed)
	if err != nil {
		return nil, fmt.Errorf("prove: reconstruct mldsa65 private key: %w", err)
	}
	mldsaPub := mldsaPriv.PublicKey()

	keyID := ComputeKeyID(edPub, mldsaPub)
	if keyID != plain.KeyID || keyID != env.KeyID {
		return nil, fmt.Errorf("prove: reconstructed key_id %s does not match file metadata %s", keyID, env.KeyID)
	}

	return &KeyPair{
		KeyID:          keyID,
		CreatedAt:      plain.CreatedAt.UTC(),
		Label:          plain.Label,
		RotatedFrom:    plain.RotatedFrom,
		Ed25519Private: edPriv,
		Ed25519Public:  edPub,
		MLDSA65Private: mldsaPriv,
		MLDSA65Public:  mldsaPub,
	}, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

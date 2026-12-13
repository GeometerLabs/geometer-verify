// Tests for dual Ed25519 + ML-DSA-65 key generation, key rotation records,
// and passphrase-encrypted key file storage at rest.
package prove

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerateKeyPairAndPublicBundle(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("primary-2026", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if kp.KeyID == "" {
		t.Fatal("expected non-empty KeyID")
	}
	if kp.Label != "primary-2026" {
		t.Fatalf("label = %q, want primary-2026", kp.Label)
	}

	pub := kp.PublicBundle()
	if err := pub.Validate(); err != nil {
		t.Fatalf("PublicBundle.Validate: %v", err)
	}

	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("marshal PublicKeyBundle: %v", err)
	}
	var decoded PublicKeyBundle
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal PublicKeyBundle: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded PublicBundle.Validate: %v", err)
	}

	// Tampering KeyID must fail validation.
	tampered := decoded
	tampered.KeyID = "0000" + decoded.KeyID[4:]
	if err := tampered.Validate(); err == nil {
		t.Fatal("expected Validate to reject mismatched KeyID")
	}
}

func TestRotateKeyPairAndVerifyRotationRecord(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

	oldKP, err := GenerateKeyPair("key-v1", t0)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	newKP, rec, err := RotateKeyPair(oldKP, "key-v2", t1)
	if err != nil {
		t.Fatalf("RotateKeyPair: %v", err)
	}

	if newKP.RotatedFrom != oldKP.KeyID {
		t.Fatalf("RotatedFrom = %q, want %q", newKP.RotatedFrom, oldKP.KeyID)
	}
	if err := VerifyRotationRecord(oldKP.PublicBundle(), rec, VerifyOptions{}); err != nil {
		t.Fatalf("VerifyRotationRecord failed on valid rotation: %v", err)
	}

	// Tamper label in record -> must fail digest check.
	badLabel := rec
	badLabel.Label = "tampered-label"
	if err := VerifyRotationRecord(oldKP.PublicBundle(), badLabel, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyRotationRecord to reject tampered label")
	}

	// Tamper old key signature -> must fail.
	badOldSig := rec
	badOldSig.OldKeySignature.MLDSA65SigB64 = flipOneBase64Byte(t, rec.OldKeySignature.MLDSA65SigB64)
	if err := VerifyRotationRecord(oldKP.PublicBundle(), badOldSig, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyRotationRecord to reject tampered old key ML-DSA-65 signature")
	}

	// Tamper new key signature -> must fail.
	badNewSig := rec
	badNewSig.NewKeySignature.Ed25519SigB64 = flipOneBase64Byte(t, rec.NewKeySignature.Ed25519SigB64)
	if err := VerifyRotationRecord(oldKP.PublicBundle(), badNewSig, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyRotationRecord to reject tampered new key Ed25519 signature")
	}

	// Verify against an unrelated old key -> must fail.
	otherKP, err := GenerateKeyPair("other", t0)
	if err != nil {
		t.Fatalf("GenerateKeyPair other: %v", err)
	}
	if err := VerifyRotationRecord(otherKP.PublicBundle(), rec, VerifyOptions{}); err == nil {
		t.Fatal("expected VerifyRotationRecord to reject wrong old public key")
	}
}

func TestSaveAndLoadEncryptedKeyFile(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 30, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("ops-signer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	keyPath := filepath.Join(t.TempDir(), "keys", "signer.key.json")
	passphrase := []byte("correct-horse-battery-staple-2026!")

	if err := SaveEncryptedKeyFile(keyPath, kp, nil); err == nil {
		t.Fatal("expected empty passphrase to be rejected on save")
	}
	if err := SaveEncryptedKeyFile(keyPath, kp, passphrase); err != nil {
		t.Fatalf("SaveEncryptedKeyFile: %v", err)
	}

	// Verify strict 0600 file permissions.
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file permissions = %04o, want 0600", perm)
	}

	// Load with correct passphrase and verify signing equivalence.
	loaded, err := LoadEncryptedKeyFile(keyPath, passphrase)
	if err != nil {
		t.Fatalf("LoadEncryptedKeyFile: %v", err)
	}
	if loaded.KeyID != kp.KeyID || loaded.Label != kp.Label {
		t.Fatalf("loaded metadata mismatch: got (%s, %s), want (%s, %s)", loaded.KeyID, loaded.Label, kp.KeyID, kp.Label)
	}
	if !bytes.Equal(loaded.Ed25519Public, kp.Ed25519Public) {
		t.Fatal("loaded Ed25519 public key differs")
	}
	if !loaded.MLDSA65Public.Equal(kp.MLDSA65Public) {
		t.Fatal("loaded ML-DSA-65 public key differs")
	}

	sig, err := SignDigest(loaded, "abcd1234", now)
	if err != nil {
		t.Fatalf("SignDigest with loaded key: %v", err)
	}
	res := VerifySignature(kp.PublicBundle(), "abcd1234", sig, VerifyOptions{})
	if !res.Valid {
		t.Fatalf("signature from loaded key failed verification against original public bundle: %v", res.Errors)
	}

	// Wrong passphrase must fail cleanly.
	if _, err := LoadEncryptedKeyFile(keyPath, []byte("wrong-passphrase")); err == nil {
		t.Fatal("expected wrong passphrase to fail decryption")
	}

	// Empty passphrase must fail cleanly.
	if _, err := LoadEncryptedKeyFile(keyPath, nil); err == nil {
		t.Fatal("expected empty passphrase to fail decryption")
	}

	// Tampering key_id in envelope (covered by GCM AAD) must fail decryption.
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal key file: %v", err)
	}
	env["key_id"] = "deadbeef" + kp.KeyID[8:]
	tamperedRaw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatalf("marshal tampered key file: %v", err)
	}
	tamperedPath := filepath.Join(t.TempDir(), "tampered.key.json")
	if err := os.WriteFile(tamperedPath, tamperedRaw, 0o600); err != nil {
		t.Fatalf("write tampered key file: %v", err)
	}
	if _, err := LoadEncryptedKeyFile(tamperedPath, passphrase); err == nil {
		t.Fatal("expected tampered AAD key_id to fail decryption")
	}
}

func flipOneBase64Byte(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty base64 bytes")
	}
	raw[len(raw)/2] ^= 0x01
	return base64.StdEncoding.EncodeToString(raw)
}

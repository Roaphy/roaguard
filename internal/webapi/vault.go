// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/Roaphy/roaguard/internal/secrets"
	"github.com/Roaphy/roaguard/internal/store"
)

// ErrNoKeyConfigured means no local secret key source was configured; serve
// may run read-only but encrypted credential writes are rejected.
var ErrNoKeyConfigured = errors.New("no secret key configured")

// ErrKeyUnavailable wraps key-source failures that must fail closed.
var ErrKeyUnavailable = errors.New("secret key unavailable")

const (
	envelopeVersion = 1
	keyLen          = 32
	nonceLen        = 12 // 96-bit GCM nonce
)

// Vault encrypts target credentials with AES-256-GCM. AAD binds the envelope
// version, key ID, target name, and username so ciphertext cannot be swapped
// between targets or accounts.
type Vault struct {
	key   []byte
	keyID string
	gcm   cipher.AEAD
}

// NewVault builds a Vault from a 32-byte key. The key ID is an HKDF-derived
// fingerprint of the key stored with each credential;
// offline rotation to a new key is a deferred CLI subcommand.
func NewVault(key []byte) (*Vault, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("%w: key must be %d bytes, got %d", ErrKeyUnavailable, keyLen, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	// Key identifier derived with HKDF (public fingerprint stored beside
	// ciphertext to select the decrypting key; rotation is deferred).
	fingerprint, hkdfErr := hkdf.Key(sha256.New, key, []byte("roaguard-credential-key-id-v1"), nil, 8)
	if hkdfErr != nil {
		return nil, fmt.Errorf("derive key id: %w", hkdfErr)
	}
	return &Vault{
		key:   append([]byte(nil), key...),
		keyID: hex.EncodeToString(fingerprint),
		gcm:   gcm,
	}, nil
}

// KeyID returns the fingerprint ID stored with encrypted credentials.
func (v *Vault) KeyID() string { return v.keyID }

// Wipe clears key material held by the vault.
func (v *Vault) Wipe() {
	for i := range v.key {
		v.key[i] = 0
	}
}

func credentialAAD(envelopeVersion int, keyID, targetName, username string) []byte {
	return []byte(fmt.Sprintf("roaguard-cred-v%d|%s|%s|%s", envelopeVersion, keyID, targetName, username))
}

// Encrypt encrypts password for (targetName, username) with a fresh random
// 96-bit nonce.
func (v *Vault) Encrypt(targetName, username, password string) (nonce, ciphertext []byte, err error) {
	nonce = make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("read nonce: %w", err)
	}
	ciphertext = v.gcm.Seal(nil, nonce, []byte(password), credentialAAD(envelopeVersion, v.keyID, targetName, username))
	return nonce, ciphertext, nil
}

// Decrypt reverses Encrypt. It fails closed on key mismatch (rotation is
// deferred) or any AAD mismatch such as a swapped target/username.
func (v *Vault) Decrypt(rec store.CredentialRecord, username string) (string, error) {
	if rec.KeyID != v.keyID {
		return "", fmt.Errorf("%w: credential key_id %q does not match configured key", ErrKeyUnavailable, rec.KeyID)
	}
	if len(rec.Nonce) != nonceLen {
		return "", fmt.Errorf("%w: credential nonce has invalid length", ErrKeyUnavailable)
	}
	plain, err := v.gcm.Open(nil, rec.Nonce, rec.Ciphertext, credentialAAD(envelopeVersion, rec.KeyID, rec.TargetName, username))
	if err != nil {
		return "", fmt.Errorf("%w: decrypt credential for target %q", ErrKeyUnavailable, rec.TargetName)
	}
	out := string(plain)
	for i := range plain {
		plain[i] = 0
	}
	return out, nil
}

// ResolveSecretKey loads the 32-byte server key from, in order: the explicit
// file flag, ROAGUARD_SECRET_KEY_FILE, ROAGUARD_SECRET_KEY (base64), then a
// vault:// reference (flag or ROAGUARD_SECRET_KEY_VAULT_REF) resolved through
// the secrets provider. It returns configured=false and ErrNoKeyConfigured
// when no source is set; any configured-but-invalid source fails closed.
func ResolveSecretKey(fileFlag, vaultRefFlag string, lookup func(string) (string, bool)) ([]byte, bool, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	filePath := fileFlag
	if filePath == "" {
		filePath, _ = lookup("ROAGUARD_SECRET_KEY_FILE")
	}
	if filePath != "" {
		key, err := readKeyFile(filePath)
		return key, true, err
	}
	if envVal, ok := lookup("ROAGUARD_SECRET_KEY"); ok && envVal != "" {
		key, err := decodeEnvKey(envVal)
		return key, true, err
	}
	vaultRef := vaultRefFlag
	if vaultRef == "" {
		vaultRef, _ = lookup("ROAGUARD_SECRET_KEY_VAULT_REF")
	}
	if vaultRef != "" {
		ref, err := parseVaultRef(vaultRef)
		if err != nil {
			return nil, true, err
		}
		resolver := secrets.Resolver{Vault: secrets.VaultProvider{}}
		val, err := resolver.Vault.Resolve(context.Background(), ref)
		if err != nil {
			return nil, true, fmt.Errorf("%w (vault backend unavailable in this build): %w", ErrKeyUnavailable, err)
		}
		key := []byte(val.Reveal())
		if len(key) != keyLen {
			return nil, true, fmt.Errorf("%w: vault secret key must be %d bytes", ErrKeyUnavailable, keyLen)
		}
		return key, true, nil
	}
	return nil, false, ErrNoKeyConfigured
}

func parseVaultRef(ref string) (secrets.Ref, error) {
	target, ok := strings.CutPrefix(ref, "vault://")
	if !ok || target == "" || strings.ContainsAny(target, " \t\r\n") {
		return secrets.Ref{}, fmt.Errorf("%w: secret key vault reference must be vault://<path>", ErrKeyUnavailable)
	}
	return secrets.Ref{Kind: secrets.KindVault, Target: target}, nil
}

func decodeEnvKey(envVal string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if key, err := enc.DecodeString(strings.TrimSpace(envVal)); err == nil {
			if len(key) != keyLen {
				return nil, fmt.Errorf("%w: ROAGUARD_SECRET_KEY must decode to %d bytes, got %d", ErrKeyUnavailable, keyLen, len(key))
			}
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: ROAGUARD_SECRET_KEY is not valid base64", ErrKeyUnavailable)
}

// readKeyFile reads a strict key file: regular, non-symlink, mode 0600 on
// Unix, exactly 32 bytes (optional trailing newline tolerated).
func readKeyFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat secret key file: %w", ErrKeyUnavailable, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: secret key file must not be a symlink", ErrKeyUnavailable)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: secret key file must be a regular file", ErrKeyUnavailable)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("%w: secret key file permissions %04o, want 0600", ErrKeyUnavailable, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read secret key file: %w", ErrKeyUnavailable, err)
	}
	key := []byte(strings.TrimRight(string(data), "\r\n"))
	if len(key) != keyLen {
		return nil, fmt.Errorf("%w: secret key file must contain %d bytes, got %d", ErrKeyUnavailable, keyLen, len(key))
	}
	return key, nil
}

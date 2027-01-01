// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// DefaultPasswordIterations is the PBKDF2-HMAC-SHA-256 iteration floor for
// admin passwords (approved M5a amendment).
const DefaultPasswordIterations = 600_000

const (
	passwordScheme  = "pbkdf2-sha256"
	passwordSaltLen = 16
	passwordHashLen = 32
)

// HashPassword hashes pw in self-describing format
// pbkdf2-sha256$<iterations>$<salt>$<hash> with >= 600,000 iterations.
func HashPassword(password string) (string, error) {
	return HashPasswordWithIterations(password, DefaultPasswordIterations)
}

// HashPasswordWithIterations is the configurable internal form. Production
// callers use HashPassword; tests may use a lower count for speed.
func HashPasswordWithIterations(password string, iterations int) (string, error) {
	if iterations < 1 {
		return "", fmt.Errorf("pbkdf2 iterations must be positive")
	}
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("read password salt: %w", err)
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt, iterations, passwordHashLen)
	if err != nil {
		return "", fmt.Errorf("derive password hash: %w", err)
	}
	return strings.Join([]string{
		passwordScheme,
		strconv.Itoa(iterations),
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(hash),
	}, "$"), nil
}

// VerifyPassword checks pw against a self-describing encoded hash using a
// constant-time comparison.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != passwordScheme {
		return false, fmt.Errorf("unsupported password hash format")
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 {
		return false, fmt.Errorf("invalid password hash iteration count")
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return false, fmt.Errorf("decode password salt: %w", err)
	}
	want, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return false, fmt.Errorf("decode password hash: %w", err)
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	if err != nil {
		return false, fmt.Errorf("derive password hash: %w", err)
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

func randomTokenString(nbytes int) (string, error) {
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randomIDHex(nbytes int) (string, error) {
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// hashSecret returns the hex SHA-256 of a token/session string. Only this
// hash is ever stored.
func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

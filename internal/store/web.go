// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"time"
)

// AdminRecord is the single local web-console administrator. PasswordHash is
// a self-describing PBKDF2-HMAC-SHA-256 string; never a plaintext password.
type AdminRecord struct {
	Username     string
	PasswordHash string
	CreatedAt    time.Time
}

// SessionRecord stores only hashes of the session ID and CSRF token.
type SessionRecord struct {
	SessionHash string
	Admin       string
	CSRFHash    string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastSeenAt  time.Time
}

// APITokenRecord stores only the SHA-256 hash and display prefix of a bearer
// token; the raw token is shown once at creation and never stored.
type APITokenRecord struct {
	ID         string
	Label      string
	TokenHash  string
	Prefix     string
	CreatedAt  time.Time
	LastUsedAt time.Time
	Revoked    bool
}

// CredentialRecord is an AES-256-GCM encrypted target password. Ciphertext
// includes the GCM tag; Nonce is a fresh 12-byte random value per encryption.
type CredentialRecord struct {
	TargetName string
	KeyID      string
	Nonce      []byte
	Ciphertext []byte
	UpdatedAt  time.Time
}

// --- MemStore implementations of the M5a web state ---

func (m *MemStore) CreateAdmin(_ context.Context, admin AdminRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.admins == nil {
		m.admins = make(map[string]AdminRecord)
	}
	if _, exists := m.admins[admin.Username]; exists {
		return fmt.Errorf("admin %q already exists", admin.Username)
	}
	m.admins[admin.Username] = admin
	return nil
}

func (m *MemStore) GetAdmin(_ context.Context, username string) (AdminRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.admins[username]
	if !ok {
		return AdminRecord{}, ErrNotFound
	}
	return rec, nil
}

func (m *MemStore) CreateSession(_ context.Context, sess SessionRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions == nil {
		m.sessions = make(map[string]SessionRecord)
	}
	m.sessions[sess.SessionHash] = sess
	return nil
}

func (m *MemStore) GetSession(_ context.Context, sessionHash string) (SessionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.sessions[sessionHash]
	if !ok {
		return SessionRecord{}, ErrNotFound
	}
	return rec, nil
}

func (m *MemStore) DeleteSession(_ context.Context, sessionHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, sessionHash)
	return nil
}

func (m *MemStore) CreateAPIToken(_ context.Context, tok APITokenRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.apiTokens == nil {
		m.apiTokens = make(map[string]APITokenRecord)
	}
	m.apiTokens[tok.ID] = tok
	return nil
}

func (m *MemStore) GetAPITokenByHash(_ context.Context, tokenHash string) (APITokenRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, tok := range m.apiTokens {
		if tok.TokenHash == tokenHash {
			return tok, nil
		}
	}
	return APITokenRecord{}, ErrNotFound
}

func (m *MemStore) RevokeAPIToken(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.apiTokens[id]
	if !ok {
		return ErrNotFound
	}
	tok.Revoked = true
	m.apiTokens[id] = tok
	return nil
}

func (m *MemStore) TouchAPIToken(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.apiTokens[id]
	if ok {
		tok.LastUsedAt = at
		m.apiTokens[id] = tok
	}
	return nil
}

func (m *MemStore) UpsertCredential(_ context.Context, cred CredentialRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.credentials == nil {
		m.credentials = make(map[string]CredentialRecord)
	}
	copied := cred
	copied.Nonce = append([]byte(nil), cred.Nonce...)
	copied.Ciphertext = append([]byte(nil), cred.Ciphertext...)
	m.credentials[cred.TargetName] = copied
	return nil
}

func (m *MemStore) GetCredential(_ context.Context, targetName string) (CredentialRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.credentials[targetName]
	if !ok {
		return CredentialRecord{}, ErrNotFound
	}
	rec.Nonce = append([]byte(nil), rec.Nonce...)
	rec.Ciphertext = append([]byte(nil), rec.Ciphertext...)
	return rec, nil
}

func (m *MemStore) DeleteCredential(_ context.Context, targetName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.credentials, targetName)
	return nil
}

func (m *MemStore) HasCredentials(_ context.Context) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.credentials) > 0, nil
}

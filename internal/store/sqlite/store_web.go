// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Roaphy/roaguard/internal/store"
)

// CreateAdmin inserts the single local administrator.
func (s *Store) CreateAdmin(ctx context.Context, admin store.AdminRecord) error {
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO web_admins(username, password_hash, created_at) VALUES (?, ?, ?)`,
		admin.Username, admin.PasswordHash, formatTime(admin.CreatedAt))
	if err != nil {
		return fmt.Errorf("create admin: %w", err)
	}
	return nil
}

// GetAdmin returns the administrator or store.ErrNotFound.
func (s *Store) GetAdmin(ctx context.Context, username string) (store.AdminRecord, error) {
	var rec store.AdminRecord
	var created string
	err := s.reader.QueryRowContext(ctx,
		`SELECT username, password_hash, created_at FROM web_admins WHERE username = ?`, username,
	).Scan(&rec.Username, &rec.PasswordHash, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return store.AdminRecord{}, store.ErrNotFound
	}
	if err != nil {
		return store.AdminRecord{}, fmt.Errorf("get admin: %w", err)
	}
	parsed, parseErr := parseTime(created)
	if parseErr != nil {
		return store.AdminRecord{}, parseErr
	}
	rec.CreatedAt = parsed
	return rec, nil
}

// CreateSession inserts a hashed session record.
func (s *Store) CreateSession(ctx context.Context, sess store.SessionRecord) error {
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO web_sessions(session_hash, admin, csrf_hash, created_at, expires_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		sess.SessionHash, sess.Admin, sess.CSRFHash,
		formatTime(sess.CreatedAt), formatTime(sess.ExpiresAt), formatTime(sess.LastSeenAt))
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

// GetSession returns a session by its hash or store.ErrNotFound.
func (s *Store) GetSession(ctx context.Context, sessionHash string) (store.SessionRecord, error) {
	var rec store.SessionRecord
	var created, expires, seen string
	err := s.reader.QueryRowContext(ctx,
		`SELECT session_hash, admin, csrf_hash, created_at, expires_at, last_seen_at
		 FROM web_sessions WHERE session_hash = ?`, sessionHash,
	).Scan(&rec.SessionHash, &rec.Admin, &rec.CSRFHash, &created, &expires, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return store.SessionRecord{}, store.ErrNotFound
	}
	if err != nil {
		return store.SessionRecord{}, fmt.Errorf("get session: %w", err)
	}
	for _, item := range []struct {
		raw string
		dst *time.Time
	}{{created, &rec.CreatedAt}, {expires, &rec.ExpiresAt}, {seen, &rec.LastSeenAt}} {
		parsed, parseErr := parseTime(item.raw)
		if parseErr != nil {
			return store.SessionRecord{}, parseErr
		}
		*item.dst = parsed
	}
	return rec, nil
}

// DeleteSession removes a session by hash.
func (s *Store) DeleteSession(ctx context.Context, sessionHash string) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM web_sessions WHERE session_hash = ?`, sessionHash)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// CreateAPIToken inserts a hashed API token record.
func (s *Store) CreateAPIToken(ctx context.Context, tok store.APITokenRecord) error {
	revoked := 0
	if tok.Revoked {
		revoked = 1
	}
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO api_tokens(id, label, token_hash, prefix, created_at, last_used_at, revoked)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.Label, tok.TokenHash, tok.Prefix, formatTime(tok.CreatedAt), formatTime(tok.LastUsedAt), revoked)
	if err != nil {
		return fmt.Errorf("create api token: %w", err)
	}
	return nil
}

// GetAPITokenByHash returns a token by hash or store.ErrNotFound.
func (s *Store) GetAPITokenByHash(ctx context.Context, tokenHash string) (store.APITokenRecord, error) {
	var rec store.APITokenRecord
	var created, lastUsed string
	var revoked int
	err := s.reader.QueryRowContext(ctx,
		`SELECT id, label, token_hash, prefix, created_at, last_used_at, revoked
		 FROM api_tokens WHERE token_hash = ?`, tokenHash,
	).Scan(&rec.ID, &rec.Label, &rec.TokenHash, &rec.Prefix, &created, &lastUsed, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return store.APITokenRecord{}, store.ErrNotFound
	}
	if err != nil {
		return store.APITokenRecord{}, fmt.Errorf("get api token: %w", err)
	}
	rec.Revoked = revoked != 0
	if created != "" {
		parsed, parseErr := parseTime(created)
		if parseErr != nil {
			return store.APITokenRecord{}, parseErr
		}
		rec.CreatedAt = parsed
	}
	if lastUsed != "" && lastUsed != formatTime(time.Time{}) {
		parsed, parseErr := parseTime(lastUsed)
		if parseErr != nil {
			return store.APITokenRecord{}, parseErr
		}
		rec.LastUsedAt = parsed
	}
	return rec, nil
}

// RevokeAPIToken marks a token revoked.
func (s *Store) RevokeAPIToken(ctx context.Context, id string) error {
	res, err := s.writer.ExecContext(ctx, `UPDATE api_tokens SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// TouchAPIToken records last use.
func (s *Store) TouchAPIToken(ctx context.Context, id string, at time.Time) error {
	_, err := s.writer.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, formatTime(at), id)
	if err != nil {
		return fmt.Errorf("touch api token: %w", err)
	}
	return nil
}

// UpsertCredential stores an encrypted target credential.
func (s *Store) UpsertCredential(ctx context.Context, cred store.CredentialRecord) error {
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO target_credentials(target_name, key_id, nonce, ciphertext, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(target_name) DO UPDATE SET
		   key_id = excluded.key_id, nonce = excluded.nonce,
		   ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
		cred.TargetName, cred.KeyID, cred.Nonce, cred.Ciphertext, formatTime(cred.UpdatedAt))
	if err != nil {
		return fmt.Errorf("upsert credential: %w", err)
	}
	return nil
}

// GetCredential returns an encrypted credential or store.ErrNotFound.
func (s *Store) GetCredential(ctx context.Context, targetName string) (store.CredentialRecord, error) {
	var rec store.CredentialRecord
	var updated string
	err := s.reader.QueryRowContext(ctx,
		`SELECT target_name, key_id, nonce, ciphertext, updated_at
		 FROM target_credentials WHERE target_name = ?`, targetName,
	).Scan(&rec.TargetName, &rec.KeyID, &rec.Nonce, &rec.Ciphertext, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return store.CredentialRecord{}, store.ErrNotFound
	}
	if err != nil {
		return store.CredentialRecord{}, fmt.Errorf("get credential: %w", err)
	}
	parsed, parseErr := parseTime(updated)
	if parseErr != nil {
		return store.CredentialRecord{}, parseErr
	}
	rec.UpdatedAt = parsed
	return rec, nil
}

// DeleteCredential removes an encrypted credential.
func (s *Store) DeleteCredential(ctx context.Context, targetName string) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM target_credentials WHERE target_name = ?`, targetName)
	if err != nil {
		return fmt.Errorf("delete credential: %w", err)
	}
	return nil
}

// HasCredentials reports whether any encrypted credential exists.
func (s *Store) HasCredentials(ctx context.Context) (bool, error) {
	var n int
	err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM target_credentials`).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("count credentials: %w", err)
	}
	return n > 0, nil
}

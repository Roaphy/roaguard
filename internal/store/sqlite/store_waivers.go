// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/Roaphy/roaguard/internal/store"
)

// CreateWaiver inserts a new waiver record.
func (s *Store) CreateWaiver(ctx context.Context, waiver store.WaiverRecord) error {
	if waiver.ID == "" {
		return errors.New("waiver id is required")
	}
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO waivers(id, target, check_id, owner, reason, expires_at, created_at, created_by)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		waiver.ID, waiver.Target, waiver.CheckID, waiver.Owner, waiver.Reason,
		formatTime(waiver.ExpiresAt), formatTime(waiver.CreatedAt), waiver.CreatedBy)
	if err != nil {
		return fmt.Errorf("create waiver: %w", err)
	}
	return nil
}

// ListWaivers returns all waivers sorted by target, check ID, expiry, then ID.
func (s *Store) ListWaivers(ctx context.Context) ([]store.WaiverRecord, error) {
	rows, err := s.reader.QueryContext(ctx,
		`SELECT id, target, check_id, owner, reason, expires_at, created_at, created_by FROM waivers`)
	if err != nil {
		return nil, fmt.Errorf("list waivers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]store.WaiverRecord, 0)
	for rows.Next() {
		var rec store.WaiverRecord
		var expiresRaw, createdRaw string
		if scanErr := rows.Scan(&rec.ID, &rec.Target, &rec.CheckID, &rec.Owner, &rec.Reason,
			&expiresRaw, &createdRaw, &rec.CreatedBy); scanErr != nil {
			return nil, fmt.Errorf("scan waiver row: %w", scanErr)
		}
		expiresAt, parseErr := parseTime(expiresRaw)
		if parseErr != nil {
			return nil, fmt.Errorf("parse waiver expires_at: %w", parseErr)
		}
		createdAt, parseErr := parseTime(createdRaw)
		if parseErr != nil {
			return nil, fmt.Errorf("parse waiver created_at: %w", parseErr)
		}
		rec.ExpiresAt = expiresAt
		rec.CreatedAt = createdAt
		out = append(out, rec)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("list waivers rows: %w", rowsErr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].CheckID != out[j].CheckID {
			return out[i].CheckID < out[j].CheckID
		}
		if !out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ExpiresAt.Before(out[j].ExpiresAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// DeleteWaiver removes a waiver by ID, returning store.ErrNotFound when absent.
func (s *Store) DeleteWaiver(ctx context.Context, id string) error {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM waivers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete waiver: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

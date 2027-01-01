// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"sort"
)

// CreateWaiver inserts a new waiver into the in-memory store.
func (m *MemStore) CreateWaiver(_ context.Context, waiver WaiverRecord) error {
	if waiver.ID == "" {
		return fmt.Errorf("waiver id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.waivers == nil {
		m.waivers = make(map[string]WaiverRecord)
	}
	if _, exists := m.waivers[waiver.ID]; exists {
		return fmt.Errorf("waiver %q already exists", waiver.ID)
	}
	m.waivers[waiver.ID] = waiver
	return nil
}

// ListWaivers returns all waivers sorted by target, check ID, expiry, then ID.
func (m *MemStore) ListWaivers(_ context.Context) ([]WaiverRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]WaiverRecord, 0, len(m.waivers))
	for _, w := range m.waivers {
		out = append(out, w)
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

// DeleteWaiver removes a waiver by ID, returning ErrNotFound when absent.
func (m *MemStore) DeleteWaiver(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.waivers[id]; !ok {
		return ErrNotFound
	}
	delete(m.waivers, id)
	return nil
}

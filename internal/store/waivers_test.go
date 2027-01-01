// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMemStoreWaiverCRUD(t *testing.T) {
	ctx := context.Background()
	mem := NewMemStore(nil)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	records := []WaiverRecord{
		{ID: "b", Target: "db2", CheckID: "RG-MY-001", Owner: "o", Reason: "r", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		{ID: "a", Target: "db1", CheckID: "RG-MY-001", Owner: "o", Reason: "r", ExpiresAt: now.Add(2 * time.Hour), CreatedAt: now},
	}
	for _, rec := range records {
		if err := mem.CreateWaiver(ctx, rec); err != nil {
			t.Fatalf("create %s: %v", rec.ID, err)
		}
	}
	if err := mem.CreateWaiver(ctx, records[0]); err == nil {
		t.Fatal("duplicate waiver id accepted")
	}
	listed, err := mem.ListWaivers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].Target != "db1" || listed[1].Target != "db2" {
		t.Fatalf("listed waivers = %+v", listed)
	}
	if err := mem.DeleteWaiver(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := mem.DeleteWaiver(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing waiver error = %v, want ErrNotFound", err)
	}
}

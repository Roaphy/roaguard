// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/store"
)

func TestV1ToV3WaiverMigrationAndCRUD(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(tempSQLiteDir(t), "v2.db")
	seedV1Database(t, path)
	st, err := Open(path, nil)
	if err != nil {
		t.Fatalf("open seeded db: %v", err)
	}
	defer func() { _ = st.Close() }()

	if got := queryInt(t, st.writer, "PRAGMA user_version"); got != schemaVersion {
		t.Fatalf("user_version = %d, want %d", got, schemaVersion)
	}
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	waiver := store.WaiverRecord{
		ID: "waiver-1", Target: "db1", CheckID: "RG-MY-TLS-001",
		Owner: "dba-team", Reason: "accepted risk until next maintenance",
		ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now, CreatedBy: "admin",
	}
	if err = st.CreateWaiver(ctx, waiver); err != nil {
		t.Fatalf("create waiver: %v", err)
	}
	waivers, err := st.ListWaivers(ctx)
	if err != nil {
		t.Fatalf("list waivers: %v", err)
	}
	if len(waivers) != 1 || waivers[0].ID != "waiver-1" || waivers[0].Owner != "dba-team" ||
		waivers[0].CheckID != "RG-MY-TLS-001" || !waivers[0].ExpiresAt.Equal(waiver.ExpiresAt) {
		t.Fatalf("listed waivers = %+v", waivers)
	}
	if err = st.DeleteWaiver(ctx, "waiver-1"); err != nil {
		t.Fatalf("delete waiver: %v", err)
	}
	if err = st.DeleteWaiver(ctx, "waiver-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
	// Existing scans and the audit chain still verify after the v3 migration.
	if err = st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain after waiver CRUD: %v", err)
	}
	if _, err = st.GetScan(ctx, "scan-v1-1"); err != nil {
		t.Fatalf("migrated scan missing: %v", err)
	}
}

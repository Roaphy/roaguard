// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
)

func TestMemStoreRedactsAndChainsAudit(t *testing.T) {
	ctx := context.Background()
	st := NewMemStore([]byte("test-hmac-key"))

	if err := st.UpsertTarget(ctx, TargetRecord{Name: "db1", Engine: "mysql", Host: "db1.internal", Port: 3306, Mode: core.ModeDefault}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if err := st.SaveScan(ctx, ScanRecord{ScanID: "scan-1", RoaguardVersion: "0.0.0-dev", StartedAt: now, FinishedAt: now}); err != nil {
		t.Fatal(err)
	}
	err := st.SaveFindings(ctx, "scan-1", []core.Finding{
		{
			CheckID:  "RG-MY-AUTH-001",
			Target:   "db1",
			Title:    "No empty password",
			Severity: core.SeverityCritical,
			Domain:   "authentication",
			Kind:     core.KindConfig,
			Status:   core.StatusFail,
			RedactedEvidence: []map[string]any{
				{
					"account":               "root@%",
					"authentication_string": "$A$005$CANARY_STORE_MYSQL",
					"rolpassword":           "SCRAM-SHA-256$4096:CANARY_STORE_PG",
					"note":                  "postgres://u:CANARY_STORE_URI@host/db",
				},
			},
			Remediation: "Set a strong password.",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.ListFindings(ctx, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"authentication_string", "rolpassword", "CANARY_STORE_MYSQL", "CANARY_STORE_PG", "CANARY_STORE_URI"} {
		if strings.Contains(string(blob), banned) {
			t.Fatalf("sensitive data %q persisted in store: %s", banned, string(blob))
		}
	}

	if _, err = st.AppendAuditEvent(ctx, AuditEvent{Timestamp: now, Actor: "cli", Action: "scan.start", Detail: "scan-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.AppendAuditEvent(ctx, AuditEvent{Timestamp: now.Add(time.Second), Actor: "cli", Action: "scan.finish", Detail: "scan-1"}); err != nil {
		t.Fatal(err)
	}
	if err = st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("VerifyAuditChain failed on clean log: %v", err)
	}
	st.TamperAuditDetailForTest(0, "tampered")
	if err = st.VerifyAuditChain(ctx); err == nil {
		t.Fatal("expected VerifyAuditChain to detect tampering")
	}
}

func TestMemStoreConcurrency(t *testing.T) {
	ctx := context.Background()
	st := NewMemStore(nil)
	var wg sync.WaitGroup
	errCh := make(chan error, 12)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				scanID := fmt.Sprintf("w%d-%d", id, i)
				if err := st.SaveScan(ctx, ScanRecord{ScanID: scanID, StartedAt: time.Now().UTC()}); err != nil {
					errCh <- err
					return
				}
				if _, err := st.AppendAuditEvent(ctx, AuditEvent{Timestamp: time.Now().UTC(), Actor: "worker", Action: "write", Detail: scanID}); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if _, err := st.ListScans(ctx); err != nil {
					errCh <- err
					return
				}
				if _, err := st.ListAuditEvents(ctx); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent store error: %v", err)
	}
	if err := st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("VerifyAuditChain after concurrency: %v", err)
	}
}

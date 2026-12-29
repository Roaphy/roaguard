// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// ComputeAuditHash computes the chain hash linking prevHash with ev.
// Uses HMAC-SHA256 when hmacKey is non-empty, otherwise SHA-256.
func ComputeAuditHash(hmacKey []byte, prevHash string, ev AuditEvent) string {
	payload := fmt.Sprintf("%s|%d|%s|%s|%s|%s|%s",
		prevHash,
		ev.Seq,
		ev.Timestamp.UTC().Format(time.RFC3339Nano),
		ev.Actor,
		ev.Action,
		ev.SourceIP,
		ev.Detail,
	)
	if len(hmacKey) > 0 {
		mac := hmac.New(sha256.New, hmacKey)
		_, _ = mac.Write([]byte(payload))
		return hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// VerifyAuditEvents checks sequential linkage and hash integrity across events.
func VerifyAuditEvents(hmacKey []byte, events []AuditEvent) error {
	prev := ""
	for i, ev := range events {
		expectedSeq := int64(i + 1)
		if ev.Seq != expectedSeq {
			return fmt.Errorf("audit chain gap at index %d: seq=%d want=%d", i, ev.Seq, expectedSeq)
		}
		if ev.PrevHash != prev {
			return fmt.Errorf("audit chain broken prev_hash at seq %d", ev.Seq)
		}
		want := ComputeAuditHash(hmacKey, prev, ev)
		if !hmac.Equal([]byte(ev.EventHash), []byte(want)) {
			return fmt.Errorf("audit chain hash mismatch at seq %d", ev.Seq)
		}
		prev = ev.EventHash
	}
	return nil
}

// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Roaphy/roaguard/internal/store"
)

var waiverCheckIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

const (
	maxWaiverOwner  = 128
	maxWaiverReason = 1000
)

type waiverInput struct {
	Target    string `json:"target"`
	CheckID   string `json:"check_id"`
	Owner     string `json:"owner"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at"`
}

type waiverJSON struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	CheckID   string    `json:"check_id"`
	Owner     string    `json:"owner"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	Active    bool      `json:"active"`
}

func waiverToJSON(w store.WaiverRecord, now time.Time) waiverJSON {
	return waiverJSON{
		ID: w.ID, Target: w.Target, CheckID: w.CheckID, Owner: w.Owner, Reason: w.Reason,
		ExpiresAt: w.ExpiresAt.UTC(), CreatedAt: w.CreatedAt.UTC(), CreatedBy: w.CreatedBy,
		Active: now.Before(w.ExpiresAt),
	}
}

// parseWaiverExpiry accepts RFC3339 timestamps or calendar dates (YYYY-MM-DD).
// A date-only expiry is active through the whole UTC day and expires at
// 00:00 UTC the next day.
func parseWaiverExpiry(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("expires_at is required")
	}
	if len(raw) == len("2006-01-02") {
		day, err := time.Parse("2006-01-02", raw)
		if err != nil {
			return time.Time{}, errors.New("expires_at must be YYYY-MM-DD or RFC3339")
		}
		return time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1), nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errors.New("expires_at must be YYYY-MM-DD or RFC3339")
	}
	return parsed.UTC(), nil
}

func (s *Server) handleListWaivers(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	waivers, err := s.cfg.Store.ListWaivers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	now := s.now()
	out := make([]waiverJSON, 0, len(waivers))
	for _, waiver := range waivers {
		out = append(out, waiverToJSON(waiver, now))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateWaiver(w http.ResponseWriter, r *http.Request, info *authInfo) {
	var in waiverInput
	if err := decodeJSON(r, maxBodyBytes, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	now := s.now()
	target := strings.TrimSpace(in.Target)
	checkID := strings.TrimSpace(in.CheckID)
	owner := strings.TrimSpace(in.Owner)
	reason := strings.TrimSpace(in.Reason)
	switch {
	case target == "" || !targetNameRe.MatchString(target):
		writeError(w, http.StatusBadRequest, "bad_request", "valid target is required")
		return
	case checkID == "" || !waiverCheckIDRe.MatchString(checkID):
		writeError(w, http.StatusBadRequest, "bad_request", "valid check_id is required")
		return
	case owner == "" || len(owner) > maxWaiverOwner:
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("owner is required (max %d characters)", maxWaiverOwner))
		return
	case reason == "" || len(reason) > maxWaiverReason:
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("reason is required (max %d characters)", maxWaiverReason))
		return
	}
	expiresAt, err := parseWaiverExpiry(in.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !expiresAt.After(now) {
		writeError(w, http.StatusBadRequest, "bad_request", "expires_at must be in the future")
		return
	}
	if _, terr := s.getTarget(r.Context(), target); terr != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "target not found: "+target)
		return
	}
	existing, err := s.cfg.Store.ListWaivers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	for _, waiver := range existing {
		if waiver.Target == target && waiver.CheckID == checkID && now.Before(waiver.ExpiresAt) {
			writeError(w, http.StatusConflict, "conflict", "an active waiver already exists for this target and check")
			return
		}
	}
	id, err := randomIDHex(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	rec := store.WaiverRecord{
		ID: "waiver-" + id, Target: target, CheckID: checkID, Owner: owner, Reason: reason,
		ExpiresAt: expiresAt, CreatedAt: now, CreatedBy: info.Username,
	}
	if err := s.cfg.Store.CreateWaiver(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "waiver.create", fmt.Sprintf(
		"waiver=%s target=%s check=%s owner=%s expires_at=%s reason=%q",
		rec.ID, rec.Target, rec.CheckID, rec.Owner, rec.ExpiresAt.Format(time.RFC3339), rec.Reason,
	))
	writeJSON(w, http.StatusCreated, waiverToJSON(rec, now))
}

func (s *Server) handleDeleteWaiver(w http.ResponseWriter, r *http.Request, info *authInfo) {
	id := r.PathValue("id")
	waivers, err := s.cfg.Store.ListWaivers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	var found *store.WaiverRecord
	for i := range waivers {
		if waivers[i].ID == id {
			found = &waivers[i]
			break
		}
	}
	if found == nil {
		writeError(w, http.StatusNotFound, "not_found", "waiver not found")
		return
	}
	if err := s.cfg.Store.DeleteWaiver(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "waiver not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "waiver.delete", fmt.Sprintf(
		"waiver=%s target=%s check=%s owner=%s expires_at=%s",
		found.ID, found.Target, found.CheckID, found.Owner, found.ExpiresAt.Format(time.RFC3339),
	))
	w.WriteHeader(http.StatusNoContent)
}

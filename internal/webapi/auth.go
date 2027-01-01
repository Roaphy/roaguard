// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/Roaphy/roaguard/internal/store"
)

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) adminExists() bool {
	_, err := s.cfg.Store.GetAdmin(s.rootCtx, adminUsername)
	return err == nil
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{"setup_required": !s.adminExists(), "authenticated": false}
	if info, err := s.authenticate(r); err == nil {
		body["authenticated"] = true
		body["username"] = info.Username
	}
	writeJSON(w, http.StatusOK, body)
}

type setupRequest struct {
	SetupToken string `json:"setup_token"`
	Password   string `json:"password"`
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if rejectSecretQuery(w, r) {
		return
	}
	ip := clientIP(r)
	key := ip + "|setup"
	if s.limiter.blocked(key, s.now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	var req setupRequest
	if err := decodeJSON(r, 0, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	if s.adminExists() {
		writeError(w, http.StatusConflict, "setup_complete", "admin already exists")
		return
	}
	s.mu.Lock()
	valid := s.setupHash != "" && s.now().Before(s.setupExpiry) &&
		subtle.ConstantTimeCompare([]byte(hashSecret(req.SetupToken)), []byte(s.setupHash)) == 1
	if valid {
		s.setupHash = ""
		s.setupRaw = ""
	}
	s.mu.Unlock()
	if !valid || len(req.Password) < 8 {
		s.limiter.fail(key, s.now())
		s.audit(r.Context(), adminUsername, "auth.setup.failure", ip, "outcome=failure")
		writeError(w, http.StatusUnauthorized, "invalid_setup", "invalid setup token or password")
		return
	}
	hash, err := HashPasswordWithIterations(req.Password, s.cfg.PasswordIterations)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if err := s.cfg.Store.CreateAdmin(r.Context(), store.AdminRecord{
		Username: adminUsername, PasswordHash: hash, CreatedAt: s.now(),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.audit(r.Context(), adminUsername, "auth.setup", ip, "outcome=success")
	writeJSON(w, http.StatusCreated, map[string]any{"username": adminUsername})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if rejectSecretQuery(w, r) {
		return
	}
	var req loginRequest
	if err := decodeJSON(r, 0, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	ip := clientIP(r)
	key := ip + "|" + req.Username
	if s.limiter.blocked(key, s.now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	admin, err := s.cfg.Store.GetAdmin(r.Context(), req.Username)
	ok := false
	if err == nil {
		verified, verr := VerifyPassword(req.Password, admin.PasswordHash)
		ok = verr == nil && verified && req.Username == adminUsername
	}
	if !ok {
		s.limiter.fail(key, s.now())
		s.audit(r.Context(), req.Username, "auth.login.failure", ip, "outcome=failure")
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	s.limiter.succeed(key)

	sessionRaw, err := randomTokenString(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	csrfRaw, err := randomTokenString(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	now := s.now()
	sess := store.SessionRecord{
		SessionHash: hashSecret(sessionRaw),
		Admin:       adminUsername,
		CSRFHash:    hashSecret(csrfRaw),
		CreatedAt:   now,
		ExpiresAt:   now.Add(sessionLifetime),
		LastSeenAt:  now,
	}
	if err := s.cfg.Store.CreateSession(r.Context(), sess); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.setSessionCookie(w, sessionRaw, int(sessionLifetime/time.Second))
	s.audit(r.Context(), adminUsername, "auth.login.success", ip, "outcome=success")
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   adminUsername,
		"csrf_token": csrfRaw,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, raw string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(),
		Value:    raw,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   s.cfg.TLSEnabled,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   s.cfg.TLSEnabled,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, info *authInfo) {
	if info.Session != nil {
		_ = s.cfg.Store.DeleteSession(r.Context(), info.Session.SessionHash)
	}
	s.clearSessionCookie(w)
	s.auditFrom(r, info, "auth.logout", "outcome=success")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, info *authInfo) {
	body := map[string]any{"username": info.Username, "authenticated": true, "via_bearer": info.ViaBearer}
	if info.Session != nil {
		// Rotate the CSRF token: only its hash is stored, so issue a fresh
		// token (replacing the stored hash) for the browser to use.
		csrfRaw, err := randomTokenString(32)
		if err == nil {
			updated := *info.Session
			updated.CSRFHash = hashSecret(csrfRaw)
			_ = s.cfg.Store.DeleteSession(r.Context(), info.Session.SessionHash)
			_ = s.cfg.Store.CreateSession(r.Context(), updated)
			body["csrf_token"] = csrfRaw
		}
	}
	writeJSON(w, http.StatusOK, body)
}

type createTokenRequest struct {
	Label string `json:"label"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, info *authInfo) {
	var req createTokenRequest
	if err := decodeJSON(r, 0, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	raw, err := randomTokenString(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	id, err := randomIDHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	prefix := raw
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	rec := store.APITokenRecord{
		ID: id, Label: req.Label, TokenHash: hashSecret(raw), Prefix: prefix, CreatedAt: s.now(),
	}
	if err := s.cfg.Store.CreateAPIToken(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "auth.token.create", "token_id="+id)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": rec.ID, "label": rec.Label, "token": raw, "prefix": prefix, "created_at": rec.CreatedAt,
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, info *authInfo) {
	id := r.PathValue("id")
	if err := s.cfg.Store.RevokeAPIToken(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "auth.token.revoke", "token_id="+id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevokeTokenBody(w http.ResponseWriter, r *http.Request, info *authInfo) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, 0, &req); err != nil || req.ID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	if err := s.cfg.Store.RevokeAPIToken(r.Context(), req.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "auth.token.revoke", "token_id="+req.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAllowlist(w http.ResponseWriter, _ *http.Request, _ *authInfo) {
	a := s.cfg.Allowlist
	writeJSON(w, http.StatusOK, map[string]any{
		"schema_version":        a.SchemaVersion,
		"allowed_cidrs":         nilOrSlice(a.AllowedCIDRs),
		"allowed_hosts":         nilOrSlice(a.AllowedHosts),
		"allowed_ports":         nilOrSlice(a.AllowedPorts),
		"allow_loopback":        a.AllowLoopback,
		"allow_private_rfc1918": a.AllowPrivateRFC1918,
		"summary":               a.Describe(),
	})
}

func nilOrSlice[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

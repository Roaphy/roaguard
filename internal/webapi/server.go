// SPDX-License-Identifier: Apache-2.0

// Package webapi implements the M5a loopback-first HTTP API: single-admin
// authentication, encrypted target credentials, an SSE scan coordinator, and
// report downloads rendered from SQLite. No React/web assets live here (M5b).
package webapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/store"
	"github.com/Roaphy/roaguard/internal/version"
)

const (
	adminUsername    = "admin"
	sessionLifetime  = 12 * time.Hour
	setupTokenTTL    = 15 * time.Minute
	maxBodyBytes     = 1 << 20
	maxCredBodyBytes = 64 << 10
	loginMaxFailures = 5
	loginWindow      = 5 * time.Minute

	appCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; " +
		"form-action 'self'; frame-ancestors 'none'"
)

// Config wires the web API to its dependencies. Vault may be nil (no local
// key): encrypted credential writes are rejected and startup is handled by
// the caller when stored credentials exist.
type Config struct {
	// WebUI, when non-nil, serves the embedded console at "/" (M5b). API
	// routes take precedence by mux specificity.
	WebUI http.Handler

	Store              store.Repository
	Allowlist          *netguard.Allowlist
	Vault              *Vault
	Collectors         map[string]collector.Collector
	Registry           *checks.Registry
	Lifecycle          *lifecycle.Catalog
	TLSEnabled         bool
	Version            string
	MaxConcurrent      int
	PasswordIterations int
	Heartbeat          time.Duration
	// JobRetention bounds how long finished in-memory scan jobs (and their
	// SSE replay buffers) are kept after completion. Default 5 minutes.
	JobRetention time.Duration
	// MaxSSESubscribers caps concurrent SSE streams per scan. Default 8.
	MaxSSESubscribers int
	Now               func() time.Time
}

// Server is the M5a HTTP API.
type Server struct {
	cfg Config
	mux *http.ServeMux

	rootCtx    context.Context
	rootCancel context.CancelFunc
	coord      *Coordinator

	mu          sync.Mutex
	setupHash   string
	setupExpiry time.Time
	setupRaw    string

	limiter *rateLimiter
}

// New constructs the API server. If no admin exists yet it generates a
// one-time setup token (retrievable once via SetupToken for stderr display).
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("webapi: store is required")
	}
	if cfg.Allowlist == nil {
		return nil, fmt.Errorf("webapi: allowlist is required")
	}
	if cfg.Registry == nil {
		reg, err := checks.LoadBuiltin()
		if err != nil {
			return nil, fmt.Errorf("webapi: load builtin checks: %w", err)
		}
		cfg.Registry = reg
	}
	if cfg.Version == "" {
		cfg.Version = version.Version
	}
	if cfg.MaxConcurrent == 0 {
		cfg.MaxConcurrent = 2
	}
	if cfg.MaxConcurrent < 1 || cfg.MaxConcurrent > 8 {
		return nil, fmt.Errorf("webapi: max concurrent targets must be between 1 and 8")
	}
	if cfg.PasswordIterations == 0 {
		cfg.PasswordIterations = DefaultPasswordIterations
	}
	if cfg.PasswordIterations < 1 {
		return nil, fmt.Errorf("webapi: password iterations must be positive")
	}
	if cfg.Heartbeat == 0 {
		cfg.Heartbeat = 15 * time.Second
	}
	if cfg.JobRetention == 0 {
		cfg.JobRetention = 5 * time.Minute
	}
	if cfg.MaxSSESubscribers == 0 {
		cfg.MaxSSESubscribers = 8
	}
	if cfg.MaxSSESubscribers < 1 {
		return nil, fmt.Errorf("webapi: max SSE subscribers must be positive")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg: cfg, mux: http.NewServeMux(),
		rootCtx: ctx, rootCancel: cancel,
		limiter: newRateLimiter(),
	}
	s.coord = newCoordinator(s)
	s.registerRoutes()

	admin, err := cfg.Store.GetAdmin(ctx, adminUsername)
	if err == nil {
		_ = admin
	} else if errors.Is(err, store.ErrNotFound) {
		if genErr := s.generateSetupToken(); genErr != nil {
			return nil, genErr
		}
	} else {
		cancel()
		return nil, fmt.Errorf("webapi: load admin: %w", err)
	}
	return s, nil
}

func (s *Server) generateSetupToken() error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("webapi: generate setup token: %w", err)
	}
	token := b64Raw(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setupRaw = token
	s.setupHash = hashSecret(token)
	s.setupExpiry = s.cfg.Now().Add(setupTokenTTL)
	return nil
}

// SetupToken returns the one-time setup token if setup is still required.
func (s *Server) SetupToken() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setupRaw == "" || s.cfg.Now().After(s.setupExpiry) {
		return "", false
	}
	return s.setupRaw, true
}

// Handler returns the routed handler with security headers applied.
func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.mux)
}

// Close cancels in-flight scan work.
func (s *Server) Close() {
	s.rootCancel()
	s.coord.closeSubscribers()
}

// Coordinator exposes the scan coordinator (tests/lifecycle).
func (s *Server) Coordinator() *Coordinator { return s.coord }

func b64Raw(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var sb strings.Builder
	for i := 0; i < len(b); i += 3 {
		var v uint32
		n := 0
		for j := 0; j < 3 && i+j < len(b); j++ {
			v = v<<8 | uint32(b[i+j])
			n++
		}
		v <<= uint(8 * (3 - n))
		for j := 0; j < n+1; j++ {
			sb.WriteByte(enc[(v>>uint(18-6*j))&0x3f])
		}
	}
	return sb.String()
}

func (s *Server) now() time.Time { return s.cfg.Now().UTC() }

func (s *Server) cookieName() string {
	if s.cfg.TLSEnabled {
		return "__Host-roaguard_session"
	}
	return "roaguard_session"
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", appCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cache-Control", "no-store")
		if s.cfg.TLSEnabled {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.handleHealthz)
	m.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	m.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/logout", s.withAuth(s.handleLogout))
	m.HandleFunc("GET /api/v1/auth/session", s.withAuth(s.handleSession))
	m.HandleFunc("POST /api/v1/auth/tokens", s.withAuth(s.handleCreateToken))
	m.HandleFunc("DELETE /api/v1/auth/tokens/{id}", s.withAuth(s.handleRevokeToken))
	m.HandleFunc("DELETE /api/v1/auth/tokens", s.withAuth(s.handleRevokeTokenBody))
	m.HandleFunc("GET /api/v1/allowlist", s.withAuth(s.handleAllowlist))
	m.HandleFunc("GET /api/v1/targets", s.withAuth(s.handleListTargets))
	m.HandleFunc("POST /api/v1/targets", s.withAuth(s.handleCreateTarget))
	m.HandleFunc("GET /api/v1/targets/{name}", s.withAuth(s.handleGetTarget))
	m.HandleFunc("PUT /api/v1/targets/{name}", s.withAuth(s.handleUpdateTarget))
	m.HandleFunc("DELETE /api/v1/targets/{name}", s.withAuth(s.handleDeleteTarget))
	m.HandleFunc("PUT /api/v1/targets/{name}/credential", s.withAuth(s.handleSetCredential))
	m.HandleFunc("DELETE /api/v1/targets/{name}/credential", s.withAuth(s.handleDeleteCredential))
	m.HandleFunc("GET /api/v1/waivers", s.withAuth(s.handleListWaivers))
	m.HandleFunc("POST /api/v1/waivers", s.withAuth(s.handleCreateWaiver))
	m.HandleFunc("DELETE /api/v1/waivers/{id}", s.withAuth(s.handleDeleteWaiver))
	m.HandleFunc("POST /api/v1/scans", s.withAuth(s.handleStartScan))
	m.HandleFunc("GET /api/v1/scans", s.withAuth(s.handleListScans))
	m.HandleFunc("GET /api/v1/scans/{id}", s.withAuth(s.handleGetScan))
	m.HandleFunc("GET /api/v1/scans/{id}/events", s.withAuth(s.handleScanEvents))
	m.HandleFunc("GET /api/v1/scans/{id}/report", s.withAuth(s.handleReport))
	m.HandleFunc("GET /api/v1/grants/{engine}", s.withAuth(s.handleGrants))
	m.HandleFunc("GET /api/v1/meta/engines", s.withAuth(s.handleEnginesMeta))
	if s.cfg.WebUI != nil {
		ui := s.cfg.WebUI
		// Unknown API routes must return the JSON error envelope, never the
		// SPA index: the catch-all only serves non-API paths.
		m.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") || r.URL.Path == "/healthz" {
				writeError(w, http.StatusNotFound, "not_found", "route not found")
				return
			}
			ui.ServeHTTP(w, r)
		}))
	}
}

// --- helpers ---

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	var body errorBody
	body.Error.Code = code
	body.Error.Message = message
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		data = []byte(`{"error":{"code":"internal","message":"internal error"}}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// decodeJSON strictly decodes one JSON value with a body size limit.
func decodeJSON(r *http.Request, limit int64, v any) error {
	if limit <= 0 {
		limit = maxBodyBytes
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, limit+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func rejectSecretQuery(w http.ResponseWriter, r *http.Request) bool {
	q := r.URL.Query()
	for _, key := range []string{"password", "token", "setup_token", "secret"} {
		if q.Has(key) {
			writeError(w, http.StatusBadRequest, "bad_request", "secrets must not be passed in query strings")
			return true
		}
	}
	return false
}

// clientIP returns the TCP peer IP. Forwarded headers (X-Forwarded-For,
// Forwarded, X-Real-IP) are ignored unconditionally in v1; the peer address
// is the only trusted source for rate limiting and audit logs.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) audit(ctx context.Context, actor, action, ip, detail string) {
	_, _ = s.cfg.Store.AppendAuditEvent(ctx, store.AuditEvent{
		Timestamp: s.now(),
		Actor:     actor,
		Action:    action,
		SourceIP:  ip,
		Detail:    detail,
	})
}

func (s *Server) auditFrom(r *http.Request, info *authInfo, action, detail string) {
	actor := "anonymous"
	if info != nil && info.Username != "" {
		actor = info.Username
	}
	s.audit(r.Context(), actor, action, clientIP(r), detail)
}

// checkOrigin rejects cross-origin mutating requests carrying an Origin.
func checkOrigin(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host != r.Host {
		writeError(w, http.StatusForbidden, "forbidden", "origin check failed")
		return false
	}
	return true
}

type authInfo struct {
	Username  string
	ViaBearer bool
	TokenID   string
	Session   *store.SessionRecord
}

// authenticate resolves bearer (Authorization header only) or session cookie.
func (s *Server) authenticate(r *http.Request) (*authInfo, error) {
	if header := r.Header.Get("Authorization"); header != "" {
		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("malformed authorization header")
		}
		raw := strings.TrimSpace(parts[1])
		tok, err := s.cfg.Store.GetAPITokenByHash(r.Context(), hashSecret(raw))
		if err != nil || tok.Revoked {
			return nil, fmt.Errorf("invalid bearer token")
		}
		_ = s.cfg.Store.TouchAPIToken(r.Context(), tok.ID, s.now())
		return &authInfo{Username: adminUsername, ViaBearer: true, TokenID: tok.ID}, nil
	}
	// Accept the name appropriate to the transport; check the other only as a
	// stale-cookie fallback that still requires a valid server-side session.
	for _, name := range []string{s.cookieName(), "__Host-roaguard_session", "roaguard_session"} {
		cookie, err := r.Cookie(name)
		if err != nil || cookie.Value == "" {
			continue
		}
		sess, err := s.cfg.Store.GetSession(r.Context(), hashSecret(cookie.Value))
		if err != nil {
			return nil, fmt.Errorf("invalid session")
		}
		if s.now().After(sess.ExpiresAt) {
			_ = s.cfg.Store.DeleteSession(r.Context(), sess.SessionHash)
			return nil, fmt.Errorf("session expired")
		}
		copied := sess
		return &authInfo{Username: sess.Admin, Session: &copied}, nil
	}
	return nil, fmt.Errorf("authentication required")
}

// withAuth enforces authentication, Origin (mutating), and CSRF for
// cookie-authenticated mutating requests. Bearer requests are CSRF-exempt.
func (s *Server) withAuth(h func(http.ResponseWriter, *http.Request, *authInfo)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, err := s.authenticate(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !checkOrigin(w, r) {
				return
			}
			if !info.ViaBearer && info.Session != nil {
				csrf := r.Header.Get("X-CSRF-Token")
				if csrf == "" || subtle.ConstantTimeCompare([]byte(hashSecret(csrf)), []byte(info.Session.CSRFHash)) != 1 {
					writeError(w, http.StatusForbidden, "csrf_failed", "missing or invalid CSRF token")
					return
				}
			}
		}
		h(w, r, info)
	}
}

// --- rate limiter (TCP peer only; forwarded headers ignored) ---

type rateLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{failures: make(map[string][]time.Time)}
}

func (l *rateLimiter) prune(key string, now time.Time) []time.Time {
	cutoff := now.Add(-loginWindow)
	keep := l.failures[key][:0]
	for _, t := range l.failures[key] {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.failures, key)
	} else {
		l.failures[key] = keep
	}
	return keep
}

func (l *rateLimiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, now)) >= loginMaxFailures
}

func (l *rateLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.prune(key, now)
	l.failures[key] = append(l.failures[key], now)
}

func (l *rateLimiter) succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, key)
}

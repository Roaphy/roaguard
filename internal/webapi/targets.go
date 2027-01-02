// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/store"
)

var targetNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
var envNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
var fileRefRe = regexp.MustCompile(`^[A-Za-z0-9_.-][^:/\\]*$`)

type tlsJSON struct {
	Verify             *bool  `json:"verify,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
	ClientCertFile     string `json:"client_cert_file,omitempty"`
	ClientKeyFile      string `json:"client_key_file,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

func (t tlsJSON) effectiveVerify() bool {
	if t.InsecureSkipVerify {
		return false
	}
	if t.Verify != nil {
		return *t.Verify
	}
	return true
}

type credentialInput struct {
	Mode string `json:"mode"`
	Ref  string `json:"ref"`
}

type credentialJSON struct {
	Configured bool   `json:"configured"`
	Mode       string `json:"mode"`
	Ref        string `json:"ref,omitempty"`
}

type targetInput struct {
	Name           string            `json:"name"`
	Engine         string            `json:"engine"`
	Flavor         string            `json:"flavor"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	Database       string            `json:"database"`
	Mode           core.ScanMode     `json:"mode"`
	Username       string            `json:"username"`
	TLS            tlsJSON           `json:"tls"`
	Labels         map[string]string `json:"labels"`
	ParamOverrides map[string]any    `json:"param_overrides"`
	Credential     *credentialInput  `json:"credential,omitempty"`
	Password       string            `json:"password,omitempty"`
}

type targetJSON struct {
	Name           string            `json:"name"`
	Engine         string            `json:"engine"`
	Flavor         string            `json:"flavor,omitempty"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	Database       string            `json:"database,omitempty"`
	Mode           core.ScanMode     `json:"mode"`
	Username       string            `json:"username,omitempty"`
	TLS            tlsJSON           `json:"tls"`
	Labels         map[string]string `json:"labels,omitempty"`
	ParamOverrides map[string]any    `json:"param_overrides,omitempty"`
	Credential     credentialJSON    `json:"credential"`
}

func (s *Server) targetToJSON(ctx context.Context, rec store.TargetRecord) targetJSON {
	out := targetJSON{
		Name: rec.Name, Engine: rec.Engine, Flavor: rec.Flavor, Host: rec.Host, Port: rec.Port,
		Database: rec.Database, Mode: rec.Mode, Username: rec.Username,
		Labels: map[string]string{}, ParamOverrides: map[string]any{},
	}
	if rec.Mode == "" {
		out.Mode = core.ModeDefault
	}
	if rec.TLSJSON != "" {
		_ = json.Unmarshal([]byte(rec.TLSJSON), &out.TLS)
	}
	if rec.LabelsJSON != "" {
		_ = json.Unmarshal([]byte(rec.LabelsJSON), &out.Labels)
	}
	if rec.ParamsJSON != "" {
		_ = json.Unmarshal([]byte(rec.ParamsJSON), &out.ParamOverrides)
	}
	switch rec.CredentialMode {
	case "stored":
		_, err := s.cfg.Store.GetCredential(ctx, rec.Name)
		out.Credential = credentialJSON{Configured: err == nil, Mode: "stored"}
	case "password_env", "password_file", "vault_ref":
		out.Credential = credentialJSON{Configured: rec.CredentialRef != "", Mode: rec.CredentialMode, Ref: rec.CredentialRef}
	default:
		out.Credential = credentialJSON{Configured: false, Mode: "none"}
	}
	return out
}

func (s *Server) getTarget(ctx context.Context, name string) (store.TargetRecord, error) {
	targets, err := s.cfg.Store.ListTargets(ctx)
	if err != nil {
		return store.TargetRecord{}, err
	}
	for _, t := range targets {
		if t.Name == name {
			return t, nil
		}
	}
	return store.TargetRecord{}, store.ErrNotFound
}

// validateTargetInput enforces inventory-shaped rules plus the allowlist SSRF
// wall. The server holds no allowlist write path.
func (s *Server) validateTargetInput(in *targetInput) error {
	if !targetNameRe.MatchString(in.Name) {
		return fmt.Errorf("invalid target name")
	}
	in.Engine = strings.ToLower(strings.TrimSpace(in.Engine))
	if _, ok := s.cfg.Collectors[in.Engine]; !ok {
		return fmt.Errorf("unsupported engine %q", in.Engine)
	}
	switch in.Engine {
	case "mysql":
		switch in.Flavor {
		case "", "mysql", "percona", "pxc":
		default:
			return fmt.Errorf("flavor %q is not valid for mysql", in.Flavor)
		}
	case "postgresql":
		if in.Flavor != "" && in.Flavor != "postgresql" {
			return fmt.Errorf("flavor %q is not valid for postgresql", in.Flavor)
		}
	case "mariadb":
		if in.Flavor != "" && in.Flavor != "mariadb" {
			return fmt.Errorf("flavor %q is not valid for mariadb", in.Flavor)
		}
	case "proxysql":
		if in.Flavor != "" {
			return fmt.Errorf("flavor %q is not valid for proxysql", in.Flavor)
		}
	case "mongodb":
		if in.Flavor != "" && in.Flavor != "mongodb" {
			return fmt.Errorf("flavor %q is not valid for mongodb", in.Flavor)
		}
	case "redis":
		if in.Flavor != "" && in.Flavor != "redis" {
			return fmt.Errorf("flavor %q is not valid for redis", in.Flavor)
		}
	case "valkey":
		if in.Flavor != "" && in.Flavor != "valkey" {
			return fmt.Errorf("flavor %q is not valid for valkey", in.Flavor)
		}
	case "sentinel":
		switch in.Flavor {
		case "", "redis", "valkey":
		default:
			return fmt.Errorf("flavor %q is not valid for sentinel", in.Flavor)
		}
	}
	if strings.TrimSpace(in.Host) == "" {
		return fmt.Errorf("host is required")
	}
	if in.Port < 1 || in.Port > 65535 {
		return fmt.Errorf("port %d is out of range", in.Port)
	}
	if in.Mode == "" {
		in.Mode = core.ModeDefault
	}
	if in.Mode != core.ModeDefault && in.Mode != core.ModeFull {
		return fmt.Errorf("mode %q must be default or full", in.Mode)
	}
	if in.TLS.Verify != nil && *in.TLS.Verify && in.TLS.InsecureSkipVerify {
		return fmt.Errorf("tls.verify=true conflicts with insecure_skip_verify")
	}
	if (in.TLS.ClientCertFile == "") != (in.TLS.ClientKeyFile == "") {
		return fmt.Errorf("tls client_cert_file and client_key_file must be set together")
	}
	if _, err := s.cfg.Allowlist.CheckHost(in.Host, in.Port); err != nil {
		return &allowlistError{msg: "target is outside the allowlist"}
	}
	if in.Credential != nil {
		if err := validateCredentialInput(in.Credential); err != nil {
			return err
		}
	}
	if in.Password != "" {
		if strings.TrimSpace(in.Username) == "" {
			return fmt.Errorf("username is required when setting a password")
		}
		if s.cfg.Vault == nil {
			return &noKeyError{}
		}
	}
	return nil
}

type allowlistError struct{ msg string }

func (e *allowlistError) Error() string { return e.msg }

type noKeyError struct{}

func (e *noKeyError) Error() string {
	return "no secret key configured; cannot store encrypted credentials"
}

func validateCredentialInput(c *credentialInput) error {
	switch c.Mode {
	case "", "none":
		return nil
	case "password_env":
		if !envNameRe.MatchString(c.Ref) {
			return fmt.Errorf("credential ref must be a valid environment variable name")
		}
	case "password_file":
		if !fileRefRe.MatchString(c.Ref) || c.Ref == "." || c.Ref == ".." {
			return fmt.Errorf("credential ref must be a single secret file name")
		}
	case "vault_ref":
		target, ok := strings.CutPrefix(c.Ref, "vault://")
		if !ok || target == "" || strings.ContainsAny(target, " \t\r\n") {
			return fmt.Errorf("credential ref must be vault://<path>")
		}
	case "stored":
		return fmt.Errorf("stored credentials are set via PUT /targets/{name}/credential")
	default:
		return fmt.Errorf("unsupported credential mode %q", c.Mode)
	}
	return nil
}

func (s *Server) inputToRecord(in *targetInput, existing *store.TargetRecord) store.TargetRecord {
	rec := store.TargetRecord{
		Name: in.Name, Engine: in.Engine, Flavor: in.Flavor, Host: in.Host, Port: in.Port,
		Mode: in.Mode, Database: in.Database, Username: in.Username,
	}
	tlsJSONBytes, _ := json.Marshal(in.TLS)
	rec.TLSJSON = string(tlsJSONBytes)
	if in.Labels != nil {
		b, _ := json.Marshal(in.Labels)
		rec.LabelsJSON = string(b)
	} else {
		rec.LabelsJSON = "{}"
	}
	if in.ParamOverrides != nil {
		b, _ := json.Marshal(in.ParamOverrides)
		rec.ParamsJSON = string(b)
	} else {
		rec.ParamsJSON = "{}"
	}
	if in.Password != "" {
		rec.CredentialMode = "stored"
		rec.CredentialRef = ""
	} else if in.Credential != nil {
		rec.CredentialMode = in.Credential.Mode
		rec.CredentialRef = in.Credential.Ref
		if rec.CredentialMode == "" || rec.CredentialMode == "none" {
			rec.CredentialMode = ""
			rec.CredentialRef = ""
		}
	} else if existing != nil {
		rec.CredentialMode = existing.CredentialMode
		rec.CredentialRef = existing.CredentialRef
		if in.Username == "" {
			rec.Username = existing.Username
		}
	}
	return rec
}

func (s *Server) storePassword(ctx context.Context, targetName, username, password string) error {
	if s.cfg.Vault == nil {
		return &noKeyError{}
	}
	nonce, ciphertext, err := s.cfg.Vault.Encrypt(targetName, username, password)
	if err != nil {
		return err
	}
	return s.cfg.Store.UpsertCredential(ctx, store.CredentialRecord{
		TargetName: targetName, KeyID: s.cfg.Vault.KeyID(),
		Nonce: nonce, Ciphertext: ciphertext, UpdatedAt: s.now(),
	})
}

func writeTargetErr(w http.ResponseWriter, err error) {
	var al *allowlistError
	var nk *noKeyError
	switch {
	case errors.As(err, &al):
		writeError(w, http.StatusForbidden, "allowlist_denied", "target is outside the allowlist")
	case errors.As(err, &nk):
		writeError(w, http.StatusServiceUnavailable, "credential_key_unavailable", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	}
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	targets, err := s.cfg.Store.ListTargets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	out := make([]targetJSON, 0, len(targets))
	for _, t := range targets {
		out = append(out, s.targetToJSON(r.Context(), t))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request, info *authInfo) {
	if rejectSecretQuery(w, r) {
		return
	}
	var in targetInput
	if err := decodeJSON(r, maxBodyBytes, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	if err := s.validateTargetInput(&in); err != nil {
		writeTargetErr(w, err)
		return
	}
	if _, err := s.getTarget(r.Context(), in.Name); err == nil {
		writeError(w, http.StatusConflict, "conflict", "target already exists")
		return
	}
	rec := s.inputToRecord(&in, nil)
	if err := s.cfg.Store.UpsertTarget(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if in.Password != "" {
		if err := s.storePassword(r.Context(), in.Name, in.Username, in.Password); err != nil {
			writeTargetErr(w, err)
			return
		}
	}
	s.auditFrom(r, info, "target.create", "target="+in.Name)
	saved, _ := s.getTarget(r.Context(), in.Name)
	writeJSON(w, http.StatusCreated, s.targetToJSON(r.Context(), saved))
}

func (s *Server) handleGetTarget(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	rec, err := s.getTarget(r.Context(), r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "target not found")
		return
	}
	writeJSON(w, http.StatusOK, s.targetToJSON(r.Context(), rec))
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request, info *authInfo) {
	if rejectSecretQuery(w, r) {
		return
	}
	name := r.PathValue("name")
	existing, err := s.getTarget(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "target not found")
		return
	}
	var in targetInput
	if err := decodeJSON(r, maxBodyBytes, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	if in.Name == "" {
		in.Name = name
	}
	if in.Name != name {
		writeError(w, http.StatusBadRequest, "bad_request", "target name mismatch")
		return
	}
	if err := s.validateTargetInput(&in); err != nil {
		writeTargetErr(w, err)
		return
	}
	rec := s.inputToRecord(&in, &existing)
	if err := s.cfg.Store.UpsertTarget(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	// Switching away from stored credentials clears the ciphertext.
	if in.Password == "" && in.Credential != nil && existing.CredentialMode == "stored" && rec.CredentialMode != "stored" {
		_ = s.cfg.Store.DeleteCredential(r.Context(), name)
	}
	if in.Password != "" {
		username := in.Username
		if username == "" {
			username = existing.Username
		}
		if err := s.storePassword(r.Context(), name, username, in.Password); err != nil {
			writeTargetErr(w, err)
			return
		}
	}
	s.auditFrom(r, info, "target.update", "target="+name)
	saved, _ := s.getTarget(r.Context(), name)
	writeJSON(w, http.StatusOK, s.targetToJSON(r.Context(), saved))
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request, info *authInfo) {
	name := r.PathValue("name")
	if _, err := s.getTarget(r.Context(), name); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "target not found")
		return
	}
	_ = s.cfg.Store.DeleteCredential(r.Context(), name)
	if err := s.cfg.Store.DeleteTarget(r.Context(), name); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "target.delete", "target="+name)
	w.WriteHeader(http.StatusNoContent)
}

type credentialRequest struct {
	Password string `json:"password"`
	Username string `json:"username"`
}

func (s *Server) handleSetCredential(w http.ResponseWriter, r *http.Request, info *authInfo) {
	if rejectSecretQuery(w, r) {
		return
	}
	if s.cfg.Vault == nil {
		writeError(w, http.StatusServiceUnavailable, "credential_key_unavailable",
			"no secret key configured; cannot store encrypted credentials")
		return
	}
	name := r.PathValue("name")
	rec, err := s.getTarget(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "target not found")
		return
	}
	var req credentialRequest
	if err := decodeJSON(r, maxCredBodyBytes, &req); err != nil || req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "password is required in request body")
		return
	}
	username := req.Username
	if username == "" {
		username = rec.Username
	}
	if strings.TrimSpace(username) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "username is required")
		return
	}
	if err := s.storePassword(r.Context(), name, username, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	rec.Username = username
	rec.CredentialMode = "stored"
	rec.CredentialRef = ""
	if err := s.cfg.Store.UpsertTarget(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.auditFrom(r, info, "credential.set", "target="+name)
	writeJSON(w, http.StatusOK, map[string]any{"configured": true, "mode": "stored"})
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request, info *authInfo) {
	name := r.PathValue("name")
	rec, err := s.getTarget(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "target not found")
		return
	}
	_ = s.cfg.Store.DeleteCredential(r.Context(), name)
	if rec.CredentialMode == "stored" {
		rec.CredentialMode = ""
		rec.CredentialRef = ""
		_ = s.cfg.Store.UpsertTarget(r.Context(), rec)
	}
	s.auditFrom(r, info, "credential.delete", "target="+name)
	w.WriteHeader(http.StatusNoContent)
}

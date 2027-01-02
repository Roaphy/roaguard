// SPDX-License-Identifier: Apache-2.0

package mongodb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type session struct {
	target       collector.TargetSpec
	client       *mongo.Client
	password     secrets.Value
	queryTimeout time.Duration
	dialTimeout  time.Duration
	maxRows      int
	verifyTLS    bool
	closed       bool
	version      string
}

func (s *session) scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := secrets.Scrub(err.Error(), s.password)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func (s *session) ctx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.queryTimeout)
}

func (s *session) runCommand(ctx context.Context, doc bson.M) (bson.M, error) {
	callCtx, cancel := s.ctx(ctx)
	defer cancel()
	var out bson.M
	err := s.client.Database("admin").RunCommand(callCtx, commandToD(doc)).Decode(&out)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// commandToD renders a command document as an ordered bson.D with the
// command name first (required by the wire protocol; bson.M map iteration
// order is randomized and otherwise breaks multi-key commands such as
// usersInfo with showCredentials/showCustomData modifiers).
func commandToD(doc bson.M) bson.D {
	cmdKey := ""
	for k := range doc {
		if allowedCommands[strings.ToLower(k)] {
			cmdKey = k
			break
		}
	}
	if cmdKey == "" {
		for k := range doc {
			cmdKey = k
			break
		}
	}
	out := bson.D{{Key: cmdKey, Value: doc[cmdKey]}}
	rest := make([]string, 0, len(doc)-1)
	for k := range doc {
		if k != cmdKey {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		out = append(out, bson.E{Key: k, Value: doc[k]})
	}
	return out
}

// Fingerprint reads hello + buildInfo on the direct connection.
func (s *session) Fingerprint(ctx context.Context) (collector.Fingerprint, error) {
	hello, err := s.runCommand(ctx, bson.M{"hello": 1})
	if err != nil {
		return collector.Fingerprint{}, fmt.Errorf("fingerprint hello: %w", s.scrub(err))
	}
	build, err := s.runCommand(ctx, bson.M{"buildInfo": 1})
	if err != nil {
		return collector.Fingerprint{}, fmt.Errorf("fingerprint buildInfo: %w", s.scrub(err))
	}
	version := stringVal(build["version"])
	if version == "" {
		return collector.Fingerprint{}, errors.New("server returned an empty version")
	}
	s.version = version
	role := "standalone"
	switch {
	case boolVal(hello["isWritablePrimary"]) || boolVal(hello["ismaster"]):
		role = "primary"
	case boolVal(hello["secondary"]):
		role = "secondary"
	case boolVal(hello["arbiterOnly"]):
		role = "arbiter"
	}
	if msg := stringVal(hello["msg"]); msg == "isdbgrid" {
		role = "mongos"
	}
	flavor := "mongodb"
	if s.target.Flavor != "" {
		flavor = s.target.Flavor
	}
	return collector.Fingerprint{
		Engine:      "mongodb",
		Flavor:      flavor,
		Version:     version,
		Role:        role,
		TLSVerified: s.verifyTLS,
	}, nil
}

var overprivilegedRoles = map[string]bool{
	"root": true, "userAdminAnyDatabase": true, "readWriteAnyDatabase": true,
	"clusterAdmin": true, "dbAdminAnyDatabase": true, "backup": true, "restore": true,
}

// dangerousPrivilegeActions are effective actions the scanner account must
// never hold on any resource (data access or administration). Inherited
// privileges count: connectionStatus with showPrivileges:true reports the
// effective set, so a custom role inheriting root/readWriteAnyDatabase is
// caught here even though its direct role name looks innocuous.
var dangerousPrivilegeActions = map[string]bool{
	"*": true, "find": true,
	"insert": true, "update": true, "remove": true,
	"createCollection": true, "dropCollection": true,
	"createIndex": true, "dropIndex": true, "renameCollectionOneStep": true,
	"applyOps": true, "collMod": true, "convertToCapped": true, "empty": true,
	"createUser": true, "updateUser": true, "dropUser": true,
	"grantRole": true, "revokeRole": true, "createRole": true, "dropRole": true,
	"shutdown": true,
}

// effectivePrivilegeViolation returns the first dangerous action found in a
// connectionStatus privileges array, or "" if none.
func effectivePrivilegeViolation(privs []bson.M) string {
	for _, p := range privs {
		for _, action := range stringList(p["actions"]) {
			if dangerousPrivilegeActions[action] {
				return action
			}
		}
	}
	return ""
}

// authorizationDisabled reports whether getCmdLineOpts shows authorization
// disabled. On such servers SelfCheck must not abort: RG-MO-AUTH-001 is
// responsible for FAIL-ing the posture, not ERROR-ing every check.
func (s *session) authorizationDisabled(ctx context.Context) bool {
	res, err := s.runCommand(ctx, bson.M{"getCmdLineOpts": 1})
	if err != nil {
		return false
	}
	rows := s.projectCmdLineOpts(res, "authorization")
	return len(rows) == 1 && rows[0]["Value"] == "disabled"
}

// SelfCheck verifies the scanner's EFFECTIVE privileges (connectionStatus
// with showPrivileges:true) contain no data-access or admin actions, so
// inherited over-privilege is rejected. Falls back to direct role names
// via usersInfo when connectionStatus is unavailable.
func (s *session) SelfCheck(ctx context.Context) error {
	if s.authorizationDisabled(ctx) {
		return nil
	}
	if res, err := s.runCommand(ctx, bson.M{"connectionStatus": 1, "showPrivileges": true}); err == nil {
		authInfo := subDoc(res, "authInfo")
		privs := docList(authInfo["privileges"])
		if len(privs) > 0 {
			if bad := effectivePrivilegeViolation(privs); bad != "" {
				return fmt.Errorf("scanner account holds dangerous effective privilege action %q", bad)
			}
			return nil
		}
	}
	return s.selfCheckDirectRoles(ctx)
}

// selfCheckDirectRoles is the fallback: direct role names from usersInfo
// (credentials suppressed) must contain no over-privileged built-in role.
func (s *session) selfCheckDirectRoles(ctx context.Context) error {
	username := s.target.Auth.Username
	authDB := s.target.Database
	if authDB == "" {
		authDB = "admin"
	}
	doc := bson.M{
		"usersInfo":       bson.M{"forAllDBs": true},
		"showCredentials": false,
		"showCustomData":  false,
	}
	res, err := s.runCommand(ctx, doc)
	if err != nil {
		return fmt.Errorf("self-check usersInfo for %q: %w", username, s.scrub(err))
	}
	var selfDoc bson.M
	for _, u := range docList(res["users"]) {
		if stringVal(u["user"]) == username && stringVal(u["db"]) == authDB {
			selfDoc = u
			break
		}
	}
	if selfDoc == nil {
		return fmt.Errorf("self-check: scanner user %q not found via usersInfo", username)
	}
	for _, role := range roleNames(selfDoc["roles"]) {
		name := strings.TrimSuffix(role, "")
		if idx := strings.Index(name, "@"); idx >= 0 {
			name = name[:idx]
		}
		if overprivilegedRoles[name] {
			return fmt.Errorf("scanner account %q holds over-privileged role %q", username, name)
		}
	}
	return nil
}

var capabilityProbes = []struct {
	name string
	doc  bson.M
}{
	{name: "mongodb.hello", doc: bson.M{"hello": 1}},
	{name: "mongodb.build_info", doc: bson.M{"buildInfo": 1}},
	{name: "mongodb.get_parameter", doc: bson.M{"getParameter": 1, "authenticationMechanisms": 1}},
	{name: "mongodb.get_cmdline_opts", doc: bson.M{"getCmdLineOpts": 1}},
	{name: "mongodb.server_status", doc: bson.M{"serverStatus": 1}},
	{name: "mongodb.host_info", doc: bson.M{"hostInfo": 1}},
	{name: "mongodb.users_info", doc: bson.M{"usersInfo": bson.M{"forAllDBs": true}, "showCredentials": false, "showCustomData": false}},
}

// Capabilities probes command availability. Unauthorized (code 13) marks a
// capability false; transport/timeout failures propagate.
func (s *session) Capabilities(ctx context.Context) (collector.Capabilities, error) {
	caps := make(collector.Capabilities)
	for _, probe := range capabilityProbes {
		_, err := s.runCommand(ctx, probe.doc)
		if err == nil {
			caps[probe.name] = true
			continue
		}
		switch classifyError(err) {
		case core.ErrPermissionDenied, core.ErrUnknownVariable, core.ErrEvaluation:
			continue
		default:
			return nil, fmt.Errorf("capability probe %s: %w", probe.name, err)
		}
	}
	return caps, nil
}

var allowedCommands = map[string]bool{
	"hello": true, "buildinfo": true, "getparameter": true,
	"getcmdlineopts": true, "serverstatus": true, "hostinfo": true,
	"usersinfo": true, "ping": true, "connectionstatus": true,
}

// Fetch executes one registry statement. Statement SQL is a JSON command
// document for the admin database, optionally carrying a collector-only
// "$select" key naming the single projected variable to return (used with
// getCmdLineOpts). Only allowlisted commands execute, and results are
// projected at collection time (see projectCommandResult).
func (s *session) Fetch(ctx context.Context, ref collector.StatementRef) collector.FactResult {
	doc, selectVar, err := parseCommandDocument(ref.SQL)
	if err != nil {
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: err}
	}
	cmdName := commandName(doc)
	if cmdName == "" || !allowedCommands[strings.ToLower(cmdName)] {
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("command %q is not permitted for the mongodb collector", cmdName)}
	}
	res, err := s.runCommand(ctx, doc)
	if err != nil {
		return collector.FactResult{ErrorClass: classifyError(err), Err: s.scrub(err)}
	}
	rows := s.projectCommandResult(cmdName, res, selectVar)
	if len(rows) > s.maxRows {
		rows = rows[:s.maxRows]
	}
	return collector.FactResult{Columns: rowColumns(rows), Rows: rows}
}

func parseCommandDocument(sqlText string) (bson.M, string, error) {
	dec := json.NewDecoder(strings.NewReader(sqlText))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil, "", fmt.Errorf("mongodb statement is not a JSON command document: %w", err)
	}
	selectVar, _ := raw["$select"].(string)
	delete(raw, "$select")
	if len(raw) == 0 {
		return nil, "", errors.New("empty mongodb command document")
	}
	out := make(bson.M, len(raw))
	for k, v := range raw {
		out[k] = normalizeValue(v)
	}
	return out, selectVar, nil
}

func normalizeValue(v any) any {
	switch tv := v.(type) {
	case json.Number:
		if i, err := tv.Int64(); err == nil {
			return i
		}
		f, _ := tv.Float64()
		return f
	case map[string]any:
		m := make(bson.M, len(tv))
		for k, val := range tv {
			m[k] = normalizeValue(val)
		}
		return m
	case []any:
		for i, item := range tv {
			tv[i] = normalizeValue(item)
		}
		return tv
	default:
		return v
	}
}

func commandName(doc bson.M) string {
	// Map iteration order is randomized: prefer an allowlisted command key
	// over parameter/modifier keys (e.g. getParameter vs its parameter name).
	for k := range doc {
		if allowedCommands[strings.ToLower(k)] {
			return k
		}
	}
	for k := range doc {
		return k
	}
	return ""
}

// projectCommandResult converts a raw command document into evidence rows,
// applying per-command collection-time projections. Credential material is
// never copied into rows.
func (s *session) projectCommandResult(cmdName string, res bson.M, selectVar string) []map[string]any {
	lower := strings.ToLower(cmdName)
	switch lower {
	case "usersinfo":
		return projectUsers(res)
	case "getcmdlineopts":
		return s.projectCmdLineOpts(res, selectVar)
	case "getparameter":
		return projectGetParameter(res, selectVar)
	default:
		return flattenScalars(res)
	}
}

// projectUsers emits one row per user with only {user, db, roles, mechanisms}.
func projectUsers(res bson.M) []map[string]any {
	rows := []map[string]any{}
	for _, u := range docList(res["users"]) {
		rows = append(rows, map[string]any{
			"user":       stringVal(u["user"]),
			"db":         stringVal(u["db"]),
			"roles":      strings.Join(roleNames(u["roles"]), ","),
			"mechanisms": strings.Join(stringList(u["mechanisms"]), ","),
		})
	}
	return rows
}

// projectCmdLineOpts whitelists explicit non-secret fields from
// parsedOptions. Raw config blobs (which may embed LDAP/KMIP passwords in
// stringValue entries) are never copied into evidence.
func (s *session) projectCmdLineOpts(res bson.M, selectVar string) []map[string]any {
	// MongoDB 8.0 renamed parsedOptions -> parsed in getCmdLineOpts replies.
	parsed := subDoc(res, "parsedOptions")
	if len(parsed) == 0 {
		parsed = subDoc(res, "parsed")
	}
	security := subDoc(parsed, "security")
	netOpts := subDoc(parsed, "net")
	replication := subDoc(parsed, "replication")

	authorization := stringVal(security["authorization"])
	if authorization == "" && boolVal(security["authorization"]) {
		// getCmdLineOpts may reflect --auth as boolean true rather than the
		// config-file enum string "enabled".
		authorization = "enabled"
	}
	if authorization == "" {
		authorization = "disabled"
	}
	tlsMode := stringVal(subDoc(netOpts, "tls")["mode"])
	if tlsMode == "" && !s.versionLessThan(8, 0) && s.version != "" {
		tlsMode = "requireTLS"
	}
	if tlsMode == "" {
		tlsMode = "disabled"
	}
	bindIP := stringVal(netOpts["bindIp"])
	if bindIP == "" {
		if list := stringList(netOpts["bindIp"]); len(list) > 0 {
			bindIP = strings.Join(list, ",")
		}
	}
	_, hasKeyFile := security["keyFile"]
	// javascriptEnabled is a YAML config option (security.javascriptEnabled),
	// not a getParameter/setParameter name; default scriptingEnabled=true.
	javascriptEnabled := "true"
	if v, present := security["javascriptEnabled"]; present {
		javascriptEnabled = boolStr(boolVal(v))
	}
	// enableLocalhostAuthBypass may also arrive via --setParameter, which
	// surfaces under parsedOptions.setParameter rather than security.*.
	localhostBypass := boolVal(security["enableLocalhostAuthBypass"])
	if !localhostBypass {
		if sp := subDoc(parsed, "setParameter"); boolVal(sp["enableLocalhostAuthBypass"]) {
			localhostBypass = true
		}
	}
	vars := map[string]string{
		"authorization":             authorization,
		"enableLocalhostAuthBypass": boolStr(localhostBypass),
		"transitionToAuth":          boolStr(boolVal(security["transitionToAuth"])),
		"keyfile_configured":        boolStr(hasKeyFile),
		"bind_ip":                   bindIP,
		"tls_mode":                  tlsMode,
		"replset_name":              stringVal(replication["replSetName"]),
		"javascript_enabled":        javascriptEnabled,
	}
	if selectVar != "" {
		if v, ok := vars[selectVar]; ok {
			return []map[string]any{{"Variable_name": selectVar, "Value": v}}
		}
		return []map[string]any{{"Variable_name": selectVar, "Value": ""}}
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, k := range names {
		rows = append(rows, map[string]any{"Variable_name": k, "Value": vars[k]})
	}
	return rows
}

// projectGetParameter emits Variable_name/Value rows for scalar/array
// parameter values (arrays comma-joined), optionally filtered to $select.
func projectGetParameter(res bson.M, selectVar string) []map[string]any {
	rows := []map[string]any{}
	keys := make([]string, 0, len(res))
	for k := range res {
		if k == "ok" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if selectVar != "" && k != selectVar {
			continue
		}
		rows = append(rows, map[string]any{"Variable_name": k, "Value": scalarString(res[k])})
	}
	// getParameter with an unknown parameter name returns an empty document
	// (only ok:1); surface a single empty row so scalar checks FAIL rather
	// than ERROR-ing on missing evidence.
	if len(rows) == 0 && selectVar != "" {
		rows = append(rows, map[string]any{"Variable_name": selectVar, "Value": ""})
	}
	return rows
}

func flattenScalars(res bson.M) []map[string]any {
	rows := []map[string]any{}
	keys := make([]string, 0, len(res))
	for k := range res {
		if k == "ok" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch res[k].(type) {
		case string, bool, int32, int64, float64, int:
			rows = append(rows, map[string]any{"Variable_name": k, "Value": scalarString(res[k])})
		}
	}
	return rows
}

func (s *session) versionLessThan(major, minor int) bool {
	if s.version == "" {
		return true
	}
	parts := strings.Split(s.version, ".")
	if len(parts) < 2 {
		return true
	}
	maj := atoiSafe(parts[0])
	min := atoiSafe(parts[1])
	if maj != major {
		return maj < major
	}
	return min < minor
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// Close disconnects the client.
func (s *session) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	ctx, cancel := context.WithTimeout(context.Background(), s.dialTimeout)
	defer cancel()
	return s.client.Disconnect(ctx)
}

func classifyError(err error) core.ErrorClass {
	if err == nil {
		return ""
	}
	var cmdErr mongo.CommandError
	if errors.As(err, &cmdErr) {
		switch cmdErr.Code {
		case 13:
			return core.ErrPermissionDenied
		case 59:
			return core.ErrUnknownVariable
		default:
			return core.ErrEvaluation
		}
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unauthorized") || strings.Contains(msg, "authentication failed") || strings.Contains(msg, "not authorized"):
		return core.ErrPermissionDenied
	case strings.Contains(msg, "no such") || strings.Contains(msg, "unknown") || strings.Contains(msg, "commandnotfound"):
		return core.ErrUnknownVariable
	case strings.Contains(msg, "server selection") || strings.Contains(msg, "connection") || strings.Contains(msg, "dial") || strings.Contains(msg, "eof") || strings.Contains(msg, "context deadline"):
		if strings.Contains(msg, "deadline") {
			return core.ErrTimeout
		}
		return core.ErrConnection
	default:
		return core.ErrEvaluation
	}
}

// --- small value helpers ---

func stringVal(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case []byte:
		return string(tv)
	case nil:
		return ""
	default:
		return ""
	}
}

func boolVal(v any) bool {
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		return tv == "true"
	default:
		return false
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func scalarString(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case bool:
		return boolStr(tv)
	case int32:
		return fmt.Sprintf("%d", tv)
	case int64:
		return fmt.Sprintf("%d", tv)
	case int:
		return fmt.Sprintf("%d", tv)
	case float64:
		return fmt.Sprintf("%g", tv)
	case []any:
		parts := make([]string, 0, len(tv))
		for _, item := range tv {
			parts = append(parts, scalarString(item))
		}
		return strings.Join(parts, ",")
	case bson.A:
		parts := make([]string, 0, len(tv))
		for _, item := range tv {
			parts = append(parts, scalarString(item))
		}
		return strings.Join(parts, ",")
	case []string:
		return strings.Join(tv, ",")
	default:
		return ""
	}
}

func stringList(v any) []string {
	switch tv := v.(type) {
	case []string:
		return tv
	case bson.A:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// toBsonM accepts both bson.M (map) and bson.D (ordered slice) document
// representations, which differ depending on how the driver decoded them.
func toBsonM(v any) (bson.M, bool) {
	switch tv := v.(type) {
	case bson.M:
		return tv, true
	case bson.D:
		m := make(bson.M, len(tv))
		for _, e := range tv {
			m[e.Key] = e.Value
		}
		return m, true
	default:
		return nil, false
	}
}

func docList(v any) []bson.M {
	switch tv := v.(type) {
	case []bson.M:
		return tv
	case []bson.D:
		out := make([]bson.M, 0, len(tv))
		for _, item := range tv {
			if m, ok := toBsonM(item); ok {
				out = append(out, m)
			}
		}
		return out
	case bson.A:
		out := make([]bson.M, 0, len(tv))
		for _, item := range tv {
			if m, ok := toBsonM(item); ok {
				out = append(out, m)
			}
		}
		return out
	case []any:
		out := make([]bson.M, 0, len(tv))
		for _, item := range tv {
			if m, ok := toBsonM(item); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func subDoc(m bson.M, key string) bson.M {
	if m == nil {
		return bson.M{}
	}
	if sub, ok := toBsonM(m[key]); ok {
		return sub
	}
	return bson.M{}
}

// roleNames formats a usersInfo roles array as "name@db" strings.
func roleNames(v any) []string {
	out := []string{}
	for _, item := range anyList(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
			continue
		}
		if tv, ok := toBsonM(item); ok {
			name := stringVal(tv["role"])
			db := stringVal(tv["db"])
			if name != "" && db != "" {
				out = append(out, name+"@"+db)
			} else if name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

func anyList(v any) []any {
	switch tv := v.(type) {
	case bson.A:
		return []any(tv)
	case []any:
		return tv
	case []string:
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out
	default:
		return nil
	}
}

func rowColumns(rows []map[string]any) []string {
	if len(rows) == 0 {
		return nil
	}
	cols := make([]string, 0, len(rows[0]))
	for k := range rows[0] {
		cols = append(cols, k)
	}
	sort.Strings(cols)
	return cols
}

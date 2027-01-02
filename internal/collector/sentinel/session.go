// SPDX-License-Identifier: Apache-2.0

package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"
)

type session struct {
	target       collector.TargetSpec
	client       *goredis.Client
	password     secrets.Value
	queryTimeout time.Duration
	maxRows      int
	verifyTLS    bool
	username     string
	closed       bool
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

// Fingerprint reads INFO server: a Sentinel port reports mode "sentinel"
// with redis_version (Redis) or valkey_version (Valkey). Redis uses the
// redis_mode field; Valkey uses server_mode unless extended Redis
// compatibility is enabled (then redis_mode). Anything else means the
// target is not a Sentinel process (for example a data node was targeted
// by mistake).
func (s *session) Fingerprint(ctx context.Context) (collector.Fingerprint, error) {
	fields, err := s.infoFields(ctx, "server")
	if err != nil {
		return collector.Fingerprint{}, fmt.Errorf("fingerprint info: %w", err)
	}
	mode := fields["redis_mode"]
	if mode == "" {
		mode = fields["server_mode"]
	}
	if !strings.EqualFold(mode, "sentinel") {
		return collector.Fingerprint{}, errors.New("server INFO does not report sentinel mode (not a Sentinel port?)")
	}
	version := fields["redis_version"]
	flavor := "redis"
	if v, ok := fields["valkey_version"]; ok && v != "" {
		version = v
		flavor = "valkey"
	}
	if version == "" {
		return collector.Fingerprint{}, errors.New("server INFO returned no version")
	}
	return collector.Fingerprint{
		Engine:      "sentinel",
		Flavor:      flavor,
		Version:     version,
		Role:        "sentinel",
		TLSVerified: s.verifyTLS,
	}, nil
}

// SelfCheck verifies the scanner's own ACL entry is restricted: enabled or
// not is server posture (reported by checks), but the scanner must have NO
// key patterns and NO commands beyond the read-only audit allowlist — in
// particular no SENTINEL SET/CONFIG/Failover/RESET/MONITOR/REMOVE grants.
func (s *session) SelfCheck(ctx context.Context) error {
	entry, err := s.ownACLEntry(ctx)
	if err != nil {
		return err
	}
	if entry.KeyPatterns > 0 {
		return fmt.Errorf("scanner account %q has %d key pattern(s); M6c requires zero keyspace access", entry.User, entry.KeyPatterns)
	}
	for _, cmd := range entry.Commands {
		if !allowedScannerCommand(cmd, entry.DeniedCommands, s.target.Mode == core.ModeFull) {
			return fmt.Errorf("scanner account %q is granted disallowed command %q", entry.User, cmd)
		}
	}
	return nil
}

// ownACLEntry resolves the current username via ACL WHOAMI, then reads that
// user's entry from ACL LIST, falling back to ACL GETUSER when LIST is
// withheld by ACLs.
func (s *session) ownACLEntry(ctx context.Context) (aclEntry, error) {
	callCtx, cancel := s.ctx(ctx)
	defer cancel()
	who, err := s.client.Do(callCtx, "ACL", "WHOAMI").Text()
	if err != nil {
		return aclEntry{}, fmt.Errorf("acl whoami: %w", s.scrub(err))
	}
	s.username = who

	listCtx, listCancel := s.ctx(ctx)
	defer listCancel()
	lines, listErr := s.client.ACLList(listCtx).Result()
	if listErr == nil {
		for _, line := range lines {
			entry := parseACLEntry(line)
			if entry.User == who {
				return entry, nil
			}
		}
		// LIST succeeded but our user is absent: server is not
		// authoritative for ACLs — fall through to GETUSER.
	}
	guCtx, guCancel := s.ctx(ctx)
	defer guCancel()
	raw, guErr := s.client.ACLGetUser(guCtx, who).Result()
	if guErr != nil {
		if listErr != nil {
			return aclEntry{}, fmt.Errorf("acl self-inspection (list: %w; getuser: %w)", listErr, s.scrub(guErr))
		}
		return aclEntry{}, fmt.Errorf("scanner user %q not found in ACL LIST and GETUSER failed: %w", who, s.scrub(guErr))
	}
	return parseACLGetUser(who, raw), nil
}

var capabilityProbes = []struct {
	name string
	run  func(s *session, ctx context.Context) error
}{
	{name: "sentinel.info", run: func(s *session, ctx context.Context) error {
		_, err := s.infoFields(ctx, "server")
		return err
	}},
	{name: "sentinel.config_get", run: func(s *session, ctx context.Context) error {
		_, err := s.client.Do(ctx, "SENTINEL", "CONFIG", "GET", "resolve-hostnames").Result()
		return err
	}},
	{name: "sentinel.generic_config_get", run: func(s *session, ctx context.Context) error {
		_, err := s.client.ConfigGet(ctx, "protected-mode").Result()
		return err
	}},
	{name: "sentinel.acl_list", run: func(s *session, ctx context.Context) error {
		_, err := s.client.ACLList(ctx).Result()
		return err
	}},
	{name: "sentinel.masters", run: func(s *session, ctx context.Context) error {
		_, err := s.client.Do(ctx, "SENTINEL", "MASTERS").Result()
		return err
	}},
	{name: "sentinel.acl_getuser", run: func(s *session, ctx context.Context) error {
		who := s.username
		if who == "" {
			var err error
			who, err = s.client.Do(ctx, "ACL", "WHOAMI").Text()
			if err != nil {
				return err
			}
		}
		_, err := s.client.ACLGetUser(ctx, who).Result()
		return err
	}},
}

// Capabilities probes command-class availability. NOPERM/unknown-command
// errors mark a capability false; timeouts and transport failures propagate.
func (s *session) Capabilities(ctx context.Context) (collector.Capabilities, error) {
	caps := make(collector.Capabilities)
	for _, probe := range capabilityProbes {
		probeCtx, cancel := s.ctx(ctx)
		err := probe.run(s, probeCtx)
		cancel()
		if err == nil {
			caps[probe.name] = true
			continue
		}
		switch classifyError(probeCtx, err) {
		case core.ErrPermissionDenied, core.ErrUnknownVariable, core.ErrEvaluation:
			continue
		default:
			return nil, fmt.Errorf("capability probe %s: %w", probe.name, err)
		}
	}
	return caps, nil
}

// genericConfigParams are the standard CONFIG GET parameters the catalog
// may read on a Sentinel process.
var genericConfigParams = map[string]bool{
	"port": true, "bind": true, "protected-mode": true,
	"tls-port": true, "tls-protocols": true, "tls-auth-clients": true,
	"requirepass": true,
}

// sentinelConfigParams are the SENTINEL CONFIG GET parameters the catalog
// may read (Redis/Valkey sentinel.c sentinelConfigGetCommand allowlist).
var sentinelConfigParams = map[string]bool{
	"resolve-hostnames": true, "announce-hostnames": true,
	"announce-ip": true, "announce-port": true,
	"sentinel-user": true, "sentinel-pass": true, "loglevel": true,
}

// Fetch executes one registry statement. Statement SQL is a JSON array of
// command arguments; only allowlisted read-only command shapes execute:
// CONFIG GET <param>, SENTINEL CONFIG GET <param>, ACL LIST,
// INFO <server|sentinel>, SENTINEL MASTERS, PING.
func (s *session) Fetch(ctx context.Context, ref collector.StatementRef) collector.FactResult {
	var args []string
	if err := json.Unmarshal([]byte(ref.SQL), &args); err != nil || len(args) == 0 {
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("sentinel statement is not a JSON command array")}
	}
	for i := range args {
		args[i] = strings.TrimSpace(args[i])
	}
	cmd := strings.ToUpper(args[0])
	callCtx, cancel := s.ctx(ctx)
	defer cancel()

	switch cmd {
	case "CONFIG":
		if len(args) != 3 || !strings.EqualFold(args[1], "GET") {
			return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: errors.New("only CONFIG GET <param> statements are permitted")}
		}
		return s.fetchConfigGet(callCtx, args[2], genericConfigParams, false)
	case "SENTINEL":
		if len(args) >= 2 && strings.EqualFold(args[1], "CONFIG") {
			if len(args) != 4 || !strings.EqualFold(args[2], "GET") {
				return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: errors.New("only SENTINEL CONFIG GET <param> statements are permitted")}
			}
			return s.fetchConfigGet(callCtx, args[3], sentinelConfigParams, true)
		}
		if len(args) == 2 && strings.EqualFold(args[1], "MASTERS") {
			return s.fetchMasters(callCtx)
		}
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: errors.New("only SENTINEL MASTERS and SENTINEL CONFIG GET statements are permitted")}
	case "ACL":
		if len(args) >= 2 && strings.EqualFold(args[1], "LIST") {
			return s.fetchACLList(callCtx)
		}
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: errors.New("only ACL LIST statements are permitted via Fetch")}
	case "INFO":
		section := "server"
		if len(args) > 1 {
			section = args[1]
		}
		field := ""
		if len(args) > 2 {
			field = args[2]
		}
		if len(args) > 3 {
			return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: errors.New("INFO statements take at most a section and one field")}
		}
		return s.fetchInfo(callCtx, section, field)
	case "PING":
		if err := s.client.Ping(callCtx).Err(); err != nil {
			return collector.FactResult{ErrorClass: classifyError(callCtx, err), Err: s.scrub(err)}
		}
		return collector.FactResult{Rows: []map[string]any{{"Variable_name": "ping", "Value": "PONG"}}}
	default:
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("command %q is not permitted for the sentinel collector", args[0])}
	}
}

func (s *session) fetchConfigGet(ctx context.Context, pattern string, allowed map[string]bool, sentinel bool) collector.FactResult {
	lower := strings.ToLower(pattern)
	if strings.Contains(pattern, "*") || !allowed[lower] {
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("config parameter %q is not in the sentinel collector allowlist", pattern)}
	}
	var values map[string]string
	var err error
	if sentinel {
		values, err = s.sentinelConfigGet(ctx, lower)
	} else {
		values, err = s.client.ConfigGet(ctx, lower).Result()
	}
	if err != nil {
		return collector.FactResult{ErrorClass: classifyError(ctx, err), Err: s.scrub(err)}
	}
	if len(values) == 0 {
		return collector.FactResult{ErrorClass: core.ErrUnknownVariable, Err: fmt.Errorf("unknown config parameter %q", pattern)}
	}
	names := make([]string, 0, len(values))
	for k := range values {
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, name := range names {
		rows = append(rows, map[string]any{
			"Variable_name": name,
			"Value":         projectConfigValue(name, values[name]),
		})
	}
	if len(rows) > s.maxRows {
		rows = rows[:s.maxRows]
	}
	return collector.FactResult{Columns: []string{"Variable_name", "Value"}, Rows: rows}
}

// sentinelConfigGet runs SENTINEL CONFIG GET <param> and decodes the reply
// into a map. RESP2 replies are flat [name, value] pair arrays; RESP3
// replies decode (via go-redis) as map[interface{}]interface{}. Both
// shapes are accepted.
func (s *session) sentinelConfigGet(ctx context.Context, param string) (map[string]string, error) {
	raw, err := s.client.Do(ctx, "SENTINEL", "CONFIG", "GET", param).Result()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	switch t := raw.(type) {
	case []interface{}:
		for i := 0; i+1 < len(t); i += 2 {
			k, kok := t[i].(string)
			v, vok := t[i+1].(string)
			if kok && vok {
				out[k] = v
			}
		}
	case map[interface{}]interface{}:
		for k, v := range t {
			ks, kok := k.(string)
			vs, vok := v.(string)
			if kok && vok {
				out[ks] = vs
			}
		}
	default:
		return nil, fmt.Errorf("unexpected SENTINEL CONFIG GET reply type %T", raw)
	}
	return out, nil
}

// fetchMasters runs SENTINEL MASTERS and projects each master to a
// structural row. auth-pass / auth-user values (credentials Sentinel
// presents to the master) are reduced to set/unset booleans in memory; all
// other fields are dropped.
func (s *session) fetchMasters(ctx context.Context) collector.FactResult {
	raw, err := s.client.Do(ctx, "SENTINEL", "MASTERS").Result()
	if err != nil {
		return collector.FactResult{ErrorClass: classifyError(ctx, err), Err: s.scrub(err)}
	}
	masters, ok := raw.([]interface{})
	if !ok {
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("unexpected SENTINEL MASTERS reply type %T", raw)}
	}
	rows := make([]map[string]any, 0, len(masters))
	for _, item := range masters {
		fields, ok := flattenPairs(item)
		if !ok {
			continue
		}
		rows = append(rows, projectMaster(fields))
		if len(rows) >= s.maxRows {
			break
		}
	}
	return collector.FactResult{
		Columns: []string{"name", "ip", "port", "num-slaves", "num-other-sentinels", "flags", "auth_pass_set", "auth_user_set"},
		Rows:    rows,
	}
}

func flattenPairs(v interface{}) (map[string]interface{}, bool) {
	// RESP3 map shape: keys are already field names.
	if m, ok := v.(map[interface{}]interface{}); ok {
		out := make(map[string]interface{}, len(m))
		for k, val := range m {
			if ks, ok := k.(string); ok {
				out[ks] = val
			}
		}
		return out, true
	}
	flat, ok := v.([]interface{})
	if !ok {
		return nil, false
	}
	out := make(map[string]interface{}, len(flat)/2)
	for i := 0; i+1 < len(flat); i += 2 {
		key, ok := flat[i].(string)
		if !ok {
			continue
		}
		out[key] = flat[i+1]
	}
	return out, true
}

func projectMaster(fields map[string]interface{}) map[string]any {
	str := func(key string) string {
		switch t := fields[key].(type) {
		case string:
			return t
		case int64:
			return strconv.FormatInt(t, 10)
		case int:
			return strconv.Itoa(t)
		default:
			return ""
		}
	}
	setStr := func(key string) string {
		if s, ok := fields[key].(string); ok && s != "" {
			return "true"
		}
		return "false"
	}
	return map[string]any{
		"name":                str("name"),
		"ip":                  str("ip"),
		"port":                str("port"),
		"num-slaves":          str("num-slaves"),
		"num-other-sentinels": str("num-other-sentinels"),
		"flags":               str("flags"),
		"auth_pass_set":       setStr("auth-pass"),
		"auth_user_set":       setStr("auth-user"),
	}
}

// projectConfigValue reduces sensitive config values to set/unset booleans
// in memory; the raw secret never leaves the collector. sentinel-user is
// also reduced (the catalog asserts presence, not the username value).
func projectConfigValue(name, value string) string {
	lower := strings.ToLower(name)
	switch lower {
	case "sentinel-user", "sentinel-pass":
		if strings.TrimSpace(value) == "" {
			return "unset"
		}
		return "set"
	}
	if isSensitiveConfigParam(lower) {
		if value == "" {
			return "unset"
		}
		return "set"
	}
	if lower == "bind" {
		parts := []string{}
		for _, tok := range strings.Fields(value) {
			if !strings.HasPrefix(tok, "-") {
				parts = append(parts, tok)
			}
		}
		return strings.Join(parts, " ")
	}
	if lower == "tls-protocols" {
		if strings.TrimSpace(value) == "" {
			return "TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3"
		}
		return strings.Join(strings.Fields(value), ",")
	}
	return value
}

func isSensitiveConfigParam(lowerName string) bool {
	switch lowerName {
	case "requirepass", "masterauth", "primaryauth", "tls-key-file-pass", "tls-client-key-file-pass":
		return true
	}
	return strings.Contains(lowerName, "pass")
}

func (s *session) fetchACLList(ctx context.Context) collector.FactResult {
	lines, err := s.client.ACLList(ctx).Result()
	if err != nil {
		return collector.FactResult{ErrorClass: classifyError(ctx, err), Err: s.scrub(err)}
	}
	rows := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		entry := parseACLEntry(line)
		rows = append(rows, entry.row())
		if len(rows) >= s.maxRows {
			break
		}
	}
	return collector.FactResult{Columns: []string{"user", "enabled", "nopass_enabled", "passwordless_enabled", "has_password", "dangerous_grants", "key_patterns"}, Rows: rows}
}

func (s *session) fetchInfo(ctx context.Context, section, field string) collector.FactResult {
	switch strings.ToLower(section) {
	case "server", "sentinel", "clients":
	default:
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("INFO section %q is not permitted", section)}
	}
	fields, err := s.infoFields(ctx, section)
	if err != nil {
		return collector.FactResult{ErrorClass: classifyError(ctx, err), Err: s.scrub(err)}
	}
	if field != "" {
		// Single-field INFO statements (variable checks) are restricted
		// to tcp_port: the only INFO server field the catalog evaluates.
		if !strings.EqualFold(section, "server") || !strings.EqualFold(field, "tcp_port") {
			return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: fmt.Errorf("INFO field %q is not permitted", field)}
		}
		v, ok := fields["tcp_port"]
		if !ok {
			return collector.FactResult{ErrorClass: core.ErrUnknownVariable, Err: fmt.Errorf("unknown INFO field %q", field)}
		}
		return collector.FactResult{Columns: []string{"Variable_name", "Value"}, Rows: []map[string]any{{"Variable_name": "tcp_port", "Value": v}}}
	}
	names := make([]string, 0, len(fields))
	for k := range fields {
		if k == "config_file" || k == "executable" {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, name := range names {
		rows = append(rows, map[string]any{"Variable_name": name, "Value": fields[name]})
		if len(rows) >= s.maxRows {
			break
		}
	}
	return collector.FactResult{Columns: []string{"Variable_name", "Value"}, Rows: rows}
}

func (s *session) infoFields(ctx context.Context, section string) (map[string]string, error) {
	callCtx, cancel := s.ctx(ctx)
	defer cancel()
	raw, err := s.client.Info(callCtx, section).Result()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out, nil
}

// Close releases the client connection pool.
func (s *session) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.client.Close()
}

func classifyError(ctx context.Context, err error) core.ErrorClass {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return core.ErrTimeout
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "noperm") || strings.Contains(lower, "permission") || strings.Contains(lower, "denied") || strings.Contains(lower, "not authorized"):
		return core.ErrPermissionDenied
	case strings.Contains(lower, "unknown command") || strings.Contains(lower, "unknown subcommand") || strings.Contains(lower, "no such"):
		return core.ErrUnknownVariable
	case strings.Contains(lower, "connection") || strings.Contains(lower, "dial") || strings.Contains(lower, "eof"):
		return core.ErrConnection
	default:
		return core.ErrEvaluation
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

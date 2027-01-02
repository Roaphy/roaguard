// SPDX-License-Identifier: Apache-2.0

package sentinel

import (
	"strconv"
	"strings"

	goredis "github.com/redis/go-redis/v9"
)

// aclEntry is the structural projection of one Sentinel ACL user. Password
// material (plaintext tokens after '>' and hashes after '#') is reduced to
// a boolean during parsing and never retained. The command list preserves
// subcommand restrictions ("sentinel|masters", "sentinel|config|get") so
// SelfCheck can reject write-capable grants such as "+sentinel|set" or a
// bare "+sentinel".
type aclEntry struct {
	User                string
	On                  bool
	NoPass              bool
	HasPassword         bool
	KeyPatterns         int
	Commands            []string
	DeniedCommands      []string
	PasswordlessEnabled bool
	DangerousGrants     bool
}

func (e aclEntry) row() map[string]any {
	return map[string]any{
		"user":                 e.User,
		"enabled":              boolStr(e.On),
		"nopass_enabled":       boolStr(e.On && e.NoPass),
		"passwordless_enabled": boolStr(e.PasswordlessEnabled),
		"has_password":         boolStr(e.HasPassword),
		"dangerous_grants":     boolStr(e.DangerousGrants),
		"key_patterns":         strconv.Itoa(e.KeyPatterns),
	}
}

// parseACLEntry parses one ACL LIST line:
//
//	user <name> on|off ... ~pattern ... +command[|subcommand...] ... >password|#hash ...
func parseACLEntry(line string) aclEntry {
	fields := strings.Fields(line)
	entry := aclEntry{}
	if len(fields) < 2 {
		return entry
	}
	entry.User = fields[1]
	for _, tok := range fields[2:] {
		switch {
		case tok == "on":
			entry.On = true
		case tok == "off":
			entry.On = false
		case tok == "nopass":
			entry.NoPass = true
		case tok == "resetpass":
			entry.HasPassword = false
		case tok == "allkeys":
			entry.KeyPatterns++
		case strings.HasPrefix(tok, ">"):
			entry.HasPassword = true
		case strings.HasPrefix(tok, "#"):
			entry.HasPassword = true
		case strings.HasPrefix(tok, "~"):
			entry.KeyPatterns++
		case (strings.HasPrefix(tok, "%R~") || strings.HasPrefix(tok, "%W~") || strings.HasPrefix(tok, "%RW~")) && strings.Contains(tok, "~"):
			entry.KeyPatterns++
		case strings.HasPrefix(tok, "+"):
			entry.Commands = append(entry.Commands, strings.ToLower(strings.TrimPrefix(tok, "+")))
		case strings.HasPrefix(tok, "-"):
			entry.DeniedCommands = append(entry.DeniedCommands, strings.ToLower(strings.TrimPrefix(tok, "-")))
		}
	}
	entry.PasswordlessEnabled = entry.On && !entry.HasPassword
	entry.DangerousGrants = hasDangerousGrants(entry.Commands, entry.DeniedCommands)
	return entry
}

// parseACLGetUser projects a go-redis ACLUser into aclEntry. Password
// hashes are inspected for presence only and discarded.
func parseACLGetUser(username string, raw *goredis.ACLUser) aclEntry {
	entry := aclEntry{User: username}
	if raw == nil {
		return entry
	}
	for _, f := range raw.Flags {
		switch strings.ToLower(f) {
		case "on":
			entry.On = true
		case "off":
			entry.On = false
		case "nopass":
			entry.NoPass = true
		}
	}
	if len(raw.Passwords) > 0 {
		entry.HasPassword = true
	}
	selectors := append([]goredis.ACLSelector{raw.ACLSelector}, raw.Selectors...)
	for _, sel := range selectors {
		for _, tok := range strings.Fields(sel.Commands) {
			if strings.HasPrefix(tok, "+") {
				entry.Commands = append(entry.Commands, strings.ToLower(strings.TrimPrefix(tok, "+")))
			} else if strings.HasPrefix(tok, "-") {
				entry.DeniedCommands = append(entry.DeniedCommands, strings.ToLower(strings.TrimPrefix(tok, "-")))
			}
		}
		for _, pat := range strings.Fields(sel.Keys) {
			if pat != "" && pat != "resetkeys" {
				entry.KeyPatterns++
			}
		}
	}
	entry.PasswordlessEnabled = entry.On && !entry.HasPassword
	entry.DangerousGrants = hasDangerousGrants(entry.Commands, entry.DeniedCommands)
	return entry
}

// dangerousCommands are full-command, category, and Sentinel write
// subcommand grants that make an account dangerous for audit purposes. A
// bare "sentinel" grant includes SET/CONFIG SET/FAILOVER/RESET/MONITOR/
// REMOVE/FLUSHCONFIG and is therefore dangerous; "sentinel|config" without
// a further "|get" restriction likewise includes CONFIG SET.
var dangerousCommands = map[string]bool{
	"@all": true, "@dangerous": true, "@admin": true,
	"flushall": true, "flushdb": true, "debug": true,
	"eval": true, "evalsha": true, "module": true, "keys": true,
	"shutdown": true, "save": true, "bgsave": true,
	"config": true, "slaveof": true, "replicaof": true,
	"cluster": true, "migrate": true, "swapdb": true, "memory": true,
	"slowlog": true, "script": true, "function": true,
	"sentinel":                true,
	"sentinel|set":            true,
	"sentinel|config":         true,
	"sentinel|failover":       true,
	"sentinel|reset":          true,
	"sentinel|monitor":        true,
	"sentinel|remove":         true,
	"sentinel|flushconfig":    true,
	"sentinel|debug":          true,
	"sentinel|ckquorum":       true,
	"sentinel|force-failover": true,
}

// hasDangerousGrants reports whether any granted command token is a
// dangerous full command, category, or Sentinel write subcommand. Explicit
// read-only subcommand grants such as "sentinel|masters" are not dangerous
// by themselves. The one paired-grant exception is "sentinel|config": ACL
// supports only one pipe level, so SENTINEL CONFIG GET cannot be granted
// directly; "+sentinel|config -sentinel|config|set" nets out to
// CONFIG GET only and is not dangerous when the paired denial is present.
func hasDangerousGrants(commands, denied []string) bool {
	for _, cmd := range commands {
		if cmd == "sentinel|config" && hasDenied(denied, "sentinel|config|set") {
			continue
		}
		if dangerousCommands[cmd] {
			return true
		}
	}
	return false
}

func hasDenied(denied []string, want string) bool {
	for _, d := range denied {
		if d == want {
			return true
		}
	}
	return false
}

// allowedScannerCommand is the SelfCheck allowlist: audit-read commands
// only. Note the deliberate absence of every Sentinel write subcommand
// (set, failover, reset, monitor, remove, flushconfig) and of bare
// "sentinel" grants. "sentinel|config" is accepted only with the paired
// "-sentinel|config|set" denial (see hasDangerousGrants); the DSL token
// "sentinel|config|get" is also accepted for forward compatibility with
// servers whose ACL LIST normalizes the pair that way.
func allowedScannerCommand(cmd string, denied []string, fullMode bool) bool {
	switch cmd {
	case "ping", "hello", "auth", "info", "config|get",
		"acl|list", "acl|getuser", "acl|whoami",
		"client|setinfo", "client|setname",
		"sentinel|masters", "sentinel|master", "sentinel|replicas",
		"sentinel|sentinels", "sentinel|get-master-addr-by-name",
		"sentinel|config|get":
		return true
	case "sentinel|config":
		// Redis ACL supports one pipe level only, so SENTINEL CONFIG GET
		// cannot be separated from SENTINEL CONFIG SET by ACL. Default
		// mode therefore rejects sentinel|config outright (the
		// SENTINEL CONFIG GET checks degrade to MANUAL). Full (admin
		// tier) mode explicitly permits it. The paired-denial form is
		// also accepted should a future server honor it.
		return fullMode || hasDenied(denied, "sentinel|config|set")
	}
	return false
}

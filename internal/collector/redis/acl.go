// SPDX-License-Identifier: Apache-2.0

package redis

import (
	"strconv"
	"strings"

	goredis "github.com/redis/go-redis/v9"
)

// aclEntry is the structural projection of one ACL user. Password material
// (plaintext tokens after '>' and hashes after '#') is reduced to a boolean
// during parsing and never retained.
type aclEntry struct {
	User                string
	On                  bool
	NoPass              bool
	HasPassword         bool
	KeyPatterns         int
	Commands            []string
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
//	user <name> on|off ... ~pattern ... +command ... >password|#hash ...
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
		}
	}
	entry.PasswordlessEnabled = entry.On && !entry.HasPassword
	entry.DangerousGrants = hasDangerousGrants(entry.Commands)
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
			}
		}
		for _, pat := range strings.Fields(sel.Keys) {
			if pat != "" && pat != "resetkeys" {
				entry.KeyPatterns++
			}
		}
	}
	entry.PasswordlessEnabled = entry.On && !entry.HasPassword
	entry.DangerousGrants = hasDangerousGrants(entry.Commands)
	return entry
}

var dangerousCommands = map[string]bool{
	"@all": true, "@dangerous": true, "@admin": true,
	"flushall": true, "flushdb": true, "debug": true,
	"eval": true, "evalsha": true, "module": true, "keys": true,
	"shutdown": true, "save": true, "bgsave": true,
	"config": true, "slaveof": true, "replicaof": true,
	"cluster": true, "migrate": true, "swapdb": true, "memory": true,
	"slowlog": true, "script": true, "function": true,
}

// hasDangerousGrants reports whether any granted command token is a
// dangerous full command or category. Explicit subcommand grants such as
// "config|get" and "acl|list" are not dangerous by themselves.
func hasDangerousGrants(commands []string) bool {
	for _, cmd := range commands {
		if dangerousCommands[cmd] {
			return true
		}
	}
	return false
}

// allowedScannerCommand is the SelfCheck allowlist: audit-read commands only.
func allowedScannerCommand(cmd string) bool {
	switch cmd {
	case "ping", "hello", "auth", "info", "config|get", "acl|list", "acl|getuser", "acl|whoami", "client|setinfo", "client|setname":
		return true
	}
	return false
}

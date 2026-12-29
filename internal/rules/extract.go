// SPDX-License-Identifier: Apache-2.0

// Package rules evaluates declarative roaguard check assertions against
// collected fact results using a closed set of operators (no scripting/eval).
package rules

import (
	"fmt"
	"strings"
)

// ParseKV parses structured key=value configuration strings without exposing
// unrequested keys or raw secret values in evidence.
// Supported formats:
//   - "semicolon" (e.g., wsrep_provider_options: "socket.ssl=yes; socket.ssl_key=/path")
//   - "space" (e.g., primary_conninfo: "host=db sslmode=require password='secret'")
func ParseKV(format, raw string) (map[string]string, error) {
	out := make(map[string]string)
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "semicolon":
		for _, part := range strings.Split(raw, ";") {
			entry := strings.TrimSpace(part)
			if entry == "" {
				continue
			}
			idx := strings.IndexByte(entry, '=')
			if idx <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(entry[:idx]))
			v := strings.Trim(strings.TrimSpace(entry[idx+1:]), `"'`)
			out[k] = v
		}
		return out, nil
	case "space":
		return parseSpaceKV(raw), nil
	default:
		return nil, fmt.Errorf("unsupported extract format %q", format)
	}
}

func parseSpaceKV(raw string) map[string]string {
	out := make(map[string]string)
	n := len(raw)
	i := 0
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		keyStart := i
		for i < n && raw[i] != '=' && raw[i] != ' ' && raw[i] != '\t' {
			i++
		}
		key := strings.ToLower(strings.TrimSpace(raw[keyStart:i]))
		if i >= n || raw[i] != '=' {
			for i < n && raw[i] != ' ' && raw[i] != '\t' {
				i++
			}
			continue
		}
		i++ // skip '='
		var val strings.Builder
		if i < n && (raw[i] == '\'' || raw[i] == '"') {
			quote := raw[i]
			i++
			for i < n {
				if raw[i] == '\\' && i+1 < n {
					i++
					val.WriteByte(raw[i])
					i++
					continue
				}
				if raw[i] == quote {
					i++
					break
				}
				val.WriteByte(raw[i])
				i++
			}
		} else {
			for i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' {
				val.WriteByte(raw[i])
				i++
			}
		}
		if key != "" {
			out[key] = val.String()
		}
	}
	return out
}

func parseBoolish(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes", "true", "on", "1":
		return true, true
	case "no", "false", "off", "0":
		return false, true
	default:
		return false, false
	}
}

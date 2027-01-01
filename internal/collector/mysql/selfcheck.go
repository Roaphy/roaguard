// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Roaphy/roaguard/internal/evidence"
)

var allowedTableSelects = map[string]bool{
	"mysql.global_grants": true,
	"mysql.db":            true,
	"mysql.component":     true,
	"performance_schema.replication_connection_configuration": true,
	"performance_schema.keyring_component_status":             true,
}

// checkGrants validates SHOW GRANTS output against the documented scanner
// least-privilege grants. Only USAGE on *.* and SELECT on the narrow metadata
// objects (with mysql.user restricted to non-sensitive columns) are accepted.
func checkGrants(grants []string) error {
	if len(grants) == 0 {
		return errors.New("SHOW GRANTS returned no rows")
	}
	for _, line := range grants {
		if err := checkGrantLine(line); err != nil {
			return err
		}
	}
	return nil
}

func checkGrantLine(line string) error {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ";"))
	if trimmed == "" {
		return errors.New("empty grant statement")
	}
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "GRANT ") {
		return fmt.Errorf("unrecognized grant statement %q", trimmed)
	}
	if strings.Contains(upper, " WITH GRANT OPTION") {
		return errors.New("scanner account has WITH GRANT OPTION")
	}
	onIdx := strings.Index(upper, " ON ")
	if onIdx < 0 {
		return errors.New("scanner account has a role or non-object grant")
	}
	toRel := strings.Index(upper[onIdx+4:], " TO ")
	if toRel < 0 {
		return fmt.Errorf("malformed grant statement: %q", trimmed)
	}
	toIdx := onIdx + 4 + toRel
	privRaw := strings.TrimSpace(trimmed[len("GRANT "):onIdx])
	objRaw := strings.TrimSpace(trimmed[onIdx+4 : toIdx])
	dbName, tableName, err := parseObject(objRaw)
	if err != nil {
		return fmt.Errorf("grant object %q: %w", objRaw, err)
	}
	privs, err := splitTopLevel(privRaw)
	if err != nil {
		return err
	}
	for _, priv := range privs {
		if err := checkPrivilege(priv, dbName, tableName); err != nil {
			return err
		}
	}
	return nil
}

func checkPrivilege(priv, dbName, tableName string) error {
	item := strings.TrimSpace(priv)
	if item == "" {
		return errors.New("empty privilege in grant statement")
	}
	name := item
	var cols []string
	if idx := strings.Index(item, "("); idx >= 0 {
		if !strings.HasSuffix(strings.TrimSpace(item), ")") {
			return fmt.Errorf("malformed column privilege %q", item)
		}
		name = strings.TrimSpace(item[:idx])
		inner := strings.TrimSpace(item[idx+1 : len(item)-1])
		cols = splitColumnList(inner)
	}
	privName := strings.ToUpper(stripBackticks(name))
	object := dbName + "." + tableName
	switch privName {
	case "USAGE":
		if len(cols) > 0 || object != "*.*" {
			return fmt.Errorf("unexpected USAGE grant on %s", object)
		}
		return nil
	case "SELECT":
		return checkSelectGrant(dbName, tableName, cols)
	default:
		return fmt.Errorf("scanner account holds disallowed privilege %q on %s", privName, object)
	}
}

func checkSelectGrant(dbName, tableName string, cols []string) error {
	object := dbName + "." + tableName
	if dbName == "mysql" && tableName == "user" {
		if len(cols) == 0 {
			return errors.New("scanner account has table-wide SELECT on mysql.user (raw hash column access)")
		}
		for _, col := range cols {
			if col == "" {
				return errors.New("empty column in mysql.user grant")
			}
			if evidence.IsSensitiveColumn(col) {
				return fmt.Errorf("scanner account can read sensitive column %q on mysql.user", col)
			}
		}
		return nil
	}
	if len(cols) > 0 {
		return fmt.Errorf("unexpected column-level SELECT on %s", object)
	}
	if dbName == "roaguard_meta" {
		return nil
	}
	if allowedTableSelects[object] {
		return nil
	}
	return fmt.Errorf("scanner account holds SELECT on disallowed object %s", object)
}

func parseObject(raw string) (string, string, error) {
	cleaned := stripBackticks(raw)
	parts := strings.Split(cleaned, ".")
	if len(parts) != 2 {
		return "", "", errors.New("expected db.table")
	}
	dbName := strings.ToLower(strings.TrimSpace(parts[0]))
	tableName := strings.ToLower(strings.TrimSpace(parts[1]))
	if dbName == "" || tableName == "" {
		return "", "", errors.New("empty database or table")
	}
	return dbName, tableName, nil
}

func stripBackticks(raw string) string {
	return strings.ReplaceAll(strings.TrimSpace(raw), "`", "")
}

// splitTopLevel splits a comma-separated privilege list without splitting
// commas inside column parentheses.
func splitTopLevel(raw string) ([]string, error) {
	var out []string
	depth := 0
	start := 0
	for i, r := range raw {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unbalanced parentheses in %q", raw)
			}
		case ',':
			if depth == 0 {
				out = append(out, raw[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unbalanced parentheses in %q", raw)
	}
	out = append(out, raw[start:])
	return out, nil
}

func splitColumnList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		col := stripBackticks(part)
		if col != "" {
			out = append(out, strings.ToLower(col))
		}
	}
	return out
}

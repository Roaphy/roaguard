// SPDX-License-Identifier: Apache-2.0

package checks

import (
	checksdata "github.com/Roaphy/roaguard/checks"
)

// LoadBuiltin returns a Registry built from the built-in check YAML files
// embedded in the binary.
func LoadBuiltin() (*Registry, error) {
	return LoadYAMLFS(checksdata.FS, "*.yaml")
}

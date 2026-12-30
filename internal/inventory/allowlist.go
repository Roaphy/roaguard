// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"

	"github.com/Roaphy/roaguard/internal/netguard"
)

// allowlistDocument mirrors schemas/allowlist.schema.json. It is local to the
// inventory package so internal/netguard stays stdlib-only.
type allowlistDocument struct {
	SchemaVersion       int      `yaml:"schema_version"`
	AllowedCIDRs        []string `yaml:"allowed_cidrs"`
	AllowedHosts        []string `yaml:"allowed_hosts"`
	AllowedPorts        []int    `yaml:"allowed_ports"`
	AllowLoopback       bool     `yaml:"allow_loopback"`
	AllowPrivateRFC1918 bool     `yaml:"allow_private_rfc1918"`
	HardDenyCIDRs       []string `yaml:"hard_deny_cidrs"`
}

// LoadAllowlistFile reads and validates an allowlist YAML or JSON file.
func LoadAllowlistFile(path string) (*netguard.Allowlist, error) {
	data, err := readBoundedFile(path)
	if err != nil {
		return nil, fmt.Errorf("read allowlist file: %w", err)
	}
	return ParseAllowlistDocument(data)
}

// ParseAllowlistDocument strictly decodes and compiles an allowlist document.
func ParseAllowlistDocument(data []byte) (*netguard.Allowlist, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("allowlist file exceeds %d bytes", MaxFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc allowlistDocument
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("decode allowlist YAML: document is empty")
		}
		return nil, fmt.Errorf("decode allowlist YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode allowlist YAML: multiple YAML documents are not allowed")
	}
	a := &netguard.Allowlist{
		SchemaVersion:       doc.SchemaVersion,
		AllowedCIDRs:        doc.AllowedCIDRs,
		AllowedHosts:        doc.AllowedHosts,
		AllowedPorts:        doc.AllowedPorts,
		AllowLoopback:       doc.AllowLoopback,
		AllowPrivateRFC1918: doc.AllowPrivateRFC1918,
		HardDenyCIDRs:       doc.HardDenyCIDRs,
	}
	if err := a.Compile(); err != nil {
		return nil, err
	}
	return a, nil
}

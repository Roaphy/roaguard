// SPDX-License-Identifier: Apache-2.0

// Package collector defines engine-agnostic read-only collector interfaces and
// a fake implementation for unit and integration tests without live DB drivers.
package collector

import (
	"context"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"
)

// TLSOptions carries target TLS settings from the inventory. Verification is
// enabled unless Verify is false or InsecureSkipVerify is explicitly set.
type TLSOptions struct {
	Verify             bool
	InsecureSkipVerify bool
	CAFile             string
	ClientCertFile     string
	ClientKeyFile      string
}

// TargetSpec describes a target passed to a Collector.
type TargetSpec struct {
	Name           string
	Engine         string
	Flavor         string
	Host           string
	Port           int
	Database       string
	Mode           core.ScanMode
	TLSVerified    bool
	TLS            TLSOptions
	Auth           secrets.AuthSpec
	ParamOverrides map[string]any
}

// StatementRef references an immutable check-registry statement; collectors
// accept StatementRef rather than arbitrary SQL strings.
type StatementRef struct {
	CheckID     string
	StatementID string
	Hash        string
	QueryType   string
	Mode        string
	Requires    []string
	SQL         string
	Projection  []string
}

// Fingerprint describes the server identity returned by a target.
type Fingerprint struct {
	Engine      string
	Flavor      string
	Version     string
	Role        string
	TLSVerified bool
}

// Capabilities reports which fact sources the scanner account can read.
type Capabilities map[string]bool

// HasAll reports whether every required capability is present and true.
func (c Capabilities) HasAll(reqs []string) bool {
	for _, r := range reqs {
		if !c[r] {
			return false
		}
	}
	return true
}

// FactResult holds rows returned by a single registry statement fetch.
type FactResult struct {
	Columns    []string
	Rows       []map[string]any
	ErrorClass core.ErrorClass
	Err        error
}

// Session is an active read-only audit session to one target database.
type Session interface {
	Fingerprint(ctx context.Context) (Fingerprint, error)
	Capabilities(ctx context.Context) (Capabilities, error)
	SelfCheck(ctx context.Context) error
	Fetch(ctx context.Context, ref StatementRef) FactResult
	Close() error
}

// Collector opens read-only sessions for one database engine.
type Collector interface {
	Engine() string
	Connect(ctx context.Context, target TargetSpec) (Session, error)
}

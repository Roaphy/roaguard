// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"fmt"
	"sync"

	"github.com/Roaphy/roaguard/internal/core"
)

// FakeCollector implements Collector using in-memory canned sessions.
type FakeCollector struct {
	EngineName string
	mu         sync.Mutex
	Sessions   map[string]*FakeSession
	ConnectErr map[string]error
}

// NewFakeCollector returns a FakeCollector for the given engine.
func NewFakeCollector(engine string) *FakeCollector {
	return &FakeCollector{
		EngineName: engine,
		Sessions:   make(map[string]*FakeSession),
		ConnectErr: make(map[string]error),
	}
}

// Engine returns the engine name handled by this fake collector.
func (c *FakeCollector) Engine() string {
	return c.EngineName
}

// Connect returns the registered FakeSession for target.Name.
func (c *FakeCollector) Connect(_ context.Context, target TargetSpec) (Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err, ok := c.ConnectErr[target.Name]; ok {
		return nil, err
	}
	sess, ok := c.Sessions[target.Name]
	if !ok {
		return nil, fmt.Errorf("fake collector: no session configured for target %q", target.Name)
	}
	return sess, nil
}

// FakeSession implements Session with canned facts and call tracking.
type FakeSession struct {
	mu           sync.Mutex
	Info         Fingerprint
	Caps         Capabilities
	SelfCheckErr error
	ByHash       map[string]FactResult
	ByStmtID     map[string]FactResult
	BySQL        map[string]FactResult
	FetchCalls   map[string]int
	Closed       bool
}

// Fingerprint returns the configured server fingerprint.
func (s *FakeSession) Fingerprint(_ context.Context) (Fingerprint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Info, nil
}

// Capabilities returns a copy of the configured capability map.
func (s *FakeSession) Capabilities(_ context.Context) (Capabilities, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(Capabilities, len(s.Caps))
	for k, v := range s.Caps {
		out[k] = v
	}
	return out, nil
}

// SelfCheck returns SelfCheckErr if set.
func (s *FakeSession) SelfCheck(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SelfCheckErr
}

// Fetch records the call count under ref.Hash and resolves canned results by
// hash, then SQL, then checkID:statementID, then statementID.
func (s *FakeSession) Fetch(_ context.Context, ref StatementRef) FactResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.FetchCalls == nil {
		s.FetchCalls = make(map[string]int)
	}
	s.FetchCalls[ref.Hash]++

	if res, ok := s.ByHash[ref.Hash]; ok {
		return cloneFactResult(res)
	}
	if res, ok := s.BySQL[ref.SQL]; ok {
		return cloneFactResult(res)
	}
	if res, ok := s.ByStmtID[ref.CheckID+":"+ref.StatementID]; ok {
		return cloneFactResult(res)
	}
	if res, ok := s.ByStmtID[ref.StatementID]; ok {
		return cloneFactResult(res)
	}
	return FactResult{
		ErrorClass: core.ErrUnknownVariable,
		Err:        fmt.Errorf("fake session: no result configured for %s:%s", ref.CheckID, ref.StatementID),
	}
}

// Close marks the fake session closed.
func (s *FakeSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Closed = true
	return nil
}

// CallCount returns how many times refHash was fetched.
func (s *FakeSession) CallCount(refHash string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.FetchCalls[refHash]
}

// IsClosed reports whether Close was called.
func (s *FakeSession) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Closed
}

func cloneFactResult(in FactResult) FactResult {
	out := FactResult{
		ErrorClass: in.ErrorClass,
		Err:        in.Err,
	}
	if in.Columns != nil {
		out.Columns = append([]string(nil), in.Columns...)
	}
	if in.Rows != nil {
		out.Rows = make([]map[string]any, len(in.Rows))
		for i, row := range in.Rows {
			copied := make(map[string]any, len(row))
			for k, v := range row {
				copied[k] = v
			}
			out.Rows[i] = copied
		}
	}
	return out
}

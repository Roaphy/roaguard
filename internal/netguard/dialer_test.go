// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeResolver struct {
	mu      sync.Mutex
	answers [][]netip.Addr
	err     error
	calls   int
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if len(f.answers) == 0 {
		return nil, errors.New("no answer configured")
	}
	idx := f.calls - 1
	if idx >= len(f.answers) {
		idx = len(f.answers) - 1
	}
	return append([]netip.Addr(nil), f.answers[idx]...), nil
}

func (f *fakeResolver) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestDialerPinsResolvedAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a := mustAllowlist(t, fmt.Sprintf(`{"schema_version":1,"allowed_hosts":["localhost"],"allowed_ports":[%s],"allow_loopback":true}`, portStr))

	// First answer is loopback; any later answer becomes a metadata address
	// (a rebinding simulation). The dialer must resolve exactly once and
	// connect to the pinned loopback answer.
	res := &fakeResolver{answers: [][]netip.Addr{
		{netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("169.254.169.254")},
	}}
	d := NewDialer(a)
	d.Resolver = res
	d.DialTimeout = 5 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, dialErr := d.DialContext(ctx, "tcp", net.JoinHostPort("localhost", portStr))
	if dialErr != nil {
		t.Fatalf("DialContext failed: %v", dialErr)
	}
	_ = conn.Close()

	if got := res.callCount(); got != 1 {
		t.Fatalf("resolver calls = %d, want 1 (must not re-resolve after validation)", got)
	}
	if len(d.LastResolved) != 1 || d.LastResolved[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("LastResolved = %v, want 127.0.0.1", d.LastResolved)
	}
}

func TestDialerRefusesReboundAddressBeforeConnect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a := mustAllowlist(t, fmt.Sprintf(`{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_ports":[%s],"allow_loopback":true}`, portStr))
	res := &fakeResolver{answers: [][]netip.Addr{{netip.MustParseAddr("169.254.169.254")}}}
	d := NewDialer(a)
	d.Resolver = res

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, dialErr := d.DialContext(ctx, "tcp", net.JoinHostPort("db.example.test", portStr))
	if dialErr == nil {
		t.Fatal("expected metadata address to be refused")
	}
	if !errors.Is(dialErr, ErrNotAllowed) {
		t.Fatalf("error %v does not wrap ErrNotAllowed", dialErr)
	}
	if !strings.Contains(dialErr.Error(), string(DenyMetadata)) {
		t.Fatalf("error %q should mention %s", dialErr.Error(), DenyMetadata)
	}
	if res.callCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.callCount())
	}
}

func TestDialerRefusesMixedAnswer(t *testing.T) {
	a := mustAllowlist(t, `{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_ports":[443]}`)
	res := &fakeResolver{answers: [][]netip.Addr{{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("10.0.0.5"),
	}}}
	d := NewDialer(a)
	d.Resolver = res

	_, err := d.DialContext(context.Background(), "tcp", "db.example.test:443")
	if err == nil {
		t.Fatal("expected mixed answer to be refused")
	}
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("error %v does not wrap ErrNotAllowed", err)
	}
	if !strings.Contains(err.Error(), string(DenyPrivateRFC1918)) {
		t.Fatalf("error %q should mention %s", err.Error(), DenyPrivateRFC1918)
	}
	if res.callCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.callCount())
	}
}

func TestDialerRejectsNonAllowlistedTargets(t *testing.T) {
	a := mustAllowlist(t, `{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[3306]}`)
	d := NewDialer(a)
	d.Resolver = &fakeResolver{answers: [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}}}

	tests := []struct {
		name    string
		network string
		addr    string
	}{
		{name: "host not listed", network: "tcp", addr: "evil.example.test:3306"},
		{name: "port not listed", network: "tcp", addr: "db.example.test:5432"},
		{name: "loopback literal without opt in", network: "tcp", addr: "127.0.0.1:3306"},
		{name: "unsupported network", network: "udp", addr: "db.example.test:3306"},
		{name: "missing port", network: "tcp", addr: "db.example.test"},
		{name: "bad port", network: "tcp", addr: "db.example.test:notaport"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.DialContext(context.Background(), tc.network, tc.addr)
			if err == nil {
				t.Fatal("expected refusal")
			}
			if !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("error %v does not wrap ErrNotAllowed", err)
			}
		})
	}
}

func TestDialerLiteralLoopbackAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a := mustAllowlist(t, fmt.Sprintf(`{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[%s],"allow_loopback":true}`, portStr))
	d := NewDialer(a)
	// The resolver must not be used for a literal IP.
	d.Resolver = &fakeResolver{err: errors.New("resolver must not be called")}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, dialErr := d.DialContext(ctx, "tcp", "127.0.0.1:"+portStr)
	if dialErr != nil {
		t.Fatalf("literal loopback dial failed: %v", dialErr)
	}
	_ = conn.Close()
}

func TestDialerNilAllowlistAndResolverError(t *testing.T) {
	var nilDialer *Dialer
	if _, err := nilDialer.DialContext(context.Background(), "tcp", "db.example.test:3306"); err == nil || !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("nil dialer should refuse, got %v", err)
	}

	a := mustAllowlist(t, `{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_ports":[3306]}`)
	d := NewDialer(a)
	d.Resolver = &fakeResolver{err: errors.New("dns failure")}
	_, err := d.DialContext(context.Background(), "tcp", "db.example.test:3306")
	if err == nil || !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("resolver failure should refuse, got %v", err)
	}
	if !strings.Contains(err.Error(), "DNS lookup") {
		t.Fatalf("error %q should mention the DNS lookup", err.Error())
	}
}

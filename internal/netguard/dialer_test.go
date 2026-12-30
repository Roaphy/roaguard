// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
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

func makeTLSCert(t *testing.T, dnsNames, ips []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "roaguard-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	for _, raw := range ips {
		parsed := net.ParseIP(raw)
		if parsed == nil {
			t.Fatalf("bad test IP %q", raw)
		}
		tmpl.IPAddresses = append(tmpl.IPAddresses, parsed)
	}
	der, derErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if derErr != nil {
		t.Fatal(derErr)
	}
	leaf, parseErr := x509.ParseCertificate(der)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func startTLSServer(t *testing.T, cert tls.Certificate) (string, <-chan string, func()) {
	t.Helper()
	ln, listenErr := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if listenErr != nil {
		t.Fatalf("tls listen: %v", listenErr)
	}
	sni := make(chan string, 8)
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				tlsConn, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if hsErr := tlsConn.Handshake(); hsErr == nil {
					sni <- tlsConn.ConnectionState().ServerName
				}
			}(conn)
		}
	}()
	_, port, splitErr := net.SplitHostPort(ln.Addr().String())
	if splitErr != nil {
		_ = ln.Close()
		t.Fatal(splitErr)
	}
	return port, sni, func() { _ = ln.Close() }
}

func TestDialTLSContextPreservesServerName(t *testing.T) {
	cert, pool := makeTLSCert(t, []string{"db.example.test"}, nil)
	port, sni, stop := startTLSServer(t, cert)
	defer stop()

	a := mustAllowlist(t, fmt.Sprintf(`{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_ports":[%s],"allow_loopback":true}`, port))
	res := &fakeResolver{answers: [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}}}
	d := NewDialer(a)
	d.Resolver = res
	d.DialTimeout = 5 * time.Second

	base := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialTLSContext(ctx, "tcp", net.JoinHostPort("db.example.test", port), base)
	if err != nil {
		t.Fatalf("DialTLSContext with pinned IP and original hostname failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	state := conn.ConnectionState()
	if state.ServerName != "db.example.test" {
		t.Fatalf("TLS ServerName = %q, want db.example.test", state.ServerName)
	}
	if base.ServerName != "" {
		t.Fatalf("caller TLS config was mutated: ServerName=%q", base.ServerName)
	}
	if res.callCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.callCount())
	}
	if len(d.LastResolved) != 1 || d.LastResolved[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("dial did not pin 127.0.0.1: %v", d.LastResolved)
	}
	select {
	case gotSNI := <-sni:
		if gotSNI != "db.example.test" {
			t.Fatalf("server observed SNI %q, want db.example.test", gotSNI)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not report SNI")
	}

	// Plain TCP pinning does not set ServerName; using tls.Client directly
	// fails, which shows why DialTLSContext/TLSConfigForHost are required.
	raw, rawErr := d.DialContext(ctx, "tcp", net.JoinHostPort("db.example.test", port))
	if rawErr != nil {
		t.Fatalf("plain DialContext failed: %v", rawErr)
	}
	plainTLS := tls.Client(raw, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	if hsErr := plainTLS.Handshake(); hsErr == nil {
		_ = plainTLS.Close()
		t.Fatal("expected plain tls.Client without ServerName to fail")
	}
	_ = plainTLS.Close()
}

func TestDialTLSContextRejectsWrongCertificateHost(t *testing.T) {
	cert, pool := makeTLSCert(t, []string{"other.example.test"}, nil)
	port, _, stop := startTLSServer(t, cert)
	defer stop()

	a := mustAllowlist(t, fmt.Sprintf(`{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_ports":[%s],"allow_loopback":true}`, port))
	d := NewDialer(a)
	d.Resolver = &fakeResolver{answers: [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}}}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialTLSContext(ctx, "tcp", net.JoinHostPort("db.example.test", port), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected hostname verification failure")
	}
	if errors.Is(err, ErrNotAllowed) {
		t.Fatalf("TLS mismatch should not look like an allowlist denial: %v", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "certificate") {
		t.Fatalf("expected certificate verification error, got %v", err)
	}
}

func TestDialTLSContextLiteralIP(t *testing.T) {
	cert, pool := makeTLSCert(t, nil, []string{"127.0.0.1"})
	port, _, stop := startTLSServer(t, cert)
	defer stop()

	a := mustAllowlist(t, fmt.Sprintf(`{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[%s],"allow_loopback":true}`, port))
	d := NewDialer(a)
	d.Resolver = &fakeResolver{err: errors.New("resolver must not be called for literal IP")}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialTLSContext(ctx, "tcp", "127.0.0.1:"+port, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("literal IP TLS dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	// Go does not send an IP literal in SNI, so ServerName is empty on the
	// wire; the handshake above still verified the certificate IP SAN.
	state := conn.ConnectionState()
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		t.Fatal("expected a verified certificate chain")
	}
	leaf := state.VerifiedChains[0][0]
	matched := false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			matched = true
		}
	}
	if !matched {
		t.Fatalf("verified leaf certificate %v lacks the 127.0.0.1 IP SAN", leaf.IPAddresses)
	}
}

func TestTLSConfigForHost(t *testing.T) {
	base := &tls.Config{ServerName: "wrong.example.test"}
	cfg, err := TLSConfigForHost("[DB.Example.test.]", base)
	if err != nil {
		t.Fatalf("TLSConfigForHost: %v", err)
	}
	if cfg == nil {
		t.Fatal("TLSConfigForHost returned nil config")
	}
	if cfg.ServerName != "db.example.test" {
		t.Fatalf("ServerName = %q, want db.example.test", cfg.ServerName)
	}
	if base.ServerName != "wrong.example.test" {
		t.Fatalf("base config was mutated: %q", base.ServerName)
	}
	if cfg == base {
		t.Fatal("TLSConfigForHost must return a copy")
	}

	def, defErr := TLSConfigForHost("db.example.test", nil)
	if defErr != nil {
		t.Fatalf("nil base: %v", defErr)
	}
	if def.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default MinVersion = %x, want TLS 1.2", def.MinVersion)
	}
	if _, badErr := TLSConfigForHost("   ", nil); badErr == nil {
		t.Fatal("empty host must be rejected")
	}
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

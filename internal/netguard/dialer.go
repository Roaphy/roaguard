// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// DefaultDialTimeout bounds one TCP connection attempt to a validated address.
const DefaultDialTimeout = 10 * time.Second

// Resolver is the DNS lookup surface used before dialing. *net.Resolver
// satisfies this interface. Tests inject a fake to simulate DNS rebinding.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer resolves a host once, validates the result against the allowlist and
// the hard-deny rules, and then dials the validated IP address directly. The
// system resolver is never called a second time for the connection, so a DNS
// answer that changes between check and connect (rebinding) cannot redirect
// the socket to an unapproved address.
type Dialer struct {
	Allowlist   *Allowlist
	Resolver    Resolver
	DialTimeout time.Duration
	// LastResolved holds the addresses validated for the most recent dial.
	// It is informational and must not be used to re-dial.
	LastResolved []netip.Addr
}

// NewDialer returns a Dialer bound to allowlist and the system resolver.
func NewDialer(allowlist *Allowlist) *Dialer {
	return &Dialer{
		Allowlist:   allowlist,
		Resolver:    net.DefaultResolver,
		DialTimeout: DefaultDialTimeout,
	}
}

// ResolveAndValidate performs the single DNS lookup and validates the host,
// port, and every returned address. It returns the pinned addresses.
func (d *Dialer) ResolveAndValidate(ctx context.Context, network, host string, port int) ([]netip.Addr, error) {
	if d == nil || d.Allowlist == nil {
		return nil, fmt.Errorf("%w: no allowlist configured", ErrNotAllowed)
	}
	norm := NormalizeHost(host)
	if norm == "" {
		return nil, fmt.Errorf("%w: empty host", ErrNotAllowed)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port %d", ErrNotAllowed, port)
	}
	if ip, err := netip.ParseAddr(norm); err == nil {
		if _, checkErr := d.Allowlist.CheckHost(norm, port); checkErr != nil {
			return nil, checkErr
		}
		pinned := []netip.Addr{normalizeAddr(ip)}
		d.LastResolved = append(d.LastResolved[:0], pinned...)
		return pinned, nil
	}
	if !d.Allowlist.PortAllowed(port) {
		return nil, fmt.Errorf("%w: port %d is not in the allowlist", ErrNotAllowed, port)
	}
	if !d.Allowlist.HostAllowed(norm) {
		return nil, fmt.Errorf("%w: host %q is not in the allowlist", ErrNotAllowed, norm)
	}
	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	lookupNet := "ip"
	switch network {
	case "tcp4":
		lookupNet = "ip4"
	case "tcp6":
		lookupNet = "ip6"
	default:
	}
	addrs, err := resolver.LookupNetIP(ctx, lookupNet, norm)
	if err != nil {
		return nil, fmt.Errorf("%w: DNS lookup for %q failed: %w", ErrNotAllowed, norm, err)
	}
	if reason, checkErr := d.Allowlist.CheckResolved(norm, port, addrs); checkErr != nil {
		return nil, fmt.Errorf("%w (%s)", checkErr, reason)
	}
	pinned := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		pinned = append(pinned, normalizeAddr(addr))
	}
	d.LastResolved = append(d.LastResolved[:0], pinned...)
	return pinned, nil
}

// DialContext resolves, validates, and connects to addr ("host:port"). The
// connection goes to the validated IP, not to a fresh DNS result. It returns a
// plain TCP connection. For TLS, callers must use DialTLSContext or set
// tls.Config.ServerName to the original hostname via TLSConfigForHost; a
// tls.Client with an empty ServerName fails verification against a pinned IP.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrNotAllowed, network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid address %q: %w", ErrNotAllowed, addr, err)
	}
	port, convErr := strconv.Atoi(portStr)
	if convErr != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port %q", ErrNotAllowed, portStr)
	}
	pinned, err := d.ResolveAndValidate(ctx, network, host, port)
	if err != nil {
		return nil, err
	}
	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	nd := net.Dialer{Timeout: timeout}
	var lastErr error
	for _, ip := range pinned {
		if network == "tcp4" && !ip.Is4() {
			continue
		}
		if network == "tcp6" && !ip.Is6() {
			continue
		}
		target := net.JoinHostPort(ip.String(), portStr)
		conn, dialErr := nd.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no usable address for the requested network")
	}
	return nil, fmt.Errorf("dial %s: %w", addr, lastErr)
}

// TLSConfigForHost returns a copy of base with ServerName set to the original
// target hostname. Database drivers and callers must pass the hostname from
// the target address, never the pinned IP, so certificate hostname verification
// and SNI use the name the certificate was issued for.
//
// The ServerName in base is always replaced because it cannot be trusted to
// match the target. If base is nil, a default config is created with
// MinVersion tls.VersionTLS12. InsecureSkipVerify is left as the caller set it
// (self-signed targets require an explicit opt-in flag at a higher layer).
func TLSConfigForHost(host string, base *tls.Config) (*tls.Config, error) {
	norm := NormalizeHost(host)
	if norm == "" {
		return nil, errors.New("TLS hostname is empty")
	}
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.ServerName = norm
	return cfg, nil
}

// DialTLSContext resolves and pins addr, connects to the validated IP, and
// completes a TLS handshake that verifies the server certificate against the
// original hostname from addr. This closes the gap between a DNS-pinning dialer
// and TLS verification: the TCP peer is the pinned IP, while ServerName (and
// SNI) stay the original target hostname.
func (d *Dialer) DialTLSContext(ctx context.Context, network, addr string, base *tls.Config) (*tls.Conn, error) {
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		return nil, fmt.Errorf("%w: invalid address %q: %w", ErrNotAllowed, addr, splitErr)
	}
	cfg, cfgErr := TLSConfigForHost(host, base)
	if cfgErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotAllowed, cfgErr)
	}
	conn, dialErr := d.DialContext(ctx, network, addr)
	if dialErr != nil {
		return nil, dialErr
	}
	tlsConn := tls.Client(conn, cfg)
	if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TLS handshake with %s: %w", NormalizeHost(host), hsErr)
	}
	return tlsConn, nil
}

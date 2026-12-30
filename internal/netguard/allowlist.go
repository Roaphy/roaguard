// SPDX-License-Identifier: Apache-2.0

// Package netguard enforces roaguard's network safety boundary. It is
// stdlib-only and defines the rules that decide which hosts and addresses the
// scanner may dial:
//
//   - every dial must match an explicit admin-owned allowlist (hosts, CIDRs,
//     and ports);
//   - loopback and RFC 1918 / unique-local addresses are blocked unless the
//     allowlist explicitly opts in;
//   - link-local, cloud metadata, unspecified, multicast, and reserved
//     address ranges are hard-denied in code and cannot be allowlisted.
package netguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// MaxAllowlistFileBytes bounds the size of an allowlist document.
const MaxAllowlistFileBytes = 1 << 20

// HardDeniedPrefixes are never dialable, even when an allowlist entry would
// otherwise cover them. The list is fixed in code so that no configuration
// change can widen scan scope into link-local, metadata, or reserved space.
var HardDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// metadataPrefixes are cloud metadata endpoints that are always denied, in
// addition to the link-local range.
var metadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("169.254.170.2/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

var (
	loopbackV4 = netip.MustParsePrefix("127.0.0.0/8")
	loopbackV6 = netip.MustParsePrefix("::1/128")
)

// ErrNotAllowed marks a policy denial. Errors that wrap ErrNotAllowed must be
// treated as a refusal, never as a transport failure to retry.
var ErrNotAllowed = errors.New("network target not allowed")

// DenyReason classifies why a target or address was refused.
type DenyReason string

const (
	DenyNone              DenyReason = ""
	DenyInvalidAddress    DenyReason = "invalid_address"
	DenyInvalidPort       DenyReason = "invalid_port"
	DenyHostNotAllowed    DenyReason = "host_not_allowlisted"
	DenyCIDRNotAllowed    DenyReason = "addr_not_in_allowlisted_cidr"
	DenyPortNotAllowed    DenyReason = "port_not_allowlisted"
	DenyLoopback          DenyReason = "loopback_not_permitted"
	DenyPrivateRFC1918    DenyReason = "private_rfc1918_not_permitted"
	DenyUniqueLocalIPv6   DenyReason = "unique_local_ipv6_not_permitted"
	DenyMetadata          DenyReason = "metadata_endpoint_denied"
	DenyHardDeniedRange   DenyReason = "hard_denied_reserved_range"
	DenyMixedAddressSet   DenyReason = "dns_answer_contains_denied_address"
	DenyHostResolvesEmpty DenyReason = "host_resolved_no_addresses"
	DenyLiteralIPMismatch DenyReason = "literal_ip_not_allowlisted"
)

// Allowlist is the admin-owned set of hosts, CIDRs, and ports that roaguard
// may dial. Its JSON shape matches schemas/allowlist.schema.json.
type Allowlist struct {
	SchemaVersion       int      `json:"schema_version"`
	AllowedCIDRs        []string `json:"allowed_cidrs"`
	AllowedHosts        []string `json:"allowed_hosts"`
	AllowedPorts        []int    `json:"allowed_ports"`
	AllowLoopback       bool     `json:"allow_loopback"`
	AllowPrivateRFC1918 bool     `json:"allow_private_rfc1918"`
	HardDenyCIDRs       []string `json:"hard_deny_cidrs,omitempty"`

	hosts map[string]struct{}
	ports map[uint16]struct{}
	cidrs []netip.Prefix
}

// LoadAllowlist reads and validates an allowlist JSON file.
func LoadAllowlist(path string) (*Allowlist, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read allowlist: %w", err)
	}
	if len(raw) > MaxAllowlistFileBytes {
		return nil, fmt.Errorf("allowlist exceeds %d bytes", MaxAllowlistFileBytes)
	}
	return ParseAllowlist(strings.NewReader(string(raw)))
}

// ParseAllowlist decodes, validates, and compiles an allowlist document.
func ParseAllowlist(r io.Reader) (*Allowlist, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxAllowlistFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read allowlist: %w", err)
	}
	if len(raw) > MaxAllowlistFileBytes {
		return nil, fmt.Errorf("allowlist exceeds %d bytes", MaxAllowlistFileBytes)
	}
	var a Allowlist
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if decErr := dec.Decode(&a); decErr != nil {
		return nil, fmt.Errorf("decode allowlist: %w", decErr)
	}
	if err := a.Compile(); err != nil {
		return nil, err
	}
	return &a, nil
}

// Compile validates the raw allowlist fields and builds lookup tables.
func (a *Allowlist) Compile() error {
	if a == nil {
		return errors.New("allowlist is nil")
	}
	if a.SchemaVersion != 1 {
		return fmt.Errorf("unsupported allowlist schema_version %d", a.SchemaVersion)
	}
	if len(a.AllowedCIDRs) == 0 && len(a.AllowedHosts) == 0 {
		return errors.New("allowlist must define at least one allowed host or CIDR")
	}
	a.hosts = make(map[string]struct{}, len(a.AllowedHosts))
	a.ports = make(map[uint16]struct{}, len(a.AllowedPorts))
	a.cidrs = nil

	for _, h := range a.AllowedHosts {
		norm := NormalizeHost(h)
		if norm == "" {
			return fmt.Errorf("allowlist host entry %q is empty", h)
		}
		a.hosts[norm] = struct{}{}
	}
	for _, p := range a.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("allowlist port %d is out of range", p)
		}
		a.ports[uint16(p)] = struct{}{}
	}
	if len(a.ports) == 0 {
		return errors.New("allowlist must define at least one allowed port")
	}
	for _, c := range a.AllowedCIDRs {
		pfx, err := ParseCIDROrAddr(c)
		if err != nil {
			return fmt.Errorf("allowlist cidr %q: %w", c, err)
		}
		if reason := hardDeniedReasonForPrefix(pfx); reason != DenyNone {
			return fmt.Errorf("allowlist cidr %q covers a hard-denied range (%s)", c, reason)
		}
		a.cidrs = append(a.cidrs, pfx)
	}
	return nil
}

// HostAllowed reports whether host is explicitly listed in AllowedHosts.
func (a *Allowlist) HostAllowed(host string) bool {
	if a == nil || a.hosts == nil {
		return false
	}
	_, ok := a.hosts[NormalizeHost(host)]
	return ok
}

// PortAllowed reports whether port is explicitly listed in AllowedPorts.
func (a *Allowlist) PortAllowed(port int) bool {
	if a == nil || a.ports == nil || port < 1 || port > 65535 {
		return false
	}
	_, ok := a.ports[uint16(port)]
	return ok
}

// CheckHost checks a host string and port against the allowlist. A literal IP
// address must be inside an allowed CIDR; a hostname must be in AllowedHosts.
func (a *Allowlist) CheckHost(host string, port int) (DenyReason, error) {
	if a == nil {
		return DenyHostNotAllowed, fmt.Errorf("%w: allowlist is nil", ErrNotAllowed)
	}
	if !a.PortAllowed(port) {
		return DenyPortNotAllowed, fmt.Errorf("%w: port %d is not in the allowlist", ErrNotAllowed, port)
	}
	norm := NormalizeHost(host)
	if norm == "" {
		return DenyHostNotAllowed, fmt.Errorf("%w: empty host", ErrNotAllowed)
	}
	if addr, err := netip.ParseAddr(norm); err == nil {
		return a.checkLiteralIP(addr)
	}
	if !a.HostAllowed(norm) {
		return DenyHostNotAllowed, fmt.Errorf("%w: host %q is not in the allowlist", ErrNotAllowed, norm)
	}
	return DenyNone, nil
}

// CheckAddr checks an address as a literal target: it must pass the hard-deny
// and policy rules and must fall inside an allowlisted CIDR.
func (a *Allowlist) CheckAddr(addr netip.Addr) (DenyReason, error) {
	if a == nil {
		return DenyCIDRNotAllowed, fmt.Errorf("%w: allowlist is nil", ErrNotAllowed)
	}
	if !addr.IsValid() {
		return DenyInvalidAddress, fmt.Errorf("%w: invalid address", ErrNotAllowed)
	}
	addr = normalizeAddr(addr)
	if reason, err := a.checkAddrPolicy(addr); err != nil {
		return reason, err
	}
	if !containsPrefix(a.cidrs, addr) {
		return DenyCIDRNotAllowed, fmt.Errorf("%w: %s is not within an allowlisted CIDR", ErrNotAllowed, addr)
	}
	if addr.IsLoopback() && !loopbackCIDRAllowed(a.cidrs, addr) {
		return DenyCIDRNotAllowed, fmt.Errorf("%w: %s needs a loopback-scoped CIDR entry", ErrNotAllowed, addr)
	}
	return DenyNone, nil
}

// CheckResolved checks a DNS answer for an allowlisted hostname. The hostname
// must be in AllowedHosts and every returned address must pass the hard-deny
// and policy rules. One denied address in a mixed answer fails the target.
func (a *Allowlist) CheckResolved(host string, port int, addrs []netip.Addr) (DenyReason, error) {
	if a == nil {
		return DenyHostNotAllowed, fmt.Errorf("%w: allowlist is nil", ErrNotAllowed)
	}
	if !a.PortAllowed(port) {
		return DenyPortNotAllowed, fmt.Errorf("%w: port %d is not in the allowlist", ErrNotAllowed, port)
	}
	norm := NormalizeHost(host)
	if norm == "" {
		return DenyHostNotAllowed, fmt.Errorf("%w: empty host", ErrNotAllowed)
	}
	if ip, err := netip.ParseAddr(norm); err == nil {
		if reason, litErr := a.checkLiteralIP(ip); litErr != nil {
			return reason, litErr
		}
		if len(addrs) == 0 {
			return DenyNone, nil
		}
		for _, addr := range addrs {
			if !addr.IsValid() || normalizeAddr(addr) != normalizeAddr(ip) {
				return DenyMixedAddressSet, fmt.Errorf("%w: literal target %s resolved to a different address", ErrNotAllowed, ip)
			}
			if reason, addrErr := a.checkAddrPolicy(normalizeAddr(addr)); addrErr != nil {
				return reason, addrErr
			}
		}
		return DenyNone, nil
	}
	if !a.HostAllowed(norm) {
		return DenyHostNotAllowed, fmt.Errorf("%w: host %q is not in the allowlist", ErrNotAllowed, norm)
	}
	if len(addrs) == 0 {
		return DenyHostResolvesEmpty, fmt.Errorf("%w: host %q resolved to no addresses", ErrNotAllowed, norm)
	}
	for _, addr := range addrs {
		if !addr.IsValid() {
			return DenyInvalidAddress, fmt.Errorf("%w: invalid address in DNS answer for %q", ErrNotAllowed, norm)
		}
		reason, addrErr := a.checkAddrPolicy(normalizeAddr(addr))
		if addrErr != nil {
			return reason, fmt.Errorf("%w: host %q resolved to denied address %s (%s)", ErrNotAllowed, norm, addr, reason)
		}
	}
	return DenyNone, nil
}

func (a *Allowlist) checkLiteralIP(ip netip.Addr) (DenyReason, error) {
	addr := normalizeAddr(ip)
	if reason, err := a.checkAddrPolicy(addr); err != nil {
		return reason, err
	}
	if !containsPrefix(a.cidrs, addr) {
		return DenyLiteralIPMismatch, fmt.Errorf("%w: literal address %s is not within an allowlisted CIDR", ErrNotAllowed, addr)
	}
	if addr.IsLoopback() && !loopbackCIDRAllowed(a.cidrs, addr) {
		return DenyLiteralIPMismatch, fmt.Errorf("%w: %s needs a loopback-scoped CIDR entry", ErrNotAllowed, addr)
	}
	return DenyNone, nil
}

// checkAddrPolicy applies hard-deny and private/loopback policy checks without
// requiring CIDR membership.
func (a *Allowlist) checkAddrPolicy(addr netip.Addr) (DenyReason, error) {
	if reason := hardDeniedReasonForAddr(addr); reason != DenyNone {
		return reason, fmt.Errorf("%w: %s is denied (%s)", ErrNotAllowed, addr, reason)
	}
	if addr.IsLoopback() && !a.AllowLoopback {
		return DenyLoopback, fmt.Errorf("%w: %s is loopback and allow_loopback is false", ErrNotAllowed, addr)
	}
	if addr.IsPrivate() && !a.AllowPrivateRFC1918 {
		if addr.Is4() {
			return DenyPrivateRFC1918, fmt.Errorf("%w: %s is private and allow_private_rfc1918 is false", ErrNotAllowed, addr)
		}
		return DenyUniqueLocalIPv6, fmt.Errorf("%w: %s is unique-local and allow_private_rfc1918 is false", ErrNotAllowed, addr)
	}
	return DenyNone, nil
}

// NormalizeHost lowercases a host, trims spaces, removes IPv6 brackets, and
// removes a trailing dot so allowlist comparisons are stable.
func NormalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return h
}

// ParseCIDROrAddr accepts a CIDR ("10.0.0.0/24") or a single IP address
// ("10.0.0.1", which becomes a /32 or /128 prefix).
func ParseCIDROrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("parse address: %w", err)
		}
		addr = normalizeAddr(addr)
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse cidr: %w", err)
	}
	if pfx.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("IPv4-mapped IPv6 CIDR %q is not supported", raw)
	}
	return pfx.Masked(), nil
}

func normalizeAddr(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}

func containsPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// loopbackCIDRAllowed requires a CIDR whose whole range lies inside loopback
// space. A broad entry such as 0.0.0.0/0 therefore cannot enable loopback.
func loopbackCIDRAllowed(prefixes []netip.Prefix, addr netip.Addr) bool {
	lp := loopbackV4
	if addr.Is6() {
		lp = loopbackV6
	}
	for _, p := range prefixes {
		if p.Addr().Is6() != lp.Addr().Is6() {
			continue
		}
		if p.Contains(addr) && p.Bits() >= lp.Bits() && lp.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func hardDeniedReasonForAddr(addr netip.Addr) DenyReason {
	for _, m := range metadataPrefixes {
		if m.Contains(addr) {
			return DenyMetadata
		}
	}
	for _, p := range HardDeniedPrefixes {
		if p.Contains(addr) {
			return DenyHardDeniedRange
		}
	}
	return DenyNone
}

func hardDeniedReasonForPrefix(pfx netip.Prefix) DenyReason {
	if overlapAnyPrefix(pfx, metadataPrefixes) {
		return DenyMetadata
	}
	if overlapAnyPrefix(pfx, HardDeniedPrefixes) {
		return DenyHardDeniedRange
	}
	return DenyNone
}

func overlapAnyPrefix(pfx netip.Prefix, denies []netip.Prefix) bool {
	for _, d := range denies {
		if pfxOverlaps(pfx, d) {
			return true
		}
	}
	return false
}

func pfxOverlaps(a, b netip.Prefix) bool {
	if a.Addr().Is6() != b.Addr().Is6() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// Describe returns a short human-readable summary of the compiled allowlist.
func (a *Allowlist) Describe() string {
	if a == nil {
		return "allowlist: none"
	}
	return fmt.Sprintf("allowlist: %d host(s), %d cidr(s), %d port(s), loopback=%t private=%t",
		len(a.hosts), len(a.cidrs), len(a.ports), a.AllowLoopback, a.AllowPrivateRFC1918)
}

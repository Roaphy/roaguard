// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func mustAllowlist(t *testing.T, doc string) *Allowlist {
	t.Helper()
	a, err := ParseAllowlist(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	return a
}

func TestParseAllowlistRejectsBadDocuments(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{name: "wrong schema version", doc: `{"schema_version":2,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306]}`},
		{name: "no scopes", doc: `{"schema_version":1,"allowed_ports":[3306]}`},
		{name: "no ports", doc: `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"]}`},
		{name: "unknown field", doc: `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306],"extra":true}`},
		{name: "port out of range", doc: `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[70000]}`},
		{name: "link-local cidr", doc: `{"schema_version":1,"allowed_cidrs":["169.254.0.0/16"],"allowed_ports":[3306]}`},
		{name: "metadata host cidr", doc: `{"schema_version":1,"allowed_cidrs":["169.254.169.254/32"],"allowed_ports":[3306]}`},
		{name: "metadata ipv6 cidr", doc: `{"schema_version":1,"allowed_cidrs":["fd00:ec2::254/128"],"allowed_ports":[3306]}`},
		{name: "unspecified cidr", doc: `{"schema_version":1,"allowed_cidrs":["0.0.0.0/0"],"allowed_ports":[3306]}`},
		{name: "ipv6 link-local cidr", doc: `{"schema_version":1,"allowed_cidrs":["fe80::/10"],"allowed_ports":[3306]}`},
		{name: "cgnat cidr", doc: `{"schema_version":1,"allowed_cidrs":["100.64.0.0/10"],"allowed_ports":[3306]}`},
		{name: "invalid cidr", doc: `{"schema_version":1,"allowed_cidrs":["not-a-cidr"],"allowed_ports":[3306]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAllowlist(strings.NewReader(tc.doc)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestPrefixCoveringMetadataRejected(t *testing.T) {
	// fc00::/7 covers the fd00:ec2::254 metadata endpoint, so it must not be
	// accepted as an allowlisted CIDR.
	doc := `{"schema_version":1,"allowed_cidrs":["fc00::/7"],"allowed_ports":[5432]}`
	if _, err := ParseAllowlist(strings.NewReader(doc)); err == nil {
		t.Fatal("expected broad ULA CIDR covering metadata to be rejected")
	}
}

func TestCheckAddrPolicies(t *testing.T) {
	tests := []struct {
		name     string
		doc      string
		addr     string
		want     DenyReason
		wantDeny bool
	}{
		{
			name: "public allowlisted address",
			doc:  `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306]}`,
			addr: "8.8.8.8",
			want: DenyNone,
		},
		{
			name:     "public address outside cidr",
			doc:      `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306]}`,
			addr:     "8.8.4.4",
			want:     DenyCIDRNotAllowed,
			wantDeny: true,
		},
		{
			name:     "private blocked by policy even inside cidr",
			doc:      `{"schema_version":1,"allowed_cidrs":["10.0.0.0/8"],"allowed_ports":[3306]}`,
			addr:     "10.1.2.3",
			want:     DenyPrivateRFC1918,
			wantDeny: true,
		},
		{
			name: "private allowed when opted in",
			doc:  `{"schema_version":1,"allowed_cidrs":["10.0.0.0/8"],"allowed_ports":[3306],"allow_private_rfc1918":true}`,
			addr: "10.1.2.3",
			want: DenyNone,
		},
		{
			name:     "loopback blocked without opt in",
			doc:      `{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[3306]}`,
			addr:     "127.0.0.1",
			want:     DenyLoopback,
			wantDeny: true,
		},
		{
			name: "loopback allowed with scoped cidr",
			doc:  `{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[3306],"allow_loopback":true}`,
			addr: "127.0.0.1",
			want: DenyNone,
		},
		{
			name:     "loopback needs loopback scoped cidr",
			doc:      `{"schema_version":1,"allowed_cidrs":["127.0.0.0/24"],"allowed_ports":[3306],"allow_loopback":true}`,
			addr:     "127.0.1.1",
			want:     DenyCIDRNotAllowed,
			wantDeny: true,
		},
		{
			name:     "unique local ipv6 blocked by policy",
			doc:      `{"schema_version":1,"allowed_cidrs":["fd00:1::/64"],"allowed_ports":[5432]}`,
			addr:     "fd00:1::1",
			want:     DenyUniqueLocalIPv6,
			wantDeny: true,
		},
		{
			name: "unique local ipv6 allowed when opted in",
			doc:  `{"schema_version":1,"allowed_cidrs":["fd00:1::/64"],"allowed_ports":[5432],"allow_private_rfc1918":true}`,
			addr: "fd00:1::1",
			want: DenyNone,
		},

		{
			name:     "ipv6 loopback blocked without opt in",
			doc:      `{"schema_version":1,"allowed_cidrs":["::1/128"],"allowed_ports":[5432]}`,
			addr:     "::1",
			want:     DenyLoopback,
			wantDeny: true,
		},
		{
			name: "ipv6 loopback allowed with scoped cidr",
			doc:  `{"schema_version":1,"allowed_cidrs":["::1/128"],"allowed_ports":[5432],"allow_loopback":true}`,
			addr: "::1",
			want: DenyNone,
		},
		{
			name: "ipv4-mapped loopback is normalized and blocked",
			doc:  `{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[3306]}`,
			addr: "::ffff:127.0.0.1",
			// ::ffff:127.0.0.1 unmaps to 127.0.0.1, then fails the loopback policy.
			want:     DenyLoopback,
			wantDeny: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := mustAllowlist(t, tc.doc)
			addr := netip.MustParseAddr(tc.addr)
			reason, err := a.CheckAddr(addr)
			if reason != tc.want {
				t.Fatalf("reason = %q, want %q (err=%v)", reason, tc.want, err)
			}
			if tc.wantDeny {
				if err == nil {
					t.Fatal("expected denial error")
				}
				if !errors.Is(err, ErrNotAllowed) {
					t.Fatalf("error %v does not wrap ErrNotAllowed", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestHardDeniedAddressesAlwaysRefused(t *testing.T) {
	// Build an allowlist with a wide but legal CIDR, then inject hard-denied
	// prefixes through CheckResolved to prove the code-level deny list blocks
	// them regardless of allowlist configuration.
	a := mustAllowlist(t, `{"schema_version":1,"allowed_hosts":["db.example.test"],"allowed_ports":[3306],"allow_loopback":true,"allow_private_rfc1918":true}`)
	addrs := []string{
		"169.254.169.254",
		"169.254.170.2",
		"fd00:ec2::254",
		"fe80::1",
		"ff02::1",
		"0.0.0.0",
		"255.255.255.255",
		"100.64.0.1",
		"224.0.0.1",
		"::",
	}
	for _, raw := range addrs {
		t.Run(raw, func(t *testing.T) {
			addr := netip.MustParseAddr(raw)
			reason, err := a.CheckResolved("db.example.test", 3306, []netip.Addr{addr})
			if err == nil {
				t.Fatalf("expected hard denial for %s", raw)
			}
			if !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("error %v does not wrap ErrNotAllowed", err)
			}
			if reason != DenyMetadata && reason != DenyHardDeniedRange {
				t.Fatalf("reason = %q, want metadata or hard-denied range", reason)
			}
		})
	}
}

func TestCheckHostAndPort(t *testing.T) {
	a := mustAllowlist(t, `{"schema_version":1,"allowed_hosts":["DB.Example.test."],"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306]}`)

	if reason, err := a.CheckHost("db.example.test", 3306); err != nil || reason != DenyNone {
		t.Fatalf("allowlisted host rejected: %q %v", reason, err)
	}
	if reason, err := a.CheckHost("other.example.test", 3306); err == nil || reason != DenyHostNotAllowed {
		t.Fatalf("host should be denied, got %q %v", reason, err)
	}
	if reason, err := a.CheckHost("db.example.test", 5432); err == nil || reason != DenyPortNotAllowed {
		t.Fatalf("port should be denied, got %q %v", reason, err)
	}
	if reason, err := a.CheckHost("8.8.8.8", 3306); err != nil || reason != DenyNone {
		t.Fatalf("allowlisted literal IP rejected: %q %v", reason, err)
	}
	if _, err := a.CheckHost("", 3306); err == nil {
		t.Fatal("empty host should be denied")
	}
}

func TestCheckResolvedMixedAnswer(t *testing.T) {
	a := mustAllowlist(t, `{"schema_version":1,"allowed_hosts":["db.example.test","meta.example.test"],"allowed_ports":[443]}`)

	// Public plus link-local metadata must fail the whole target.
	reason, err := a.CheckResolved("db.example.test", 443, []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("169.254.169.254"),
	})
	if err == nil || reason != DenyMetadata {
		t.Fatalf("mixed answer: got %q %v, want metadata denial", reason, err)
	}

	// Empty DNS answer is never allowed.
	reason, err = a.CheckResolved("db.example.test", 443, nil)
	if err == nil || reason != DenyHostResolvesEmpty {
		t.Fatalf("empty answer: got %q %v, want empty denial", reason, err)
	}

	// Public-only answer passes.
	reason, err = a.CheckResolved("db.example.test", 443, []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if err != nil || reason != DenyNone {
		t.Fatalf("public answer rejected: %q %v", reason, err)
	}

	// Literal IP whose DNS answer differs is refused.
	lit := mustAllowlist(t, `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[443]}`)
	reason, err = lit.CheckResolved("8.8.8.8", 443, []netip.Addr{netip.MustParseAddr("8.8.4.4")})
	if err == nil || reason != DenyMixedAddressSet {
		t.Fatalf("literal mismatch: got %q %v", reason, err)
	}
}

func TestDescribe(t *testing.T) {
	a := mustAllowlist(t, `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306,5432]}`)
	if got := a.Describe(); !strings.Contains(got, "1 cidr(s)") || !strings.Contains(got, "2 port(s)") {
		t.Fatalf("unexpected description %q", got)
	}
	var nilList *Allowlist
	if got := nilList.Describe(); got != "allowlist: none" {
		t.Fatalf("nil description = %q", got)
	}
}

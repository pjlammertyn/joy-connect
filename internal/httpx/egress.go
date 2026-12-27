// SPDX-License-Identifier: MPL-2.0

// Package httpx implements shared outbound HTTP transport, SSRF egress enforcement,
// authentication providers, and webhook verification for webservice and FHIR connectors.
package httpx

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const maxURLLength = 8 * 1024

// IPResolver resolves hostnames to IP addresses (injectable for deterministic testing).
type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type netResolver struct{}

func (netResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// EgressPolicy enforces SSRF protections on URLs, redirects, and dialed IPs.
type EgressPolicy struct {
	BaseURL        string
	AllowedHosts   []string
	AllowedPorts   []int
	AllowPrivate   bool // corresponds to internal: true (disables deny_private default)
	AllowAnyPublic bool // explicit opt-in for arbitrary public internet URLs when AllowedHosts is empty
	Resolver       IPResolver
}

var alwaysDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local & cloud metadata
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IPv6 metadata
}

var privateDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking (RFC 2544)
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved / future use
	netip.MustParsePrefix("fe80::/10"),     // IPv6 link-local unicast
}

// ValidateURL checks scheme, length, userinfo, host allow-list, and port policy.
func (p EgressPolicy) ValidateURL(rawURL string) (*url.URL, error) {
	if len(rawURL) == 0 || len(rawURL) > maxURLLength {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", "URL empty or exceeds 8 KiB limit")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errs.Wrap(errs.KindForbidden, "httpx.egress_denied", "invalid URL", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("URL scheme %q denied", u.Scheme))
	}
	if u.User != nil {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", "userinfo in URL is forbidden")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", "URL missing host")
	}
	port, err := effectivePort(u, scheme)
	if err != nil {
		return nil, err
	}
	if !p.portAllowed(port) {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("port %d denied by egress policy", port))
	}
	if !p.hostAllowed(host) {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("host %q denied by egress policy", host))
	}
	return u, nil
}

// ValidateIP checks whether ip satisfies private-network / metadata SSRF protections.
func (p EgressPolicy) ValidateIP(ip net.IP) error {
	if ip == nil {
		return errs.New(errs.KindForbidden, "httpx.egress_denied", "nil destination IP")
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errs.New(errs.KindForbidden, "httpx.egress_denied", "unparseable IP address")
	}
	addr = addr.Unmap()

	for _, pfx := range alwaysDeniedPrefixes {
		if pfx.Contains(addr) {
			return errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("metadata/link-local address %s denied", addr))
		}
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("address %s denied", addr))
	}
	if p.ipExplicitlyCIDRAllowed(addr) {
		return nil
	}
	if !p.AllowPrivate {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("private/loopback address %s denied by egress policy", addr))
		}
		for _, pfx := range privateDeniedPrefixes {
			if pfx.Contains(addr) {
				return errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("non-public address %s denied by egress policy", addr))
			}
		}
	}
	return nil
}

// ResolveAndValidate resolves host, validates every IP against egress rules, and returns validated IP strings.
func (p EgressPolicy) ResolveAndValidate(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if err := p.ValidateIP(ip); err != nil {
			return nil, err
		}
		return []net.IP{ip}, nil
	}
	res := p.Resolver
	if res == nil {
		res = netResolver{}
	}
	addrs, err := res.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, errs.Wrap(errs.KindBusy, "httpx.dns_failed", "resolve egress host", err)
	}
	if len(addrs) == 0 {
		return nil, errs.New(errs.KindBusy, "httpx.dns_empty", fmt.Sprintf("no IP addresses resolved for %q", host))
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if err := p.ValidateIP(a.IP); err != nil {
			return nil, err
		}
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// DialContext enforces URL host/IP validation on every outbound TCP dial to defeat DNS rebinding.
func (p EgressPolicy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errs.Wrap(errs.KindForbidden, "httpx.egress_denied", "invalid dial address", err)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || !p.portAllowed(portNum) {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("dial port %q denied", port))
	}
	if !p.hostAllowed(host) {
		return nil, errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("dial host %q denied", host))
	}
	ips, err := p.ResolveAndValidate(ctx, host)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{}
	var lastErr error
	for _, ip := range ips {
		conn, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func (p EgressPolicy) hostAllowed(host string) bool {
	lh := strings.ToLower(strings.TrimSuffix(host, "."))
	if len(p.AllowedHosts) > 0 {
		for _, pat := range p.AllowedHosts {
			lp := strings.ToLower(strings.TrimSpace(pat))
			if lp == "" {
				continue
			}
			if _, prefix, err := net.ParseCIDR(lp); err == nil {
				if ip := net.ParseIP(host); ip != nil && prefix.Contains(ip) {
					return true
				}
				continue
			}
			if strings.HasPrefix(lp, "*.") {
				sfx := lp[1:] // ".example.org"
				if strings.HasSuffix(lh, sfx) && lh != strings.TrimPrefix(sfx, ".") {
					return true
				}
				continue
			}
			if lh == lp {
				return true
			}
		}
		return false
	}
	if p.BaseURL != "" {
		if bu, err := url.Parse(p.BaseURL); err == nil {
			bh := strings.ToLower(strings.TrimSuffix(bu.Hostname(), "."))
			if bh != "" && lh == bh {
				return true
			}
		}
		return false
	}
	return p.AllowAnyPublic
}

func (p EgressPolicy) ipExplicitlyCIDRAllowed(addr netip.Addr) bool {
	ip := net.IP(addr.AsSlice())
	for _, pat := range p.AllowedHosts {
		if _, prefix, err := net.ParseCIDR(strings.TrimSpace(pat)); err == nil {
			if prefix.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (p EgressPolicy) portAllowed(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if len(p.AllowedPorts) > 0 {
		for _, ap := range p.AllowedPorts {
			if ap == port {
				return true
			}
		}
	} else if port == 80 || port == 443 {
		return true
	}
	if p.BaseURL != "" {
		if bu, err := url.Parse(p.BaseURL); err == nil {
			if bp, err := effectivePort(bu, strings.ToLower(bu.Scheme)); err == nil && bp == port {
				return true
			}
		}
	}
	return false
}

func effectivePort(u *url.URL, scheme string) (int, error) {
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p <= 0 || p > 65535 {
			return 0, errs.New(errs.KindForbidden, "httpx.egress_denied", fmt.Sprintf("invalid port %q", ps))
		}
		return p, nil
	}
	if scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

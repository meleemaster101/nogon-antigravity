// SPDX-License-Identifier: AGPL-3.0-or-later

package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const maxRedirects = 10

var (
	// ErrInvalidURLScheme is returned when an outbound URL is not http or https.
	ErrInvalidURLScheme = errors.New("only http and https URLs are allowed")
	// ErrBlockedAddress is returned when an outbound connection targets a private,
	// loopback, link-local, or otherwise non-public address.
	ErrBlockedAddress = errors.New("connections to private or local addresses are blocked")

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	allowPrivateCount atomic.Int32
)

// AllowPrivateIPsForTesting permits outbound connections to loopback and private
// addresses for the duration of a test. Do not call from production code.
func AllowPrivateIPsForTesting(t testing.TB) {
	t.Helper()
	allowPrivateCount.Add(1)
	t.Cleanup(func() {
		allowPrivateCount.Add(-1)
	})
}

func privateIPsAllowed() bool {
	return allowPrivateCount.Load() > 0
}

// ValidateURLScheme parses rawURL and verifies that it uses http or https with
// a non-empty host.
func ValidateURLScheme(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURLScheme, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" || parsed.Hostname() == "" {
		return nil, ErrInvalidURLScheme
	}
	return parsed, nil
}

// IsBlockedAddr reports whether addr targets a loopback, private, link-local,
// multicast, unspecified, or CGNAT IP address.
func IsBlockedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr)
}

// IsBlockedIP reports whether ip targets a blocked non-public address.
func IsBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedAddr(addr)
}

// SafeDialer returns a copy of base (or a default dialer) with a Control hook
// that rejects connections to non-public IPs after DNS resolution, preventing
// DNS rebinding and SSRF attacks.
func SafeDialer(base *net.Dialer) *net.Dialer {
	var d net.Dialer
	if base != nil {
		d = *base
	} else {
		d = net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	prevControl := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		if !privateIPsAllowed() {
			addrPort, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid address", ErrBlockedAddress)
			}
			if IsBlockedAddr(addrPort.Addr()) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, addrPort.Addr())
			}
		}
		if prevControl != nil {
			return prevControl(network, address, c)
		}
		return nil
	}
	return &d
}

// CheckRedirect enforces a redirect cap and validates that each redirect target
// uses an allowed http or https scheme. Target IPs are checked at dial time by
// SafeDialer.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("stopped after 10 redirects")
	}
	if _, err := ValidateURLScheme(req.URL.String()); err != nil {
		return err
	}
	return nil
}

// NewSafeTransport clones base (or http.DefaultTransport) and installs
// SafeDialer for DialContext.
func NewSafeTransport(base *http.Transport) *http.Transport {
	var t *http.Transport
	if base != nil {
		t = base.Clone()
	} else if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		t = dt.Clone()
	} else {
		t = &http.Transport{}
	}
	t.DialContext = SafeDialer(nil).DialContext
	return t
}

// NewSafeClient returns an *http.Client configured with timeout, CheckRedirect,
// and an SSRF-safe transport. When transport is nil and http.DefaultTransport
// has been replaced with a custom RoundTripper (for example in unit tests),
// that RoundTripper is preserved.
func NewSafeClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	var rt http.RoundTripper
	switch tr := transport.(type) {
	case nil:
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			rt = NewSafeTransport(dt)
		} else {
			rt = http.DefaultTransport
		}
	case *http.Transport:
		rt = NewSafeTransport(tr)
	default:
		rt = tr
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     rt,
		CheckRedirect: CheckRedirect,
	}
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package netguard

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestValidateURLScheme(t *testing.T) {
	for _, valid := range []string{
		"http://example.com",
		"https://example.com/path?a=1",
		"HTTPS://EXAMPLE.COM",
	} {
		if _, err := ValidateURLScheme(valid); err != nil {
			t.Errorf("ValidateURLScheme(%q) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"",
		"file:///etc/passwd",
		"ftp://example.com/file",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"http:///missing-host",
		"://bad",
	} {
		if _, err := ValidateURLScheme(invalid); !errors.Is(err, ErrInvalidURLScheme) {
			t.Errorf("ValidateURLScheme(%q) error = %v, want ErrInvalidURLScheme", invalid, err)
		}
	}
}

func TestIsBlockedIP(t *testing.T) {
	for _, blocked := range []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	} {
		ip := net.ParseIP(blocked)
		if ip == nil || !IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%q) = false, want true", blocked)
		}
	}
	for _, allowed := range []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	} {
		ip := net.ParseIP(allowed)
		if ip == nil || IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%q) = true, want false", allowed)
		}
	}
}

func TestNewSafeClientBlocksLoopbackAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-file" {
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cli := NewSafeClient(2*time.Second, nil)
	if _, err := cli.Get(srv.URL); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("GET loopback err = %v, want ErrBlockedAddress", err)
	}

	req, err := http.NewRequest(http.MethodGet, "file:///etc/passwd", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckRedirect(req, nil); !errors.Is(err, ErrInvalidURLScheme) {
		t.Fatalf("CheckRedirect(file://) err = %v, want ErrInvalidURLScheme", err)
	}

	AllowPrivateIPsForTesting(t)
	resp, err := cli.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET loopback with testing override failed: %v", err)
	}
	_ = resp.Body.Close()

	if _, err := cli.Get(srv.URL + "/redirect-file"); !errors.Is(err, ErrInvalidURLScheme) {
		t.Fatalf("redirect to file:// err = %v, want ErrInvalidURLScheme", err)
	}
}

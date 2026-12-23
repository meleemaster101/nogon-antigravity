package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const chromeExtensionOrigin = "chrome-extension://cciilamhchpmbdnniabclekddabkifhb"

const defaultExtensionCORSAllowHeaders = "Content-Type, X-Access-Token, X-Nogon-Public, X-Hister-Public, X-CSRF-Token, Authorization"

var (
	extensionUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	headerTokenPattern   = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

// Paths the official Chrome/Firefox extensions and the unofficial Safari
// port are allowed to call without a web-session CSRF token. Keep this in
// lockstep with the endpoints the extension actually uses.
var browserExtensionAPIPaths = map[string]struct{}{
	"/api/add":      {},
	"/api/add_pdf":  {},
	"/api/config":   {},
	"/api/rules":    {},
	"/api/delete":   {},
	"/api/label":    {},
	"/api/versions": {},
	"/api/history":  {},
	"/api/profile":  {},
	"/api/document": {},
}

func trustedBrowserExtensionOrigin(origin string) bool {
	if origin == chromeExtensionOrigin {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return false
	}
	switch u.Scheme {
	case "moz-extension", "safari-web-extension":
		return extensionUUIDPattern.MatchString(u.Hostname())
	default:
		return false
	}
}

func browserExtensionAPIPath(path string) bool {
	_, ok := browserExtensionAPIPaths[path]
	return ok
}

func browserExtensionRequest(r *http.Request) bool {
	if !browserExtensionAPIPath(r.URL.Path) {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return trustedBrowserExtensionOrigin(origin)
	}
	// Orion on iOS omits Origin but supplies the extension's background page
	// as Referer. Only fall back when Origin is empty, and compare the parsed
	// origin so a path or a similar Chrome extension ID cannot grant access.
	referrer, err := url.Parse(r.Referer())
	if err != nil || referrer.Host == "" || referrer.User != nil {
		return false
	}
	return trustedBrowserExtensionOrigin(referrer.Scheme + "://" + referrer.Host)
}

func allowedCORSHeaderName(name string) bool {
	if !headerTokenPattern.MatchString(name) {
		return false
	}
	lower := strings.ToLower(name)
	switch lower {
	case "content-type", "authorization", "accept":
		return true
	case "cookie", "host", "origin", "referer", "connection", "content-length", "transfer-encoding":
		return false
	}
	if strings.HasPrefix(lower, "sec-") || strings.HasPrefix(lower, "proxy-") {
		return false
	}
	return strings.HasPrefix(lower, "x-")
}

// extensionCORSAllowHeaders returns the response Access-Control-Allow-Headers
// value. Safari preflights every extension fetch and lists the actual request
// headers in Access-Control-Request-Headers; validating each header keeps
// user-configured custom headers (reverse-proxy auth, etc.) working while
// rejecting forbidden or malformed headers.
func extensionCORSAllowHeaders(r *http.Request) string {
	requested := r.Header.Get("Access-Control-Request-Headers")
	if requested == "" {
		return defaultExtensionCORSAllowHeaders
	}
	parts := strings.Split(requested, ",")
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" || !allowedCORSHeaderName(name) {
			return defaultExtensionCORSAllowHeaders
		}
	}
	return requested
}

// withExtensionCORS answers CORS preflight and attaches CORS headers for
// requests that come from a trusted browser-extension origin on the extension
// API surface.
//
// Chrome and Firefox exempt extension background fetches from CORS, but
// Safari still preflights JSON / custom-header requests from the popup and
// options pages. Without this, those pages cannot talk to a stock Nogon
// server (see asciimoo/nogon#49).
func withExtensionCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !browserExtensionRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", extensionCORSAllowHeaders(r))
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Access-Control-Max-Age", "600")
		h.Add("Vary", "Origin")
		h.Add("Vary", "Access-Control-Request-Headers")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

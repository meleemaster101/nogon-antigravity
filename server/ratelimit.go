// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	defaultLoginMaxFailures = 15
	defaultLoginWindow      = time.Minute
	maxRateLimitEntries     = 4096
)

type failureWindow struct {
	count   int
	resetAt time.Time
}

// authRateLimiter tracks failed authentication attempts per client IP using a
// fixed time window.
type authRateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	entries     map[string]*failureWindow
	nextCleanup time.Time
}

func newAuthRateLimiter(maxFailures int, window time.Duration) *authRateLimiter {
	return &authRateLimiter{
		maxFailures: maxFailures,
		window:      window,
		entries:     make(map[string]*failureWindow),
	}
}

var loginRateLimiter = newAuthRateLimiter(defaultLoginMaxFailures, defaultLoginWindow)

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// Allow reports whether the client IP is permitted to attempt authentication.
// When blocked, it returns the remaining duration until the window resets.
func (l *authRateLimiter) Allow(ip string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeCleanupLocked(now)
	entry, ok := l.entries[ip]
	if !ok || !entry.resetAt.After(now) {
		return true, 0
	}
	if entry.count >= l.maxFailures {
		return false, entry.resetAt.Sub(now)
	}
	return true, 0
}

// RecordFailure records a failed authentication attempt for ip.
func (l *authRateLimiter) RecordFailure(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeCleanupLocked(now)
	entry, ok := l.entries[ip]
	if !ok || !entry.resetAt.After(now) {
		if len(l.entries) >= maxRateLimitEntries {
			l.cleanupLocked(now)
		}
		l.entries[ip] = &failureWindow{count: 1, resetAt: now.Add(l.window)}
		return
	}
	entry.count++
}

// Reset clears the failure counter for ip after a successful authentication.
func (l *authRateLimiter) Reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

func (l *authRateLimiter) maybeCleanupLocked(now time.Time) {
	if now.Before(l.nextCleanup) {
		return
	}
	l.cleanupLocked(now)
}

func (l *authRateLimiter) cleanupLocked(now time.Time) {
	l.nextCleanup = now.Add(l.window)
	for ip, entry := range l.entries {
		if !entry.resetAt.After(now) {
			delete(l.entries, ip)
		}
	}
}

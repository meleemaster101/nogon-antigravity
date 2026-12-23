// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"testing"
	"time"
)

func TestAuthRateLimiter(t *testing.T) {
	limiter := newAuthRateLimiter(3, 50*time.Millisecond)
	const ip = "198.51.100.10"

	if ok, _ := limiter.Allow(ip); !ok {
		t.Fatal("fresh IP should be allowed")
	}
	limiter.RecordFailure(ip)
	limiter.RecordFailure(ip)
	if ok, _ := limiter.Allow(ip); !ok {
		t.Fatal("IP below threshold should be allowed")
	}
	limiter.RecordFailure(ip)
	ok, retryAfter := limiter.Allow(ip)
	if ok || retryAfter <= 0 {
		t.Fatalf("IP at threshold should be blocked, got ok=%v retryAfter=%v", ok, retryAfter)
	}
	if otherOK, _ := limiter.Allow("198.51.100.11"); !otherOK {
		t.Fatal("unrelated IP should remain allowed")
	}
	limiter.Reset(ip)
	if ok, _ := limiter.Allow(ip); !ok {
		t.Fatal("IP after Reset should be allowed")
	}

	limiter.RecordFailure(ip)
	limiter.RecordFailure(ip)
	limiter.RecordFailure(ip)
	time.Sleep(60 * time.Millisecond)
	if ok, _ := limiter.Allow(ip); !ok {
		t.Fatal("IP should be allowed after window expires")
	}
}

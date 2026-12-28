package ratelimit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/raviteja-core/keystone/internal/platform/ratelimit"
)

func TestLimiter_SlidingWindow(t *testing.T) {
	limiter := ratelimit.NewLimiter(100*time.Millisecond, 3, 500*time.Millisecond)

	key := "client-ip-127.0.0.1"

	// 3 requests allowed within window
	if !limiter.Allow(key) {
		t.Errorf("expected request 1 to be allowed")
	}
	if !limiter.Allow(key) {
		t.Errorf("expected request 2 to be allowed")
	}
	if !limiter.Allow(key) {
		t.Errorf("expected request 3 to be allowed")
	}

	// 4th request in same window -> rejected
	if limiter.Allow(key) {
		t.Errorf("expected request 4 to be rejected by rate limit")
	}

	// After window passes -> allowed again
	time.Sleep(110 * time.Millisecond)
	if !limiter.Allow(key) {
		t.Errorf("expected request after window expiration to be allowed")
	}
}

func TestLimiter_AccountLockout(t *testing.T) {
	limiter := ratelimit.NewLimiter(time.Minute, 3, 200*time.Millisecond)
	userKey := "user-alice@example.com"

	limiter.RecordFailure(userKey)
	limiter.RecordFailure(userKey)
	locked, until := limiter.RecordFailure(userKey)

	if !locked {
		t.Fatalf("expected account to be locked out after 3 failures")
	}
	if until.Before(time.Now()) {
		t.Errorf("lockout timestamp must be in future")
	}

	// Request during lockout is blocked
	if limiter.Allow(userKey) {
		t.Errorf("request during lockout must be denied")
	}

	// Reset on success clears lockout
	limiter.Reset(userKey)
	if !limiter.Allow(userKey) {
		t.Errorf("request after reset must be allowed")
	}
}

func TestLimiter_Cleanup(t *testing.T) {
	limiter := ratelimit.NewLimiter(50*time.Millisecond, 2, 50*time.Millisecond)
	limiter.Allow("ephemeral-ip-1")
	limiter.Allow("ephemeral-ip-2")

	time.Sleep(60 * time.Millisecond)
	limiter.Cleanup()

	// Both expired keys are cleaned and fresh allowances granted
	if !limiter.Allow("ephemeral-ip-1") {
		t.Errorf("expected clean state after eviction")
	}
}

func TestLimiter_MiddlewareUsesLastXForwardedFor(t *testing.T) {
	limiter := ratelimit.NewLimiter(time.Minute, 1, time.Minute)
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// First request from real client 203.0.113.10 with spoofed leading IP 1.1.1.1
	req1 := httptest.NewRequest(http.MethodPost, "/login", nil)
	req1.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.10")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected first request 200, got %d", rec1.Code)
	}

	// Second request from same real client 203.0.113.10 rotating the spoofed leading IP -> MUST be limited (429)
	req2 := httptest.NewRequest(http.MethodPost, "/login", nil)
	req2.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.10, ")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected spoofed-prefix second request 429, got %d", rec2.Code)
	}

	// Request from a different real client 203.0.113.20 -> MUST be allowed (200)
	req3 := httptest.NewRequest(http.MethodPost, "/login", nil)
	req3.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.20")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected different real client 200, got %d", rec3.Code)
	}
}

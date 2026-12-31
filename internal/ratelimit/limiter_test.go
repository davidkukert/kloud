package ratelimit

import (
	"testing"
	"time"
)

func TestSlidingWindowLimiter(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	l := NewSlidingWindowLimiter(3, time.Minute)

	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("ip1", now); !ok {
			t.Fatalf("expected allowed before max failures")
		}
		l.RecordFailure("ip1", now.Add(time.Duration(i)*time.Second))
	}
	if ok, retry := l.Allow("ip1", now.Add(5*time.Second)); ok || retry <= 0 {
		t.Fatalf("expected blocked with retryAfter, got ok=%v retry=%v", ok, retry)
	}
	if ok, _ := l.Allow("ip1", now.Add(65*time.Second)); !ok {
		t.Fatalf("expected allowed after window expires")
	}
	l.RecordFailure("ip2", now)
	l.Reset("ip2")
	if ok, _ := l.Allow("ip2", now); !ok {
		t.Fatalf("expected reset key allowed")
	}
}

func TestTokenBucketLimiter(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	l := NewTokenBucketLimiter(2, 2)
	if !l.Allow("k", now) || !l.Allow("k", now) {
		t.Fatal("expected initial burst allowed")
	}
	if l.Allow("k", now) {
		t.Fatal("expected 3rd immediate request limited")
	}
	if !l.Allow("k", now.Add(600*time.Millisecond)) {
		t.Fatal("expected token refilled after 600ms at 2 RPS")
	}
}

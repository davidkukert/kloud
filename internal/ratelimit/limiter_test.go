package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func TestSlidingWindowLimiterBoundedEntries(t *testing.T) {
	l := NewSlidingWindowLimiter(5, time.Minute)
	l.maxEntries = 100
	now := time.Now()
	for i := 0; i < 500; i++ {
		l.RecordFailure(fmt.Sprintf("ip-%d", i), now)
	}
	l.mu.Lock()
	count := len(l.entries)
	l.mu.Unlock()
	if count > l.maxEntries {
		t.Fatalf("expected sliding window entries <= %d, got %d", l.maxEntries, count)
	}
}

func TestTokenBucketLimiterBoundedEntries(t *testing.T) {
	l := NewTokenBucketLimiter(1, 2)
	l.maxEntries = 100
	now := time.Now()
	for i := 0; i < 500; i++ {
		l.Allow(fmt.Sprintf("ip-%d", i), now)
	}
	l.mu.Lock()
	count := len(l.buckets)
	l.mu.Unlock()
	if count > l.maxEntries {
		t.Fatalf("expected token bucket entries <= %d, got %d", l.maxEntries, count)
	}
}

func TestSlidingWindowLimiterPreservesLockedKeysWhenSaturated(t *testing.T) {
	l := NewSlidingWindowLimiter(2, time.Minute)
	l.maxEntries = 100
	now := time.Now()
	// Lock the victim key first.
	for i := 0; i < 3; i++ {
		l.RecordFailure("victim", now)
	}
	if ok, _ := l.Allow("victim", now); ok {
		t.Fatal("expected victim to be locked")
	}
	// Flood with distinct non-locked keys beyond capacity.
	for i := 0; i < 5000; i++ {
		l.RecordFailure(fmt.Sprintf("attacker-%d", i), now)
	}
	if ok, _ := l.Allow("victim", now); ok {
		t.Fatal("expected locked victim key to remain blocked under saturation")
	}
	l.mu.Lock()
	count := len(l.entries)
	l.mu.Unlock()
	if count > l.maxEntries {
		t.Fatalf("expected entries <= %d, got %d", l.maxEntries, count)
	}
}

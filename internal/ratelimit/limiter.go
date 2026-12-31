package ratelimit

import (
	"sync"
	"time"
)

// SlidingWindowLimiter tracks attempt counts per key inside a sliding duration window (brute-force protection).
type SlidingWindowLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string][]time.Time
}

func NewSlidingWindowLimiter(maxAttempts int, window time.Duration) *SlidingWindowLimiter {
	if maxAttempts <= 0 {
		maxAttempts = 10
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	return &SlidingWindowLimiter{
		max:     maxAttempts,
		window:  window,
		entries: make(map[string][]time.Time),
	}
}

// Allow checks if key is currently within its attempt budget without recording a failure.
func (l *SlidingWindowLimiter) Allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	valid := pruneOlder(l.entries[key], cutoff)
	if len(valid) == 0 {
		delete(l.entries, key)
		return true, 0
	}
	l.entries[key] = valid
	if len(valid) >= l.max {
		retryAfter := valid[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	return true, 0
}

// RecordFailure appends a failed attempt timestamp for key.
func (l *SlidingWindowLimiter) RecordFailure(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	valid := append(pruneOlder(l.entries[key], cutoff), now)
	l.entries[key] = valid
}

// Reset clears recorded failures for key (e.g. after a successful login).
func (l *SlidingWindowLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func pruneOlder(items []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(items) && !items[i].After(cutoff) {
		i++
	}
	if i == 0 {
		return items
	}
	return append([]time.Time(nil), items[i:]...)
}

type bucketState struct {
	tokens float64
	last   time.Time
}

// TokenBucketLimiter applies per-key RPS/burst rate limiting (for S3 API traffic).
type TokenBucketLimiter struct {
	mu      sync.Mutex
	rps     float64
	burst   float64
	buckets map[string]*bucketState
}

func NewTokenBucketLimiter(rps float64, burst int) *TokenBucketLimiter {
	if rps <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	return &TokenBucketLimiter{
		rps:     rps,
		burst:   float64(burst),
		buckets: make(map[string]*bucketState),
	}
}

// Allow consumes one token for key if available.
func (l *TokenBucketLimiter) Allow(key string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &bucketState{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rps
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

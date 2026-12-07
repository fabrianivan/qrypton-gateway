package gateway

import (
	"crypto/sha512"
	"sync"
	"time"

	"github.com/fabrianivan/qrypton-gateway/internal/config"
)

// limiter is a set of token buckets, one per key. A nil limiter allows everything.
type limiter struct {
	mu      sync.Mutex
	rps     float64
	burst   float64
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(l *config.RateLimit) *limiter {
	if l == nil {
		return nil
	}
	return &limiter{rps: l.RPS, burst: float64(l.Burst), buckets: make(map[string]*bucket)}
}

func (l *limiter) allow(key string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+elapsed*l.rps)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep forgets buckets that have had time to refill completely.
func (l *limiter) sweep(now time.Time) {
	if l == nil {
		return
	}
	refill := time.Duration(l.burst / l.rps * float64(time.Second))
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, b := range l.buckets {
		if now.Sub(b.last) > refill {
			delete(l.buckets, key)
		}
	}
}

// replayKey is the first half of a SHA-512 message digest.
type replayKey [32]byte

func newReplayKey(digest [sha512.Size]byte) replayKey {
	var k replayKey
	copy(k[:], digest[:len(k)])
	return k
}

// replayCache remembers the digests of messages that authenticated, until their
// timestamp is too old to be accepted anyway. Only authenticated messages are stored,
// so an attacker cannot fill it with forgeries.
type replayCache struct {
	mu      sync.Mutex
	max     int
	entries map[replayKey]time.Time
}

func newReplayCache(max int) *replayCache {
	return &replayCache{max: max, entries: make(map[replayKey]time.Time)}
}

// seen reports whether the message was accepted before and is still remembered.
func (c *replayCache) seen(k replayKey, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	expiry, ok := c.entries[k]
	return ok && now.Before(expiry)
}

type replayResult int

const (
	replayAdded replayResult = iota
	replayDuplicate
	replayFull
)

// add records a message. It is the authoritative check: two copies of one message
// racing through the gateway cannot both be added.
func (c *replayCache) add(k replayKey, expiry, now time.Time) replayResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.entries[k]; ok && now.Before(old) {
		return replayDuplicate
	}
	if len(c.entries) >= c.max {
		c.sweepLocked(now)
		if len(c.entries) >= c.max {
			return replayFull
		}
	}
	c.entries[k] = expiry
	return replayAdded
}

func (c *replayCache) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(now)
}

func (c *replayCache) sweepLocked(now time.Time) {
	for k, expiry := range c.entries {
		if !now.Before(expiry) {
			delete(c.entries, k)
		}
	}
}

package metacore

import (
	"sync"
	"time"
)

// tokenBucket is a minimal, dependency-free token bucket (NFR-5).
// rate = tokens per second; burst = bucket capacity.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate float64, burst float64) *tokenBucket {
	return &tokenBucket{rate: rate, tokens: burst, last: time.Now()}
}

func (t *tokenBucket) allow() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.tokens += now.Sub(t.last).Seconds() * t.rate
	if t.tokens > t.rate { // burst == 1s worth of tokens
		t.tokens = t.rate
	}
	t.last = now
	if t.tokens < 1 {
		return false
	}
	t.tokens--
	return true
}

// limiterEntry is a per-agent FetchTask limiter with liveness tracking for
// pruning agents that disappeared.
type limiterEntry struct {
	bucket   *tokenBucket
	lastSeen time.Time
}

// perAgentLimiters guards FetchTask at QPS per agent identity (NFR-5).
type perAgentLimiters struct {
	mu      sync.Mutex
	rate    float64
	entries map[string]*limiterEntry
}

func newPerAgentLimiters(rate float64) *perAgentLimiters {
	return &perAgentLimiters{rate: rate, entries: map[string]*limiterEntry{}}
}

func (p *perAgentLimiters) allow(agentID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[agentID]
	if !ok {
		e = &limiterEntry{bucket: newTokenBucket(p.rate, p.rate)}
		p.entries[agentID] = e
	}
	e.lastSeen = time.Now()
	return e.bucket.allow()
}

// prune removes limiter state for agents idle longer than maxIdle and
// returns the number of removed entries (called from the reaper loop).
func (p *perAgentLimiters) prune(maxIdle time.Duration) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	removed := 0
	for id, e := range p.entries {
		if time.Since(e.lastSeen) > maxIdle {
			delete(p.entries, id)
			removed++
		}
	}
	return removed
}

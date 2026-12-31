package metacore

import (
	"testing"
	"time"
)

func TestTokenBucketBurstAndRefill(t *testing.T) {
	b := newTokenBucket(2, 2) // 2 tokens/s
	first := b.allow()        // burst capacity check: two consecutive calls
	second := b.allow()
	if !first || !second {
		t.Fatal("burst must allow the first two calls")
	}
	if b.allow() {
		t.Fatal("third immediate call must be rejected")
	}
	time.Sleep(650 * time.Millisecond) // refill ~1.3 tokens, capped at burst
	if !b.allow() {
		t.Fatal("a token must refill after ~0.6s at 2 QPS")
	}
	if b.allow() {
		t.Fatal("only one token may be usable after the sleep")
	}
}

func TestPerAgentLimitersIsolation(t *testing.T) {
	p := newPerAgentLimiters(1) // 1 QPS per agent
	if !p.allow("a") {
		t.Fatal("first call for agent a must pass")
	}
	if p.allow("a") {
		t.Fatal("second immediate call for agent a must be rejected")
	}
	if !p.allow("b") {
		t.Fatal("agent b has its own bucket")
	}
}

func TestPerAgentLimitersPrune(t *testing.T) {
	p := newPerAgentLimiters(1000)
	p.allow("gone")
	if n := p.prune(0 * time.Nanosecond); n != 1 {
		t.Fatalf("expected 1 pruned entry, got %d", n)
	}
	p.allow("live")
	if n := p.prune(time.Hour); n != 0 {
		t.Fatalf("live entry must survive, pruned %d", n)
	}
}

// TestPruneLimitersWiring verifies the service-level hook used by the reaper.
func TestPruneLimitersWiring(t *testing.T) {
	s := &Service{
		cfg:           nil,
		syncBucket:    newTokenBucket(100, 100),
		fetchLimiters: newPerAgentLimiters(10),
	}
	s.fetchLimiters.allow("stale")
	if n := s.PruneLimiters(0); n != 1 {
		t.Fatalf("expected 1 pruned limiter, got %d", n)
	}
}

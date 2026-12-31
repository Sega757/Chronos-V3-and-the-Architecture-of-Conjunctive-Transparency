package background

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"metacore/internal/config"
	"metacore/internal/metrics"
)

type fakeStore struct {
	mu                  sync.Mutex
	suspected, inactive int64
	requeued            int64
	deleted             int64
	depth               int
	failMark            error
	failRequeue         error
	failDelete          error
}

func (f *fakeStore) MarkStaleAgents(context.Context, time.Duration, time.Duration) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failMark != nil {
		return 0, 0, f.failMark
	}
	return f.suspected, f.inactive, nil
}

func (f *fakeStore) RequeueTimedOutTasks(_ context.Context, _ time.Duration, _ int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRequeue != nil {
		return 0, f.failRequeue
	}
	return f.requeued, nil
}

func (f *fakeStore) DeleteExpiredMemories(context.Context, int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDelete != nil {
		return 0, f.failDelete
	}
	return f.deleted, nil
}

func (f *fakeStore) QueueDepth(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.depth, nil
}

func (f *fakeStore) PoolStats() (int32, int32, int32) { return 3, 2, 1 }

func testReaperCfg() *config.Config {
	return &config.Config{
		ReaperInterval:   10 * time.Millisecond,
		MemoryGCInterval: 10 * time.Millisecond,
	}
}

func TestReaperRunsLoops(t *testing.T) {
	fs := &fakeStore{suspected: 1, inactive: 2, requeued: 3, deleted: 4, depth: 5}
	m := metrics.New()
	r := New(fs, testReaperCfg(), slog.Default(), m, func(time.Duration) int { return 0 })

	ctx, cancel := context.WithCancel(context.Background())
	go r.Run(ctx)
	defer cancel()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if testutil.ToFloat64(m.TaskQueueDepth) == 5 &&
			testutil.ToFloat64(m.AgentsSuspected) >= 1 &&
			testutil.ToFloat64(m.MemoryGCDeleted) >= 4 &&
			testutil.ToFloat64(m.DBPoolTotal) == 3 {
			return // gauges and counters updated by the loops
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("reaper did not update observability state in time")
}

func TestReaperToleratesDBOutage(t *testing.T) {
	// NFR-10: maintenance failures are logged, never fatal.
	fs := &fakeStore{
		failMark:    errors.New("db down"),
		failRequeue: errors.New("db down"),
		failDelete:  errors.New("db down"),
	}
	r := New(fs, testReaperCfg(), slog.Default(), metrics.New(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reaper must keep running through DB outages")
	}
}

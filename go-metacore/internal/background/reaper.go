// Package background runs the MetaCore maintenance loops (FR-5, FR-6, FR-8,
// NFR-13): agent status reaper, task-claim timeout reaper, memory TTL GC and
// observability gauges. All loops tolerate database outages by logging and
// continuing (NFR-10) — MetaCore must not crash when Postgres blips.
package background

import (
	"context"
	"log/slog"
	"time"

	"metacore/internal/config"
	"metacore/internal/metrics"
)

// Store is the data-layer surface consumed by the background loops.
type Store interface {
	MarkStaleAgents(ctx context.Context, suspectAfter, inactiveAfter time.Duration) (suspected, inactive int64, err error)
	RequeueTimedOutTasks(ctx context.Context, claimTimeout time.Duration, maxAttempts int) (int64, error)
	DeleteExpiredMemories(ctx context.Context, ttlDays int) (int64, error)
	QueueDepth(ctx context.Context) (int, error)
	PoolStats() (total, idle, acquired int32)
}

// Reaper owns all periodic maintenance.
type Reaper struct {
	store Store
	cfg   *config.Config
	log   *slog.Logger
	m     *metrics.Metrics
	// pruneLimiters releases per-agent FetchTask rate-limit state of
	// agents that stopped polling.
	pruneLimiters func(maxIdle time.Duration) int
}

// New builds the reaper; pruneLimiters may be nil.
func New(st Store, cfg *config.Config, log *slog.Logger, m *metrics.Metrics, pruneLimiters func(time.Duration) int) *Reaper {
	return &Reaper{store: st, cfg: cfg, log: log, m: m, pruneLimiters: pruneLimiters}
}

// Run blocks until ctx is done, executing the maintenance loops on their
// configured intervals.
func (r *Reaper) Run(ctx context.Context) {
	maint := time.NewTicker(r.cfg.ReaperInterval)
	defer maint.Stop()
	gc := time.NewTicker(r.cfg.MemoryGCInterval)
	defer gc.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-maint.C:
			r.maintenance(ctx)
		case <-gc.C:
			r.gc(ctx)
		}
	}
}

// maintenance runs the fast loop: status machine, claim timeouts, gauges.
func (r *Reaper) maintenance(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	suspected, inactive, err := r.store.MarkStaleAgents(cctx, r.cfg.SuspectAfter, r.cfg.InactiveAfter)
	if err != nil {
		r.log.Warn("reaper: mark stale agents failed", "err", err) // NFR-10: tolerate DB outages
	} else {
		if suspected > 0 || inactive > 0 {
			r.log.Info("agent status transitions", "suspected", suspected, "inactive", inactive)
		}
		r.m.AgentsSuspected.Add(float64(suspected))
		r.m.AgentsInactive.Add(float64(inactive))
	}

	requeued, err := r.store.RequeueTimedOutTasks(cctx, r.cfg.TaskClaimTimeout, r.cfg.TaskMaxAttempts)
	if err != nil {
		r.log.Warn("reaper: requeue timed-out tasks failed", "err", err)
	} else if requeued > 0 {
		r.log.Info("requeued timed-out tasks", "count", requeued)
	}

	if depth, err := r.store.QueueDepth(cctx); err == nil {
		r.m.TaskQueueDepth.Set(float64(depth))
	}
	if total, idle, acquired := r.store.PoolStats(); total >= 0 {
		r.m.DBPoolTotal.Set(float64(total))
		r.m.DBPoolIdle.Set(float64(idle))
		r.m.DBPoolAcquired.Set(float64(acquired))
	}

	if r.pruneLimiters != nil {
		r.pruneLimiters(10 * time.Minute)
	}
}

// gc removes expired swarm memories in batches (FR-8).
func (r *Reaper) gc(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	deleted, err := r.store.DeleteExpiredMemories(cctx, r.cfg.MemoryTTLDays)
	if err != nil {
		r.log.Warn("reaper: memory GC failed", "err", err)
		return
	}
	if deleted > 0 {
		r.m.MemoryGCDeleted.Add(float64(deleted))
		r.log.Info("memory GC completed", "deleted", deleted)
	}
}

// Package metrics defines the Prometheus collectors of MetaCore (NFR-13):
// gRPC histograms per method, database pool gauges, task-queue depth and
// claim latency, authorization failures, and memory GC counters.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics bundles all MetaCore collectors.
type Metrics struct {
	RPCRequests       *prometheus.CounterVec
	RPCDuration       *prometheus.HistogramVec
	AuthzFailures     prometheus.Counter
	RateLimited       prometheus.Counter
	TaskQueueDepth    prometheus.Gauge
	TaskClaimDuration prometheus.Histogram
	AgentsSuspected   prometheus.Counter
	AgentsInactive    prometheus.Counter
	MemoryGCDeleted   prometheus.Counter
	DBPoolTotal       prometheus.Gauge
	DBPoolIdle        prometheus.Gauge
	DBPoolAcquired    prometheus.Gauge

	registry *prometheus.Registry
}

// New registers all collectors on a private registry.
func New() *Metrics {
	reg := prometheus.NewRegistry()
	f := promauto.With(reg)

	m := &Metrics{
		RPCRequests: f.NewCounterVec(prometheus.CounterOpts{
			Name: "metacore_grpc_requests_total",
			Help: "gRPC requests by method and status code.",
		}, []string{"method", "code"}),
		RPCDuration: f.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "metacore_grpc_duration_seconds",
			Help:    "gRPC handler latency by method.",
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
		}, []string{"method"}),
		AuthzFailures: f.NewCounter(prometheus.CounterOpts{
			Name: "metacore_authz_failures_total",
			Help: "Agent identity authorization failures (spoofing attempts, NFR-3).",
		}),
		RateLimited: f.NewCounter(prometheus.CounterOpts{
			Name: "metacore_rate_limited_total",
			Help: "Requests rejected by rate limiters (NFR-5).",
		}),
		TaskQueueDepth: f.NewGauge(prometheus.GaugeOpts{
			Name: "metacore_task_queue_depth",
			Help: "Number of QUEUED tasks.",
		}),
		TaskClaimDuration: f.NewHistogram(prometheus.HistogramOpts{
			Name:    "metacore_task_claim_seconds",
			Help:    "Latency of atomic task claims (FetchTask).",
			Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1},
		}),
		AgentsSuspected: f.NewCounter(prometheus.CounterOpts{
			Name: "metacore_agents_suspected_total",
			Help: "Agents transitioned to SUSPECTED by the reaper.",
		}),
		AgentsInactive: f.NewCounter(prometheus.CounterOpts{
			Name: "metacore_agents_inactive_total",
			Help: "Agents transitioned to INACTIVE by the reaper.",
		}),
		MemoryGCDeleted: f.NewCounter(prometheus.CounterOpts{
			Name: "metacore_memory_gc_deleted_total",
			Help: "swarm_memory rows removed by TTL GC (FR-8).",
		}),
		DBPoolTotal: f.NewGauge(prometheus.GaugeOpts{
			Name: "metacore_db_pool_connections",
			Help: "pgx pool connections in each state.",
		}),
		DBPoolIdle:     f.NewGauge(prometheus.GaugeOpts{Name: "metacore_db_pool_idle", Help: "Idle pgx pool connections."}),
		DBPoolAcquired: f.NewGauge(prometheus.GaugeOpts{Name: "metacore_db_pool_acquired", Help: "Acquired pgx pool connections."}),
	}
	m.registry = reg
	return m
}

// Handler exposes the private registry over HTTP.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

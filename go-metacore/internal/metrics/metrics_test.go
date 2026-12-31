package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCollectorsRegisterAndServe(t *testing.T) {
	m := New()

	m.RPCRequests.WithLabelValues("/metacore.MetaCore/Heartbeat", "OK").Inc()
	m.AuthzFailures.Inc()
	m.TaskQueueDepth.Set(42)
	m.MemoryGCDeleted.Add(7)

	if c := testutil.ToFloat64(m.RPCRequests.WithLabelValues("/metacore.MetaCore/Heartbeat", "OK")); c != 1 {
		t.Fatalf("counter value = %v, want 1", c)
	}
	if c := testutil.ToFloat64(m.TaskQueueDepth); c != 42 {
		t.Fatalf("gauge value = %v, want 42", c)
	}

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"metacore_grpc_requests_total",
		"metacore_authz_failures_total",
		"metacore_task_queue_depth",
		"metacore_memory_gc_deleted_total",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %s", want)
		}
	}
}

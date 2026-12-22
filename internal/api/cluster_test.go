// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/cluster"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestClusterStatusRoute(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry()

	st, err := sqlite.Open(ctx, sqlite.Options{
		Path: filepath.Join(t.TempDir(), "cluster-api.db"),
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	coord, err := cluster.New(cluster.Options{
		Store:        st,
		NodeID:       "node-api-1",
		AdvertiseURL: "https://node1:8443",
		LeaseTTL:     15 * time.Second,
	})
	if err != nil {
		t.Fatalf("cluster.New: %v", err)
	}
	if err := coord.Heartbeat(ctx, "ready", `{}`); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if _, ok, err := coord.AcquireLease(ctx, "poller:flow1:n1", 15*time.Second); err != nil || !ok {
		t.Fatalf("AcquireLease: ok=%v err=%v", ok, err)
	}

	if err := RegisterAuditAndSystemInfoRoutes(reg, AuditRouteDeps{
		Cluster:   coord,
		DBBackend: "postgres",
		ServerID:  "node-api-1",
	}); err != nil {
		t.Fatalf("RegisterAuditAndSystemInfoRoutes: %v", err)
	}

	var handler http.Handler
	for _, rt := range reg.Routes() {
		if rt.Pattern == "/api/v1/cluster/status" {
			handler = rt.Handler
			break
		}
	}
	if handler == nil {
		t.Fatal("missing /api/v1/cluster/status route")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/cluster/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}

	var got cluster.StatusReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal StatusReport: %v", err)
	}
	if !got.Enabled || got.NodeID != "node-api-1" || len(got.Nodes) != 1 || len(got.Leases) != 1 {
		t.Fatalf("unexpected cluster status report: %+v", got)
	}
}

func TestSSEHubClusterPublisherAvoidsEchoOnPublishLocal(t *testing.T) {
	hub := NewSSEHub(config.SSEConfig{}, nil, clock.Real(), 15*time.Second)
	defer hub.Close()

	var calls atomic.Int32
	hub.SetClusterPublisher(func(topic, eventType, flowID, payloadJSON string) {
		calls.Add(1)
	})

	hub.Publish(SSEEvent{Topic: "runtime", EventType: "flow_state", FlowID: "f1", Data: map[string]string{"status": "running"}})
	hub.PublishLocal(SSEEvent{Topic: "runtime", EventType: "flow_state", FlowID: "f2", Data: map[string]string{"status": "stopped"}})

	if got := calls.Load(); got != 1 {
		t.Fatalf("cluster publisher calls = %d, want 1", got)
	}
}

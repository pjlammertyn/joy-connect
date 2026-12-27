// SPDX-License-Identifier: MPL-2.0

// Package cluster provides PostgreSQL-backed active/active multi-node coordination,
// node heartbeats, monotonically fenced singleton leases, and cross-node event bridging (SPEC §16.1.6).
package cluster

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	defaultLeaseTTL           = 15 * time.Second
	defaultEventRetention     = 5 * time.Minute
	defaultEventPollInterval  = 500 * time.Millisecond
	defaultStaleMultiplier    = 2
	maxLeaseAcquireBatchLimit = 100
)

// Options configures a cluster Coordinator.
type Options struct {
	Store              *sqlite.Store
	NodeID             string
	AdvertiseURL       string
	Version            string
	LeaseTTL           time.Duration
	HeartbeatInterval  time.Duration
	StaleNodeThreshold time.Duration
	PollInterval       time.Duration
	Clock              clock.Clock
	Logger             *slog.Logger
}

// Lease represents an exclusive cluster-wide lease with a monotonic fencing token.
type Lease struct {
	Name         string `json:"lease_name"`
	HolderID     string `json:"holder_id"`
	FencingToken int64  `json:"fencing_token"`
	AcquiredAtNs int64  `json:"acquired_at_ns"`
	RenewedAtNs  int64  `json:"renewed_at_ns"`
	ExpiresAtNs  int64  `json:"expires_at_ns"`
}

// Node represents a cluster engine member tracked via heartbeats.
type Node struct {
	NodeID          string `json:"node_id"`
	AdvertiseURL    string `json:"advertise_url"`
	Status          string `json:"status"`
	Version         string `json:"version"`
	MetricsJSON     string `json:"metrics_json"`
	StartedAtNs     int64  `json:"started_at_ns"`
	LastHeartbeatNs int64  `json:"last_heartbeat_ns"`
	Stale           bool   `json:"stale"`
}

// ClusterEvent is a lightweight cross-node notification stored in cluster_events.
type ClusterEvent struct {
	Seq              int64  `json:"seq"`
	OriginNodeID     string `json:"origin_node_id"`
	Topic            string `json:"topic"`
	EventType        string `json:"event_type"`
	FlowID           string `json:"flow_id"`
	PayloadJSON      string `json:"payload_json"`
	OwnerPrincipalID string `json:"owner_principal_id,omitempty"`
	RequiredPerm     string `json:"required_perm,omitempty"`
	ResourceKind     string `json:"resource_kind,omitempty"`
	FlowTagsJSON     string `json:"flow_tags_json,omitempty"`
	FlowGroup        string `json:"flow_group,omitempty"`
	CreatedAtNs      int64  `json:"created_at_ns"`
}

// StatusReport summarizes current cluster membership and held leases.
type StatusReport struct {
	Enabled bool    `json:"enabled"`
	Backend string  `json:"backend"`
	NodeID  string  `json:"node_id"`
	Nodes   []Node  `json:"nodes"`
	Leases  []Lease `json:"leases"`
}

// Coordinator manages leases, heartbeats, and SSE/event propagation via the shared store.
type Coordinator struct {
	store       *sqlite.Store
	nodeID      string
	advURL      string
	version     string
	leaseTTL    time.Duration
	hbInterval  time.Duration
	staleThresh time.Duration
	pollInt     time.Duration
	clk         clock.Clock
	log         *slog.Logger
	startedAtNs int64
}

// New creates a cluster Coordinator bound to the backing store.
func New(opts Options) (*Coordinator, error) {
	if opts.Store == nil {
		return nil, errs.New(errs.KindValidation, "nil_cluster_store", "cluster coordinator requires non-nil store")
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = defaultNodeID()
	}
	leaseTTL := opts.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultLeaseTTL
	}
	hbInt := opts.HeartbeatInterval
	if hbInt <= 0 {
		hbInt = leaseTTL / 3
		if hbInt < 100*time.Millisecond {
			hbInt = 100 * time.Millisecond
		}
	}
	staleThresh := opts.StaleNodeThreshold
	if staleThresh <= 0 {
		staleThresh = leaseTTL * defaultStaleMultiplier
	}
	pollInt := opts.PollInterval
	if pollInt <= 0 {
		pollInt = defaultEventPollInterval
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Coordinator{
		store:       opts.Store,
		nodeID:      nodeID,
		advURL:      strings.TrimSpace(opts.AdvertiseURL),
		version:     strings.TrimSpace(opts.Version),
		leaseTTL:    leaseTTL,
		hbInterval:  hbInt,
		staleThresh: staleThresh,
		pollInt:     pollInt,
		clk:         clk,
		log:         log,
		startedAtNs: clk.Now().UnixNano(),
	}, nil
}

// NodeID returns this coordinator's configured node identifier.
func (c *Coordinator) NodeID() string {
	return c.nodeID
}

// LeaseTTL returns the default lease TTL.
func (c *Coordinator) LeaseTTL() time.Duration {
	return c.leaseTTL
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (c *Coordinator) clusterNowNs(ctx context.Context, q rowQuerier) (int64, error) {
	if c.store.IsPostgres() {
		var ns int64
		if err := q.QueryRowContext(ctx, `SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000000 AS BIGINT)`).Scan(&ns); err != nil {
			return 0, err
		}
		return ns, nil
	}
	return c.clk.Now().UnixNano(), nil
}

// AcquireLease attempts to acquire or take over an expired lease with a monotonically increasing fencing token.
func (c *Coordinator) AcquireLease(ctx context.Context, name string, ttl time.Duration) (Lease, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Lease{}, false, errs.New(errs.KindValidation, "empty_lease_name", "lease name must not be empty")
	}
	if ttl <= 0 {
		ttl = c.leaseTTL
	}

	var result Lease
	var acquired bool

	err := c.store.Submit(ctx, sqlite.Unit{
		Flow: "_cluster_lease",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			nowNs, err := c.clusterNowNs(ctx, tx)
			if err != nil {
				return err
			}
			expNs := nowNs + ttl.Nanoseconds()

			selectSQL := `SELECT holder_id, fencing_token, acquired_at_ns, expires_at_ns FROM cluster_leases WHERE lease_name = ?`
			if c.store.IsPostgres() {
				selectSQL += " FOR UPDATE"
			}

			var curHolder string
			var curToken, curAcq, curExp int64
			err = tx.QueryRowContext(ctx, selectSQL, name).Scan(&curHolder, &curToken, &curAcq, &curExp)
			if err == sql.ErrNoRows {
				res, insErr := tx.ExecContext(ctx, `
					INSERT INTO cluster_leases(lease_name, holder_id, fencing_token, acquired_at_ns, renewed_at_ns, expires_at_ns)
					VALUES (?, ?, 1, ?, ?, ?) ON CONFLICT DO NOTHING
				`, name, c.nodeID, nowNs, nowNs, expNs)
				if insErr != nil {
					return insErr
				}
				rows, _ := res.RowsAffected()
				if rows > 0 {
					acquired = true
					result = Lease{
						Name:         name,
						HolderID:     c.nodeID,
						FencingToken: 1,
						AcquiredAtNs: nowNs,
						RenewedAtNs:  nowNs,
						ExpiresAtNs:  expNs,
					}
					return nil
				}
				// Another node inserted concurrently on PostgreSQL; reload locked row.
				if err := tx.QueryRowContext(ctx, selectSQL, name).Scan(&curHolder, &curToken, &curAcq, &curExp); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}

			// Lease is currently held and still valid by another node.
			if curHolder != c.nodeID && curExp > nowNs {
				acquired = false
				result = Lease{
					Name:         name,
					HolderID:     curHolder,
					FencingToken: curToken,
					AcquiredAtNs: curAcq,
					ExpiresAtNs:  curExp,
				}
				return nil
			}

			// Same node renewing an active lease keeps its fencing token; taking over an expired lease bumps the token.
			newToken := curToken
			acqNs := curAcq
			if curExp <= nowNs || curHolder != c.nodeID {
				newToken = curToken + 1
				acqNs = nowNs
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE cluster_leases
				SET holder_id = ?, fencing_token = ?, acquired_at_ns = ?, renewed_at_ns = ?, expires_at_ns = ?
				WHERE lease_name = ?
			`, c.nodeID, newToken, acqNs, nowNs, expNs, name); err != nil {
				return err
			}
			acquired = true
			result = Lease{
				Name:         name,
				HolderID:     c.nodeID,
				FencingToken: newToken,
				AcquiredAtNs: acqNs,
				RenewedAtNs:  nowNs,
				ExpiresAtNs:  expNs,
			}
			return nil
		},
	})
	if err != nil {
		return Lease{}, false, err
	}
	return result, acquired, nil
}

// RenewLease extends an active lease held by this node matching fencingToken.
func (c *Coordinator) RenewLease(ctx context.Context, name string, fencingToken int64, ttl time.Duration) (Lease, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Lease{}, false, errs.New(errs.KindValidation, "empty_lease_name", "lease name must not be empty")
	}
	if ttl <= 0 {
		ttl = c.leaseTTL
	}

	var renewed bool
	var out Lease
	err := c.store.Submit(ctx, sqlite.Unit{
		Flow: "_cluster_lease",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			nowNs, err := c.clusterNowNs(ctx, tx)
			if err != nil {
				return err
			}
			expNs := nowNs + ttl.Nanoseconds()
			res, err := tx.ExecContext(ctx, `
				UPDATE cluster_leases
				SET renewed_at_ns = ?, expires_at_ns = ?
				WHERE lease_name = ? AND holder_id = ? AND fencing_token = ? AND expires_at_ns > ?
			`, nowNs, expNs, name, c.nodeID, fencingToken, nowNs)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				renewed = false
				return nil
			}
			renewed = true
			out = Lease{
				Name:         name,
				HolderID:     c.nodeID,
				FencingToken: fencingToken,
				RenewedAtNs:  nowNs,
				ExpiresAtNs:  expNs,
			}
			return nil
		},
	})
	return out, renewed, err
}

// ReleaseLease deletes the lease if currently owned by this node with fencingToken.
func (c *Coordinator) ReleaseLease(ctx context.Context, name string, fencingToken int64) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	return c.store.Submit(ctx, sqlite.Unit{
		Flow: "_cluster_lease",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				DELETE FROM cluster_leases
				WHERE lease_name = ? AND holder_id = ? AND fencing_token = ?
			`, name, c.nodeID, fencingToken)
			return err
		},
	})
}

// CheckFencingToken reports whether this node still holds an unexpired lease at fencingToken.
func (c *Coordinator) CheckFencingToken(ctx context.Context, name string, fencingToken int64) (bool, error) {
	nowNs, err := c.clusterNowNs(ctx, c.store.Reader())
	if err != nil {
		return false, err
	}
	var holder string
	var token, expNs int64
	err = c.store.Reader().QueryRowContext(ctx, `
		SELECT holder_id, fencing_token, expires_at_ns
		FROM cluster_leases
		WHERE lease_name = ?
	`, name).Scan(&holder, &token, &expNs)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return holder == c.nodeID && token == fencingToken && expNs > nowNs, nil
}

// RunWithLease supervises a singleton worker loop so it executes strictly while this node
// owns an active lease and automatically stops if renewal fails or ctx is canceled.
func (c *Coordinator) RunWithLease(ctx context.Context, leaseName string, fn func(leaseCtx context.Context, token int64) error) {
	for {
		if ctx.Err() != nil {
			return
		}
		lease, ok, err := c.AcquireLease(ctx, leaseName, c.leaseTTL)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.log.Warn("cluster lease acquire failed", "lease", leaseName, "error", err)
			if !sleepClusterCtx(ctx, c.hbInterval) {
				return
			}
			continue
		}
		if !ok {
			if !sleepClusterCtx(ctx, c.hbInterval) {
				return
			}
			continue
		}

		c.log.Info("cluster lease acquired", "lease", leaseName, "node_id", c.nodeID, "fencing_token", lease.FencingToken)
		workCtx, cancelWork := context.WithCancel(ctx)
		renewDone := make(chan struct{})
		go func(token int64) {
			defer close(renewDone)
			t := time.NewTicker(c.hbInterval)
			defer t.Stop()
			for {
				select {
				case <-workCtx.Done():
					return
				case <-t.C:
					_, renewed, rerr := c.RenewLease(workCtx, leaseName, token, c.leaseTTL)
					if rerr != nil || !renewed {
						if workCtx.Err() == nil {
							c.log.Warn("cluster lease lost during renewal", "lease", leaseName, "token", token, "error", rerr)
						}
						cancelWork()
						return
					}
				}
			}
		}(lease.FencingToken)

		runErr := fn(workCtx, lease.FencingToken)
		cancelWork()
		<-renewDone

		relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = c.ReleaseLease(relCtx, leaseName, lease.FencingToken)
		relCancel()

		if runErr != nil && ctx.Err() == nil {
			c.log.Warn("cluster lease worker exited", "lease", leaseName, "error", runErr)
		}
		if ctx.Err() != nil {
			return
		}
		if !sleepClusterCtx(ctx, c.hbInterval) {
			return
		}
	}
}

// Heartbeat upserts this node's registration and latest heartbeat timestamp.
func (c *Coordinator) Heartbeat(ctx context.Context, status, metricsJSON string) error {
	status = strings.TrimSpace(status)
	if status == "" {
		status = "ready"
	}
	if strings.TrimSpace(metricsJSON) == "" {
		metricsJSON = "{}"
	}
	nowNs := c.clk.Now().UnixNano()
	return c.store.Submit(ctx, sqlite.Unit{
		Flow: "_cluster_heartbeat",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO cluster_nodes(node_id, advertise_url, status, version, metrics_json, started_at_ns, last_heartbeat_ns)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(node_id) DO UPDATE SET
					advertise_url = excluded.advertise_url,
					status = excluded.status,
					version = excluded.version,
					metrics_json = excluded.metrics_json,
					last_heartbeat_ns = excluded.last_heartbeat_ns
			`, c.nodeID, c.advURL, status, c.version, metricsJSON, c.startedAtNs, nowNs)
			return err
		},
	})
}

// StartHeartbeat begins periodic heartbeats in the background until stop() is called.
func (c *Coordinator) StartHeartbeat(ctx context.Context, metricsFn func() string) func() {
	hbCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // #nosec G118 -- shutdown heartbeat uses bounded detached context after hbCtx cancellation
		defer wg.Done()
		readMetrics := func() string {
			if metricsFn != nil {
				return metricsFn()
			}
			return "{}"
		}
		_ = c.Heartbeat(hbCtx, "ready", readMetrics())
		t := time.NewTicker(c.hbInterval)
		defer t.Stop()
		for {
			select {
			case <-hbCtx.Done():
				stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(hbCtx), 2*time.Second)
				_ = c.Heartbeat(stopCtx, "stopped", readMetrics())
				stopCancel()
				return
			case <-t.C:
				if err := c.Heartbeat(hbCtx, "ready", readMetrics()); err != nil && hbCtx.Err() == nil {
					c.log.Warn("cluster heartbeat failed", "node_id", c.nodeID, "error", err)
				}
			}
		}
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

// ListNodes returns all registered cluster nodes annotated with staleness.
func (c *Coordinator) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := c.store.Reader().QueryContext(ctx, `
		SELECT node_id, advertise_url, status, version, metrics_json, started_at_ns, last_heartbeat_ns
		FROM cluster_nodes
		ORDER BY node_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	nowNs := c.clk.Now().UnixNano()
	staleCutoff := nowNs - c.staleThresh.Nanoseconds()
	var nodes []Node
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.NodeID, &n.AdvertiseURL, &n.Status, &n.Version, &n.MetricsJSON, &n.StartedAtNs, &n.LastHeartbeatNs); err != nil {
			return nil, err
		}
		n.Stale = n.LastHeartbeatNs < staleCutoff
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// ListLeases returns all currently tracked leases.
func (c *Coordinator) ListLeases(ctx context.Context) ([]Lease, error) {
	rows, err := c.store.Reader().QueryContext(ctx, `
		SELECT lease_name, holder_id, fencing_token, acquired_at_ns, renewed_at_ns, expires_at_ns
		FROM cluster_leases
		ORDER BY lease_name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var leases []Lease
	for rows.Next() {
		var l Lease
		if err := rows.Scan(&l.Name, &l.HolderID, &l.FencingToken, &l.AcquiredAtNs, &l.RenewedAtNs, &l.ExpiresAtNs); err != nil {
			return nil, err
		}
		leases = append(leases, l)
	}
	return leases, rows.Err()
}

// Status returns a snapshot of the cluster nodes and leases.
func (c *Coordinator) Status(ctx context.Context) (StatusReport, error) {
	nodes, err := c.ListNodes(ctx)
	if err != nil {
		return StatusReport{}, err
	}
	leases, err := c.ListLeases(ctx)
	if err != nil {
		return StatusReport{}, err
	}
	return StatusReport{
		Enabled: true,
		Backend: c.store.Dialect(),
		NodeID:  c.nodeID,
		Nodes:   nodes,
		Leases:  leases,
	}, nil
}

// PublishEvent inserts an event into cluster_events for peer nodes and prunes expired events.
func (c *Coordinator) PublishEvent(ctx context.Context, topic, eventType, flowID, payloadJSON string) (int64, error) {
	return c.PublishEventWithMeta(ctx, ClusterEvent{
		Topic:       topic,
		EventType:   eventType,
		FlowID:      flowID,
		PayloadJSON: payloadJSON,
	})
}

// PublishEventWithMeta inserts a cluster event carrying full authorization metadata.
// Owner-scoped private events (OwnerPrincipalID != "") are refused and never persisted.
func (c *Coordinator) PublishEventWithMeta(ctx context.Context, ev ClusterEvent) (int64, error) {
	if strings.TrimSpace(ev.OwnerPrincipalID) != "" {
		return 0, errs.New(errs.KindForbidden, "cluster_private_event_forbidden", "cannot publish owner-scoped event to cluster_events")
	}
	payloadJSON := ev.PayloadJSON
	if strings.TrimSpace(payloadJSON) == "" {
		payloadJSON = "{}"
	}
	nowNs := c.clk.Now().UnixNano()
	cutoffNs := nowNs - defaultEventRetention.Nanoseconds()

	var seq int64
	err := c.store.Submit(ctx, sqlite.Unit{
		Flow: "_cluster_event",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO cluster_events(
					origin_node_id, topic, event_type, flow_id, payload_json,
					owner_principal_id, required_perm, resource_kind, flow_tags_json, flow_group,
					created_at_ns
				)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				RETURNING seq
			`, c.nodeID, ev.Topic, ev.EventType, ev.FlowID, payloadJSON,
				"", ev.RequiredPerm, ev.ResourceKind, ev.FlowTagsJSON, ev.FlowGroup,
				nowNs).Scan(&seq); err != nil {
				return err
			}
			_, _ = tx.ExecContext(ctx, `DELETE FROM cluster_events WHERE created_at_ns < ?`, cutoffNs)
			return nil
		},
	})
	return seq, err
}

// PollEvents returns events with seq > afterSeq along with the highest observed sequence number.
func (c *Coordinator) PollEvents(ctx context.Context, afterSeq int64, limit int) ([]ClusterEvent, int64, error) {
	if limit <= 0 || limit > maxLeaseAcquireBatchLimit {
		limit = maxLeaseAcquireBatchLimit
	}
	rows, err := c.store.Reader().QueryContext(ctx, `
		SELECT seq, origin_node_id, topic, event_type, flow_id, payload_json,
		       owner_principal_id, required_perm, resource_kind, flow_tags_json, flow_group,
		       created_at_ns
		FROM cluster_events
		WHERE seq > ?
		ORDER BY seq ASC
		LIMIT ?
	`, afterSeq, limit)
	if err != nil {
		return nil, afterSeq, err
	}
	defer func() { _ = rows.Close() }()

	highSeq := afterSeq
	var events []ClusterEvent
	for rows.Next() {
		var ev ClusterEvent
		if err := rows.Scan(
			&ev.Seq, &ev.OriginNodeID, &ev.Topic, &ev.EventType, &ev.FlowID, &ev.PayloadJSON,
			&ev.OwnerPrincipalID, &ev.RequiredPerm, &ev.ResourceKind, &ev.FlowTagsJSON, &ev.FlowGroup,
			&ev.CreatedAtNs,
		); err != nil {
			return nil, highSeq, err
		}
		if ev.Seq > highSeq {
			highSeq = ev.Seq
		}
		if ev.OriginNodeID != c.nodeID {
			events = append(events, ev)
		}
	}
	return events, highSeq, rows.Err()
}

// StartEventBridge polls cluster_events for notifications from peer nodes until stop() is called.
func (c *Coordinator) StartEventBridge(ctx context.Context, handler func(ClusterEvent)) func() {
	bridgeCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var afterSeq int64
		_ = c.store.Reader().QueryRowContext(bridgeCtx, `SELECT COALESCE(MAX(seq), 0) FROM cluster_events`).Scan(&afterSeq)

		t := time.NewTicker(c.pollInt)
		defer t.Stop()
		for {
			select {
			case <-bridgeCtx.Done():
				return
			case <-t.C:
				evs, nextSeq, err := c.PollEvents(bridgeCtx, afterSeq, maxLeaseAcquireBatchLimit)
				if err != nil {
					continue
				}
				afterSeq = nextSeq
				if handler != nil {
					for _, ev := range evs {
						handler(ev)
					}
				}
			}
		}
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

func defaultNodeID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "node"
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", strings.ToLower(strings.TrimSpace(host)), hex.EncodeToString(b[:]))
}

func sleepClusterCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// SPDX-License-Identifier: MPL-2.0

package ops

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	CondErrorCount   = "error_count"
	CondQueueDepth   = "queue_depth"
	CondFlowDegraded = "flow_degraded"
	CondStorageBytes = "storage_bytes"

	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"

	AlertStatusOpen  = "open"
	AlertStatusAcked = "acked"
)

// AlertRule defines one operational alert trigger and cooldown policy.
type AlertRule struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	FlowID          string `json:"flow_id,omitempty"`
	ConditionType   string `json:"condition_type"`
	Threshold       int64  `json:"threshold"`
	WindowSeconds   int    `json:"window_seconds"`
	CooldownSeconds int    `json:"cooldown_seconds"`
	Severity        string `json:"severity"`
	WebhookURL      string `json:"webhook_url,omitempty"`
	Enabled         bool   `json:"enabled"`
	CreatedBy       string `json:"created_by,omitempty"`
	CreatedAt       int64  `json:"created_at_ns"`
	UpdatedAt       int64  `json:"updated_at_ns"`
}

// CreateRuleInput specifies parameters for creating a new AlertRule.
type CreateRuleInput struct {
	Name            string `json:"name"`
	FlowID          string `json:"flow_id,omitempty"`
	ConditionType   string `json:"condition_type"`
	Threshold       int64  `json:"threshold"`
	WindowSeconds   int    `json:"window_seconds,omitempty"`
	CooldownSeconds int    `json:"cooldown_seconds,omitempty"`
	Severity        string `json:"severity,omitempty"`
	WebhookURL      string `json:"webhook_url,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	CreatedBy       string `json:"created_by,omitempty"`
}

// AlertEvent records a fired operational alert.
type AlertEvent struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	FlowID   string `json:"flow_id,omitempty"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Value    int64  `json:"value"`
	Status   string `json:"status"`
	AckedBy  string `json:"acked_by,omitempty"`
	AckedAt  int64  `json:"acked_at_ns,omitempty"`
	FiredAt  int64  `json:"fired_at_ns"`
}

// AlertMetricsSnapshot supplies live counts evaluated by AlertStore.Evaluate.
type AlertMetricsSnapshot struct {
	ErrorCounts   map[string]int64
	QueueDepths   map[string]int64
	DegradedFlows map[string]bool
	StorageBytes  int64
}

// AlertStore persists alert rules/events and evaluates threshold triggers with cooldown deduplication.
type AlertStore struct {
	db         *sqlite.Store
	clk        jclk.Clock
	idg        *ids.Generator
	httpClient *http.Client
}

// NewAlertStore creates an AlertStore with an optional webhook HTTP client.
func NewAlertStore(db *sqlite.Store, clk jclk.Clock, idg *ids.Generator, httpClient *http.Client) (*AlertStore, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store is required")
	}
	if clk == nil {
		clk = jclk.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	if httpClient == nil {
		httpClient = httpx.NewClient(httpx.ClientOptions{
			Egress: httpx.EgressPolicy{
				AllowAnyPublic: true,
				AllowPrivate:   false,
			},
			Timeout:      5 * time.Second,
			MaxRedirects: -1,
		}).HTTPClient()
	}
	return &AlertStore{
		db:         db,
		clk:        clk,
		idg:        idg,
		httpClient: httpClient,
	}, nil
}

// CreateRule validates and inserts a new AlertRule.
func (s *AlertStore) CreateRule(ctx context.Context, in CreateRuleInput) (AlertRule, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return AlertRule{}, errs.Validation("rule name is required", errs.FieldError{Pointer: "/name", Code: "required", Message: "name must not be empty"})
	}
	cond := strings.ToLower(strings.TrimSpace(in.ConditionType))
	switch cond {
	case CondErrorCount, CondQueueDepth, CondFlowDegraded, CondStorageBytes:
	default:
		return AlertRule{}, errs.Validation("invalid condition_type", errs.FieldError{
			Pointer: "/condition_type", Code: "invalid", Message: "condition_type must be error_count, queue_depth, flow_degraded, or storage_bytes",
		})
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if sev == "" {
		sev = SeverityWarning
	}
	switch sev {
	case SeverityInfo, SeverityWarning, SeverityCritical:
	default:
		return AlertRule{}, errs.Validation("invalid severity", errs.FieldError{
			Pointer: "/severity", Code: "invalid", Message: "severity must be info, warning, or critical",
		})
	}
	if in.Threshold < 0 {
		return AlertRule{}, errs.Validation("invalid threshold", errs.FieldError{
			Pointer: "/threshold", Code: "out_of_range", Message: "threshold must be >= 0",
		})
	}
	win := in.WindowSeconds
	if win <= 0 {
		win = 300
	}
	cd := in.CooldownSeconds
	if cd < 0 {
		cd = 0
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	webhookURL := strings.TrimSpace(in.WebhookURL)
	if webhookURL != "" {
		if err := ValidateWebhookURL(webhookURL); err != nil {
			return AlertRule{}, err
		}
	}
	uid, err := s.idg.New()
	if err != nil {
		return AlertRule{}, err
	}
	nowNs := s.clk.Now().UnixNano()
	rule := AlertRule{
		ID:              string(uid),
		Name:            name,
		FlowID:          strings.TrimSpace(in.FlowID),
		ConditionType:   cond,
		Threshold:       in.Threshold,
		WindowSeconds:   win,
		CooldownSeconds: cd,
		Severity:        sev,
		WebhookURL:      webhookURL,
		Enabled:         enabled,
		CreatedBy:       strings.TrimSpace(in.CreatedBy),
		CreatedAt:       nowNs,
		UpdatedAt:       nowNs,
	}

	enabledInt := 0
	if rule.Enabled {
		enabledInt = 1
	}
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, execErr := tx.ExecContext(ctx, `
				INSERT INTO alert_rules(
					id, name, flow_id, condition_type, threshold, window_seconds,
					cooldown_seconds, severity, webhook_url, enabled, created_by, created_at, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				rule.ID, rule.Name, rule.FlowID, rule.ConditionType, rule.Threshold, rule.WindowSeconds,
				rule.CooldownSeconds, rule.Severity, rule.WebhookURL, enabledInt, rule.CreatedBy,
				rule.CreatedAt, rule.UpdatedAt)
			if execErr != nil && strings.Contains(strings.ToLower(execErr.Error()), "unique") {
				return errs.New(errs.KindConflict, "alert_rule_exists", fmt.Sprintf("alert rule %q already exists", rule.Name))
			}
			return execErr
		},
	})
	if err != nil {
		return AlertRule{}, err
	}
	return rule, nil
}

// GetRule fetches a rule by ID.
func (s *AlertStore) GetRule(ctx context.Context, id string) (AlertRule, error) {
	var r AlertRule
	var enabledInt int
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, name, flow_id, condition_type, threshold, window_seconds,
		       cooldown_seconds, severity, webhook_url, enabled, created_by, created_at, updated_at
		FROM alert_rules WHERE id=?`, strings.TrimSpace(id)).Scan(
		&r.ID, &r.Name, &r.FlowID, &r.ConditionType, &r.Threshold, &r.WindowSeconds,
		&r.CooldownSeconds, &r.Severity, &r.WebhookURL, &enabledInt, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertRule{}, errs.New(errs.KindNotFound, "alert_rule_not_found", "alert rule not found")
	}
	r.Enabled = enabledInt != 0
	return r, err
}

// ListRules returns all configured alert rules ordered by name.
func (s *AlertStore) ListRules(ctx context.Context) ([]AlertRule, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, name, flow_id, condition_type, threshold, window_seconds,
		       cooldown_seconds, severity, webhook_url, enabled, created_by, created_at, updated_at
		FROM alert_rules ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertRule
	for rows.Next() {
		var r AlertRule
		var enabledInt int
		if err := rows.Scan(
			&r.ID, &r.Name, &r.FlowID, &r.ConditionType, &r.Threshold, &r.WindowSeconds,
			&r.CooldownSeconds, &r.Severity, &r.WebhookURL, &enabledInt, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		r.Enabled = enabledInt != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRule deletes an alert rule (and cascades to its events).
func (s *AlertStore) DeleteRule(ctx context.Context, id string) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM alert_rules WHERE id=?`, strings.TrimSpace(id))
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "alert_rule_not_found", "alert rule not found")
			}
			return nil
		},
	})
}

// ListEvents lists alert events filtered optionally by status or flowID.
func (s *AlertStore) ListEvents(ctx context.Context, statusFilter, flowID string, limit int) ([]AlertEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var conds []string
	var args []any
	if st := strings.TrimSpace(statusFilter); st != "" {
		conds = append(conds, "status=?")
		args = append(args, st)
	}
	if fid := strings.TrimSpace(flowID); fid != "" {
		conds = append(conds, "flow_id=?")
		args = append(args, fid)
	}
	query := `SELECT id, rule_id, rule_name, flow_id, severity, message, value, status, acked_by, acked_at, fired_at FROM alert_events`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY fired_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertEvent
	for rows.Next() {
		var e AlertEvent
		if err := rows.Scan(&e.ID, &e.RuleID, &e.RuleName, &e.FlowID, &e.Severity, &e.Message, &e.Value, &e.Status, &e.AckedBy, &e.AckedAt, &e.FiredAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AckEvent marks an open alert event as acknowledged by actorID.
func (s *AlertStore) AckEvent(ctx context.Context, eventID, actorID string) (AlertEvent, error) {
	actor := strings.TrimSpace(actorID)
	if actor == "" {
		return AlertEvent{}, errs.Validation("actor_id is required", errs.FieldError{Pointer: "/acked_by", Code: "required", Message: "actor_id must not be empty"})
	}
	nowNs := s.clk.Now().UnixNano()
	var ev AlertEvent
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			err := tx.QueryRowContext(ctx, `
				SELECT id, rule_id, rule_name, flow_id, severity, message, value, status, acked_by, acked_at, fired_at
				FROM alert_events WHERE id=?`, strings.TrimSpace(eventID)).Scan(
				&ev.ID, &ev.RuleID, &ev.RuleName, &ev.FlowID, &ev.Severity, &ev.Message,
				&ev.Value, &ev.Status, &ev.AckedBy, &ev.AckedAt, &ev.FiredAt,
			)
			if errors.Is(err, sql.ErrNoRows) {
				return errs.New(errs.KindNotFound, "alert_event_not_found", "alert event not found")
			}
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE alert_events SET status='acked', acked_by=?, acked_at=? WHERE id=?`,
				actor, nowNs, ev.ID); err != nil {
				return err
			}
			ev.Status = AlertStatusAcked
			ev.AckedBy = actor
			ev.AckedAt = nowNs
			return nil
		},
	})
	return ev, err
}

// Evaluate checks all enabled rules against snap, enforces per-rule cooldowns, persists new events, and fires webhooks.
func (s *AlertStore) Evaluate(ctx context.Context, snap AlertMetricsSnapshot) ([]AlertEvent, error) {
	rules, err := s.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	nowNs := s.clk.Now().UnixNano()
	var fired []AlertEvent

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		triggered, targetFlow, val, msg := evalRule(rule, snap)
		if !triggered {
			continue
		}
		if rule.CooldownSeconds > 0 {
			var lastFired int64
			err := s.db.Reader().QueryRowContext(ctx, `
				SELECT COALESCE(MAX(fired_at), 0) FROM alert_events WHERE rule_id=?`, rule.ID).Scan(&lastFired)
			if err == nil && lastFired > 0 && nowNs-lastFired < int64(rule.CooldownSeconds)*int64(time.Second) {
				continue
			}
		}

		uid, err := s.idg.New()
		if err != nil {
			return fired, err
		}
		ev := AlertEvent{
			ID:       string(uid),
			RuleID:   rule.ID,
			RuleName: rule.Name,
			FlowID:   targetFlow,
			Severity: rule.Severity,
			Message:  msg,
			Value:    val,
			Status:   AlertStatusOpen,
			FiredAt:  nowNs,
		}
		err = s.db.Submit(ctx, sqlite.Unit{
			Flow: "_ops",
			Prio: sqlite.PrioNormal,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, execErr := tx.ExecContext(ctx, `
					INSERT INTO alert_events(id, rule_id, rule_name, flow_id, severity, message, value, status, acked_by, acked_at, fired_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, 'open', '', 0, ?)`,
					ev.ID, ev.RuleID, ev.RuleName, ev.FlowID, ev.Severity, ev.Message, ev.Value, ev.FiredAt)
				return execErr
			},
		})
		if err != nil {
			return fired, err
		}
		fired = append(fired, ev)
		if rule.WebhookURL != "" {
			s.dispatchWebhook(ctx, rule.WebhookURL, ev)
		}
	}
	return fired, nil
}

func evalRule(rule AlertRule, snap AlertMetricsSnapshot) (bool, string, int64, string) {
	switch rule.ConditionType {
	case CondErrorCount:
		if rule.FlowID != "" {
			v := snap.ErrorCounts[rule.FlowID]
			if v >= rule.Threshold {
				return true, rule.FlowID, v, fmt.Sprintf("flow %s error count %d >= %d", rule.FlowID, v, rule.Threshold)
			}
			return false, "", 0, ""
		}
		var maxFlow string
		var maxVal int64
		for fid, v := range snap.ErrorCounts {
			if v >= rule.Threshold && v >= maxVal {
				maxVal = v
				maxFlow = fid
			}
		}
		if maxFlow != "" {
			return true, maxFlow, maxVal, fmt.Sprintf("flow %s error count %d >= %d", maxFlow, maxVal, rule.Threshold)
		}

	case CondQueueDepth:
		if rule.FlowID != "" {
			v := snap.QueueDepths[rule.FlowID]
			if v >= rule.Threshold {
				return true, rule.FlowID, v, fmt.Sprintf("flow %s queue depth %d >= %d", rule.FlowID, v, rule.Threshold)
			}
			return false, "", 0, ""
		}
		var maxFlow string
		var maxVal int64
		for fid, v := range snap.QueueDepths {
			if v >= rule.Threshold && v >= maxVal {
				maxVal = v
				maxFlow = fid
			}
		}
		if maxFlow != "" {
			return true, maxFlow, maxVal, fmt.Sprintf("flow %s queue depth %d >= %d", maxFlow, maxVal, rule.Threshold)
		}

	case CondFlowDegraded:
		if rule.FlowID != "" {
			if snap.DegradedFlows[rule.FlowID] {
				return true, rule.FlowID, 1, fmt.Sprintf("flow %s is degraded", rule.FlowID)
			}
			return false, "", 0, ""
		}
		for fid, degraded := range snap.DegradedFlows {
			if degraded {
				return true, fid, 1, fmt.Sprintf("flow %s is degraded", fid)
			}
		}

	case CondStorageBytes:
		if snap.StorageBytes >= rule.Threshold {
			return true, rule.FlowID, snap.StorageBytes, fmt.Sprintf("storage bytes %d >= %d", snap.StorageBytes, rule.Threshold)
		}
	}
	return false, "", 0, ""
}

// ValidateWebhookURL enforces HTTPS-only webhook URLs without embedded credentials.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || strings.TrimSpace(u.Hostname()) == "" {
		return errs.Validation("invalid webhook_url", errs.FieldError{
			Pointer: "/webhook_url", Code: "invalid", Message: "webhook_url must be a valid HTTPS URL",
		})
	}
	if u.User != nil {
		return errs.Validation("invalid webhook_url", errs.FieldError{
			Pointer: "/webhook_url", Code: "userinfo_forbidden", Message: "webhook_url must not contain userinfo credentials",
		})
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errs.Validation("invalid webhook_url", errs.FieldError{
			Pointer: "/webhook_url", Code: "https_required", Message: "webhook_url must use https:// scheme",
		})
	}
	return nil
}

func (s *AlertStore) dispatchWebhook(ctx context.Context, webhookURL string, ev AlertEvent) {
	if err := ValidateWebhookURL(webhookURL); err != nil {
		return
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

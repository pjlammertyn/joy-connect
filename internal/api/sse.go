// SPDX-License-Identifier: MPL-2.0

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const defaultSSEHeartbeat = 15 * time.Second

// SSEEvent describes an internal event broadcast to authorized SSE subscribers (api.md §7).
type SSEEvent struct {
	ID               uint64             `json:"id"`
	Topic            string             `json:"topic"`
	EventType        string             `json:"event_type,omitempty"`
	FlowID           string             `json:"flow_id,omitempty"`
	OwnerPrincipalID string             `json:"-"`
	FlowTags         []string           `json:"-"`
	FlowGroup        string             `json:"-"`
	RequiredPerm     authz.Perm         `json:"-"`
	ResourceKind     authz.ResourceKind `json:"-"`
	Data             any                `json:"data"`
	Timestamp        time.Time          `json:"ts"`
}

type ringEntry struct {
	event   SSEEvent
	payload []byte
}

type sseSub struct {
	id          uint64
	principal   authz.Principal
	principalID string
	sessionHash string
	tokenID     string
	topics      map[string]struct{}
	ch          chan ringEntry
	dropCh      chan struct{}
	dropOnce    sync.Once
}

func (s *sseSub) triggerDrop() {
	s.dropOnce.Do(func() {
		close(s.dropCh)
	})
}

func (s *sseSub) matchesTopic(topic, flowID string) bool {
	if len(s.topics) == 0 {
		return true
	}
	if _, all := s.topics["*"]; all {
		return true
	}
	if _, exact := s.topics[topic]; exact {
		return true
	}
	if flowID != "" {
		if _, flowScoped := s.topics[topic+":"+flowID]; flowScoped {
			return true
		}
	}
	return false
}

// SSEHub manages ring-buffered, permission-filtered Server-Sent Events subscriptions.
type SSEHub struct {
	cfg       config.SSEConfig
	authz     *authz.Evaluator
	clk       clock.Clock
	heartbeat time.Duration

	mu             sync.Mutex
	logger         *slog.Logger
	clusterPub     func(topic, eventType, flowID, payloadJSON string)
	clusterPubMeta func(ev SSEEvent, payloadJSON string)
	validatorFn    func(sessionHash, tokenID, principalID string) bool
	nextID         uint64
	minDroppedID   uint64
	entries        []ringEntry
	subs           map[uint64]*sseSub
	perUser        map[string]int
	nextSubID      uint64
	closed         bool
}

// NewSSEHub constructs an SSEHub with defaults applied from config.SSEConfig.
func NewSSEHub(cfg config.SSEConfig, eval *authz.Evaluator, clk clock.Clock, heartbeat time.Duration) *SSEHub {
	def := config.DefaultEngineConfig().API.SSE
	if cfg.MaxPerPrincipal <= 0 {
		cfg.MaxPerPrincipal = def.MaxPerPrincipal
	}
	if cfg.MaxTotal <= 0 {
		cfg.MaxTotal = def.MaxTotal
	}
	if cfg.BufferEvents <= 0 {
		cfg.BufferEvents = def.BufferEvents
	}
	if cfg.RingEvents <= 0 {
		cfg.RingEvents = def.RingEvents
	}
	if cfg.RingAge <= 0 {
		cfg.RingAge = def.RingAge
	}
	if clk == nil {
		clk = clock.Real()
	}
	if heartbeat <= 0 {
		heartbeat = defaultSSEHeartbeat
	}
	return &SSEHub{
		cfg:       cfg,
		authz:     eval,
		clk:       clk,
		heartbeat: heartbeat,
		subs:      make(map[uint64]*sseSub),
		perUser:   make(map[string]int),
	}
}

// SetClusterPublisher registers an optional hook invoked on local Publish calls
// to propagate non-private events across multi-node HA peers without echoing remote events back.
func (h *SSEHub) SetClusterPublisher(fn func(topic, eventType, flowID, payloadJSON string)) {
	h.mu.Lock()
	h.clusterPub = fn
	h.mu.Unlock()
}

// SetClusterPublisherWithMeta registers a cluster publisher receiving full event authorization metadata.
// Owner-scoped private events (OwnerPrincipalID != "") are never passed to cluster publishers.
func (h *SSEHub) SetClusterPublisherWithMeta(fn func(ev SSEEvent, payloadJSON string)) {
	h.mu.Lock()
	h.clusterPubMeta = fn
	h.mu.Unlock()
}

// SetValidator registers an optional callback invoked on SSE heartbeat ticks to drop
// revoked or expired sessions/tokens.
func (h *SSEHub) SetValidator(fn func(sessionHash, tokenID, principalID string) bool) {
	h.mu.Lock()
	h.validatorFn = fn
	h.mu.Unlock()
}

// DropBySession immediately disconnects all active SSE streams bound to sessionID (raw token or hash).
func (h *SSEHub) DropBySession(sessionID string) int {
	if strings.TrimSpace(sessionID) == "" {
		return 0
	}
	sum := sha256.Sum256([]byte(sessionID))
	hashed := hex.EncodeToString(sum[:])
	h.mu.Lock()
	dropped := 0
	for _, sub := range h.subs {
		if sub.sessionHash != "" && (sub.sessionHash == hashed || sub.sessionHash == sessionID) {
			sub.triggerDrop()
			dropped++
		}
	}
	h.mu.Unlock()
	return dropped
}

// DropByToken immediately disconnects all active SSE streams authenticated by tokenID.
func (h *SSEHub) DropByToken(tokenID string) int {
	if strings.TrimSpace(tokenID) == "" {
		return 0
	}
	h.mu.Lock()
	dropped := 0
	for _, sub := range h.subs {
		if sub.tokenID == tokenID {
			sub.triggerDrop()
			dropped++
		}
	}
	h.mu.Unlock()
	return dropped
}

// DropByPrincipal immediately disconnects all active SSE streams belonging to principalID.
func (h *SSEHub) DropByPrincipal(principalID string) int {
	if strings.TrimSpace(principalID) == "" {
		return 0
	}
	h.mu.Lock()
	dropped := 0
	for _, sub := range h.subs {
		if sub.principalID == principalID || sub.principal.ID == principalID {
			sub.triggerDrop()
			dropped++
		}
	}
	h.mu.Unlock()
	return dropped
}

// Publish records ev locally and forwards non-private events to any registered HA cluster event publisher.
func (h *SSEHub) Publish(ev SSEEvent) uint64 {
	id, payloadJSON, pub, pubMeta := h.publishInternal(ev)
	// Never bridge owner-scoped private events (e.g. interactive Lua debug frames) across cluster peers (H-9).
	if id == 0 || strings.TrimSpace(ev.OwnerPrincipalID) != "" {
		return id
	}
	ev.ID = id
	if pubMeta != nil {
		pubMeta(ev, payloadJSON)
	} else if pub != nil {
		pub(ev.Topic, ev.EventType, ev.FlowID, payloadJSON)
	}
	return id
}

// PublishLocal records ev in the local ring buffer and dispatches it to eligible local subscribers
// without re-broadcasting to cluster peers.
func (h *SSEHub) PublishLocal(ev SSEEvent) uint64 {
	id, _, _, _ := h.publishInternal(ev)
	return id
}

func (h *SSEHub) publishInternal(ev SSEEvent) (uint64, string, func(topic, eventType, flowID, payloadJSON string), func(ev SSEEvent, payloadJSON string)) {
	now := h.clk.Now().UTC()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	dataBytes, err := json.Marshal(ev.Data)
	if err != nil {
		dataBytes = []byte("{}")
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, "", nil, nil
	}
	pub := h.clusterPub
	pubMeta := h.clusterPubMeta

	h.nextID++
	ev.ID = h.nextID
	entry := ringEntry{event: ev, payload: dataBytes}

	h.entries = append(h.entries, entry)
	h.trimRingLocked(now)

	for _, sub := range h.subs {
		if !h.canDeliver(sub, ev) {
			continue
		}
		select {
		case sub.ch <- entry:
		default:
			sub.triggerDrop()
		}
	}
	h.mu.Unlock()
	return ev.ID, string(dataBytes), pub, pubMeta
}

// SetLogger configures structured connect/disconnect logging for SSE streams.
func (h *SSEHub) SetLogger(l *slog.Logger) {
	h.mu.Lock()
	h.logger = l
	h.mu.Unlock()
}

func (h *SSEHub) getLogger() *slog.Logger {
	h.mu.Lock()
	l := h.logger
	h.mu.Unlock()
	return l
}

// ServeHTTP streams SSE events to principal filtered by topics and Last-Event-ID resume.
func (h *SSEHub) ServeHTTP(w http.ResponseWriter, r *http.Request, principal authz.Principal, topics []string) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return errs.New(errs.KindInternal, "sse_streaming_unsupported", "response writer does not support streaming")
	}

	lastID, err := parseLastEventID(r)
	if err != nil {
		return err
	}

	topicSet := make(map[string]struct{}, len(topics))
	for _, t := range topics {
		if s := strings.TrimSpace(t); s != "" {
			topicSet[s] = struct{}{}
		}
	}

	var sessHash, tokenID string
	if ac, ok := AuthFromContext(r.Context()); ok {
		if ac.Session != nil && ac.Session.ID != "" {
			sum := sha256.Sum256([]byte(ac.Session.ID))
			sessHash = hex.EncodeToString(sum[:])
		}
		if ac.Token != nil {
			tokenID = ac.Token.ID
		}
	}

	sub, replay, needResync, err := h.subscribeWithMeta(principal, principal.ID, sessHash, tokenID, topicSet, lastID)
	if err != nil {
		return err
	}
	start := time.Now()
	disconnectReason := "client_closed"
	if log := h.getLogger(); log != nil {
		log.InfoContext(r.Context(), "sse client connected",
			"principal", principal.Name,
			"principal_id", principal.ID,
			"topics", strings.Join(topics, ","),
			"last_event_id", lastID,
			"active_connections", h.ActiveConnections(),
		)
	}
	defer func() {
		h.unsubscribe(sub)
		if log := h.getLogger(); log != nil {
			log.InfoContext(r.Context(), "sse client disconnected",
				"principal", principal.Name,
				"principal_id", principal.ID,
				"reason", disconnectReason,
				"duration_ms", float64(time.Since(start).Microseconds())/1000.0,
				"active_connections", h.ActiveConnections(),
			)
		}
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprint(w, "retry: 3000\n\n")
	if needResync {
		_, _ = fmt.Fprint(w, "event: resync\ndata: {\"reason\":\"buffer_overflow\"}\n\n")
	} else {
		for _, item := range replay {
			writeSSEFrame(w, item)
		}
	}
	flusher.Flush()

	ticker := h.clk.NewTicker(h.heartbeat)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			disconnectReason = "client_closed"
			return nil
		case <-sub.dropCh:
			disconnectReason = "session_dropped"
			return nil
		case item := <-sub.ch:
			writeSSEFrame(w, item)
			flusher.Flush()
		case <-ticker.C():
			h.mu.Lock()
			valFn := h.validatorFn
			h.mu.Unlock()
			if valFn != nil && !valFn(sub.sessionHash, sub.tokenID, sub.principalID) {
				disconnectReason = "session_invalid"
				return nil
			}
			_, _ = fmt.Fprint(w, ":\n\n")
			flusher.Flush()
		}
	}
}

// ActiveConnections returns the number of currently active SSE subscribers.
func (h *SSEHub) ActiveConnections() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// Close disconnects all active SSE subscribers.
func (h *SSEHub) Close() {
	h.mu.Lock()
	h.closed = true
	for _, sub := range h.subs {
		sub.triggerDrop()
	}
	h.mu.Unlock()
}

// ParseTopics splits a comma-separated ?topics= query parameter.
func ParseTopics(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (h *SSEHub) subscribe(principal authz.Principal, topicSet map[string]struct{}, lastID uint64) (*sseSub, []ringEntry, bool, error) {
	return h.subscribeWithMeta(principal, principal.ID, "", "", topicSet, lastID)
}

func (h *SSEHub) subscribeWithMeta(principal authz.Principal, principalID, sessionHash, tokenID string, topicSet map[string]struct{}, lastID uint64) (*sseSub, []ringEntry, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil, nil, false, errs.New(errs.KindBusy, "sse_closed", "SSE hub is shutting down")
	}
	if len(h.subs) >= h.cfg.MaxTotal {
		return nil, nil, false, &auth.RateLimitError{Err: errs.New(errs.KindRateLimited, "sse_max_connections", "maximum total SSE connections reached"), RetryAfter: 5 * time.Second}
	}
	if principal.ID != "" && h.perUser[principal.ID] >= h.cfg.MaxPerPrincipal {
		return nil, nil, false, &auth.RateLimitError{Err: errs.New(errs.KindRateLimited, "sse_principal_limit", "maximum SSE connections per principal reached"), RetryAfter: 5 * time.Second}
	}

	h.trimRingLocked(h.clk.Now().UTC())

	h.nextSubID++
	sub := &sseSub{
		id:          h.nextSubID,
		principal:   principal,
		principalID: principalID,
		sessionHash: sessionHash,
		tokenID:     tokenID,
		topics:      topicSet,
		ch:          make(chan ringEntry, h.cfg.BufferEvents),
		dropCh:      make(chan struct{}),
	}

	var replay []ringEntry
	needResync := false
	if lastID > 0 {
		if lastID > h.nextID || (h.minDroppedID > 0 && lastID < h.minDroppedID) {
			needResync = true
		} else {
			for _, item := range h.entries {
				if item.event.ID > lastID && h.canDeliver(sub, item.event) {
					replay = append(replay, item)
				}
			}
		}
	}

	h.subs[sub.id] = sub
	if principal.ID != "" {
		h.perUser[principal.ID]++
	}
	return sub, replay, needResync, nil
}

func (h *SSEHub) unsubscribe(sub *sseSub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[sub.id]; !ok {
		return
	}
	delete(h.subs, sub.id)
	if sub.principal.ID != "" {
		h.perUser[sub.principal.ID]--
		if h.perUser[sub.principal.ID] <= 0 {
			delete(h.perUser, sub.principal.ID)
		}
	}
	sub.triggerDrop()
}

func (h *SSEHub) trimRingLocked(now time.Time) {
	ageCutoff := now.Add(-time.Duration(h.cfg.RingAge))
	drop := 0
	for drop < len(h.entries) && h.entries[drop].event.Timestamp.Before(ageCutoff) {
		drop++
	}
	if len(h.entries)-drop > h.cfg.RingEvents {
		drop = len(h.entries) - h.cfg.RingEvents
	}
	if drop > 0 {
		lastDropped := h.entries[drop-1].event.ID
		if lastDropped > h.minDroppedID {
			h.minDroppedID = lastDropped
		}
		h.entries = append([]ringEntry(nil), h.entries[drop:]...)
	}
}

func (h *SSEHub) canDeliver(sub *sseSub, ev SSEEvent) bool {
	if ev.OwnerPrincipalID != "" && sub.principal.ID != ev.OwnerPrincipalID {
		return false
	}
	if !sub.matchesTopic(ev.Topic, ev.FlowID) {
		return false
	}
	if ev.RequiredPerm == "" || h.authz == nil {
		return true
	}
	rk := ev.ResourceKind
	if rk == "" {
		if ev.FlowID != "" {
			rk = authz.ResourceFlow
		} else {
			rk = authz.ResourceGlobal
		}
	}
	res := authz.Resource{
		Kind:      rk,
		FlowID:    ev.FlowID,
		FlowTags:  ev.FlowTags,
		FlowGroup: ev.FlowGroup,
	}
	return h.authz.Authorize(sub.principal, ev.RequiredPerm, res) == nil
}

func parseLastEventID(r *http.Request) (uint64, error) {
	raw := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("last_event_id"))
	}
	if raw == "" {
		return 0, nil
	}
	id, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, errs.New(errs.KindBadRequest, "invalid_last_event_id", "Last-Event-ID must be an unsigned integer")
	}
	return id, nil
}

func writeSSEFrame(w http.ResponseWriter, item ringEntry) {
	evName := item.event.Topic
	if item.event.EventType != "" {
		evName = item.event.EventType
	}
	_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", item.event.ID, evName, item.payload)
}

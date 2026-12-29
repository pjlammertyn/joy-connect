// SPDX-License-Identifier: MPL-2.0

// Package livestore persists hot message envelopes, per-node DAG execution
// state, durable destination queues with optimistic leases, content stages,
// extracted searchable metadata, Code Libraries, and Lookup Tables.
package livestore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Content stages persisted according to StoragePreset.
const (
	StageRaw                 = "RAW"
	StageProcessedRaw        = "PROCESSED_RAW"
	StageTransformed         = "TRANSFORMED"
	StageEncoded             = "ENCODED"
	StageSent                = "SENT"
	StageResponse            = "RESPONSE"
	StageResponseTransformed = "RESPONSE_TRANSFORMED"
)

// Queue states for durable output connector dispatch.
const (
	QueueReady   = "READY"
	QueueSending = "SENDING"
)

// Node / message statuses.
const (
	StatusReceived    = "RECEIVED"
	StatusPending     = "PENDING"
	StatusTransformed = "TRANSFORMED"
	StatusFiltered    = "FILTERED"
	StatusQueued      = "QUEUED"
	StatusSent        = "SENT"
	StatusError       = "ERROR"
)

const (
	liveEncMagic      = "JCLENC01"
	liveEncTextPrefix = "JCLENC01:"
	liveEncNonceLen   = 12
	liveEncHKDFDomain = "joy-connect/livestore/v1"
)

// Store manages the transactional live message store, queues, libraries, and lookup tables.
type Store struct {
	db  *sqlite.Store
	clk clock.Clock
	idg *ids.Generator

	encMu          sync.RWMutex
	kr             *secrets.KeyRing
	encryptContent bool

	seqMu sync.Mutex
	seqs  map[string]*idBlock

	statsMu       sync.RWMutex
	stats         map[string]FlowStats
	lifetimeStats map[string]FlowStats
	dirtyLifetime map[string]bool
	history       map[string][]StatsBucket
}

// SetEncryption configures optional AES-256-GCM encryption at rest for live_content.payload
// and live_maps.data_json. Unencrypted legacy rows continue to be read transparently.
func (s *Store) SetEncryption(kr *secrets.KeyRing, encryptContent bool) {
	if s == nil {
		return
	}
	s.encMu.Lock()
	s.kr = kr
	s.encryptContent = encryptContent
	s.encMu.Unlock()
}

func (s *Store) encryptionState() (*secrets.KeyRing, bool) {
	s.encMu.RLock()
	kr, enc := s.kr, s.encryptContent
	s.encMu.RUnlock()
	return kr, enc
}

func liveAAD(table, flowID string, msgID int64, nodeID, kind string) []byte {
	mid := fmt.Sprintf("%d", msgID)
	var b bytes.Buffer
	for _, part := range []string{table, flowID, mid, nodeID, kind} {
		fmt.Fprintf(&b, "%d:%s|", len(part), part)
	}
	return b.Bytes()
}

func (s *Store) sealLiveBytes(table, flowID string, msgID int64, nodeID, kind string, plain []byte) ([]byte, error) {
	kr, enc := s.encryptionState()
	if !enc {
		return plain, nil
	}
	if kr == nil {
		return nil, errs.New(errs.KindForbidden, "livestore_key_unavailable", "keyring is required when livestore encryption is enabled")
	}
	mk := kr.Active()
	if mk.ID == 0 {
		return nil, errs.New(errs.KindForbidden, "livestore_key_unavailable", "active master key id is 0")
	}
	defer mk.Zero()

	sub, err := secrets.DeriveSubkey(mk, liveEncHKDFDomain)
	if err != nil {
		return nil, err
	}
	defer secrets.ZeroBytes(sub[:])

	blk, err := aes.NewCipher(sub[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce, err := rnd.Crypto().Bytes(liveEncNonceLen)
	if err != nil {
		return nil, err
	}
	aad := liveAAD(table, flowID, msgID, nodeID, kind)
	sealed := gcm.Seal(nil, nonce, plain, aad)

	out := make([]byte, len(liveEncMagic)+4+liveEncNonceLen+len(sealed))
	copy(out[:len(liveEncMagic)], liveEncMagic)
	binary.LittleEndian.PutUint32(out[len(liveEncMagic):len(liveEncMagic)+4], mk.ID)
	copy(out[len(liveEncMagic)+4:len(liveEncMagic)+4+liveEncNonceLen], nonce)
	copy(out[len(liveEncMagic)+4+liveEncNonceLen:], sealed)
	return out, nil
}

// OpenLiveBytes decrypts an AES-256-GCM encrypted livestore blob using kr and AAD bound to
// (table, flowID, msgID, nodeID, kind). Legacy unencrypted rows pass through unchanged.
func OpenLiveBytes(kr *secrets.KeyRing, table, flowID string, msgID int64, nodeID, kind string, data []byte) ([]byte, error) {
	if len(data) < len(liveEncMagic) || string(data[:len(liveEncMagic)]) != liveEncMagic {
		return data, nil // legacy unencrypted row
	}
	hdrLen := len(liveEncMagic) + 4 + liveEncNonceLen
	if len(data) < hdrLen+16 {
		return nil, errs.New(errs.KindValidation, "invalid_livestore_ciphertext", "corrupt encrypted livestore payload")
	}
	if kr == nil {
		return nil, errs.New(errs.KindForbidden, "livestore_key_unavailable", "keyring is required to decrypt livestore payload")
	}
	keyID := binary.LittleEndian.Uint32(data[len(liveEncMagic) : len(liveEncMagic)+4])
	mk, ok := kr.Get(keyID)
	if !ok {
		return nil, errs.New(errs.KindForbidden, "livestore_key_unavailable", fmt.Sprintf("master key id %d not in keyring", keyID))
	}
	defer mk.Zero()

	sub, err := secrets.DeriveSubkey(mk, liveEncHKDFDomain)
	if err != nil {
		return nil, err
	}
	defer secrets.ZeroBytes(sub[:])

	blk, err := aes.NewCipher(sub[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := data[len(liveEncMagic)+4 : hdrLen]
	ct := data[hdrLen:]
	plain, err := gcm.Open(nil, nonce, ct, liveAAD(table, flowID, msgID, nodeID, kind))
	if err != nil {
		return nil, errs.Wrap(errs.KindForbidden, "livestore_decrypt_failed", "decrypt livestore payload", err)
	}
	return plain, nil
}

// OpenLiveMapJSON decrypts an encrypted live_maps.data_json value using kr.
// Legacy unencrypted JSON text passes through unchanged.
func OpenLiveMapJSON(kr *secrets.KeyRing, flowID string, msgID int64, nodeID, mapKind, stored string) (string, error) {
	if !strings.HasPrefix(stored, liveEncTextPrefix) {
		return stored, nil // legacy unencrypted row
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, liveEncTextPrefix))
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "invalid_livestore_map_ciphertext", "decode encrypted livestore map", err)
	}
	plain, err := OpenLiveBytes(kr, "live_maps", flowID, msgID, nodeID, mapKind, raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Store) openLiveBytes(table, flowID string, msgID int64, nodeID, kind string, data []byte) ([]byte, error) {
	kr, _ := s.encryptionState()
	return OpenLiveBytes(kr, table, flowID, msgID, nodeID, kind, data)
}

func (s *Store) sealLiveMapJSON(flowID string, msgID int64, nodeID, mapKind string, plainJSON []byte) (string, error) {
	_, enc := s.encryptionState()
	if !enc {
		return string(plainJSON), nil
	}
	sealed, err := s.sealLiveBytes("live_maps", flowID, msgID, nodeID, mapKind, plainJSON)
	if err != nil {
		return "", err
	}
	return liveEncTextPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (s *Store) openLiveMapJSON(flowID string, msgID int64, nodeID, mapKind, stored string) (string, error) {
	kr, _ := s.encryptionState()
	return OpenLiveMapJSON(kr, flowID, msgID, nodeID, mapKind, stored)
}

type idBlock struct {
	next int64
	end  int64
}

const idBlockSize = 64

// New constructs a Store backed by db.
func New(db *sqlite.Store, clk clock.Clock, idg *ids.Generator) (*Store, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	s := &Store{
		db:            db,
		clk:           clk,
		idg:           idg,
		seqs:          make(map[string]*idBlock),
		stats:         make(map[string]FlowStats),
		lifetimeStats: make(map[string]FlowStats),
		dirtyLifetime: make(map[string]bool),
		history:       make(map[string][]StatsBucket),
	}
	s.loadLifetimeStats(context.Background())
	return s, nil
}

// NextMessageID allocates the next strictly increasing int64 message_id for flowID.
func (s *Store) NextMessageID(ctx context.Context, flowID string) (int64, error) {
	s.seqMu.Lock()
	blk := s.seqs[flowID]
	if blk != nil && blk.next < blk.end {
		id := blk.next
		blk.next++
		s.seqMu.Unlock()
		return id, nil
	}
	s.seqMu.Unlock()

	var startID int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var cur sql.NullInt64
			err := tx.QueryRowContext(ctx, "SELECT next_message_id FROM flow_sequences WHERE flow_id=?", flowID).Scan(&cur)
			if errors.Is(err, sql.ErrNoRows) {
				startID = 1
				_, err = tx.ExecContext(ctx, "INSERT INTO flow_sequences(flow_id, next_message_id) VALUES(?, ?)", flowID, 1+idBlockSize)
				return err
			}
			if err != nil {
				return err
			}
			startID = cur.Int64
			_, err = tx.ExecContext(ctx, "UPDATE flow_sequences SET next_message_id=? WHERE flow_id=?", startID+idBlockSize, flowID)
			return err
		},
	})
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "alloc_message_id_failed", "allocate monotonic message ID block", err)
	}

	s.seqMu.Lock()
	s.seqs[flowID] = &idBlock{next: startID + 1, end: startID + idBlockSize}
	s.seqMu.Unlock()
	return startID, nil
}

// ContentItem carries a serialized stage payload to store when allowed by StorageConfig.
type ContentItem struct {
	Stage    string
	DataType string
	Payload  []byte
}

// ReceiptInput stores transaction T1 for an incoming message.
type ReceiptInput struct {
	FlowID       string
	MessageID    int64
	SourceNodeID string
	ReceivedAtNs int64
	MessageType  string
	InboundType  string
	RawPayload   []byte
	SourceMap    map[string]string
	Preset       flows.StoragePreset
}

// RecordReceiptT1 commits T1 atomically at PrioHigh before dispatching to processing workers.
func (s *Store) RecordReceiptT1(ctx context.Context, in ReceiptInput) error {
	if in.FlowID == "" || in.SourceNodeID == "" || in.MessageID <= 0 {
		return errs.New(errs.KindValidation, "invalid_receipt_input", "flow_id, source_node_id, and message_id are required")
	}
	nowNs := in.ReceivedAtNs
	if nowNs == 0 {
		nowNs = s.clk.Now().UnixNano()
	}
	srcJSON, err := json.Marshal(in.SourceMap)
	if err != nil {
		return errs.Wrap(errs.KindInternal, "marshal_source_map", "marshal sourceMap", err)
	}

	corrID := in.SourceMap["correlation_id"]
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: in.FlowID,
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO live_messages(flow_id, message_id, received_at_ns, message_type, status, source_node_id, processed, correlation_id)
				VALUES(?, ?, ?, ?, ?, ?, 0, ?)`,
				in.FlowID, in.MessageID, nowNs, in.MessageType, StatusReceived, in.SourceNodeID, corrID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO live_node_messages(flow_id, message_id, node_id, node_kind, node_seq, status, updated_at_ns)
				VALUES(?, ?, ?, 'input', 0, ?, ?)`,
				in.FlowID, in.MessageID, in.SourceNodeID, StatusReceived, nowNs); err != nil {
				return err
			}
			if shouldStoreStage(in.Preset, StageRaw) && len(in.RawPayload) > 0 {
				rawVal, err := s.sealLiveBytes("live_content", in.FlowID, in.MessageID, in.SourceNodeID, StageRaw, in.RawPayload)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO live_content(flow_id, message_id, node_id, stage, data_type, payload)
					VALUES(?, ?, ?, ?, ?, ?)`,
					in.FlowID, in.MessageID, in.SourceNodeID, StageRaw, in.InboundType, rawVal); err != nil {
					return err
				}
			}
			if in.Preset != flows.PresetDisabled {
				mapVal, err := s.sealLiveMapJSON(in.FlowID, in.MessageID, in.SourceNodeID, "source", srcJSON)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO live_maps(flow_id, message_id, node_id, map_kind, data_json)
					VALUES(?, ?, ?, 'source', ?)`,
					in.FlowID, in.MessageID, in.SourceNodeID, mapVal); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "record_t1_failed", "record message receipt T1", err)
	}
	s.addFlowStats(in.FlowID, 1, 0, 0, 0, 0, 0, nowNs)
	return nil
}

// NodeOutcome describes one visited internal or output node during DAG T2 fan-out.
type NodeOutcome struct {
	NodeID        string
	NodeKind      string // "input" | "internal" | "output"
	NodeSeq       int
	Status        string // TRANSFORMED | FILTERED | QUEUED | ERROR
	QueueState    string // "" | "READY" | "SENDING"
	OrderingKey   string
	LeaseToken    string
	LeaseUntilNs  int64
	NextAttemptNs int64
	ErrorText     string
	ErrorTrace    string
	Content       []ContentItem
	Maps          map[string]map[string]any // map_kind -> map
	Metadata      map[string]string
}

// FanoutInput commits transaction T2 atomically for source + visited downstream nodes.
type FanoutInput struct {
	FlowID      string
	MessageID   int64
	MessageType string
	Preset      flows.StoragePreset
	Source      NodeOutcome
	Children    []NodeOutcome
}

// CommitFanoutT2 persists source completion, visited DAG branches, metadata inheritance, and stats atomically.
func (s *Store) CommitFanoutT2(ctx context.Context, in FanoutInput) error {
	nowNs := s.clk.Now().UnixNano()
	msgStatus := deriveMessageStatus(in.Source, in.Children)
	errSummary := in.Source.ErrorText
	if errSummary == "" {
		for _, ch := range in.Children {
			if ch.ErrorText != "" {
				errSummary = ch.ErrorText
				break
			}
		}
	}

	var deltaFiltered, deltaTransformed, deltaQueued, deltaErrored int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: in.FlowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			deltaFiltered, deltaTransformed, deltaQueued, deltaErrored = 0, 0, 0, 0
			if _, err := tx.ExecContext(ctx, `
				UPDATE live_messages SET message_type=CASE WHEN ? != '' THEN ? ELSE message_type END, status=?, error_summary=?, processed=1
				WHERE flow_id=? AND message_id=?`,
				in.MessageType, in.MessageType, msgStatus, errSummary, in.FlowID, in.MessageID); err != nil {
				return err
			}

			// Update source node row
			if _, err := tx.ExecContext(ctx, `
				UPDATE live_node_messages SET status=?, error_text=?, error_trace=?, updated_at_ns=?
				WHERE flow_id=? AND message_id=? AND node_id=?`,
				in.Source.Status, in.Source.ErrorText, in.Source.ErrorTrace, nowNs,
				in.FlowID, in.MessageID, in.Source.NodeID); err != nil {
				return err
			}
			if err := s.storeNodeArtifacts(ctx, tx, in.FlowID, in.MessageID, in.Preset, in.Source); err != nil {
				return err
			}

			switch in.Source.Status {
			case StatusFiltered:
				deltaFiltered++
			case StatusTransformed:
				deltaTransformed++
			case StatusError:
				deltaErrored++
			}

			for _, ch := range in.Children {
				var qState, leaseTok sql.NullString
				var leaseUntil, nextAtt sql.NullInt64
				if ch.QueueState != "" {
					qState = sql.NullString{String: ch.QueueState, Valid: true}
					nextAtt = sql.NullInt64{Int64: ch.NextAttemptNs, Valid: true}
				}
				if ch.LeaseToken != "" {
					leaseTok = sql.NullString{String: ch.LeaseToken, Valid: true}
					leaseUntil = sql.NullInt64{Int64: ch.LeaseUntilNs, Valid: true}
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO live_node_messages(flow_id, message_id, node_id, node_kind, node_seq, status, queue_state, ordering_key, lease_until_ns, lease_token, next_attempt_at_ns, error_text, error_trace, updated_at_ns)
					VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(flow_id, message_id, node_id) DO UPDATE SET
					  status=excluded.status, queue_state=excluded.queue_state, ordering_key=excluded.ordering_key,
					  lease_until_ns=excluded.lease_until_ns, lease_token=excluded.lease_token,
					  next_attempt_at_ns=excluded.next_attempt_at_ns, error_text=excluded.error_text,
					  error_trace=excluded.error_trace, updated_at_ns=excluded.updated_at_ns`,
					in.FlowID, in.MessageID, ch.NodeID, ch.NodeKind, ch.NodeSeq, ch.Status,
					qState, ch.OrderingKey, leaseUntil, leaseTok, nextAtt, ch.ErrorText, ch.ErrorTrace, nowNs); err != nil {
					return err
				}
				if err := s.storeNodeArtifacts(ctx, tx, in.FlowID, in.MessageID, in.Preset, ch); err != nil {
					return err
				}
				if ch.NodeKind == string(flows.NodeOutput) {
					switch ch.Status {
					case StatusFiltered:
						deltaFiltered++
					case StatusQueued:
						deltaQueued++
					case StatusError:
						deltaErrored++
					}
				}
			}

			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "commit_t2_failed", "commit fanout T2", err)
	}
	s.addFlowStats(in.FlowID, 0, deltaFiltered, deltaTransformed, deltaQueued, 0, deltaErrored, nowNs)
	return nil
}

func (s *Store) storeNodeArtifacts(ctx context.Context, tx *sql.Tx, flowID string, msgID int64, preset flows.StoragePreset, node NodeOutcome) error {
	for _, c := range node.Content {
		if !shouldStoreStage(preset, c.Stage) {
			continue
		}
		payloadVal, err := s.sealLiveBytes("live_content", flowID, msgID, node.NodeID, c.Stage, c.Payload)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO live_content(flow_id, message_id, node_id, stage, data_type, payload)
			VALUES(?, ?, ?, ?, ?, ?)
			ON CONFLICT(flow_id, message_id, node_id, stage) DO UPDATE SET data_type=excluded.data_type, payload=excluded.payload`,
			flowID, msgID, node.NodeID, c.Stage, c.DataType, payloadVal); err != nil {
			return err
		}
	}
	if preset != flows.PresetDisabled {
		for kind, m := range node.Maps {
			if len(m) == 0 {
				continue
			}
			b, err := json.Marshal(m)
			if err != nil {
				return err
			}
			mapVal, err := s.sealLiveMapJSON(flowID, msgID, node.NodeID, kind, b)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO live_maps(flow_id, message_id, node_id, map_kind, data_json)
				VALUES(?, ?, ?, ?, ?)
				ON CONFLICT(flow_id, message_id, node_id, map_kind) DO UPDATE SET data_json=excluded.data_json`,
				flowID, msgID, node.NodeID, kind, mapVal); err != nil {
				return err
			}
		}
	}
	for k, v := range node.Metadata {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO live_metadata(flow_id, message_id, node_id, col_name, col_value)
			VALUES(?, ?, ?, ?, ?)
			ON CONFLICT(flow_id, message_id, node_id, col_name) DO UPDATE SET col_value=excluded.col_value`,
			flowID, msgID, node.NodeID, k, v); err != nil {
			return err
		}
	}
	return nil
}

func shouldStoreStage(preset flows.StoragePreset, stage string) bool {
	switch preset {
	case flows.PresetDisabled, flows.PresetMetadataOnly:
		return false
	case flows.PresetProduction:
		return stage == StageRaw || stage == StageEncoded || stage == StageSent || stage == StageResponse
	default: // development or empty default
		return true
	}
}

func deriveMessageStatus(src NodeOutcome, children []NodeOutcome) string {
	if src.Status == StatusError {
		return StatusError
	}
	if src.Status == StatusFiltered {
		return StatusFiltered
	}
	hasErr, hasQueued, hasSent := false, false, false
	for _, ch := range children {
		switch ch.Status {
		case StatusError:
			hasErr = true
		case StatusQueued:
			hasQueued = true
		case StatusSent:
			hasSent = true
		}
	}
	if hasErr {
		return StatusError
	}
	if hasQueued {
		return StatusQueued
	}
	if hasSent {
		return StatusSent
	}
	return StatusTransformed
}

// QueuedItem represents a leased destination delivery task.
type QueuedItem struct {
	FlowID       string
	MessageID    int64
	NodeID       string
	OrderingKey  string
	LeaseToken   string
	SendAttempts int
	DataType     string
	Payload      []byte
}

// PausedOrderingKey describes an entity key halted by poison-message pause_key policy.
type PausedOrderingKey struct {
	FlowID      string `json:"flow_id"`
	NodeID      string `json:"node_id"`
	OrderingKey string `json:"ordering_key"`
	MessageID   int64  `json:"message_id"`
	Reason      string `json:"reason,omitempty"`
	PausedAtNs  int64  `json:"paused_at_ns"`
}

// ClaimReady optimistically claims up to limit READY items for nodeID whose next_attempt_at_ns <= nowNs,
// enforcing strict per-entity FIFO ordering when ordering_key is non-empty.
func (s *Store) ClaimReady(ctx context.Context, flowID, nodeID string, now time.Time, leaseDur time.Duration, limit int) ([]QueuedItem, error) {
	if limit <= 0 {
		limit = 1
	}
	if leaseDur <= 0 {
		leaseDur = 90 * time.Second
	}
	nowNs := now.UnixNano()
	leaseUntilNs := now.Add(leaseDur).UnixNano()
	scanLimit := limit * 16
	if scanLimit < 64 {
		scanLimit = 64
	}

	var claimed []QueuedItem
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `
				SELECT message_id, send_attempts, ordering_key
				FROM live_node_messages
				WHERE flow_id=? AND node_id=? AND queue_state='READY' AND COALESCE(next_attempt_at_ns, 0) <= ?
				ORDER BY next_attempt_at_ns ASC, message_id ASC
				LIMIT ?`,
				flowID, nodeID, nowNs, scanLimit)
			if err != nil {
				return err
			}
			type cand struct {
				id       int64
				attempts int
				ordKey   string
			}
			var cands []cand
			for rows.Next() {
				var c cand
				if err := rows.Scan(&c.id, &c.attempts, &c.ordKey); err != nil {
					_ = rows.Close()
					return err
				}
				cands = append(cands, c)
			}
			if err := rows.Close(); err != nil {
				return err
			}

			claimedKeys := make(map[string]struct{}, limit)
			for _, c := range cands {
				if len(claimed) >= limit {
					break
				}
				if c.ordKey != "" {
					if _, dup := claimedKeys[c.ordKey]; dup {
						continue
					}
					var pausedCnt int
					if err := tx.QueryRowContext(ctx, `
						SELECT COUNT(*) FROM live_ordering_paused_keys
						WHERE flow_id=? AND node_id=? AND ordering_key=?`,
						flowID, nodeID, c.ordKey).Scan(&pausedCnt); err != nil {
						return err
					}
					if pausedCnt > 0 {
						continue
					}
					var headBlkCnt int
					if err := tx.QueryRowContext(ctx, `
						SELECT COUNT(*) FROM live_node_messages
						WHERE flow_id=? AND node_id=? AND ordering_key=?
						  AND (queue_state='SENDING' OR (queue_state='READY' AND message_id < ?))`,
						flowID, nodeID, c.ordKey, c.id).Scan(&headBlkCnt); err != nil {
						return err
					}
					if headBlkCnt > 0 {
						continue
					}
				}
				tok, err := s.idg.New()
				if err != nil {
					return err
				}
				res, err := tx.ExecContext(ctx, `
					UPDATE live_node_messages
					SET queue_state='SENDING', lease_token=?, lease_until_ns=?, send_attempts=send_attempts+1, updated_at_ns=?
					WHERE flow_id=? AND message_id=? AND node_id=? AND queue_state='READY'`,
					tok.String(), leaseUntilNs, nowNs, flowID, c.id, nodeID)
				if err != nil {
					return err
				}
				aff, _ := res.RowsAffected()
				if aff != 1 {
					continue
				}
				if c.ordKey != "" {
					claimedKeys[c.ordKey] = struct{}{}
				}
				var dt string
				var payload []byte
				err = tx.QueryRowContext(ctx, `
					SELECT data_type, payload FROM live_content
					WHERE flow_id=? AND message_id=? AND node_id=? AND stage=?`,
					flowID, c.id, nodeID, StageEncoded).Scan(&dt, &payload)
				if errors.Is(err, sql.ErrNoRows) {
					dt = "raw"
					payload = nil
				} else if err != nil {
					return err
				} else {
					payload, err = s.openLiveBytes("live_content", flowID, c.id, nodeID, StageEncoded, payload)
					if err != nil {
						return err
					}
				}
				claimed = append(claimed, QueuedItem{
					FlowID:       flowID,
					MessageID:    c.id,
					NodeID:       nodeID,
					OrderingKey:  c.ordKey,
					LeaseToken:   tok.String(),
					SendAttempts: c.attempts + 1,
					DataType:     dt,
					Payload:      payload,
				})
			}
			return nil
		},
	})
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "claim_ready_failed", "claim queued node items", err)
	}
	return claimed, nil
}

// OutcomeInput records completion, retry, or terminal error for a claimed queue item.
type OutcomeInput struct {
	FlowID        string
	MessageID     int64
	NodeID        string
	OrderingKey   string
	PoisonPolicy  string
	LeaseToken    string
	Status        string // SENT | QUEUED (retry) | ERROR
	NextAttemptNs int64
	ErrorText     string
	Preset        flows.StoragePreset
	Content       []ContentItem
}

// RecordOutcome persists an output delivery result only if LeaseToken still owns the row.
func (s *Store) RecordOutcome(ctx context.Context, in OutcomeInput) (bool, error) {
	nowNs := s.clk.Now().UnixNano()
	var applied bool
	var dSent, dErr, dQueued int64

	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: in.FlowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			applied = false
			dSent, dErr, dQueued = 0, 0, 0
			var qState, leaseTok sql.NullString
			var nextAtt sql.NullInt64
			if in.Status == StatusQueued {
				qState = sql.NullString{String: QueueReady, Valid: true}
				nextAtt = sql.NullInt64{Int64: in.NextAttemptNs, Valid: true}
			}
			res, err := tx.ExecContext(ctx, `
				UPDATE live_node_messages
				SET status=?, queue_state=?, lease_token=?, lease_until_ns=NULL, next_attempt_at_ns=?, error_text=?, updated_at_ns=?
				WHERE flow_id=? AND message_id=? AND node_id=? AND lease_token=?`,
				in.Status, qState, leaseTok, nextAtt, in.ErrorText, nowNs,
				in.FlowID, in.MessageID, in.NodeID, in.LeaseToken)
			if err != nil {
				return err
			}
			aff, _ := res.RowsAffected()
			if aff != 1 {
				applied = false
				return nil
			}
			applied = true

			for _, c := range in.Content {
				if !shouldStoreStage(in.Preset, c.Stage) {
					continue
				}
				payloadVal, err := s.sealLiveBytes("live_content", in.FlowID, in.MessageID, in.NodeID, c.Stage, c.Payload)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO live_content(flow_id, message_id, node_id, stage, data_type, payload)
					VALUES(?, ?, ?, ?, ?, ?)
					ON CONFLICT(flow_id, message_id, node_id, stage) DO UPDATE SET data_type=excluded.data_type, payload=excluded.payload`,
					in.FlowID, in.MessageID, in.NodeID, c.Stage, c.DataType, payloadVal); err != nil {
					return err
				}
			}

			if in.Status == StatusError && in.OrderingKey != "" &&
				(in.PoisonPolicy == "" || strings.EqualFold(in.PoisonPolicy, flows.PoisonPauseKey)) {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO live_ordering_paused_keys(flow_id, node_id, ordering_key, message_id, reason, paused_at_ns)
					VALUES(?, ?, ?, ?, ?, ?)
					ON CONFLICT(flow_id, node_id, ordering_key) DO UPDATE SET
					  message_id=excluded.message_id, reason=excluded.reason, paused_at_ns=excluded.paused_at_ns`,
					in.FlowID, in.NodeID, in.OrderingKey, in.MessageID, in.ErrorText, nowNs); err != nil {
					return err
				}
			}

			// Recompute message envelope status
			if err := refreshEnvelopeStatusTx(ctx, tx, in.FlowID, in.MessageID); err != nil {
				return err
			}

			switch in.Status {
			case StatusSent:
				dSent = 1
				dQueued = -1
			case StatusError:
				dErr = 1
				dQueued = -1
			}
			return nil
		},
	})
	if err != nil {
		return false, errs.Wrap(errs.KindInternal, "record_outcome_failed", "record output delivery outcome", err)
	}
	if applied && (dSent != 0 || dErr != 0) {
		s.addFlowStats(in.FlowID, 0, 0, 0, dQueued, dSent, dErr, nowNs)
	}
	return applied, nil
}

func refreshEnvelopeStatusTx(ctx context.Context, tx *sql.Tx, flowID string, msgID int64) error {
	rows, err := tx.QueryContext(ctx, "SELECT node_kind, status FROM live_node_messages WHERE flow_id=? AND message_id=?", flowID, msgID)
	if err != nil {
		return err
	}
	defer rows.Close()

	hasErr, hasQueued, hasSent, hasFiltered := false, false, false, false
	for rows.Next() {
		var kind, st string
		if err := rows.Scan(&kind, &st); err != nil {
			return err
		}
		switch st {
		case StatusError:
			hasErr = true
		case StatusQueued:
			hasQueued = true
		case StatusSent:
			hasSent = true
		case StatusFiltered:
			hasFiltered = true
		}
	}
	status := StatusTransformed
	switch {
	case hasErr:
		status = StatusError
	case hasQueued:
		status = StatusQueued
	case hasSent:
		status = StatusSent
	case hasFiltered:
		status = StatusFiltered
	}
	_, err = tx.ExecContext(ctx, "UPDATE live_messages SET status=? WHERE flow_id=? AND message_id=?", status, flowID, msgID)
	return err
}

// ReapExpiredLeases returns stuck SENDING rows whose lease_until_ns <= now to READY.
func (s *Store) ReapExpiredLeases(ctx context.Context, flowID string, now time.Time) (int64, error) {
	nowNs := now.UnixNano()
	var count int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE live_node_messages
				SET queue_state='READY', lease_token=NULL, lease_until_ns=NULL,
				    error_text=CASE WHEN error_text='' THEN 'lease expired' ELSE error_text END,
				    updated_at_ns=?
				WHERE flow_id=? AND queue_state='SENDING' AND COALESCE(lease_until_ns, 0) <= ?`,
				nowNs, flowID, nowNs)
			if err != nil {
				return err
			}
			count, _ = res.RowsAffected()
			return nil
		},
	})
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "reap_leases_failed", "reap expired queue leases", err)
	}
	return count, nil
}

// RetryNode re-queues an ERROR or SENT output node row immediately (`next_attempt_at_ns = now`).
func (s *Store) RetryNode(ctx context.Context, flowID string, msgID int64, nodeID string) error {
	nowNs := s.clk.Now().UnixNano()
	var notFound bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var ordKey string
			err := tx.QueryRowContext(ctx, `
				SELECT ordering_key FROM live_node_messages
				WHERE flow_id=? AND message_id=? AND node_id=? AND node_kind='output'`,
				flowID, msgID, nodeID).Scan(&ordKey)
			if errors.Is(err, sql.ErrNoRows) {
				notFound = true
				return nil
			}
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE live_node_messages
				SET status='QUEUED', queue_state='READY', lease_token=NULL, lease_until_ns=NULL,
				    next_attempt_at_ns=?, resolved=0, updated_at_ns=?
				WHERE flow_id=? AND message_id=? AND node_id=? AND node_kind='output'`,
				nowNs, nowNs, flowID, msgID, nodeID); err != nil {
				return err
			}
			if ordKey != "" {
				if _, err := tx.ExecContext(ctx, `
					DELETE FROM live_ordering_paused_keys WHERE flow_id=? AND node_id=? AND ordering_key=?`,
					flowID, nodeID, ordKey); err != nil {
					return err
				}
			}
			return refreshEnvelopeStatusTx(ctx, tx, flowID, msgID)
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "retry_node_failed", "retry output node message", err)
	}
	if notFound {
		return errs.New(errs.KindNotFound, "node_message_not_found", fmt.Sprintf("output node %q for message %d not found", nodeID, msgID))
	}
	return nil
}

// ResolveNode marks a failed node resolved (`resolved = 1`) and unblocks any paused ordering key.
func (s *Store) ResolveNode(ctx context.Context, flowID string, msgID int64, nodeID string) error {
	nowNs := s.clk.Now().UnixNano()
	var notFound bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var ordKey string
			err := tx.QueryRowContext(ctx, `
				SELECT ordering_key FROM live_node_messages
				WHERE flow_id=? AND message_id=? AND node_id=?`,
				flowID, msgID, nodeID).Scan(&ordKey)
			if errors.Is(err, sql.ErrNoRows) {
				notFound = true
				return nil
			}
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE live_node_messages SET resolved=1, queue_state=NULL, updated_at_ns=?
				WHERE flow_id=? AND message_id=? AND node_id=?`,
				nowNs, flowID, msgID, nodeID); err != nil {
				return err
			}
			if ordKey != "" {
				if _, err := tx.ExecContext(ctx, `
					DELETE FROM live_ordering_paused_keys WHERE flow_id=? AND node_id=? AND ordering_key=?`,
					flowID, nodeID, ordKey); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "resolve_node_failed", "resolve node message", err)
	}
	if notFound {
		return errs.New(errs.KindNotFound, "node_message_not_found", fmt.Sprintf("node %q for message %d not found", nodeID, msgID))
	}
	return nil
}

// ListPausedOrderingKeys lists all entity keys halted by poison_policy=pause_key.
func (s *Store) ListPausedOrderingKeys(ctx context.Context, flowID, nodeID string) ([]PausedOrderingKey, error) {
	q := "SELECT flow_id, node_id, ordering_key, message_id, reason, paused_at_ns FROM live_ordering_paused_keys WHERE flow_id=?"
	args := []any{flowID}
	if nodeID != "" {
		q += " AND node_id=?"
		args = append(args, nodeID)
	}
	q += " ORDER BY paused_at_ns ASC"
	rows, err := s.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_paused_keys_failed", "list paused ordering keys", err)
	}
	defer rows.Close()
	var out []PausedOrderingKey
	for rows.Next() {
		var p PausedOrderingKey
		if err := rows.Scan(&p.FlowID, &p.NodeID, &p.OrderingKey, &p.MessageID, &p.Reason, &p.PausedAtNs); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ResumeOrderingKey clears a paused ordering key lock so queued messages for that entity can advance.
func (s *Store) ResumeOrderingKey(ctx context.Context, flowID, nodeID, orderingKey string) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				DELETE FROM live_ordering_paused_keys WHERE flow_id=? AND node_id=? AND ordering_key=?`,
				flowID, nodeID, orderingKey)
			return err
		},
	})
}

// LoadRawForReprocess loads RAW payload and stored sourceMap for reprocessing a message through the Flow DAG.
func (s *Store) LoadRawForReprocess(ctx context.Context, flowID string, msgID int64) (string, []byte, map[string]string, error) {
	var srcNode, dataType string
	var payload []byte
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT c.node_id, c.data_type, c.payload
		FROM live_messages m
		JOIN live_content c ON c.flow_id=m.flow_id AND c.message_id=m.message_id AND c.node_id=m.source_node_id AND c.stage='RAW'
		WHERE m.flow_id=? AND m.message_id=?`,
		flowID, msgID).Scan(&srcNode, &dataType, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil, errs.New(errs.KindNotFound, "raw_content_not_found", fmt.Sprintf("RAW payload for message %d not stored", msgID))
	}
	if err != nil {
		return "", nil, nil, errs.Wrap(errs.KindInternal, "load_raw_failed", "load raw content for reprocess", err)
	}
	payload, err = s.openLiveBytes("live_content", flowID, msgID, srcNode, StageRaw, payload)
	if err != nil {
		return "", nil, nil, err
	}

	var srcJSON string
	srcMap := make(map[string]string)
	if err := s.db.Reader().QueryRowContext(ctx, `
		SELECT data_json FROM live_maps WHERE flow_id=? AND message_id=? AND node_id=? AND map_kind='source'`,
		flowID, msgID, srcNode).Scan(&srcJSON); err == nil && srcJSON != "" {
		decJSON, decErr := s.openLiveMapJSON(flowID, msgID, srcNode, "source", srcJSON)
		if decErr != nil {
			return "", nil, nil, decErr
		}
		_ = json.Unmarshal([]byte(decJSON), &srcMap)
	}
	_ = dataType
	return srcNode, payload, srcMap, nil
}

// MessageSummary is returned in paginated message browser queries.
type MessageSummary struct {
	FlowID       string            `json:"flow_id"`
	MessageID    int64             `json:"message_id"`
	ReceivedAtNs int64             `json:"received_at_ns"`
	MessageType  string            `json:"message_type"`
	Status       string            `json:"status"`
	ErrorSummary string            `json:"error_summary,omitempty"`
	SourceNodeID string            `json:"source_node_id"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// ListFilter filters live message searches.
type ListFilter struct {
	FlowID      string
	Status      string
	MessageType string
	MetaKey     string
	MetaValue   string
	AfterID     int64
	Limit       int
}

// ListMessages queries paginated live messages with optional status, message_type, and metadata filters.
func (s *Store) ListMessages(ctx context.Context, f ListFilter) ([]MessageSummary, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	var args []any
	var where []string
	if f.FlowID != "" {
		where = append(where, "m.flow_id=?")
		args = append(args, f.FlowID)
	}
	if f.Status != "" {
		where = append(where, "m.status=?")
		args = append(args, f.Status)
	}
	if f.MessageType != "" {
		where = append(where, "m.message_type=?")
		args = append(args, f.MessageType)
	}
	if f.AfterID > 0 {
		where = append(where, "m.message_id < ?")
		args = append(args, f.AfterID)
	}
	joinMeta := ""
	if f.MetaKey != "" {
		joinMeta = "JOIN live_metadata md ON md.flow_id=m.flow_id AND md.message_id=m.message_id AND md.col_name=? AND md.col_value=?"
		args = append([]any{f.MetaKey, f.MetaValue}, args...)
	}

	q := "SELECT DISTINCT m.flow_id, m.message_id, m.received_at_ns, m.message_type, m.status, m.error_summary, m.source_node_id FROM live_messages m " + joinMeta
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY m.message_id DESC LIMIT ?"
	args = append(args, f.Limit)

	rows, err := s.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_messages_failed", "query live messages", err)
	}
	defer rows.Close()

	var out []MessageSummary
	for rows.Next() {
		var ms MessageSummary
		if err := rows.Scan(&ms.FlowID, &ms.MessageID, &ms.ReceivedAtNs, &ms.MessageType, &ms.Status, &ms.ErrorSummary, &ms.SourceNodeID); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "scan_message_failed", "scan message row", err)
		}
		out = append(out, ms)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Metadata, _ = s.loadMetadata(ctx, out[i].FlowID, out[i].MessageID, out[i].SourceNodeID)
	}
	return out, nil
}

func (s *Store) loadMetadata(ctx context.Context, flowID string, msgID int64, nodeID string) (map[string]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT col_name, col_value FROM live_metadata WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

// NodeDetail describes one node execution row and optional payload stages.
type NodeDetail struct {
	NodeID       string                       `json:"node_id"`
	NodeKind     string                       `json:"node_kind"`
	NodeSeq      int                          `json:"node_seq"`
	Status       string                       `json:"status"`
	QueueState   string                       `json:"queue_state,omitempty"`
	OrderingKey  string                       `json:"ordering_key,omitempty"`
	SendAttempts int                          `json:"send_attempts"`
	ErrorText    string                       `json:"error_text,omitempty"`
	ErrorTrace   string                       `json:"error_trace,omitempty"`
	Resolved     bool                         `json:"resolved"`
	UpdatedAtNs  int64                        `json:"updated_at_ns"`
	Metadata     map[string]string            `json:"metadata,omitempty"`
	Maps         map[string]map[string]any    `json:"maps,omitempty"`
	Content      map[string]ContentPayloadDTO `json:"content,omitempty"`
}

// ContentPayloadDTO serializes one stage payload for Message Browser inspection.
type ContentPayloadDTO struct {
	DataType string `json:"data_type"`
	Payload  string `json:"payload"`
}

// MessageDetail returns complete message metadata, node execution graph, and optional PHI payloads.
type MessageDetail struct {
	Envelope MessageSummary `json:"envelope"`
	Nodes    []NodeDetail   `json:"nodes"`
}

// GetMessageDetail retrieves a message and all its visited node rows (with PHI content only when includeContent is true).
func (s *Store) GetMessageDetail(ctx context.Context, flowID string, msgID int64, includeContent bool) (*MessageDetail, error) {
	var env MessageSummary
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT flow_id, message_id, received_at_ns, message_type, status, error_summary, source_node_id
		FROM live_messages WHERE flow_id=? AND message_id=?`,
		flowID, msgID).Scan(&env.FlowID, &env.MessageID, &env.ReceivedAtNs, &env.MessageType, &env.Status, &env.ErrorSummary, &env.SourceNodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errs.New(errs.KindNotFound, "message_not_found", fmt.Sprintf("message %d not found in flow %q", msgID, flowID))
	}
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "get_message_failed", "load message envelope", err)
	}

	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT node_id, node_kind, node_seq, status, COALESCE(queue_state, ''), COALESCE(ordering_key, ''), send_attempts, error_text, error_trace, resolved, updated_at_ns
		FROM live_node_messages WHERE flow_id=? AND message_id=? ORDER BY node_seq ASC, node_id ASC`,
		flowID, msgID)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "get_message_nodes_failed", "load node rows", err)
	}
	defer rows.Close()

	var nodes []NodeDetail
	for rows.Next() {
		var nd NodeDetail
		var resInt int
		if err := rows.Scan(&nd.NodeID, &nd.NodeKind, &nd.NodeSeq, &nd.Status, &nd.QueueState, &nd.OrderingKey, &nd.SendAttempts, &nd.ErrorText, &nd.ErrorTrace, &resInt, &nd.UpdatedAtNs); err != nil {
			return nil, err
		}
		nd.Resolved = resInt != 0
		nd.Metadata, _ = s.loadMetadata(ctx, flowID, msgID, nd.NodeID)
		nd.Maps, _ = s.loadMaps(ctx, flowID, msgID, nd.NodeID)
		if includeContent {
			nd.Content, _ = s.loadContent(ctx, flowID, msgID, nd.NodeID)
		}
		nodes = append(nodes, nd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	env.Metadata, _ = s.loadMetadata(ctx, flowID, msgID, env.SourceNodeID)
	return &MessageDetail{Envelope: env, Nodes: nodes}, nil
}

func (s *Store) loadMaps(ctx context.Context, flowID string, msgID int64, nodeID string) (map[string]map[string]any, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT map_kind, data_json FROM live_maps WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]map[string]any)
	for rows.Next() {
		var kind, raw string
		if err := rows.Scan(&kind, &raw); err != nil {
			return nil, err
		}
		decRaw, decErr := s.openLiveMapJSON(flowID, msgID, nodeID, kind, raw)
		if decErr != nil {
			return nil, decErr
		}
		var m map[string]any
		if json.Unmarshal([]byte(decRaw), &m) == nil {
			out[kind] = m
		}
	}
	return out, rows.Err()
}

func (s *Store) loadContent(ctx context.Context, flowID string, msgID int64, nodeID string) (map[string]ContentPayloadDTO, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT stage, data_type, payload FROM live_content WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]ContentPayloadDTO)
	for rows.Next() {
		var stage, dt string
		var payload []byte
		if err := rows.Scan(&stage, &dt, &payload); err != nil {
			return nil, err
		}
		decPayload, decErr := s.openLiveBytes("live_content", flowID, msgID, nodeID, stage, payload)
		if decErr != nil {
			return nil, decErr
		}
		out[stage] = ContentPayloadDTO{DataType: dt, Payload: string(decPayload)}
	}
	return out, rows.Err()
}

const statsHistoryWindowSec = 60

// StatsBucket captures per-second message counts for live throughput graphs.
type StatsBucket struct {
	TsNs     int64 `json:"ts_ns"`
	Received int64 `json:"received"`
	Filtered int64 `json:"filtered"`
	Sent     int64 `json:"sent"`
	Errored  int64 `json:"errored"`
}

// FlowStats returns in-memory live or lifetime counters for flowID.
type FlowStats struct {
	FlowID      string `json:"flow_id"`
	Received    int64  `json:"received"`
	Filtered    int64  `json:"filtered"`
	Transformed int64  `json:"transformed"`
	Queued      int64  `json:"queued"`
	Sent        int64  `json:"sent"`
	Errored     int64  `json:"errored"`
	UpdatedAtNs int64  `json:"updated_at_ns"`
}

func (s *Store) loadLifetimeStats(ctx context.Context) {
	if s == nil || s.db == nil || s.db.Reader() == nil {
		return
	}
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT flow_id, received, filtered, transformed, queued, sent, errored, updated_at_ns
		FROM flow_stats
	`)
	if err != nil {
		return
	}
	defer rows.Close()
	loaded := make(map[string]FlowStats)
	for rows.Next() {
		var fs FlowStats
		if scanErr := rows.Scan(
			&fs.FlowID, &fs.Received, &fs.Filtered, &fs.Transformed,
			&fs.Queued, &fs.Sent, &fs.Errored, &fs.UpdatedAtNs,
		); scanErr != nil {
			continue
		}
		if fs.Queued < 0 {
			fs.Queued = 0
		}
		loaded[fs.FlowID] = fs
	}
	if len(loaded) > 0 {
		s.statsMu.Lock()
		for k, v := range loaded {
			s.lifetimeStats[k] = v
		}
		s.statsMu.Unlock()
	}
}

func (s *Store) addFlowStats(flowID string, dReceived, dFiltered, dTransformed, dQueued, dSent, dErrored, nowNs int64) {
	if s == nil || flowID == "" {
		return
	}
	s.statsMu.Lock()
	if s.stats == nil {
		s.stats = make(map[string]FlowStats)
	}
	if s.lifetimeStats == nil {
		s.lifetimeStats = make(map[string]FlowStats)
	}
	if s.dirtyLifetime == nil {
		s.dirtyLifetime = make(map[string]bool)
	}
	if s.history == nil {
		s.history = make(map[string][]StatsBucket)
	}

	fs := s.stats[flowID]
	fs.FlowID = flowID
	fs.Received += dReceived
	fs.Filtered += dFiltered
	fs.Transformed += dTransformed
	fs.Queued += dQueued
	if fs.Queued < 0 {
		fs.Queued = 0
	}
	fs.Sent += dSent
	fs.Errored += dErrored
	fs.UpdatedAtNs = nowNs
	s.stats[flowID] = fs

	lf := s.lifetimeStats[flowID]
	lf.FlowID = flowID
	lf.Received += dReceived
	lf.Filtered += dFiltered
	lf.Transformed += dTransformed
	lf.Queued += dQueued
	if lf.Queued < 0 {
		lf.Queued = 0
	}
	lf.Sent += dSent
	lf.Errored += dErrored
	lf.UpdatedAtNs = nowNs
	s.lifetimeStats[flowID] = lf
	s.dirtyLifetime[flowID] = true

	if dReceived != 0 || dFiltered != 0 || dSent != 0 || dErrored != 0 {
		sec := nowNs / int64(time.Second)
		bucketTs := sec * int64(time.Second)
		cutoffTs := (sec - statsHistoryWindowSec + 1) * int64(time.Second)
		hist := s.history[flowID]
		if n := len(hist); n > 0 && hist[n-1].TsNs == bucketTs {
			hist[n-1].Received += dReceived
			hist[n-1].Filtered += dFiltered
			hist[n-1].Sent += dSent
			hist[n-1].Errored += dErrored
		} else {
			hist = append(hist, StatsBucket{
				TsNs:     bucketTs,
				Received: dReceived,
				Filtered: dFiltered,
				Sent:     dSent,
				Errored:  dErrored,
			})
		}
		drop := 0
		for drop < len(hist) && hist[drop].TsNs < cutoffTs {
			drop++
		}
		if drop > 0 {
			hist = append([]StatsBucket(nil), hist[drop:]...)
		} else if len(hist) > statsHistoryWindowSec {
			hist = append([]StatsBucket(nil), hist[len(hist)-statsHistoryWindowSec:]...)
		}
		s.history[flowID] = hist
	}
	s.statsMu.Unlock()
}

// ResetLiveFlowStats clears live counters and the rolling 60s history for flowID
// while preserving cumulative lifetime statistics.
func (s *Store) ResetLiveFlowStats(flowID string) {
	if s == nil || flowID == "" {
		return
	}
	s.statsMu.Lock()
	if s.stats != nil {
		delete(s.stats, flowID)
	}
	if s.history != nil {
		delete(s.history, flowID)
	}
	s.statsMu.Unlock()
}

// GetFlowStatsSnapshot returns live flow counters purely from memory (zeroed if no traffic yet).
func (s *Store) GetFlowStatsSnapshot(flowID string) FlowStats {
	fs := FlowStats{FlowID: flowID}
	if s == nil {
		return fs
	}
	s.statsMu.RLock()
	if cur, ok := s.stats[flowID]; ok {
		fs = cur
	}
	s.statsMu.RUnlock()
	return fs
}

// GetLifetimeFlowStatsSnapshot returns cumulative lifetime counters purely from memory.
func (s *Store) GetLifetimeFlowStatsSnapshot(flowID string) FlowStats {
	fs := FlowStats{FlowID: flowID}
	if s == nil {
		return fs
	}
	s.statsMu.RLock()
	if cur, ok := s.lifetimeStats[flowID]; ok {
		fs = cur
	}
	s.statsMu.RUnlock()
	return fs
}

// GetFlowStatsHistory returns a copy of rolling 60-second per-second throughput buckets for flowID.
func (s *Store) GetFlowStatsHistory(flowID string) []StatsBucket {
	if s == nil || flowID == "" {
		return nil
	}
	nowSec := s.clk.Now().UnixNano() / int64(time.Second)
	cutoffTs := (nowSec - statsHistoryWindowSec + 1) * int64(time.Second)
	s.statsMu.RLock()
	hist := s.history[flowID]
	if len(hist) == 0 {
		s.statsMu.RUnlock()
		return nil
	}
	var out []StatsBucket
	for _, b := range hist {
		if b.TsNs >= cutoffTs {
			out = append(out, b)
		}
	}
	s.statsMu.RUnlock()
	return out
}

// FlushLifetimeStats persists dirty cumulative lifetime counters to flow_stats in a single low-priority batch.
func (s *Store) FlushLifetimeStats(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.statsMu.Lock()
	if len(s.dirtyLifetime) == 0 {
		s.statsMu.Unlock()
		return nil
	}
	batch := make([]FlowStats, 0, len(s.dirtyLifetime))
	for fid := range s.dirtyLifetime {
		if fs, ok := s.lifetimeStats[fid]; ok {
			batch = append(batch, fs)
		}
		delete(s.dirtyLifetime, fid)
	}
	s.statsMu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_stats",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, fs := range batch {
				if _, qErr := tx.ExecContext(ctx, `
					INSERT INTO flow_stats(flow_id, received, filtered, transformed, queued, sent, errored, updated_at_ns)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(flow_id) DO UPDATE SET
						received = excluded.received,
						filtered = excluded.filtered,
						transformed = excluded.transformed,
						queued = excluded.queued,
						sent = excluded.sent,
						errored = excluded.errored,
						updated_at_ns = excluded.updated_at_ns
				`, fs.FlowID, fs.Received, fs.Filtered, fs.Transformed, fs.Queued, fs.Sent, fs.Errored, fs.UpdatedAtNs); qErr != nil {
					return qErr
				}
			}
			return nil
		},
	})
	if err != nil {
		s.statsMu.Lock()
		if s.dirtyLifetime == nil {
			s.dirtyLifetime = make(map[string]bool)
		}
		for _, fs := range batch {
			s.dirtyLifetime[fs.FlowID] = true
		}
		s.statsMu.Unlock()
		return err
	}
	return nil
}

// AllFlowStats returns a shallow copy of all in-memory flow counters.
func (s *Store) AllFlowStats() map[string]FlowStats {
	out := make(map[string]FlowStats)
	if s == nil {
		return out
	}
	s.statsMu.RLock()
	for k, v := range s.stats {
		out[k] = v
	}
	s.statsMu.RUnlock()
	return out
}

// GetFlowStats returns flow counters purely from memory (zeroed if no traffic yet).
func (s *Store) GetFlowStats(_ context.Context, flowID string) (FlowStats, error) {
	return s.GetFlowStatsSnapshot(flowID), nil
}

// Library represents a versioned, publishable Lua code library (docs/spec/libraries.md).
type Library struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	DraftCode        string `json:"draft_code"`
	DraftVersion     int    `json:"draft_version"`
	PublishedVersion int    `json:"published_version"`
	PublishedCode    string `json:"published_code,omitempty"`
	PublishedHash    string `json:"published_hash,omitempty"`
	UpdatedAtNs      int64  `json:"updated_at_ns"`
}

// CreateLibrary inserts a new draft library.
func (s *Store) CreateLibrary(ctx context.Context, name, description, draftCode string) (*Library, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errs.New(errs.KindValidation, "invalid_library_name", "library name must not be empty")
	}
	id, err := s.idg.New()
	if err != nil {
		return nil, err
	}
	nowNs := s.clk.Now().UnixNano()
	lib := &Library{
		ID:           id.String(),
		Name:         name,
		Description:  description,
		DraftCode:    draftCode,
		DraftVersion: 1,
		UpdatedAtNs:  nowNs,
	}
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_control",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO libraries(id, name, description, draft_code, draft_version, updated_at_ns)
				VALUES(?, ?, ?, ?, 1, ?)`,
				lib.ID, lib.Name, lib.Description, lib.DraftCode, lib.UpdatedAtNs)
			return err
		},
	})
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, errs.New(errs.KindConflict, "library_exists", fmt.Sprintf("library %q already exists", name))
		}
		return nil, errs.Wrap(errs.KindInternal, "create_library_failed", "create library", err)
	}
	return lib, nil
}

// UpdateLibrary saves draft changes and increments draft_version.
func (s *Store) UpdateLibrary(ctx context.Context, id, description, draftCode string) (*Library, error) {
	nowNs := s.clk.Now().UnixNano()
	var notFound bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_control",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE libraries SET description=?, draft_code=?, draft_version=draft_version+1, updated_at_ns=?
				WHERE id=?`, description, draftCode, nowNs, id)
			if err != nil {
				return err
			}
			aff, _ := res.RowsAffected()
			if aff == 0 {
				notFound = true
			}
			return nil
		},
	})
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "update_library_failed", "update library", err)
	}
	if notFound {
		return nil, errs.New(errs.KindNotFound, "library_not_found", fmt.Sprintf("library %q not found", id))
	}
	return s.GetLibrary(ctx, id)
}

// PublishLibrary freezes the current draft_code into immutable published_code with a SHA-256 hash.
func (s *Store) PublishLibrary(ctx context.Context, id string) (*Library, error) {
	nowNs := s.clk.Now().UnixNano()
	var notFound bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_control",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var draft string
			err := tx.QueryRowContext(ctx, "SELECT draft_code FROM libraries WHERE id=?", id).Scan(&draft)
			if errors.Is(err, sql.ErrNoRows) {
				notFound = true
				return nil
			}
			if err != nil {
				return err
			}
			sum := sha256.Sum256([]byte(draft))
			hash := hex.EncodeToString(sum[:])
			_, err = tx.ExecContext(ctx, `
				UPDATE libraries
				SET published_version=published_version+1, published_code=?, published_hash=?, updated_at_ns=?
				WHERE id=?`, draft, hash, nowNs, id)
			return err
		},
	})
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "publish_library_failed", "publish library", err)
	}
	if notFound {
		return nil, errs.New(errs.KindNotFound, "library_not_found", fmt.Sprintf("library %q not found", id))
	}
	return s.GetLibrary(ctx, id)
}

// GetLibrary retrieves one library by ID.
func (s *Store) GetLibrary(ctx context.Context, id string) (*Library, error) {
	var l Library
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, name, description, draft_code, draft_version, published_version, published_code, published_hash, updated_at_ns
		FROM libraries WHERE id=?`, id).
		Scan(&l.ID, &l.Name, &l.Description, &l.DraftCode, &l.DraftVersion, &l.PublishedVersion, &l.PublishedCode, &l.PublishedHash, &l.UpdatedAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errs.New(errs.KindNotFound, "library_not_found", fmt.Sprintf("library %q not found", id))
	}
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "get_library_failed", "get library", err)
	}
	return &l, nil
}

// ListLibraries returns all libraries ordered by name.
func (s *Store) ListLibraries(ctx context.Context) ([]Library, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, name, description, draft_code, draft_version, published_version, published_code, published_hash, updated_at_ns
		FROM libraries ORDER BY name ASC`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_libraries_failed", "list libraries", err)
	}
	defer rows.Close()
	var out []Library
	for rows.Next() {
		var l Library
		if err := rows.Scan(&l.ID, &l.Name, &l.Description, &l.DraftCode, &l.DraftVersion, &l.PublishedVersion, &l.PublishedCode, &l.PublishedHash, &l.UpdatedAtNs); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteLibrary removes a library by ID.
func (s *Store) DeleteLibrary(ctx context.Context, id string) error {
	var notFound bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_control",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, "DELETE FROM libraries WHERE id=?", id)
			if err != nil {
				return err
			}
			aff, _ := res.RowsAffected()
			if aff == 0 {
				notFound = true
			}
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "delete_library_failed", "delete library", err)
	}
	if notFound {
		return errs.New(errs.KindNotFound, "library_not_found", fmt.Sprintf("library %q not found", id))
	}
	return nil
}

// PublishedLibrarySources returns published libraries formatted for script.Engine.
func (s *Store) PublishedLibrarySources(ctx context.Context) (map[string]script.LibrarySource, error) {
	libs, err := s.ListLibraries(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]script.LibrarySource)
	for _, l := range libs {
		if l.PublishedVersion > 0 {
			out[l.Name] = script.LibrarySource{
				Name:    l.Name,
				Version: l.PublishedHash,
				Code:    l.PublishedCode,
			}
		}
	}
	return out, nil
}

// LookupTable represents a code-system lookup dictionary hot-swapped into scripts.
type LookupTable struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Entries     map[string]string `json:"entries"`
	UpdatedAtNs int64             `json:"updated_at_ns"`
}

// PutLookupTable inserts or updates a lookup table atomically.
func (s *Store) PutLookupTable(ctx context.Context, name, description string, entries map[string]string) (*LookupTable, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errs.New(errs.KindValidation, "invalid_lookup_name", "lookup table name must not be empty")
	}
	if entries == nil {
		entries = map[string]string{}
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "marshal_lookup_failed", "marshal lookup table", err)
	}
	nowNs := s.clk.Now().UnixNano()
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_control",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO lookup_tables(name, description, entries_json, updated_at_ns)
				VALUES(?, ?, ?, ?)
				ON CONFLICT(name) DO UPDATE SET description=excluded.description, entries_json=excluded.entries_json, updated_at_ns=excluded.updated_at_ns`,
				name, description, string(b), nowNs)
			return err
		},
	})
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "put_lookup_failed", "save lookup table", err)
	}
	return &LookupTable{Name: name, Description: description, Entries: entries, UpdatedAtNs: nowNs}, nil
}

// ListLookupTables returns all lookup tables ordered by name.
func (s *Store) ListLookupTables(ctx context.Context) ([]LookupTable, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT name, description, entries_json, updated_at_ns FROM lookup_tables ORDER BY name ASC`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_lookups_failed", "list lookup tables", err)
	}
	defer rows.Close()
	var out []LookupTable
	for rows.Next() {
		var lt LookupTable
		var raw string
		if err := rows.Scan(&lt.Name, &lt.Description, &raw, &lt.UpdatedAtNs); err != nil {
			return nil, err
		}
		lt.Entries = make(map[string]string)
		_ = json.Unmarshal([]byte(raw), &lt.Entries)
		out = append(out, lt)
	}
	return out, rows.Err()
}

// DeleteLookupTable removes a lookup table by name.
func (s *Store) DeleteLookupTable(ctx context.Context, name string) error {
	var notFound bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_control",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, "DELETE FROM lookup_tables WHERE name=?", name)
			if err != nil {
				return err
			}
			aff, _ := res.RowsAffected()
			if aff == 0 {
				notFound = true
			}
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "delete_lookup_failed", "delete lookup table", err)
	}
	if notFound {
		return errs.New(errs.KindNotFound, "lookup_not_found", fmt.Sprintf("lookup table %q not found", name))
	}
	return nil
}

// AllLookupMaps converts stored lookup tables into `table -> key -> value` maps for script.LookupStore.Swap.
func (s *Store) AllLookupMaps(ctx context.Context) (map[string]map[string]string, error) {
	tables, err := s.ListLookupTables(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]string, len(tables))
	for _, t := range tables {
		out[t.Name] = t.Entries
	}
	return out, nil
}

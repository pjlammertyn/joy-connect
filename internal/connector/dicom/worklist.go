// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	DefaultWorklistExpiry     = 7 * 24 * time.Hour
	DefaultWorklistMaxResults = 500
)

// WorklistItem represents a scheduled Modality Worklist entry persisted in SQLite dicom_worklist.
type WorklistItem struct {
	FlowID          string
	ItemKey         string
	DatasetJSON     string
	PatientID       string
	AccessionNumber string
	Modality        string
	StationAE       string
	SPSStartTS      string
	Status          string
	UpdatedAtNs     int64
	ExpiresAtNs     int64
}

// WorklistStore persists and queries Modality Worklist items in SQLite.
type WorklistStore struct {
	db    *sqlite.Store
	clock clock.Clock
}

// NewWorklistStore creates a SQLite-backed Modality Worklist store.
func NewWorklistStore(db *sqlite.Store, clk clock.Clock) *WorklistStore {
	if clk == nil {
		clk = clock.Real()
	}
	return &WorklistStore{db: db, clock: clk}
}

// Upsert inserts or replaces a Modality Worklist item built from a DICOM JSON document.
func (s *WorklistStore) Upsert(ctx context.Context, flowID, itemKey string, doc *dicomdt.Document, expiresAfter time.Duration) (WorklistItem, error) {
	if s == nil || s.db == nil {
		return WorklistItem{}, errs.New(errs.KindValidation, "dicom.worklist_nil_store", "worklist store not configured")
	}
	if strings.TrimSpace(flowID) == "" || doc == nil {
		return WorklistItem{}, errs.New(errs.KindValidation, "dicom.worklist_invalid", "flow_id and document required")
	}
	acc, _ := doc.Get("AccessionNumber")
	spsID, _ := doc.Get("ScheduledProcedureStepSequence[1].ScheduledProcedureStepID")
	if strings.TrimSpace(itemKey) == "" {
		itemKey = strings.TrimSpace(acc) + "|" + strings.TrimSpace(spsID)
		if itemKey == "|" {
			itemKey = dicomdt.NewUUIDDerivedUID()
		}
	}
	raw, err := doc.Serialize()
	if err != nil {
		return WorklistItem{}, err
	}
	if expiresAfter <= 0 {
		expiresAfter = DefaultWorklistExpiry
	}
	now := s.clock.Now().UTC()
	nowNs := now.UnixNano()
	expNs := now.Add(expiresAfter).UnixNano()

	patID, _ := doc.Get("PatientID")
	mod, _ := doc.Get("ScheduledProcedureStepSequence[1].Modality")
	if mod == "" {
		mod, _ = doc.Get("Modality")
	}
	stationAE, _ := doc.Get("ScheduledProcedureStepSequence[1].ScheduledStationAETitle")
	spsDate, _ := doc.Get("ScheduledProcedureStepSequence[1].ScheduledProcedureStepStartDate")
	spsTime, _ := doc.Get("ScheduledProcedureStepSequence[1].ScheduledProcedureStepStartTime")
	spsStart := strings.TrimSpace(spsDate + spsTime)

	item := WorklistItem{
		FlowID:          flowID,
		ItemKey:         itemKey,
		DatasetJSON:     string(raw),
		PatientID:       patID,
		AccessionNumber: acc,
		Modality:        mod,
		StationAE:       stationAE,
		SPSStartTS:      spsStart,
		Status:          "SCHEDULED",
		UpdatedAtNs:     nowNs,
		ExpiresAtNs:     expNs,
	}

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, execErr := tx.ExecContext(ctx, `
				INSERT INTO dicom_worklist(
					flow_id, item_key, dataset_json, patient_id, accession_number,
					modality, station_ae, sps_start_ts, status, updated_at_ns, expires_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(flow_id, item_key) DO UPDATE SET
					dataset_json = excluded.dataset_json,
					patient_id = excluded.patient_id,
					accession_number = excluded.accession_number,
					modality = excluded.modality,
					station_ae = excluded.station_ae,
					sps_start_ts = excluded.sps_start_ts,
					status = excluded.status,
					updated_at_ns = excluded.updated_at_ns,
					expires_at_ns = excluded.expires_at_ns`,
				item.FlowID, item.ItemKey, item.DatasetJSON, item.PatientID, item.AccessionNumber,
				item.Modality, item.StationAE, item.SPSStartTS, item.Status, item.UpdatedAtNs, item.ExpiresAtNs,
			)
			return execErr
		},
	})
	return item, err
}

// Cancel marks a worklist item as DISCONTINUED so it is excluded from active MWL C-FIND results.
func (s *WorklistStore) Cancel(ctx context.Context, flowID, itemKey string) error {
	if s == nil || s.db == nil {
		return errs.New(errs.KindValidation, "dicom.worklist_nil_store", "worklist store not configured")
	}
	nowNs := s.clock.Now().UTC().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`UPDATE dicom_worklist SET status = 'DISCONTINUED', updated_at_ns = ? WHERE flow_id = ? AND item_key = ?`,
				nowNs, flowID, itemKey,
			)
			return err
		},
	})
}

// Delete removes a worklist item permanently.
func (s *WorklistStore) Delete(ctx context.Context, flowID, itemKey string) error {
	if s == nil || s.db == nil {
		return errs.New(errs.KindValidation, "dicom.worklist_nil_store", "worklist store not configured")
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`DELETE FROM dicom_worklist WHERE flow_id = ? AND item_key = ?`,
				flowID, itemKey,
			)
			return err
		},
	})
}

// PruneExpired removes expired worklist entries and returns the number of deleted rows.
func (s *WorklistStore) PruneExpired(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errs.New(errs.KindValidation, "dicom.worklist_nil_store", "worklist store not configured")
	}
	nowNs := s.clock.Now().UTC().UnixNano()
	var deleted int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_worklist_gc",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM dicom_worklist WHERE expires_at_ns > 0 AND expires_at_ns <= ?`, nowNs)
			if err != nil {
				return err
			}
			deleted, _ = res.RowsAffected()
			return nil
		},
	})
	return deleted, err
}

// Query evaluates a PS3.4 C.2.2.2 Modality Worklist C-FIND identifier against active non-expired items.
func (s *WorklistStore) Query(ctx context.Context, flowID string, queryDoc *dicomdt.Document, maxResults int) ([]*dicomdt.Document, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, errs.New(errs.KindValidation, "dicom.worklist_nil_store", "worklist store not configured")
	}
	if maxResults <= 0 {
		maxResults = DefaultWorklistMaxResults
	}
	nowNs := s.clock.Now().UTC().UnixNano()
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(flowID) != "" {
		rows, err = s.db.Reader().QueryContext(ctx, `
			SELECT dataset_json FROM dicom_worklist
			WHERE flow_id = ? AND status = 'SCHEDULED' AND (expires_at_ns = 0 OR expires_at_ns > ?)
			ORDER BY updated_at_ns ASC`, flowID, nowNs)
	} else {
		rows, err = s.db.Reader().QueryContext(ctx, `
			SELECT dataset_json FROM dicom_worklist
			WHERE status = 'SCHEDULED' AND (expires_at_ns = 0 OR expires_at_ns > ?)
			ORDER BY updated_at_ns ASC`, nowNs)
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()

	var matches []*dicomdt.Document
	unsupported := false
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, false, err
		}
		itemDoc, err := dicomdt.ParseJSON([]byte(raw))
		if err != nil {
			continue
		}
		ok, unsup := matchWorklistElements(itemDoc.Elements, queryDoc.Elements)
		if unsup {
			unsupported = true
		}
		if !ok {
			continue
		}
		matches = append(matches, projectReturnKeys(itemDoc, queryDoc))
		if len(matches) >= maxResults {
			break
		}
	}
	return matches, unsupported, rows.Err()
}

// WorklistDestination implements the `dicom-worklist` destination connector (upsert / delete / cancel).
type WorklistDestination struct {
	Store        *WorklistStore
	FlowID       string
	Operation    string // "upsert" (default), "delete", "cancel"
	ExpiresAfter time.Duration
}

// Handle processes a DICOM JSON payload targeting the Modality Worklist store.
func (d *WorklistDestination) Handle(ctx context.Context, payload []byte, opOverride string) ([]byte, error) {
	if d == nil || d.Store == nil {
		return nil, errs.New(errs.KindValidation, "dicom.worklist_nil_store", "worklist store required")
	}
	doc, err := dicomdt.ParseJSON(payload)
	if err != nil {
		return nil, err
	}
	op := strings.ToLower(strings.TrimSpace(opOverride))
	if op == "" {
		op = strings.ToLower(strings.TrimSpace(d.Operation))
	}
	if op == "" {
		op = "upsert"
	}
	acc, _ := doc.Get("AccessionNumber")
	spsID, _ := doc.Get("ScheduledProcedureStepSequence[1].ScheduledProcedureStepID")
	itemKey := strings.TrimSpace(acc) + "|" + strings.TrimSpace(spsID)
	if itemKey == "|" {
		itemKey = dicomdt.NewUUIDDerivedUID()
	}

	switch op {
	case "upsert":
		it, err := d.Store.Upsert(ctx, d.FlowID, itemKey, doc, d.ExpiresAfter)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"status": "upserted", "item_key": it.ItemKey})
	case "cancel":
		if err := d.Store.Cancel(ctx, d.FlowID, itemKey); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"status": "cancelled", "item_key": itemKey})
	case "delete":
		if err := d.Store.Delete(ctx, d.FlowID, itemKey); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"status": "deleted", "item_key": itemKey})
	default:
		return nil, errs.New(errs.KindValidation, "dicom.worklist_bad_op", fmt.Sprintf("unsupported worklist operation %q", op))
	}
}

func matchWorklistElements(item, query map[string]*dicomdt.ElementJSON) (matched bool, unsupported bool) {
	for tag, qEl := range query {
		if qEl == nil {
			continue
		}
		if qEl.VR == "SQ" {
			if len(qEl.Value) == 0 {
				continue // universal sequence match
			}
			itEl := item[tag]
			if itEl == nil || itEl.VR != "SQ" || len(itEl.Value) == 0 {
				return false, unsupported
			}
			// Match first requested sequence item against any stored sequence item.
			qSub := toElemMap(qEl.Value[0])
			if len(qSub) == 0 {
				continue
			}
			seqMatched := false
			for _, rawIt := range itEl.Value {
				itSub := toElemMap(rawIt)
				ok, unsup := matchWorklistElements(itSub, qSub)
				if unsup {
					unsupported = true
				}
				if ok {
					seqMatched = true
					break
				}
			}
			if !seqMatched {
				return false, unsupported
			}
			continue
		}

		qVals := elemStrings(qEl)
		if len(qVals) == 0 || (len(qVals) == 1 && strings.TrimSpace(qVals[0]) == "") {
			continue // universal match (return key)
		}

		itEl := item[tag]
		if itEl == nil {
			return false, unsupported
		}
		itVals := elemStrings(itEl)
		if len(itVals) == 0 {
			return false, unsupported
		}

		if !matchValueList(qEl.VR, qVals, itVals) {
			return false, unsupported
		}
	}
	return true, unsupported
}

func matchValueList(vr string, qVals, itVals []string) bool {
	// List of UIDs (OR semantics across query values).
	if vr == "UI" && len(qVals) > 1 {
		for _, q := range qVals {
			for _, iv := range itVals {
				if strings.TrimSpace(q) == strings.TrimSpace(iv) {
					return true
				}
			}
		}
		return false
	}
	q := qVals[0]
	for _, iv := range itVals {
		if matchSingleValue(vr, q, iv) {
			return true
		}
	}
	return false
}

func matchSingleValue(vr, query, candidate string) bool {
	// Range matching for DA, TM, DT.
	if (vr == "DA" || vr == "TM" || vr == "DT") && strings.Contains(query, "-") {
		parts := strings.SplitN(query, "-", 2)
		lo, hi := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		cand := strings.TrimSpace(candidate)
		if lo != "" && cand < lo {
			return false
		}
		if hi != "" && cand > hi {
			return false
		}
		return true
	}
	// Wildcard matching (* and ?). PN is case-insensitive per PS3.4 C.2.2.2.4.
	if strings.ContainsAny(query, "*?") {
		if vr == "PN" {
			return wildcardMatch(strings.ToLower(query), strings.ToLower(candidate))
		}
		return wildcardMatch(query, candidate)
	}
	if vr == "PN" {
		return strings.EqualFold(strings.TrimSpace(query), strings.TrimSpace(candidate))
	}
	return strings.TrimSpace(query) == strings.TrimSpace(candidate)
}

func wildcardMatch(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	pi, ti, starIdx, matchIdx := 0, 0, -1, 0
	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func projectReturnKeys(item, query *dicomdt.Document) *dicomdt.Document {
	if query == nil || len(query.Elements) == 0 {
		return item.Clone().(*dicomdt.Document)
	}
	out := dicomdt.NewDocument(item.TransferSyntaxUID)
	out.Strict = false
	for tag := range query.Elements {
		if el, ok := item.Elements[tag]; ok && el != nil {
			out.Elements[tag] = el
		}
	}
	return out
}

func elemStrings(el *dicomdt.ElementJSON) []string {
	if el == nil {
		return nil
	}
	out := make([]string, 0, len(el.Value))
	for _, v := range el.Value {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case map[string]any:
			if a, ok := x["Alphabetic"].(string); ok {
				out = append(out, a)
			}
		case float64:
			out = append(out, fmt.Sprintf("%g", x))
		}
	}
	return out
}

func toElemMap(raw any) map[string]*dicomdt.ElementJSON {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]*dicomdt.ElementJSON, len(m))
	for k, v := range m {
		b, _ := json.Marshal(v)
		var ej dicomdt.ElementJSON
		if json.Unmarshal(b, &ej) == nil {
			out[k] = &ej
		}
	}
	return out
}

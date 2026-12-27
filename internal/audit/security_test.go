// SPDX-License-Identifier: MPL-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/logging"
)

func TestSecurityCSVNeutralizationSliceRedactionAndConcurrency(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, Options{
		DBPath: filepath.Join(t.TempDir(), "sec-audit.db"),
		Clock:  clock.NewFake(time.Unix(1700000000, 0)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// L-1: Formula injection neutralization + nested slice redaction + expanded forbidden keys.
	rec, err := st.RecordSync(ctx, NewAuthEvent("user", "u1", "=CMD|' /C calc'!A0", "+127.0.0.1", "@req", "auth.login", OutcomeSuccess, map[string]any{
		"api_key":    "sk-live-secret",
		"passphrase": "horse battery",
		"items": []any{
			map[string]any{"csrf_token": "tok-123", "ok": true},
		},
		"nested_maps": []map[string]any{
			{"recovery_code": "rc-999"},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(rec.DetailJSON), &detail); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"sk-live-secret", "horse battery", "tok-123", "rc-999"} {
		if strings.Contains(rec.DetailJSON, canary) {
			t.Fatalf("audit detail leaked sensitive value %q: %s", canary, rec.DetailJSON)
		}
	}
	if detail["api_key"] != logging.RedactedValue || detail["passphrase"] != logging.RedactedValue {
		t.Fatalf("expected redacted top-level keys, got %+v", detail)
	}

	var csvBuf bytes.Buffer
	if _, err := st.Export(ctx, QueryFilter{}, FormatCSV, &csvBuf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("parse CSV: rows=%d err=%v", len(rows), err)
	}
	// actor_name (4), ip (5), request_id (6) must be neutralized with leading '.
	if rows[1][4] != "'=CMD|' /C calc'!A0" || rows[1][5] != "'+127.0.0.1" || rows[1][6] != "'@req" {
		t.Fatalf("CSV cells not neutralized: %#v", rows[1])
	}

	// M-9: Concurrent RecordSync / RecordAsync / PruneBefore must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = st.RecordSync(ctx, NewSecretEvent("user", "u1", "a", "", "", "secret.put", "k", OutcomeSuccess))
				_ = st.RecordAsync(NewSecretEvent("user", "u1", "a", "", "", "secret.get", "k", OutcomeSuccess))
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 5; j++ {
			_, _, _ = st.PruneBefore(ctx, 1)
		}
	}()
	wg.Wait()
	if err := st.Flush(ctx); err != nil {
		t.Fatal(err)
	}
}

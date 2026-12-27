// SPDX-License-Identifier: MPL-2.0

package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

type secretValuer struct{ val string }

func (s secretValuer) LogValue() slog.Value {
	return slog.StringValue(s.val)
}

func TestRedactingHandlerWave3Hardening(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(Options{Level: "debug", Format: "json", Output: &buf})
	if err != nil {
		t.Fatal(err)
	}

	const (
		pemCanary    = "-----BEGIN RSA PRIVATE KEY-----\nMIIE_CANARY_KEY\n-----END RSA PRIVATE KEY-----"
		dsnPass      = "SUPER_DSN_PASS"
		bearerCanary = "eyJhbGciOiJIUzI1NiJ9.CANARY_JWT"
		mrnCanary    = "MRN-SECRET-999"
		hdrCanary    = "HDR_SECRET_VAL"
	)

	l.Info("connect postgres://admin:"+dsnPass+"@db.internal:5432/joy Bearer "+bearerCanary,
		slog.Any("wrapped_pem", secretValuer{val: pemCanary}),
		slog.Any("err", errors.New("dial failed postgres://u:"+dsnPass+"@host/db")),
		slog.Any("meta", map[string]string{"mrn": mrnCanary, "safe": "ok"}),
		slog.Any("nested_map", map[string]any{"patient_id": mrnCanary, "note": "Bearer " + bearerCanary}),
		slog.Any("headers", http.Header{"Authorization": {"Bearer " + hdrCanary}, "Accept": {"application/json"}}),
	)
	l.WithGroup("patient").Info("grouped", slog.String("name", mrnCanary))

	out := buf.String()
	for _, secret := range []string{pemCanary, dsnPass, bearerCanary, mrnCanary, hdrCanary} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked into log output:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, `"safe":"ok"`) || !strings.Contains(out, "application/json") {
		t.Fatalf("expected non-secret values preserved:\n%s", out)
	}
}

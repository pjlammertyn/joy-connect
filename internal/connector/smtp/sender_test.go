// SPDX-License-Identifier: MPL-2.0

package smtp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
)

func runMockSMTP(t *testing.T, serverConn net.Conn, captured *string, sawAuth *bool, done chan struct{}) {
	t.Helper()
	go func() {
		defer close(done)
		defer func() { _ = serverConn.Close() }()
		rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
		_, _ = rw.WriteString("220 mock.local ESMTP ready\r\n")
		_ = rw.Flush()
		inData := false
		var buf strings.Builder
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				*captured = buf.String()
				return
			}
			if inData {
				if strings.TrimRight(line, "\r\n") == "." {
					inData = false
					*captured = buf.String()
					_, _ = rw.WriteString("250 OK queued\r\n")
					_ = rw.Flush()
					continue
				}
				buf.WriteString(line)
				continue
			}
			up := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				_, _ = rw.WriteString("250-mock.local\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(up, "AUTH PLAIN"):
				*sawAuth = true
				_, _ = rw.WriteString("235 2.7.0 Authentication successful\r\n")
			case strings.HasPrefix(up, "MAIL FROM:"):
				_, _ = rw.WriteString("250 OK\r\n")
			case strings.HasPrefix(up, "RCPT TO:"):
				_, _ = rw.WriteString("250 OK\r\n")
			case up == "DATA":
				inData = true
				_, _ = rw.WriteString("354 Start mail input\r\n")
			case up == "QUIT":
				_, _ = rw.WriteString("221 Bye\r\n")
				_ = rw.Flush()
				return
			default:
				_, _ = rw.WriteString("250 OK\r\n")
			}
			_ = rw.Flush()
		}
	}()
}

func TestSenderSendHTMLWithAuthAndHeaders(t *testing.T) {
	useAuth := true
	raw, _ := json.Marshal(map[string]any{
		"host":          "mock.local",
		"port":          587,
		"encryption":    "starttls",
		"use_auth":      useAuth,
		"username":      "mailer",
		"password_ref":  "${secret:smtp_pass}",
		"from":          "noreply@example.org",
		"to":            "ops@example.org, alerts@example.org",
		"cc":            "audit@example.org",
		"subject":       "HL7 Alert ${message_id}",
		"html_body":     true,
		"body_template": "<p>${message.toString()}</p>",
		"headers":       "X-Flow: ${flow_id}",
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	var captured string
	var sawAuth bool
	done := make(chan struct{})
	sender, err := NewSender(cfg, SenderOptions{
		SecretResolver: func(_ context.Context, name string) (string, error) {
			if name == "smtp_pass" {
				return "s3cr3t", nil
			}
			return "", io.EOF
		},
		Dialer: func(_ context.Context, _ string) (net.Conn, error) {
			cConn, sConn := net.Pipe()
			runMockSMTP(t, sConn, &captured, &sawAuth, done)
			return cConn, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	retryable, err := sender.Send(context.Background(), []byte("ADT^A01"), map[string]string{
		"message_id": "99",
		"flow_id":    "f-1",
	})
	if err != nil || retryable {
		t.Fatalf("Send failed: retryable=%v err=%v", retryable, err)
	}
	<-done
	if !sawAuth {
		t.Fatalf("expected PLAIN AUTH to be performed")
	}
	for _, want := range []string{
		"From: noreply@example.org",
		"To: ops@example.org, alerts@example.org",
		"Cc: audit@example.org",
		"Subject: HL7 Alert 99",
		"X-Flow: f-1",
		"Content-Type: text/html; charset=UTF-8",
		"<p>ADT^A01</p>",
	} {
		if !strings.Contains(captured, want) {
			t.Fatalf("expected %q in captured email:\n%s", want, captured)
		}
	}
}

func TestSenderToStringTemplateDefaultAndRender(t *testing.T) {
	cfg, err := ParseConfig(json.RawMessage(`{"host":"mock.local","from":"noreply@example.org","to":"ops@example.org","subject":"Subj"}`))
	if err != nil {
		t.Fatalf("ParseConfig default: %v", err)
	}
	if cfg.BodyTemplate != "${message.toString()}" {
		t.Fatalf("expected default body_template ${message.toString()}, got %q", cfg.BodyTemplate)
	}

	raw, _ := json.Marshal(map[string]any{
		"host":          "mock.local",
		"from":          "noreply@example.org",
		"to":            "ops@example.org",
		"subject":       "Test",
		"body_template": "<p>${message.toString()}</p>",
	})
	c, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	var captured string
	var sawAuth bool
	done := make(chan struct{})
	sender, err := NewSender(c, SenderOptions{
		Dialer: func(_ context.Context, _ string) (net.Conn, error) {
			cConn, sConn := net.Pipe()
			runMockSMTP(t, sConn, &captured, &sawAuth, done)
			return cConn, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	if retryable, err := sender.Send(context.Background(), []byte("HELLO"), nil); err != nil || retryable {
		t.Fatalf("Send: retryable=%v err=%v", retryable, err)
	}
	<-done
	if !strings.Contains(captured, "<p>HELLO</p>") {
		t.Fatalf("expected %q in email:\n%s", "<p>HELLO</p>", captured)
	}
}

func TestSenderRejectsPlaintextPasswordAndHeaderInjection(t *testing.T) {
	if _, err := ParseConfig(json.RawMessage(`{"host":"h","password":"raw"}`)); err == nil {
		t.Fatalf("expected plaintext password rejection")
	}
	cfg, err := ParseConfig(json.RawMessage(`{"host":"h","from":"a@b.com","to":"c@d.com","subject":"ok\r\nBcc: evil@x.com"}`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	s, _ := NewSender(cfg, SenderOptions{})
	if _, err := s.Send(context.Background(), []byte("hi"), nil); err == nil {
		t.Fatalf("expected header injection rejection")
	}
	cfg2, _ := ParseConfig(json.RawMessage(`{"host":"h","from":"not-an-email","to":"c@d.com","subject":"ok"}`))
	s2, _ := NewSender(cfg2, SenderOptions{})
	if _, err := s2.Send(context.Background(), []byte("hi"), nil); err == nil {
		t.Fatalf("expected invalid email rejection")
	}
}

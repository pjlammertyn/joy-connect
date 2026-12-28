// SPDX-License-Identifier: MPL-2.0

// Package smtp implements a Mirth-style SMTP Sender destination connector
// with TLS 1.2+ defaults, secret-ref auth, RFC 4616 PLAIN SASL, and strict
// header-injection defenses.
package smtp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"time"

	gosmtp "github.com/emersion/go-smtp"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	defaultSMTPPort      = 587
	defaultSendTimeoutMs = 10000
)

// SecretResolver resolves a secret name (without secret: prefix) to its plaintext value.
type SecretResolver func(ctx context.Context, name string) (string, error)

// SenderOptions provides runtime dependencies and test dialer hooks.
type SenderOptions struct {
	Connections    *connections.Store
	FlowID         string
	SecretResolver SecretResolver
	Dialer         func(ctx context.Context, addr string) (net.Conn, error)
	Clock          clock.Clock
}

// Config configures an SMTP Sender destination connector.
type Config struct {
	ConnectionProfile string `json:"connection_profile,omitempty"`
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port,omitempty"`
	LocalAddress      string `json:"local_address,omitempty"`
	LocalPort         int    `json:"local_port,omitempty"`
	SendTimeoutMs     int    `json:"send_timeout_ms,omitempty"`
	Encryption        string `json:"encryption,omitempty"` // starttls (default) | tls | none
	UseAuth           *bool  `json:"use_auth,omitempty"`
	Username          string `json:"username,omitempty"`
	PasswordRef       string `json:"password_ref,omitempty"`
	To                string `json:"to,omitempty"`
	CC                string `json:"cc,omitempty"`
	BCC               string `json:"bcc,omitempty"`
	From              string `json:"from,omitempty"`
	ReplyTo           string `json:"reply_to,omitempty"`
	Subject           string `json:"subject,omitempty"`
	Charset           string `json:"charset,omitempty"`
	HTMLBody          bool   `json:"html_body,omitempty"`
	BodyTemplate      string `json:"body_template,omitempty"`
	Headers           string `json:"headers,omitempty"`
}

// ParseConfig decodes raw JSON node properties into Config with defaults and secret hygiene checks.
func ParseConfig(raw json.RawMessage) (Config, error) {
	if len(raw) > 0 {
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			if pw, ok := obj["password"].(string); ok && strings.TrimSpace(pw) != "" && !isSecretRef(pw) {
				return Config{}, errs.New(errs.KindValidation, "smtp.plaintext_password", "use password_ref (${secret:name}) instead of plaintext password")
			}
		}
	}
	var cfg Config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Config{}, errs.Wrap(errs.KindValidation, "smtp.invalid_config", "decode smtp-sender config", err)
		}
	}
	if cfg.Port <= 0 {
		cfg.Port = defaultSMTPPort
	}
	if cfg.SendTimeoutMs <= 0 {
		cfg.SendTimeoutMs = defaultSendTimeoutMs
	}
	cfg.Encryption = strings.ToLower(strings.TrimSpace(cfg.Encryption))
	if cfg.Encryption == "" {
		cfg.Encryption = "starttls"
	}
	switch cfg.Encryption {
	case "starttls", "tls", "implicit", "none", "plain", "plaintext":
		if cfg.Encryption == "implicit" {
			cfg.Encryption = "tls"
		}
		if cfg.Encryption == "plain" || cfg.Encryption == "plaintext" {
			cfg.Encryption = "none"
		}
	default:
		return Config{}, errs.New(errs.KindValidation, "smtp.invalid_encryption", fmt.Sprintf("unsupported encryption mode %q", cfg.Encryption))
	}
	if strings.TrimSpace(cfg.Charset) == "" {
		cfg.Charset = "UTF-8"
	}
	if cfg.BodyTemplate == "" {
		cfg.BodyTemplate = "${message.toString()}"
	}
	return cfg, nil
}

// Sender transmits outbound messages over SMTP/SMTPS/STARTTLS.
type Sender struct {
	cfg  Config
	opts SenderOptions
}

// NewSender validates cfg and constructs an SMTP Sender.
func NewSender(cfg Config, opts SenderOptions) (*Sender, error) {
	if cfg.Port <= 0 {
		cfg.Port = defaultSMTPPort
	}
	if cfg.SendTimeoutMs <= 0 {
		cfg.SendTimeoutMs = defaultSendTimeoutMs
	}
	if cfg.Encryption == "" {
		cfg.Encryption = "starttls"
	}
	if cfg.Charset == "" {
		cfg.Charset = "UTF-8"
	}
	if cfg.BodyTemplate == "" {
		cfg.BodyTemplate = "${message.toString()}"
	}
	return &Sender{cfg: cfg, opts: opts}, nil
}

// Send formats and sends one email message, returning retryable classification on errors.
func (s *Sender) Send(ctx context.Context, payload []byte, vars map[string]string) (bool, error) {
	host := strings.TrimSpace(s.cfg.Host)
	port := s.cfg.Port
	enc := strings.ToLower(strings.TrimSpace(s.cfg.Encryption))
	user := strings.TrimSpace(s.cfg.Username)
	passRef := strings.TrimSpace(s.cfg.PasswordRef)
	fromTpl := strings.TrimSpace(s.cfg.From)
	var allowedDomains []string

	if profName := strings.TrimSpace(s.cfg.ConnectionProfile); profName != "" {
		if s.opts.Connections == nil {
			return false, errs.New(errs.KindInternal, "smtp.no_connections_store", "connections store not configured")
		}
		prof, err := s.opts.Connections.Authorize(ctx, s.opts.FlowID, profName, "send")
		if err != nil {
			return false, err
		}
		if prof.Kind != connections.KindSMTP {
			return false, errs.New(errs.KindValidation, "smtp.wrong_profile_kind", fmt.Sprintf("profile %q is not an smtp profile", profName))
		}
		if v, _ := prof.Config["host"].(string); v != "" {
			host = strings.TrimSpace(v)
		}
		if v, ok := prof.Config["port"].(float64); ok && v > 0 {
			port = int(v)
		}
		if v, _ := prof.Config["security"].(string); v != "" {
			enc = strings.ToLower(strings.TrimSpace(v))
		}
		if fromTpl == "" {
			if v, _ := prof.Config["from"].(string); v != "" {
				fromTpl = strings.TrimSpace(v)
			}
		}
		if user == "" {
			if v, _ := prof.Config["username"].(string); v != "" {
				user = strings.TrimSpace(v)
			}
		}
		if passRef == "" {
			if v, _ := prof.Config["password_ref"].(string); v != "" {
				passRef = strings.TrimSpace(v)
			}
		}
		if raw, ok := prof.Config["allowed_recipient_domains"].([]any); ok {
			for _, item := range raw {
				if d, ok := item.(string); ok && strings.TrimSpace(d) != "" {
					allowedDomains = append(allowedDomains, strings.ToLower(strings.TrimSpace(d)))
				}
			}
		}
	}

	if host == "" {
		return false, errs.New(errs.KindValidation, "smtp.missing_host", "smtp-sender requires host or connection_profile")
	}
	if port <= 0 {
		port = defaultSMTPPort
	}
	if enc == "" {
		enc = "starttls"
	}

	subst := func(tpl string) string {
		r := strings.NewReplacer(
			"${message.toString()}", string(payload),
			"${message_id}", vars["message_id"],
			"${flow_id}", vars["flow_id"],
			"${node_id}", vars["node_id"],
		)
		return r.Replace(tpl)
	}

	fromStr := strings.TrimSpace(subst(fromTpl))
	toRaw := subst(s.cfg.To)
	ccRaw := subst(s.cfg.CC)
	bccRaw := subst(s.cfg.BCC)
	replyTo := strings.TrimSpace(subst(s.cfg.ReplyTo))
	subject := subst(s.cfg.Subject)
	body := subst(s.cfg.BodyTemplate)

	if err := rejectHeaderInjection("from", fromStr); err != nil {
		return false, err
	}
	if err := rejectHeaderInjection("subject", subject); err != nil {
		return false, err
	}
	if err := rejectHeaderInjection("reply-to", replyTo); err != nil {
		return false, err
	}
	fromAddr, err := mail.ParseAddress(fromStr)
	if err != nil || !strings.Contains(fromAddr.Address, "@") {
		return false, errs.New(errs.KindValidation, "smtp.invalid_from", fmt.Sprintf("invalid From address %q", fromStr))
	}
	toAddrs, err := parseAddressList("to", toRaw)
	if err != nil {
		return false, err
	}
	ccAddrs, err := parseAddressList("cc", ccRaw)
	if err != nil {
		return false, err
	}
	bccAddrs, err := parseAddressList("bcc", bccRaw)
	if err != nil {
		return false, err
	}
	if replyTo != "" {
		if ra, rerr := mail.ParseAddress(replyTo); rerr != nil || !strings.Contains(ra.Address, "@") {
			return false, errs.New(errs.KindValidation, "smtp.invalid_reply_to", fmt.Sprintf("invalid Reply-To address %q", replyTo))
		}
	}

	rcpts := make([]string, 0, len(toAddrs)+len(ccAddrs)+len(bccAddrs))
	rcpts = append(rcpts, toAddrs...)
	rcpts = append(rcpts, ccAddrs...)
	rcpts = append(rcpts, bccAddrs...)
	if len(rcpts) == 0 {
		return false, errs.New(errs.KindValidation, "smtp.missing_recipients", "smtp-sender requires at least one recipient in to, cc, or bcc")
	}
	if len(allowedDomains) > 0 {
		allowedSet := make(map[string]struct{}, len(allowedDomains))
		for _, d := range allowedDomains {
			allowedSet[d] = struct{}{}
		}
		for _, rcpt := range rcpts {
			at := strings.LastIndexByte(rcpt, '@')
			dom := strings.ToLower(rcpt[at+1:])
			if _, ok := allowedSet[dom]; !ok {
				return false, errs.New(errs.KindForbidden, "smtp.domain_blocked", fmt.Sprintf("recipient domain %q not allowed by smtp profile", dom))
			}
		}
	}

	extraHdrs, err := parseHeaders(s.cfg.Headers, subst)
	if err != nil {
		return false, err
	}

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", fromAddr.Address)
	if len(toAddrs) > 0 {
		fmt.Fprintf(&msg, "To: %s\r\n", strings.Join(toAddrs, ", "))
	}
	if len(ccAddrs) > 0 {
		fmt.Fprintf(&msg, "Cc: %s\r\n", strings.Join(ccAddrs, ", "))
	}
	if replyTo != "" {
		fmt.Fprintf(&msg, "Reply-To: %s\r\n", replyTo)
	}
	fmt.Fprintf(&msg, "Subject: %s\r\n", subject)
	for _, h := range extraHdrs {
		fmt.Fprintf(&msg, "%s: %s\r\n", h.name, h.value)
	}
	ct := "text/plain"
	if s.cfg.HTMLBody {
		ct = "text/html"
	}
	charset := strings.TrimSpace(s.cfg.Charset)
	if charset == "" {
		charset = "UTF-8"
	}
	if err := rejectHeaderInjection("charset", charset); err != nil {
		return false, err
	}
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\nContent-Type: %s; charset=%s\r\n\r\n%s\r\n", ct, charset, body)

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	sctx, cancel := context.WithTimeout(ctx, time.Duration(s.cfg.SendTimeoutMs)*time.Millisecond)
	defer cancel()

	var (
		c    *gosmtp.Client
		conn net.Conn
	)
	if s.opts.Dialer != nil {
		var derr error
		conn, derr = s.opts.Dialer(sctx, addr)
		if derr != nil {
			return true, derr
		}
		c = gosmtp.NewClient(conn)
	} else {
		dialer := &net.Dialer{Timeout: time.Duration(s.cfg.SendTimeoutMs) * time.Millisecond}
		if strings.TrimSpace(s.cfg.LocalAddress) != "" || s.cfg.LocalPort > 0 {
			dialer.LocalAddr = &net.TCPAddr{
				IP:   net.ParseIP(strings.TrimSpace(s.cfg.LocalAddress)),
				Port: s.cfg.LocalPort,
			}
		}
		var derr error
		conn, derr = dialer.DialContext(sctx, "tcp", addr)
		if derr != nil {
			return true, derr
		}
		if dl, ok := sctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		switch enc {
		case "starttls":
			c, err = gosmtp.NewClientStartTLS(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if err != nil {
				_ = conn.Close()
				return isRetryableSMTPErr(err), err
			}
		case "tls", "implicit":
			tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if err = tlsConn.HandshakeContext(sctx); err != nil {
				_ = conn.Close()
				return true, err
			}
			c = gosmtp.NewClient(tlsConn)
		case "none", "plain", "plaintext":
			c = gosmtp.NewClient(conn)
		default:
			_ = conn.Close()
			return false, errs.New(errs.KindValidation, "smtp.invalid_encryption", fmt.Sprintf("unsupported encryption mode %q", enc))
		}
	}
	defer func() { _ = c.Close() }()

	useAuth := s.cfg.UseAuth != nil && *s.cfg.UseAuth
	if useAuth && user != "" {
		pass := ""
		if passRef != "" {
			pass, err = resolveSecret(sctx, s.opts.SecretResolver, passRef)
			if err != nil {
				return false, err
			}
		}
		if err := c.Auth(&plainAuth{username: user, password: pass}); err != nil {
			return isRetryableSMTPErr(err), err
		}
	}

	if err := c.SendMail(fromAddr.Address, rcpts, &msg); err != nil {
		return isRetryableSMTPErr(err), err
	}
	return false, nil
}

// plainAuth implements RFC 4616 SASL PLAIN without promoting go-sasl to a direct dependency.
type plainAuth struct {
	username string
	password string
}

func (a *plainAuth) Start() (string, []byte, error) {
	ir := make([]byte, 0, len(a.username)+len(a.password)+2)
	ir = append(ir, 0)
	ir = append(ir, []byte(a.username)...)
	ir = append(ir, 0)
	ir = append(ir, []byte(a.password)...)
	return "PLAIN", ir, nil
}

func (a *plainAuth) Next([]byte) ([]byte, error) {
	return nil, errors.New("smtp: unexpected server challenge during PLAIN auth")
}

type headerKV struct {
	name  string
	value string
}

func parseHeaders(raw string, subst func(string) string) ([]headerKV, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []headerKV
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, errs.New(errs.KindValidation, "smtp.invalid_header", fmt.Sprintf("invalid SMTP header line %q (want Name: Value)", line))
		}
		name := strings.TrimSpace(k)
		val := strings.TrimSpace(subst(v))
		if name == "" || strings.ContainsAny(name, "\r\n\x00 :") {
			return nil, errs.New(errs.KindValidation, "smtp.invalid_header_name", fmt.Sprintf("invalid SMTP header name %q", name))
		}
		if err := rejectHeaderInjection(name, val); err != nil {
			return nil, err
		}
		out = append(out, headerKV{name: name, value: val})
	}
	return out, nil
}

func parseAddressList(field, raw string) ([]string, error) {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if err := rejectHeaderInjection(field, p); err != nil {
			return nil, err
		}
		addr, err := mail.ParseAddress(p)
		if err != nil || !strings.Contains(addr.Address, "@") {
			return nil, errs.New(errs.KindValidation, "smtp.invalid_address", fmt.Sprintf("invalid %s address %q", field, p))
		}
		out = append(out, addr.Address)
	}
	return out, nil
}

func rejectHeaderInjection(field, val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return errs.New(errs.KindValidation, "smtp.header_injection", fmt.Sprintf("invalid %s header value: control characters not allowed", field))
	}
	return nil
}

func isRetryableSMTPErr(err error) bool {
	if err == nil {
		return false
	}
	var smtpErr *gosmtp.SMTPError
	if errors.As(err, &smtpErr) {
		return smtpErr.Code >= 400 && smtpErr.Code < 500
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return true
}

func isSecretRef(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "secret:") || (strings.HasPrefix(s, "${secret:") && strings.HasSuffix(s, "}"))
}

func resolveSecret(ctx context.Context, resolver SecretResolver, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	name := s
	switch {
	case len(s) > 9 && strings.HasPrefix(s, "${secret:") && strings.HasSuffix(s, "}"):
		name = strings.TrimSpace(s[9 : len(s)-1])
	case len(s) > 7 && strings.HasPrefix(s, "secret:"):
		name = strings.TrimSpace(s[7:])
	}
	if resolver == nil {
		return "", errs.New(errs.KindInternal, "smtp.no_secret_resolver", fmt.Sprintf("secret resolver not configured for %q", s))
	}
	return resolver(ctx, name)
}

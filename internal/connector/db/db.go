// SPDX-License-Identifier: MPL-2.0

// Package db implements Mirth-style Database Reader polling sources and
// Database Writer destination connectors with strict SQL validation,
// parameterized named-value binding, and secret-ref credential resolution.
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	_ "modernc.org/sqlite"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	defaultPollIntervalMs  = 5000
	defaultQueryTimeoutMs  = 10000
	defaultFetchSize       = 1000
	maxFetchSize           = 10000
	defaultRetries         = 3
	defaultRetryIntervalMs = 10000
)

// SecretResolver resolves a secret name (without secret: prefix) to its plaintext value.
type SecretResolver func(ctx context.Context, name string) (string, error)

// IngestFunc receives each polled row (or aggregated JSON array) from Poller.
type IngestFunc func(ctx context.Context, payload []byte, meta map[string]string) error

// OpenOptions provides runtime dependencies for opening DB connectors.
type OpenOptions struct {
	Connections    *connections.Store
	FlowID         string
	SecretResolver SecretResolver
	Clock          clock.Clock
}

// ConnectionConfig holds shared database connection settings.
type ConnectionConfig struct {
	ConnectionProfile  string `json:"connection_profile,omitempty"`
	Driver             string `json:"driver,omitempty"` // postgres | mysql | mssql | sqlite
	Host               string `json:"host,omitempty"`
	Port               int    `json:"port,omitempty"`
	Database           string `json:"database,omitempty"`
	Username           string `json:"username,omitempty"`
	PasswordRef        string `json:"password_ref,omitempty"`
	Encrypt            *bool  `json:"encrypt,omitempty"`
	KeepConnectionOpen *bool  `json:"keep_connection_open,omitempty"`
	QueryTimeoutMs     int    `json:"query_timeout_ms,omitempty"`
	Retries            int    `json:"retries,omitempty"`
	RetryIntervalMs    int    `json:"retry_interval_ms,omitempty"`
}

// ReaderConfig configures a Database Reader polling source connector.
type ReaderConfig struct {
	ConnectionConfig
	PollIntervalMs   int    `json:"poll_interval_ms,omitempty"`
	PollOnceOnStart  bool   `json:"poll_once_on_start,omitempty"`
	AggregateResults bool   `json:"aggregate_results,omitempty"`
	FetchSize        int    `json:"fetch_size,omitempty"`
	Encoding         string `json:"encoding,omitempty"`
	SQL              string `json:"sql,omitempty"`
	PostProcessMode  string `json:"post_process_mode,omitempty"` // never | after_each | after_all
	PostProcessSQL   string `json:"post_process_sql,omitempty"`
}

// WriterConfig configures a Database Writer destination connector.
type WriterConfig struct {
	ConnectionConfig
	SQL string `json:"sql,omitempty"`
}

// ParseReaderConfig parses raw JSON node properties into ReaderConfig with defaults and secret hygiene checks.
func ParseReaderConfig(raw json.RawMessage) (ReaderConfig, error) {
	if err := rejectPlaintextPassword(raw); err != nil {
		return ReaderConfig{}, err
	}
	var cfg ReaderConfig
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return ReaderConfig{}, errs.Wrap(errs.KindValidation, "db.invalid_config", "decode db-reader config", err)
		}
	}
	applyConnDefaults(&cfg.ConnectionConfig)
	if cfg.PollIntervalMs <= 0 {
		cfg.PollIntervalMs = defaultPollIntervalMs
	}
	if cfg.FetchSize <= 0 {
		cfg.FetchSize = defaultFetchSize
	}
	if cfg.FetchSize > maxFetchSize {
		cfg.FetchSize = maxFetchSize
	}
	cfg.PostProcessMode = strings.ToLower(strings.TrimSpace(cfg.PostProcessMode))
	if cfg.PostProcessMode == "" {
		cfg.PostProcessMode = "never"
	}
	switch cfg.PostProcessMode {
	case "never", "after_each", "after_all":
	default:
		return ReaderConfig{}, errs.New(errs.KindValidation, "db.invalid_post_process_mode", fmt.Sprintf("unsupported post_process_mode %q", cfg.PostProcessMode))
	}
	if strings.TrimSpace(cfg.SQL) != "" {
		if err := validateSQLForQuery(cfg.SQL); err != nil {
			return ReaderConfig{}, errs.Wrap(errs.KindValidation, "db.invalid_sql", "invalid db-reader SQL", err)
		}
	}
	if cfg.PostProcessMode != "never" && strings.TrimSpace(cfg.PostProcessSQL) != "" {
		if err := validateSQLForExec(cfg.PostProcessSQL); err != nil {
			return ReaderConfig{}, errs.Wrap(errs.KindValidation, "db.invalid_post_sql", "invalid db-reader post_process_sql", err)
		}
	}
	return cfg, nil
}

// ParseWriterConfig parses raw JSON node properties into WriterConfig with defaults and secret hygiene checks.
func ParseWriterConfig(raw json.RawMessage) (WriterConfig, error) {
	if err := rejectPlaintextPassword(raw); err != nil {
		return WriterConfig{}, err
	}
	var cfg WriterConfig
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return WriterConfig{}, errs.Wrap(errs.KindValidation, "db.invalid_config", "decode db-writer config", err)
		}
	}
	applyConnDefaults(&cfg.ConnectionConfig)
	if strings.TrimSpace(cfg.SQL) != "" {
		if err := validateSQLForExec(cfg.SQL); err != nil {
			return WriterConfig{}, errs.Wrap(errs.KindValidation, "db.invalid_sql", "invalid db-writer SQL", err)
		}
	}
	return cfg, nil
}

func applyConnDefaults(c *ConnectionConfig) {
	c.Driver = strings.ToLower(strings.TrimSpace(c.Driver))
	if c.QueryTimeoutMs <= 0 {
		c.QueryTimeoutMs = defaultQueryTimeoutMs
	}
	if c.Retries < 0 {
		c.Retries = 0
	}
	if c.Retries == 0 && c.RetryIntervalMs == 0 {
		c.Retries = defaultRetries
	}
	if c.RetryIntervalMs <= 0 {
		c.RetryIntervalMs = defaultRetryIntervalMs
	}
}

func rejectPlaintextPassword(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	if pw, ok := obj["password"]; ok {
		if s, ok := pw.(string); ok && strings.TrimSpace(s) != "" && !isSecretRef(s) {
			return errs.New(errs.KindValidation, "db.plaintext_password", "use password_ref (${secret:name}) instead of plaintext password")
		}
	}
	for _, k := range []string{"database", "host"} {
		if v, ok := obj[k].(string); ok && strings.Contains(v, "://") {
			if u, err := url.Parse(v); err == nil && u.User != nil {
				return errs.New(errs.KindValidation, "db.url_userinfo", fmt.Sprintf("field %q must not embed credentials", k))
			}
		}
	}
	return nil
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
		return "", errs.New(errs.KindInternal, "db.no_secret_resolver", fmt.Sprintf("secret resolver not configured for %q", s))
	}
	return resolver(ctx, name)
}

func openSQLDB(ctx context.Context, cfg ConnectionConfig, opts OpenOptions, capability string) (string, *sql.DB, error) {
	drv := cfg.Driver
	host := strings.TrimSpace(cfg.Host)
	port := cfg.Port
	database := strings.TrimSpace(cfg.Database)
	user := strings.TrimSpace(cfg.Username)
	passRef := strings.TrimSpace(cfg.PasswordRef)
	encryptDisabled := cfg.Encrypt != nil && !*cfg.Encrypt
	readOnly := capability == "read"

	if strings.TrimSpace(cfg.ConnectionProfile) != "" {
		if opts.Connections == nil {
			return "", nil, errs.New(errs.KindInternal, "db.no_connections_store", "connections store not configured")
		}
		prof, err := opts.Connections.Authorize(ctx, opts.FlowID, strings.TrimSpace(cfg.ConnectionProfile), capability)
		if err != nil {
			return "", nil, err
		}
		if prof.Kind != connections.KindDB {
			return "", nil, errs.New(errs.KindValidation, "db.wrong_profile_kind", fmt.Sprintf("profile %q is not a db profile", cfg.ConnectionProfile))
		}
		if v, _ := prof.Config["driver"].(string); v != "" {
			drv = strings.ToLower(strings.TrimSpace(v))
		}
		if v, _ := prof.Config["host"].(string); v != "" {
			host = strings.TrimSpace(v)
		}
		if v, ok := prof.Config["port"].(float64); ok && v > 0 {
			port = int(v)
		}
		if v, _ := prof.Config["database"].(string); v != "" {
			database = strings.TrimSpace(v)
		} else if v, _ := prof.Config["path"].(string); v != "" {
			database = strings.TrimSpace(v)
		}
		if v, _ := prof.Config["username"].(string); v != "" {
			user = strings.TrimSpace(v)
		}
		if v, _ := prof.Config["password_ref"].(string); v != "" {
			passRef = strings.TrimSpace(v)
		} else if v, _ := prof.Config["password"].(string); v != "" {
			passRef = strings.TrimSpace(v)
		}
		if enc, ok := prof.Config["encrypt"].(bool); ok {
			encryptDisabled = !enc
		}
		if capability == "read" {
			readOnly = prof.ReadOnlyDB()
		} else {
			readOnly = false
		}
	}

	pass := ""
	if passRef != "" {
		var err error
		pass, err = resolveSecret(ctx, opts.SecretResolver, passRef)
		if err != nil {
			return "", nil, err
		}
	}

	driverName, dsn, err := buildDSN(drv, host, port, database, user, pass, encryptDisabled, readOnly)
	if err != nil {
		return "", nil, err
	}
	sqldb, err := sql.Open(driverName, dsn)
	if err != nil {
		return "", nil, errs.Wrap(errs.KindInternal, "db.open_failed", "open database connection", err)
	}
	sqldb.SetMaxOpenConns(5)
	sqldb.SetMaxIdleConns(2)
	sqldb.SetConnMaxLifetime(30 * time.Minute)
	return drv, sqldb, nil
}

func buildDSN(drv, host string, port int, database, user, pass string, encryptDisabled, readOnly bool) (string, string, error) {
	switch drv {
	case "sqlite":
		if database == "" {
			return "", "", errs.New(errs.KindValidation, "db.missing_database", "sqlite database path is required")
		}
		if readOnly {
			if database == ":memory:" {
				return "sqlite", "file::memory:?mode=memory&_pragma=query_only(ON)", nil
			}
			q := url.Values{}
			q.Set("mode", "ro")
			q.Add("_pragma", "query_only(ON)")
			slash := filepath.ToSlash(database)
			slash = strings.ReplaceAll(strings.ReplaceAll(slash, "?", "%3F"), "#", "%23")
			return "sqlite", "file:" + slash + "?" + q.Encode(), nil
		}
		return "sqlite", database, nil
	case "postgres":
		if host == "" {
			return "", "", errs.New(errs.KindValidation, "db.missing_host", "postgres host is required")
		}
		if port <= 0 {
			port = 5432
		}
		u := &url.URL{
			Scheme: "postgres",
			User:   url.UserPassword(user, pass),
			Host:   netJoinHostPort(host, port),
			Path:   "/" + strings.TrimPrefix(database, "/"),
		}
		q := u.Query()
		if encryptDisabled {
			q.Set("sslmode", "disable")
		} else {
			q.Set("sslmode", "verify-full")
		}
		if readOnly {
			q.Set("default_transaction_read_only", "on")
		}
		u.RawQuery = q.Encode()
		return "pgx", u.String(), nil
	case "mysql":
		if host == "" {
			return "", "", errs.New(errs.KindValidation, "db.missing_host", "mysql host is required")
		}
		if port <= 0 {
			port = 3306
		}
		dsn, err := formatMySQLDSN(user, pass, host, port, database, encryptDisabled)
		if err != nil {
			return "", "", err
		}
		return "mysql", dsn, nil
	case "mssql":
		if host == "" {
			return "", "", errs.New(errs.KindValidation, "db.missing_host", "mssql host is required")
		}
		if port <= 0 {
			port = 1433
		}
		u := &url.URL{
			Scheme: "sqlserver",
			User:   url.UserPassword(user, pass),
			Host:   netJoinHostPort(host, port),
		}
		q := u.Query()
		if database != "" {
			q.Set("database", database)
		}
		if encryptDisabled {
			q.Set("encrypt", "false")
		} else {
			q.Set("encrypt", "true")
		}
		u.RawQuery = q.Encode()
		return "sqlserver", u.String(), nil
	default:
		return "", "", errs.New(errs.KindValidation, "db.unsupported_driver", fmt.Sprintf("unsupported database driver %q", drv))
	}
}

func netJoinHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// Poller periodically queries a database and emits rows as inbound flow messages.
type Poller struct {
	cfg     ReaderConfig
	opts    OpenOptions
	handler IngestFunc
	clk     clock.Clock

	mu     sync.Mutex
	driver string
	sqldb  *sql.DB
	stopCh chan struct{}
	doneCh chan struct{}
	closed bool
}

// NewPoller validates cfg and constructs a Database Reader Poller.
func NewPoller(cfg ReaderConfig, opts OpenOptions, handler IngestFunc) (*Poller, error) {
	if strings.TrimSpace(cfg.SQL) == "" {
		return nil, errs.New(errs.KindValidation, "db.missing_sql", "db-reader requires a SQL query")
	}
	if err := validateSQLForQuery(cfg.SQL); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "db.invalid_sql", "invalid db-reader SQL", err)
	}
	if cfg.PostProcessMode != "never" && strings.TrimSpace(cfg.PostProcessSQL) != "" {
		if err := validateSQLForExec(cfg.PostProcessSQL); err != nil {
			return nil, errs.Wrap(errs.KindValidation, "db.invalid_post_sql", "invalid db-reader post_process_sql", err)
		}
	}
	applyConnDefaults(&cfg.ConnectionConfig)
	if cfg.PollIntervalMs <= 0 {
		cfg.PollIntervalMs = defaultPollIntervalMs
	}
	if cfg.FetchSize <= 0 {
		cfg.FetchSize = defaultFetchSize
	}
	if cfg.FetchSize > maxFetchSize {
		cfg.FetchSize = maxFetchSize
	}
	if cfg.PostProcessMode == "" {
		cfg.PostProcessMode = "never"
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	return &Poller{
		cfg:     cfg,
		opts:    opts,
		handler: handler,
		clk:     clk,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
	}, nil
}

func (p *Poller) ensureDB(ctx context.Context) (string, *sql.DB, bool, error) {
	keepOpen := p.cfg.KeepConnectionOpen == nil || *p.cfg.KeepConnectionOpen
	p.mu.Lock()
	defer p.mu.Unlock()
	if keepOpen && p.sqldb != nil {
		return p.driver, p.sqldb, false, nil
	}
	capability := "read"
	if p.cfg.PostProcessMode != "never" && strings.TrimSpace(p.cfg.PostProcessSQL) != "" {
		capability = "write"
	}
	drv, sqldb, err := openSQLDB(ctx, p.cfg.ConnectionConfig, p.opts, capability)
	if err != nil {
		return "", nil, false, err
	}
	if keepOpen {
		p.driver = drv
		p.sqldb = sqldb
		return drv, sqldb, false, nil
	}
	return drv, sqldb, true, nil
}

// Start begins polling in a background goroutine until ctx is canceled or Stop is called.
func (p *Poller) Start(ctx context.Context) {
	interval := time.Duration(p.cfg.PollIntervalMs) * time.Millisecond
	go func() {
		defer close(p.doneCh)
		if p.cfg.PollOnceOnStart {
			_ = p.PollOnce(ctx)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-p.stopCh:
				return
			case <-ticker.C:
				_ = p.PollOnce(ctx)
			}
		}
	}()
}

// Stop signals the polling goroutine to exit.
func (p *Poller) Stop() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.stopCh)
	}
	p.mu.Unlock()
}

// Close stops polling and closes any retained database pool.
func (p *Poller) Close() error {
	p.Stop()
	p.mu.Lock()
	sqldb := p.sqldb
	p.sqldb = nil
	p.mu.Unlock()
	if sqldb != nil {
		return sqldb.Close()
	}
	return nil
}

// PollOnce executes one query cycle, invokes handler for each row (or aggregate array),
// and runs post_process_sql according to post_process_mode.
func (p *Poller) PollOnce(ctx context.Context) error {
	drv, sqldb, closeAfter, err := p.ensureDB(ctx)
	if err != nil {
		return err
	}
	if closeAfter {
		defer func() { _ = sqldb.Close() }()
	}

	timeout := time.Duration(p.cfg.QueryTimeoutMs) * time.Millisecond
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tx, err := sqldb.BeginTx(qctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(qctx, p.cfg.SQL)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	var results []map[string]any
	for rows.Next() && len(results) < p.cfg.FetchSize {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		rowMap := make(map[string]any, len(cols))
		for i, col := range cols {
			if b, ok := vals[i].([]byte); ok {
				rowMap[col] = string(b)
			} else {
				rowMap[col] = vals[i]
			}
		}
		results = append(results, rowMap)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_ = tx.Rollback()

	if len(results) == 0 {
		return nil
	}

	if p.cfg.AggregateResults {
		raw, err := json.Marshal(results)
		if err != nil {
			return err
		}
		if p.handler != nil {
			meta := map[string]string{
				"db_driver":    drv,
				"db_row_count": strconv.Itoa(len(results)),
			}
			if err := p.handler(ctx, raw, meta); err != nil {
				return err
			}
		}
		if p.cfg.PostProcessMode == "after_all" && strings.TrimSpace(p.cfg.PostProcessSQL) != "" {
			return p.execPostProcess(ctx, drv, sqldb, map[string]any{
				"row_count": len(results),
			})
		}
		return nil
	}

	for idx, row := range results {
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		if p.handler != nil {
			meta := map[string]string{
				"db_driver":    drv,
				"db_row_index": strconv.Itoa(idx),
				"db_row_count": strconv.Itoa(len(results)),
			}
			if err := p.handler(ctx, raw, meta); err != nil {
				return err
			}
		}
		if p.cfg.PostProcessMode == "after_each" && strings.TrimSpace(p.cfg.PostProcessSQL) != "" {
			if err := p.execPostProcess(ctx, drv, sqldb, row); err != nil {
				return err
			}
		}
	}

	if p.cfg.PostProcessMode == "after_all" && strings.TrimSpace(p.cfg.PostProcessSQL) != "" {
		return p.execPostProcess(ctx, drv, sqldb, map[string]any{
			"row_count": len(results),
		})
	}
	return nil
}

func (p *Poller) execPostProcess(ctx context.Context, drv string, sqldb *sql.DB, params map[string]any) error {
	compiled, args, err := compileNamedSQL(drv, p.cfg.PostProcessSQL, params)
	if err != nil {
		return err
	}
	qctx, cancel := context.WithTimeout(ctx, time.Duration(p.cfg.QueryTimeoutMs)*time.Millisecond)
	defer cancel()
	_, err = sqldb.ExecContext(qctx, compiled, args...)
	return err
}

// Writer executes parameterized SQL DML statements for outbound flow messages.
type Writer struct {
	cfg  WriterConfig
	opts OpenOptions

	mu     sync.Mutex
	driver string
	sqldb  *sql.DB
}

// NewWriter validates cfg and constructs a Database Writer destination connector.
func NewWriter(cfg WriterConfig, opts OpenOptions) (*Writer, error) {
	if strings.TrimSpace(cfg.SQL) == "" {
		return nil, errs.New(errs.KindValidation, "db.missing_sql", "db-writer requires a SQL statement")
	}
	if err := validateSQLForExec(cfg.SQL); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "db.invalid_sql", "invalid db-writer SQL", err)
	}
	applyConnDefaults(&cfg.ConnectionConfig)
	return &Writer{cfg: cfg, opts: opts}, nil
}

func (w *Writer) ensureDB(ctx context.Context) (string, *sql.DB, bool, error) {
	keepOpen := w.cfg.KeepConnectionOpen == nil || *w.cfg.KeepConnectionOpen
	w.mu.Lock()
	defer w.mu.Unlock()
	if keepOpen && w.sqldb != nil {
		return w.driver, w.sqldb, false, nil
	}
	drv, sqldb, err := openSQLDB(ctx, w.cfg.ConnectionConfig, w.opts, "write")
	if err != nil {
		return "", nil, false, err
	}
	if keepOpen {
		w.driver = drv
		w.sqldb = sqldb
		return drv, sqldb, false, nil
	}
	return drv, sqldb, true, nil
}

// Execute binds top-level JSON object fields and metadata keys as SQL parameters and executes SQL.
func (w *Writer) Execute(ctx context.Context, payload []byte, meta map[string]string) (int64, bool, error) {
	drv, sqldb, closeAfter, err := w.ensureDB(ctx)
	if err != nil {
		return 0, isRetryableDBErr(err), err
	}
	if closeAfter {
		defer func() { _ = sqldb.Close() }()
	}

	params := map[string]any{
		"payload": string(payload),
	}
	for k, v := range meta {
		params[k] = v
	}
	var obj map[string]any
	if len(payload) > 0 && json.Unmarshal(payload, &obj) == nil {
		for k, v := range obj {
			switch tv := v.(type) {
			case map[string]any, []any:
				if raw, merr := json.Marshal(tv); merr == nil {
					params[k] = string(raw)
				}
			default:
				params[k] = tv
			}
		}
	}

	compiled, args, err := compileNamedSQL(drv, w.cfg.SQL, params)
	if err != nil {
		return 0, false, err
	}
	qctx, cancel := context.WithTimeout(ctx, time.Duration(w.cfg.QueryTimeoutMs)*time.Millisecond)
	defer cancel()
	res, err := sqldb.ExecContext(qctx, compiled, args...)
	if err != nil {
		return 0, isRetryableDBErr(err), err
	}
	affected, _ := res.RowsAffected()
	return affected, false, nil
}

// Close releases any retained database pool.
func (w *Writer) Close() error {
	w.mu.Lock()
	sqldb := w.sqldb
	w.sqldb = nil
	w.mu.Unlock()
	if sqldb != nil {
		return sqldb.Close()
	}
	return nil
}

func isRetryableDBErr(err error) bool {
	if err == nil {
		return false
	}
	if errs.HasKind(err, errs.KindValidation) || errs.HasKind(err, errs.KindForbidden) || errs.HasKind(err, errs.KindBadRequest) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"busy", "locked", "timeout", "connection refused", "connection reset", "broken pipe", "deadlock", "eof"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// compileNamedSQL replaces :param and ${param} placeholders outside comments/literals
// with driver-specific positional placeholders and returns bound arguments.
func compileNamedSQL(driver, query string, params map[string]any) (string, []any, error) {
	var b strings.Builder
	var args []any
	argIdx := 0
	placeholder := func() string {
		argIdx++
		switch driver {
		case "postgres":
			return fmt.Sprintf("$%d", argIdx)
		case "mssql":
			return fmt.Sprintf("@p%d", argIdx)
		default:
			return "?"
		}
	}

	n := len(query)
	for i := 0; i < n; {
		c := query[i]
		// Line comment
		if c == '-' && i+1 < n && query[i+1] == '-' {
			start := i
			i += 2
			for i < n && query[i] != '\n' {
				i++
			}
			b.WriteString(query[start:i])
			continue
		}
		// Block comment
		if c == '/' && i+1 < n && query[i+1] == '*' {
			start := i
			i += 2
			for i+1 < n && !(query[i] == '*' && query[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			b.WriteString(query[start:i])
			continue
		}
		// Quoted string/identifier literal
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			start := i
			i++
			for i < n {
				if query[i] == quote {
					if i+1 < n && query[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteString(query[start:i])
			continue
		}
		// ${name} placeholder
		if c == '$' && i+1 < n && query[i+1] == '{' {
			end := strings.IndexByte(query[i+2:], '}')
			if end > 0 {
				name := strings.TrimSpace(query[i+2 : i+2+end])
				if isValidParamName(name) {
					val, ok := params[name]
					if !ok {
						return "", nil, errs.New(errs.KindValidation, "db.missing_param", fmt.Sprintf("missing SQL parameter %q", name))
					}
					b.WriteString(placeholder())
					args = append(args, val)
					i += end + 3
					continue
				}
			}
		}
		// :name placeholder (skip :: type casts)
		if c == ':' {
			if i+1 < n && query[i+1] == ':' {
				b.WriteString("::")
				i += 2
				continue
			}
			if i > 0 && query[i-1] == ':' {
				b.WriteByte(c)
				i++
				continue
			}
			if i+1 < n && isSQLIdentStart(query[i+1]) {
				j := i + 2
				for j < n && isSQLIdentPart(query[j]) {
					j++
				}
				name := query[i+1 : j]
				val, ok := params[name]
				if !ok {
					return "", nil, errs.New(errs.KindValidation, "db.missing_param", fmt.Sprintf("missing SQL parameter %q", name))
				}
				b.WriteString(placeholder())
				args = append(args, val)
				i = j
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), args, nil
}

func isValidParamName(name string) bool {
	if name == "" || !isSQLIdentStart(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !isSQLIdentPart(name[i]) {
			return false
		}
	}
	return true
}

var forbiddenSQLKeywords = map[string]struct{}{
	"CREATE":   {},
	"DROP":     {},
	"ALTER":    {},
	"TRUNCATE": {},
	"ATTACH":   {},
	"DETACH":   {},
	"PRAGMA":   {},
	"VACUUM":   {},
	"COPY":     {},
	"DO":       {},
	"GRANT":    {},
	"REVOKE":   {},
}

var allowedQueryStartKeywords = map[string]struct{}{
	"SELECT": {},
	"WITH":   {},
}

func validateSQLForQuery(q string) error {
	tokens, err := tokenizeSQL(q)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return errors.New("empty SQL query")
	}
	if _, ok := allowedQueryStartKeywords[tokens[0]]; !ok {
		return fmt.Errorf("query must start with SELECT or WITH (got %s)", tokens[0])
	}
	for _, tok := range tokens {
		if _, blocked := forbiddenSQLKeywords[tok]; blocked {
			return fmt.Errorf("forbidden SQL keyword %s", tok)
		}
	}
	return nil
}

func validateSQLForExec(q string) error {
	tokens, err := tokenizeSQL(q)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return errors.New("empty SQL statement")
	}
	for _, tok := range tokens {
		if _, blocked := forbiddenSQLKeywords[tok]; blocked {
			return fmt.Errorf("DDL/administrative SQL keyword %s is forbidden", tok)
		}
	}
	return nil
}

func tokenizeSQL(q string) ([]string, error) {
	var tokens []string
	seenSemicolon := false
	n := len(q)
	for i := 0; i < n; {
		c := q[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		if c == '-' && i+1 < n && q[i+1] == '-' {
			i += 2
			for i < n && q[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && q[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if q[i] == '*' && q[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated SQL block comment")
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			if seenSemicolon {
				return nil, errors.New("multi-statement SQL is forbidden")
			}
			quote := c
			i++
			for i < n {
				if q[i] == quote {
					if i+1 < n && q[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '$' && i+1 < n && q[i+1] == '{' {
			end := strings.IndexByte(q[i+2:], '}')
			if end >= 0 {
				i += end + 3
				continue
			}
		}
		if c == ';' {
			if seenSemicolon {
				return nil, errors.New("multi-statement SQL is forbidden")
			}
			seenSemicolon = true
			i++
			continue
		}
		if seenSemicolon {
			return nil, errors.New("multi-statement SQL is forbidden")
		}
		if isSQLIdentStart(c) {
			start := i
			i++
			for i < n && isSQLIdentPart(q[i]) {
				i++
			}
			tokens = append(tokens, strings.ToUpper(q[start:i]))
			continue
		}
		i++
	}
	return tokens, nil
}

func isSQLIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isSQLIdentPart(c byte) bool {
	return isSQLIdentStart(c) || (c >= '0' && c <= '9')
}

// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	lua "github.com/yuin/gopher-lua"
	_ "modernc.org/sqlite"

	"github.com/pjlammertyn/joy-connect/internal/connections"
)

const defaultMaxDBRows = 1000

type dbHandle struct {
	sqlDB     *sql.DB
	closeOnce sync.Once
	prof      connections.Profile
	flowID    string
	reg       *Registry
	cc        CallContext
	budget    *CallBudget
	maxRows   int
}

func (h *dbHandle) close() {
	if h == nil || h.sqlDB == nil {
		return
	}
	h.closeOnce.Do(func() {
		_ = h.sqlDB.Close()
	})
}

func (r *Registry) installDBModule(L *lua.LState, env *lua.LTable, cc CallContext, budget *CallBudget) {
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	methods := L.NewTable()

	methods.RawSetString("query", L.NewFunction(func(L *lua.LState) int {
		h := checkDBHandle(L)
		if h == nil {
			return 0
		}
		if err := h.budget.Reserve(h.reg.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		query := L.CheckString(2)
		args := collectSQLArgs(L, 3)
		rows, err := h.execQuery(query, args)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, rows))
		return 1
	}))

	methods.RawSetString("query_one", L.NewFunction(func(L *lua.LState) int {
		h := checkDBHandle(L)
		if h == nil {
			return 0
		}
		if err := h.budget.Reserve(h.reg.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		query := L.CheckString(2)
		args := collectSQLArgs(L, 3)
		rows, err := h.execQuery(query, args)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if len(rows) == 0 {
			L.Push(lua.LNil)
			return 1
		}
		L.Push(goToLua(L, rows[0]))
		return 1
	}))

	methods.RawSetString("exec", L.NewFunction(func(L *lua.LState) int {
		h := checkDBHandle(L)
		if h == nil {
			return 0
		}
		if err := h.budget.Reserve(h.reg.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if _, err := h.reg.deps.Connections.Authorize(h.cc.Context, h.flowID, h.prof.Name, "write"); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		stmt := L.CheckString(2)
		if err := validateSQLForExec(stmt); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		args := collectSQLArgs(L, 3)
		qctx, cancel := context.WithTimeout(h.cc.Context, 5*time.Second)
		defer cancel()
		res, err := h.sqlDB.ExecContext(qctx, stmt, args...)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		affected, _ := res.RowsAffected()
		out := L.NewTable()
		out.RawSetString("rows_affected", lua.LNumber(affected))
		L.Push(out)
		return 1
	}))

	methods.RawSetString("close", L.NewFunction(func(L *lua.LState) int {
		h := checkDBHandle(L)
		if h != nil {
			h.close()
		}
		return 0
	}))
	mt.RawSetString("__index", methods)

	mod := L.NewTable()
	mod.RawSetString("open", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Connections == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("connections store not configured"))
			return 2
		}
		profileName := L.CheckString(1)
		prof, err := r.deps.Connections.Authorize(cc.Context, cc.FlowID, profileName, "read")
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if prof.Kind != connections.KindDB {
			L.Push(lua.LNil)
			L.Push(lua.LString(fmt.Sprintf("profile %q is not a db profile", profileName)))
			return 2
		}
		driverName, dsn, err := r.buildDBDSN(cc.Context, prof)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		sqldb, err := sql.Open(driverName, dsn)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		sqldb.SetMaxOpenConns(5)
		sqldb.SetMaxIdleConns(2)
		sqldb.SetConnMaxLifetime(30 * time.Minute)

		h := &dbHandle{
			sqlDB:   sqldb,
			prof:    prof,
			flowID:  cc.FlowID,
			reg:     r,
			cc:      cc,
			budget:  budget,
			maxRows: defaultMaxDBRows,
		}
		if cc.OnCleanup != nil {
			cc.OnCleanup(h.close)
		}

		ud := L.NewUserData()
		ud.Value = h
		L.SetMetatable(ud, mt)
		L.Push(ud)
		return 1
	}))
	env.RawSetString("db", mod)
}

func checkDBHandle(L *lua.LState) *dbHandle {
	ud := L.CheckUserData(1)
	h, ok := ud.Value.(*dbHandle)
	if !ok || h == nil {
		L.Push(lua.LNil)
		L.Push(lua.LString("invalid db handle"))
		return nil
	}
	return h
}

func (h *dbHandle) execQuery(query string, args []any) ([]any, error) {
	if err := validateSQLForQuery(query); err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(h.cc.Context, 5*time.Second)
	defer cancel()
	tx, err := h.sqlDB.BeginTx(qctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(qctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var result []any
	for rows.Next() {
		if len(result) >= h.maxRows {
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		rowMap := make(map[string]any, len(cols))
		for i, col := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				rowMap[col] = string(b)
			} else {
				rowMap[col] = v
			}
		}
		result = append(result, rowMap)
	}
	return result, rows.Err()
}

func (r *Registry) buildDBDSN(ctx context.Context, prof connections.Profile) (string, string, error) {
	drv, _ := prof.Config["driver"].(string)
	host, _ := prof.Config["host"].(string)
	database, _ := prof.Config["database"].(string)
	if database == "" {
		database, _ = prof.Config["path"].(string)
	}
	user, _ := prof.Config["username"].(string)
	passRef, _ := prof.Config["password_ref"].(string)
	if passRef == "" {
		passRef, _ = prof.Config["password"].(string)
	}
	pass := ""
	if passRef != "" {
		var err error
		if !strings.HasPrefix(passRef, "secret:") && !strings.HasPrefix(passRef, "${secret:") {
			passRef = "secret:" + passRef
		}
		pass, err = r.resolveSecretRef(ctx, passRef)
		if err != nil {
			return "", "", err
		}
	}

	port := 0
	if p, ok := prof.Config["port"].(float64); ok {
		port = int(p)
	}

	readOnly := prof.ReadOnlyDB()
	encryptDisabled := false
	if enc, ok := prof.Config["encrypt"].(bool); ok && !enc {
		encryptDisabled = true
	}

	switch drv {
	case "sqlite":
		if readOnly {
			return "sqlite", sqliteReadOnlyDSN(database), nil
		}
		return "sqlite", database, nil
	case "postgres":
		if port == 0 {
			port = 5432
		}
		u := &url.URL{
			Scheme: "postgres",
			User:   url.UserPassword(user, pass),
			Host:   fmt.Sprintf("%s:%d", host, port),
			Path:   "/" + strings.TrimPrefix(database, "/"),
		}
		q := u.Query()
		q.Set("sslmode", "verify-full")
		if encryptDisabled {
			q.Set("sslmode", "disable")
		}
		if readOnly {
			q.Set("default_transaction_read_only", "on")
		}
		u.RawQuery = q.Encode()
		return "pgx", u.String(), nil
	case "mysql":
		if port == 0 {
			port = 3306
		}
		dsn, err := formatMySQLDSN(user, pass, host, port, database, encryptDisabled)
		if err != nil {
			return "", "", err
		}
		return "mysql", dsn, nil
	case "mssql":
		if port == 0 {
			port = 1433
		}
		u := &url.URL{
			Scheme: "sqlserver",
			User:   url.UserPassword(user, pass),
			Host:   fmt.Sprintf("%s:%d", host, port),
		}
		q := u.Query()
		q.Set("database", database)
		u.RawQuery = q.Encode()
		return "sqlserver", u.String(), nil
	default:
		return "", "", fmt.Errorf("unsupported db driver %q", drv)
	}
}

func collectSQLArgs(L *lua.LState, startIdx int) []any {
	top := L.GetTop()
	if top < startIdx {
		return nil
	}
	if top == startIdx && L.Get(startIdx).Type() == lua.LTTable {
		t := L.CheckTable(startIdx)
		args := make([]any, 0, t.MaxN())
		for i := 1; i <= t.MaxN(); i++ {
			args = append(args, luaToGo(L, t.RawGetInt(i), 0))
		}
		return args
	}
	args := make([]any, 0, top-startIdx+1)
	for i := startIdx; i <= top; i++ {
		args = append(args, luaToGo(L, L.Get(i), 0))
	}
	return args
}

func sqliteReadOnlyDSN(database string) string {
	if database == ":memory:" {
		return "file::memory:?mode=memory&_pragma=query_only(ON)"
	}
	if strings.HasPrefix(database, "file:") {
		if u, err := url.Parse(database); err == nil {
			q := u.Query()
			q.Set("mode", "ro")
			q.Add("_pragma", "query_only(ON)")
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	u := &url.URL{Scheme: "file", Path: database}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(ON)")
	u.RawQuery = q.Encode()
	return u.String()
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
	"SELECT":  {},
	"WITH":    {},
	"EXPLAIN": {},
}

func validateSQLForQuery(q string) error {
	tokens, err := tokenizeSQL(q)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return fmt.Errorf("empty SQL query")
	}
	if _, ok := allowedQueryStartKeywords[tokens[0]]; !ok {
		return fmt.Errorf("query must start with SELECT, WITH, or EXPLAIN (got %s)", tokens[0])
	}
	for _, tok := range tokens {
		if _, blocked := forbiddenSQLKeywords[tok]; blocked {
			return fmt.Errorf("forbidden SQL keyword %s in script query", tok)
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
		return fmt.Errorf("empty SQL statement")
	}
	for _, tok := range tokens {
		if _, blocked := forbiddenSQLKeywords[tok]; blocked {
			return fmt.Errorf("DDL/administrative SQL statement %s is forbidden in scripts", tok)
		}
	}
	return nil
}

// isDDLStatement reports whether q fails script SQL DDL/multi-statement validation.
func isDDLStatement(q string) bool {
	return validateSQLForExec(q) != nil
}

// tokenizeSQL strips comments and string/identifier literals, rejects multi-statement semicolons,
// and returns uppercase SQL keyword/identifier tokens.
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
		// Line comment: -- ...
		if c == '-' && i+1 < n && q[i+1] == '-' {
			i += 2
			for i < n && q[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment: /* ... */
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
				return nil, fmt.Errorf("unterminated SQL block comment")
			}
			continue
		}
		// Quoted strings/identifiers: '...', "...", `...`
		if c == '\'' || c == '"' || c == '`' {
			if seenSemicolon {
				return nil, fmt.Errorf("multi-statement SQL is forbidden")
			}
			quote := c
			i++
			for i < n {
				if q[i] == quote {
					if i+1 < n && q[i+1] == quote {
						i += 2 // escaped quote
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		// Postgres dollar-quoted strings: $tag$...$tag$
		if c == '$' {
			endTag := strings.IndexByte(q[i+1:], '$')
			if endTag >= 0 {
				tag := q[i : i+endTag+2]
				validTag := true
				for k := 1; k < len(tag)-1; k++ {
					ch := tag[k]
					if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
						validTag = false
						break
					}
				}
				if validTag {
					if seenSemicolon {
						return nil, fmt.Errorf("multi-statement SQL is forbidden")
					}
					closeIdx := strings.Index(q[i+len(tag):], tag)
					if closeIdx < 0 {
						return nil, fmt.Errorf("unterminated SQL dollar-quoted string")
					}
					i = i + len(tag) + closeIdx + len(tag)
					continue
				}
			}
		}
		if c == ';' {
			if seenSemicolon {
				return nil, fmt.Errorf("multi-statement SQL is forbidden")
			}
			seenSemicolon = true
			i++
			continue
		}
		if seenSemicolon {
			return nil, fmt.Errorf("multi-statement SQL is forbidden")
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

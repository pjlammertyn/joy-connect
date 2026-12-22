// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

var (
	reAlterAddCol     = regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+([A-Za-z_][A-Za-z0-9_]*)\s+ADD\s+COLUMN\s+(IF\s+NOT\s+EXISTS\s+)?`)
	reCreateTable     = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?`)
	reCreateIndex     = regexp.MustCompile(`(?i)\bCREATE\s+(UNIQUE\s+)?INDEX\s+(IF\s+NOT\s+EXISTS\s+)?`)
	reWithoutRowID    = regexp.MustCompile(`(?i)\s+WITHOUT\s+ROWID\b`)
	reIntPKAutoInc    = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`)
	reInsertOrIgnore  = regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b`)
)

// RewriteSQLToPostgres converts SQLite `?` placeholders and `INSERT OR IGNORE` statements
// into PostgreSQL `$1, $2, ...` placeholders and `INSERT ... ON CONFLICT DO NOTHING`.
func RewriteSQLToPostgres(query string) string {
	var b strings.Builder
	b.Grow(len(query) + 16)

	paramIdx := 1
	n := len(query)
	for i := 0; i < n; {
		c := query[i]
		// Single-quoted SQL string literal ('...''...')
		if c == '\'' {
			b.WriteByte(c)
			i++
			for i < n {
				b.WriteByte(query[i])
				if query[i] == '\'' {
					i++
					if i < n && query[i] == '\'' {
						b.WriteByte(query[i])
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}
		// Double-quoted SQL identifier ("...""...")
		if c == '"' {
			b.WriteByte(c)
			i++
			for i < n {
				b.WriteByte(query[i])
				if query[i] == '"' {
					i++
					if i < n && query[i] == '"' {
						b.WriteByte(query[i])
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}
		// Line comment (-- ...\n)
		if c == '-' && i+1 < n && query[i+1] == '-' {
			for i < n && query[i] != '\n' {
				b.WriteByte(query[i])
				i++
			}
			continue
		}
		// Block comment (/* ... */)
		if c == '/' && i+1 < n && query[i+1] == '*' {
			b.WriteString("/*")
			i += 2
			for i < n {
				if query[i] == '*' && i+1 < n && query[i+1] == '/' {
					b.WriteString("*/")
					i += 2
					break
				}
				b.WriteByte(query[i])
				i++
			}
			continue
		}
		// Parameter placeholder (?)
		if c == '?' {
			fmt.Fprintf(&b, "$%d", paramIdx)
			paramIdx++
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}

	out := b.String()
	if reInsertOrIgnore.MatchString(out) {
		out = reInsertOrIgnore.ReplaceAllString(out, "INSERT INTO")
		trimmed := strings.TrimRight(out, " \t\r\n")
		if strings.HasSuffix(trimmed, ";") {
			base := strings.TrimSuffix(trimmed, ";")
			if !strings.Contains(strings.ToUpper(base), "ON CONFLICT") {
				out = base + " ON CONFLICT DO NOTHING;"
			}
		} else if !strings.Contains(strings.ToUpper(trimmed), "ON CONFLICT") {
			out = trimmed + " ON CONFLICT DO NOTHING"
		}
	}
	return out
}

// TranslateSQLiteMigrationToPostgres converts SQLite migration DDL to PostgreSQL-compatible DDL
// while preserving goose directives (`-- +goose Up`, etc.) and 64-bit integer columns (`BIGINT`).
func TranslateSQLiteMigrationToPostgres(sqlText string) string {
	lines := strings.Split(strings.ReplaceAll(sqlText, "\r\n", "\n"), "\n")
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") {
			continue
		}
		// Strip trailing inline -- comment only for structural keywords if safe, or translate line as SQL.
		codePart := line
		commentPart := ""
		if ci := findLineCommentOutsideQuotes(line); ci >= 0 {
			codePart = line[:ci]
			commentPart = line[ci:]
		}
		codePart = reIntPKAutoInc.ReplaceAllString(codePart, "BIGSERIAL PRIMARY KEY")
		codePart = reWithoutRowID.ReplaceAllString(codePart, "")
		codePart = reAlterAddCol.ReplaceAllString(codePart, "ALTER TABLE $1 ADD COLUMN IF NOT EXISTS ")
		codePart = reCreateTable.ReplaceAllString(codePart, "CREATE TABLE IF NOT EXISTS ")
		codePart = reCreateIndex.ReplaceAllString(codePart, "CREATE ${1}INDEX IF NOT EXISTS ")
		codePart = replaceTypesOutsideQuotes(codePart)
		lines[idx] = codePart + commentPart
	}
	return strings.Join(lines, "\n")
}

func findLineCommentOutsideQuotes(s string) int {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				if inSingle && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				if inDouble && i+1 < len(s) && s[i+1] == '"' {
					i++
					continue
				}
				inDouble = !inDouble
			}
		case '-':
			if !inSingle && !inDouble && i+1 < len(s) && s[i+1] == '-' {
				return i
			}
		}
	}
	return -1
}

func replaceTypesOutsideQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		if c == '\'' || c == '"' {
			q := c
			b.WriteByte(q)
			i++
			for i < n {
				b.WriteByte(s[i])
				if s[i] == q {
					i++
					if i < n && s[i] == q {
						b.WriteByte(s[i])
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}
		if unicode.IsLetter(rune(c)) || c == '_' {
			start := i
			for i < n && (unicode.IsLetter(rune(s[i])) || unicode.IsDigit(rune(s[i])) || s[i] == '_') {
				i++
			}
			word := s[start:i]
			switch strings.ToUpper(word) {
			case "INTEGER":
				b.WriteString("BIGINT")
			case "BLOB":
				b.WriteString("BYTEA")
			case "REAL":
				b.WriteString("DOUBLE PRECISION")
			default:
				b.WriteString(word)
			}
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

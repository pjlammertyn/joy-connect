// SPDX-License-Identifier: MPL-2.0

package script

import (
	"errors"
	"fmt"
	"strings"

	"github.com/yuin/gopher-lua/ast"
	"github.com/yuin/gopher-lua/parse"
)

// LintSeverity distinguishes static lint severities (docs/spec/script.md §11).
type LintSeverity string

const (
	SeverityError   LintSeverity = "error"
	SeverityWarning LintSeverity = "warning"
	SeverityInfo    LintSeverity = "info"
)

// LintFinding reports one static diagnostic for `POST /api/v1/scripts/lint`.
type LintFinding struct {
	Code     string       `json:"code"`
	Severity LintSeverity `json:"severity"`
	Line     int          `json:"line"`
	Col      int          `json:"col"`
	Message  string       `json:"message"`
}

var forbiddenGlobals = map[string]bool{
	"os":             true,
	"io":             true,
	"debug":          true,
	"package":        true,
	"dofile":         true,
	"loadfile":       true,
	"load":           true,
	"loadstring":     true,
	"print":          true,
	"module":         true,
	"collectgarbage": true,
	"getfenv":        true,
	"setfenv":        true,
	"gcinfo":         true,
	"newproxy":       true,
}

var allowedGlobals = map[string]bool{
	"msg": true, "resp": true, "ctx": true,
	"string": true, "table": true, "math": true, "coroutine": true,
	"pairs": true, "ipairs": true, "next": true, "select": true,
	"tonumber": true, "tostring": true, "type": true, "error": true,
	"pcall": true, "xpcall": true, "unpack": true, "assert": true,
	"rawget": true, "rawset": true, "rawequal": true,
	"getmetatable": true, "setmetatable": true,
	"require": true, "_G": true, "_VERSION": true,
	"json": true, "xml": true, "hl7": true, "convert": true,
	"time": true, "utf8": true, "base64": true, "hex": true,
	"hash": true, "uuid": true, "regexp": true, "lookup": true, "template": true,
}

// Lint parses Lua code and emits AST diagnostics L001–L006.
func Lint(kind Kind, code string, declaredColumns MetadataSchema) []LintFinding {
	return LintWithLanguage(kind, LangLua, code, declaredColumns)
}

// LintWithLanguage parses Lua or JavaScript code and emits AST diagnostics.
func LintWithLanguage(kind Kind, language, code string, declaredColumns MetadataSchema) []LintFinding {
	if NormalizeLanguage(language) == LangJS {
		return lintJS(kind, code, declaredColumns)
	}
	chunk, err := parse.Parse(strings.NewReader(code), "lint")
	if err != nil {
		line, col := 1, 1
		var pe *parse.Error
		if errors.As(err, &pe) {
			line = pe.Pos.Line
			col = pe.Pos.Column
		}
		return []LintFinding{{
			Code:     "L001",
			Severity: SeverityError,
			Line:     line,
			Col:      col,
			Message:  err.Error(),
		}}
	}

	expectedEntry, _ := entryPointName(kind)
	expectedParams := expectedParamCount(kind)

	l := &linter{
		expectedEntry:   expectedEntry,
		expectedParams:  expectedParams,
		declaredColumns: declaredColumns,
	}
	l.walkBlock(chunk, map[string]bool{})

	if expectedEntry != "" && !l.foundEntry {
		l.findings = append(l.findings, LintFinding{
			Code:     "L003",
			Severity: SeverityWarning,
			Line:     1,
			Col:      1,
			Message:  fmt.Sprintf("entry-point function %q is missing", expectedEntry),
		})
	}
	return l.findings
}

func expectedParamCount(kind Kind) int {
	switch kind {
	case KindFilter, KindTransformer, KindResponseTransformer, KindPreprocessor:
		return 2
	case KindPostprocessor, KindDeploy, KindUndeploy:
		return 1
	case KindAckBuilder:
		return 4
	default:
		return -1
	}
}

type linter struct {
	expectedEntry   string
	expectedParams  int
	declaredColumns MetadataSchema
	foundEntry      bool
	findings        []LintFinding
}

func (l *linter) walkBlock(stmts []ast.Stmt, locals map[string]bool) {
	_ = l.walkBlockRet(stmts, locals)
}

func (l *linter) walkBlockRet(stmts []ast.Stmt, locals map[string]bool) bool {
	seenReturn := false
	for _, st := range stmts {
		if seenReturn {
			l.findings = append(l.findings, LintFinding{
				Code:     "L006",
				Severity: SeverityInfo,
				Line:     st.Line(),
				Col:      1,
				Message:  "unreachable statement after return",
			})
			break
		}
		switch s := st.(type) {
		case *ast.ReturnStmt:
			seenReturn = true
			for _, ex := range s.Exprs {
				l.walkExpr(ex, locals)
			}
		case *ast.LocalAssignStmt:
			for _, ex := range s.Exprs {
				l.walkExpr(ex, locals)
			}
			for _, n := range s.Names {
				locals[n] = true
			}
		case *ast.AssignStmt:
			for _, ex := range s.Rhs {
				l.walkExpr(ex, locals)
			}
			for _, lh := range s.Lhs {
				if id, ok := lh.(*ast.IdentExpr); ok {
					if !locals[id.Value] && id.Value != l.expectedEntry {
						l.findings = append(l.findings, LintFinding{
							Code:     "L002",
							Severity: SeverityWarning,
							Line:     id.Line(),
							Col:      1,
							Message:  fmt.Sprintf("assignment to undeclared global %q (missing local?)", id.Value),
						})
					}
				} else {
					l.walkExpr(lh, locals)
				}
			}
		case *ast.FuncDefStmt:
			name := funcDefRootName(s.Name)
			if name != "" && name == l.expectedEntry {
				l.foundEntry = true
				if l.expectedParams >= 0 && s.Func != nil && s.Func.ParList != nil && len(s.Func.ParList.Names) != l.expectedParams {
					l.findings = append(l.findings, LintFinding{
						Code:     "L003",
						Severity: SeverityWarning,
						Line:     s.Line(),
						Col:      1,
						Message:  fmt.Sprintf("entry function %q expects %d parameters, got %d", name, l.expectedParams, len(s.Func.ParList.Names)),
					})
				}
			} else if name != "" && s.Name.Receiver == nil && s.Name.Func == nil && !locals[name] {
				l.findings = append(l.findings, LintFinding{
					Code:     "L002",
					Severity: SeverityWarning,
					Line:     s.Line(),
					Col:      1,
					Message:  fmt.Sprintf("global function %q outside entry point", name),
				})
			}
			l.walkFuncExpr(s.Func, locals)
		case *ast.FuncCallStmt:
			l.walkExpr(s.Expr, locals)
		case *ast.IfStmt:
			l.walkExpr(s.Condition, locals)
			l.walkBlock(s.Then, cloneLocals(locals))
			l.walkBlock(s.Else, cloneLocals(locals))
		case *ast.WhileStmt:
			l.walkExpr(s.Condition, locals)
			l.walkBlock(s.Stmts, cloneLocals(locals))
		case *ast.RepeatStmt:
			sub := cloneLocals(locals)
			l.walkBlock(s.Stmts, sub)
			l.walkExpr(s.Condition, sub)
		case *ast.DoBlockStmt:
			if l.walkBlockRet(s.Stmts, cloneLocals(locals)) {
				seenReturn = true
			}
		case *ast.NumberForStmt:
			l.walkExpr(s.Init, locals)
			l.walkExpr(s.Limit, locals)
			if s.Step != nil {
				l.walkExpr(s.Step, locals)
			}
			sub := cloneLocals(locals)
			sub[s.Name] = true
			l.walkBlock(s.Stmts, sub)
		case *ast.GenericForStmt:
			for _, ex := range s.Exprs {
				l.walkExpr(ex, locals)
			}
			sub := cloneLocals(locals)
			for _, n := range s.Names {
				sub[n] = true
			}
			l.walkBlock(s.Stmts, sub)
		}
	}
	return seenReturn
}

func (l *linter) walkFuncExpr(fn *ast.FunctionExpr, outer map[string]bool) {
	if fn == nil {
		return
	}
	sub := cloneLocals(outer)
	if fn.ParList != nil {
		for _, p := range fn.ParList.Names {
			sub[p] = true
		}
	}
	l.walkBlock(fn.Stmts, sub)
}

func (l *linter) walkExpr(ex ast.Expr, locals map[string]bool) {
	if ex == nil {
		return
	}
	switch e := ex.(type) {
	case *ast.IdentExpr:
		if forbiddenGlobals[e.Value] && !locals[e.Value] {
			l.findings = append(l.findings, LintFinding{
				Code:     "L005",
				Severity: SeverityWarning,
				Line:     e.Line(),
				Col:      1,
				Message:  fmt.Sprintf("use of removed/forbidden global %q", e.Value),
			})
		}
	case *ast.AttrGetExpr:
		if id, ok := e.Object.(*ast.IdentExpr); ok && forbiddenGlobals[id.Value] && !locals[id.Value] {
			l.findings = append(l.findings, LintFinding{
				Code:     "L005",
				Severity: SeverityWarning,
				Line:     e.Line(),
				Col:      1,
				Message:  fmt.Sprintf("use of removed/forbidden global %q", id.Value),
			})
			return
		}
		l.walkExpr(e.Object, locals)
		l.walkExpr(e.Key, locals)
	case *ast.FuncCallExpr:
		if e.Method == "set" && len(e.Args) >= 1 && l.declaredColumns != nil {
			if isCtxMetadata(e.Receiver) {
				if lit, ok := e.Args[0].(*ast.StringExpr); ok {
					if _, exists := l.declaredColumns[lit.Value]; !exists {
						l.findings = append(l.findings, LintFinding{
							Code:     "L004",
							Severity: SeverityWarning,
							Line:     e.Line(),
							Col:      1,
							Message:  fmt.Sprintf("undeclared metadata column %q in ctx.metadata:set", lit.Value),
						})
					}
				}
			}
		}
		l.walkExpr(e.Func, locals)
		l.walkExpr(e.Receiver, locals)
		for _, a := range e.Args {
			l.walkExpr(a, locals)
		}
	case *ast.FunctionExpr:
		l.walkFuncExpr(e, locals)
	case *ast.LogicalOpExpr:
		l.walkExpr(e.Lhs, locals)
		l.walkExpr(e.Rhs, locals)
	case *ast.RelationalOpExpr:
		l.walkExpr(e.Lhs, locals)
		l.walkExpr(e.Rhs, locals)
	case *ast.ArithmeticOpExpr:
		l.walkExpr(e.Lhs, locals)
		l.walkExpr(e.Rhs, locals)
	case *ast.StringConcatOpExpr:
		l.walkExpr(e.Lhs, locals)
		l.walkExpr(e.Rhs, locals)
	case *ast.UnaryMinusOpExpr:
		l.walkExpr(e.Expr, locals)
	case *ast.UnaryNotOpExpr:
		l.walkExpr(e.Expr, locals)
	case *ast.UnaryLenOpExpr:
		l.walkExpr(e.Expr, locals)
	case *ast.TableExpr:
		for _, f := range e.Fields {
			l.walkExpr(f.Key, locals)
			l.walkExpr(f.Value, locals)
		}
	}
}

func isCtxMetadata(ex ast.Expr) bool {
	ag, ok := ex.(*ast.AttrGetExpr)
	if !ok {
		return false
	}
	id, ok := ag.Object.(*ast.IdentExpr)
	if !ok || id.Value != "ctx" {
		return false
	}
	key, ok := ag.Key.(*ast.StringExpr)
	return ok && key.Value == "metadata"
}

func funcDefRootName(name *ast.FuncName) string {
	if name == nil || name.Func == nil {
		return ""
	}
	if id, ok := name.Func.(*ast.IdentExpr); ok {
		return id.Value
	}
	return ""
}

func cloneLocals(m map[string]bool) map[string]bool {
	cp := make(map[string]bool, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

var _ = allowedGlobals

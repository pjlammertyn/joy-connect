//go:build !slim || js

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

type jsCodeEdit struct {
	offset int
	seq    int
	text   string
}

// instrumentJSForDebug inserts inline __jc_dbg_line(chunkKey, line, evalClosure) probes
// at executable statement boundaries while preserving exact 1-based line numbers.
func instrumentJSForDebug(chunkKey, name, code string) (string, error) {
	prog, err := parser.ParseFile(nil, name, code, 0)
	if err != nil {
		return "", &Error{
			Kind:    ErrSyntax,
			Script:  name,
			Line:    extractJSParseLine(err),
			Message: err.Error(),
			Cause:   err,
		}
	}

	var edits []jsCodeEdit
	seq := 0
	addEdit := func(off int, txt string) {
		if off < 0 {
			off = 0
		}
		if off > len(code) {
			off = len(code)
		}
		seq++
		edits = append(edits, jsCodeEdit{offset: off, seq: seq, text: txt})
	}
	probeForOffset := func(off int) string {
		if off < 0 {
			off = 0
		}
		if off > len(code) {
			off = len(code)
		}
		line := 1 + strings.Count(code[:off], "\n")
		return fmt.Sprintf("%s(%s,%d,function(__jc_e){return eval(__jc_e);});", dbgProbeGlobal, strconv.Quote(chunkKey), line)
	}

	var walkExpr func(ast.Expression)
	var walkStmt func(st ast.Statement, emitProbe bool)
	var walkBodyOrWrap func(st ast.Statement)

	walkExpr = func(ex ast.Expression) {
		if ex == nil {
			return
		}
		switch v := ex.(type) {
		case *ast.FunctionLiteral:
			if v.Body != nil {
				walkStmt(v.Body, false)
			}
		case *ast.ArrowFunctionLiteral:
			if v.Body != nil {
				if bs, ok := v.Body.(*ast.BlockStatement); ok {
					walkStmt(bs, false)
				} else if eb, ok := v.Body.(*ast.ExpressionBody); ok {
					walkExpr(eb.Expression)
				}
			}
		case *ast.CallExpression:
			walkExpr(v.Callee)
			for _, a := range v.ArgumentList {
				walkExpr(a)
			}
		case *ast.DotExpression:
			walkExpr(v.Left)
		case *ast.BracketExpression:
			walkExpr(v.Left)
			walkExpr(v.Member)
		case *ast.AssignExpression:
			walkExpr(v.Left)
			walkExpr(v.Right)
		case *ast.BinaryExpression:
			walkExpr(v.Left)
			walkExpr(v.Right)
		case *ast.UnaryExpression:
			walkExpr(v.Operand)
		case *ast.ConditionalExpression:
			walkExpr(v.Test)
			walkExpr(v.Consequent)
			walkExpr(v.Alternate)
		case *ast.NewExpression:
			walkExpr(v.Callee)
			for _, a := range v.ArgumentList {
				walkExpr(a)
			}
		case *ast.SequenceExpression:
			for _, e := range v.Sequence {
				walkExpr(e)
			}
		case *ast.ArrayLiteral:
			for _, e := range v.Value {
				walkExpr(e)
			}
		case *ast.ObjectLiteral:
			for _, p := range v.Value {
				if pk, ok := p.(*ast.PropertyKeyed); ok {
					walkExpr(pk.Value)
				}
			}
		}
	}

	walkBodyOrWrap = func(st ast.Statement) {
		if st == nil {
			return
		}
		if _, isEmpty := st.(*ast.EmptyStatement); isEmpty {
			return
		}
		if bs, isBlock := st.(*ast.BlockStatement); isBlock {
			walkStmt(bs, false)
			return
		}
		start := int(st.Idx0()) - 1
		end := int(st.Idx1()) - 1
		if start < 0 || end < start || end > len(code) {
			return
		}
		addEdit(start, "{"+probeForOffset(start))
		walkStmt(st, false)
		addEdit(end, "}")
	}

	walkStmt = func(st ast.Statement, emitProbe bool) {
		if st == nil {
			return
		}
		switch st.(type) {
		case *ast.EmptyStatement, *ast.BlockStatement, *ast.FunctionDeclaration, *ast.LabelledStatement:
			emitProbe = false
		}
		if emitProbe {
			off := int(st.Idx0()) - 1
			addEdit(off, probeForOffset(off))
		}

		switch s := st.(type) {
		case *ast.BlockStatement:
			for _, child := range s.List {
				walkStmt(child, true)
			}
		case *ast.FunctionDeclaration:
			if s.Function != nil && s.Function.Body != nil {
				walkStmt(s.Function.Body, false)
			}
		case *ast.LabelledStatement:
			// Never separate a JS label from its target loop/statement.
			walkStmt(s.Statement, false)
		case *ast.ExpressionStatement:
			walkExpr(s.Expression)
		case *ast.ReturnStatement:
			walkExpr(s.Argument)
		case *ast.ThrowStatement:
			walkExpr(s.Argument)
		case *ast.VariableStatement:
			for _, b := range s.List {
				if b.Initializer != nil {
					walkExpr(b.Initializer)
				}
			}
		case *ast.LexicalDeclaration:
			for _, b := range s.List {
				if b.Initializer != nil {
					walkExpr(b.Initializer)
				}
			}
		case *ast.IfStatement:
			walkExpr(s.Test)
			walkBodyOrWrap(s.Consequent)
			if s.Alternate != nil {
				if _, isIf := s.Alternate.(*ast.IfStatement); isIf {
					walkBodyOrWrap(s.Alternate)
				} else {
					walkBodyOrWrap(s.Alternate)
				}
			}
		case *ast.WhileStatement:
			walkExpr(s.Test)
			walkBodyOrWrap(s.Body)
		case *ast.DoWhileStatement:
			walkBodyOrWrap(s.Body)
			walkExpr(s.Test)
		case *ast.ForStatement:
			if s.Initializer != nil {
				if fi, ok := s.Initializer.(*ast.ForLoopInitializerExpression); ok {
					walkExpr(fi.Expression)
				} else if fv, ok := s.Initializer.(*ast.ForLoopInitializerVarDeclList); ok {
					for _, b := range fv.List {
						if b.Initializer != nil {
							walkExpr(b.Initializer)
						}
					}
				} else if fl, ok := s.Initializer.(*ast.ForLoopInitializerLexicalDecl); ok {
					for _, b := range fl.LexicalDeclaration.List {
						if b.Initializer != nil {
							walkExpr(b.Initializer)
						}
					}
				}
			}
			walkExpr(s.Test)
			walkExpr(s.Update)
			walkBodyOrWrap(s.Body)
		case *ast.ForInStatement:
			walkExpr(s.Source)
			walkBodyOrWrap(s.Body)
		case *ast.ForOfStatement:
			walkExpr(s.Source)
			walkBodyOrWrap(s.Body)
		case *ast.SwitchStatement:
			walkExpr(s.Discriminant)
			for _, c := range s.Body {
				walkExpr(c.Test)
				for _, child := range c.Consequent {
					walkStmt(child, true)
				}
			}
		case *ast.TryStatement:
			walkStmt(s.Body, false)
			if s.Catch != nil {
				walkStmt(s.Catch.Body, false)
			}
			walkStmt(s.Finally, false)
		case *ast.WithStatement:
			walkExpr(s.Object)
			walkBodyOrWrap(s.Body)
		}
	}

	if prog != nil {
		for _, st := range prog.Body {
			walkStmt(st, true)
		}
	}

	if len(edits) == 0 {
		return code, nil
	}
	sort.Slice(edits, func(i, j int) bool {
		if edits[i].offset != edits[j].offset {
			return edits[i].offset < edits[j].offset
		}
		return edits[i].seq < edits[j].seq
	})

	var b strings.Builder
	b.Grow(len(code) + len(edits)*64)
	cursor := 0
	for _, ed := range edits {
		if ed.offset > cursor {
			b.WriteString(code[cursor:ed.offset])
			cursor = ed.offset
		}
		b.WriteString(ed.text)
	}
	if cursor < len(code) {
		b.WriteString(code[cursor:])
	}
	return b.String(), nil
}

func (e *Engine) runDebugJS(ctx context.Context, req DebugRunRequest) (Output, error) {
	entry, err := debugEntryName(req.Source, req.Target)
	if err != nil {
		return Output{}, &Error{Kind: ErrDeploy, Script: req.Source.Name, Message: err.Error(), Cause: err}
	}
	chunkKey := req.Target.ChunkKey()
	sourceName := req.Source.Name
	if sourceName == "" {
		sourceName = chunkKey
	}

	instCode, err := instrumentJSForDebug(chunkKey, sourceName, req.Source.Code)
	if err != nil {
		return Output{}, err
	}
	prog, err := compileJSProgram(sourceName, instCode)
	if err != nil {
		return Output{}, err
	}

	jsLibs := filterLibrariesForLanguage(req.Source.Libraries, LangJS)
	libProgs := make(map[string]*goja.Program, len(jsLibs))
	for libName, libSrc := range jsLibs {
		libKey := BreakpointTarget{Scope: "library", Role: libName}.ChunkKey()
		instLib, lErr := instrumentJSForDebug(libKey, libKey, libSrc.Code)
		if lErr != nil {
			return Output{}, lErr
		}
		lp, cErr := compileJSProgram(libKey, wrapJSLibSource(instLib))
		if cErr != nil {
			return Output{}, cErr
		}
		libProgs[libName] = lp
	}

	lim := e.limits
	if req.Input.Limits != nil {
		lim = (*req.Input.Limits).withDefaults()
	}

	comp := &Compiled{
		engine: e,
		source: req.Source,
		js: &jsCompiled{
			prog:  prog,
			libs:  libProgs,
			entry: entry,
		},
		entry:   entry,
		maxUses: 1,
	}

	dbgSt := &runState{
		engine:       e,
		limits:       lim,
		input:        req.Input,
		flowMap:      cloneAnyMap(req.Input.FlowMap),
		connectorMap: cloneAnyMap(req.Input.ConnectorMap),
		metadata:     make(map[string]any),
	}

	// Single-use debug VM enables direct eval inside frame probe closures only for interactive watch eval.
	vm := e.newJSRuntime(comp, lim, dbgSt, true)

	// Cancel VM execution promptly when debug context expires or controller is stopped externally.
	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt(dbgPausedErrToken)
		case <-stopDone:
		}
	}()
	defer func() {
		close(stopDone)
		vm.ClearInterrupt()
	}()

	_ = vm.Set(dbgProbeGlobal, func(call goja.FunctionCall) goja.Value {
		if ctx.Err() != nil || req.Controller.IsStopped() {
			vm.Interrupt(dbgPausedErrToken)
			return goja.Undefined()
		}
		key := call.Argument(0).String()
		line := int(call.Argument(1).ToInteger())
		evalClosure, _ := goja.AssertFunction(call.Argument(2))

		runFrameEval := func(expr string) EvalResult {
			if evalClosure == nil {
				return EvalResult{Type: "error", Error: "eval unavailable"}
			}
			resCh := make(chan EvalResult, 1)
			var val goja.Value
			var evalErr error
			func() {
				val, evalErr = evalClosure(goja.Undefined(), vm.ToValue(expr))
			}()
			if evalErr != nil {
				resCh <- EvalResult{Type: "error", Error: evalErr.Error()}
			} else {
				resCh <- jsValueToEvalResult(val)
			}
			return <-resCh
		}

		frames := captureJSDebugStack(vm)
		depth := len(frames)

		shouldPause, reason := req.Controller.checkProbe(key, line, depth, runFrameEval)
		if !shouldPause {
			return goja.Undefined()
		}

		snap := captureJSDebugSnapshot(dbgSt, key, line, reason, frames)
		if !req.Controller.waitForCommand(ctx, depth, snap, runFrameEval) {
			vm.Interrupt(dbgPausedErrToken)
		}
		return goja.Undefined()
	})

	var (
		out    Output
		runErr error
	)

	func() {
		defer func() {
			if rec := recover(); rec != nil {
				runErr = &Error{
					Kind:    ErrInternal,
					Script:  sourceName,
					Message: fmt.Sprintf("internal panic: %v", rec),
				}
			}
		}()

		req.Controller.setLoading(true)
		if _, err := vm.RunProgram(prog); err != nil {
			req.Controller.setLoading(false)
			runErr = e.classifyJSErr(sourceName, ctx, err)
			return
		}
		req.Controller.onScriptEnter()

		entryFn, ok := goja.AssertFunction(vm.Get(entry))
		if !ok {
			runErr = &Error{
				Kind:    ErrRuntime,
				Script:  sourceName,
				Message: fmt.Sprintf("entry function %q not defined", entry),
			}
			return
		}

		doc := normalizeDocInput(req.Input.Document)
		ctxObj := newJSCtxObject(vm, dbgSt, lim)
		docObj := newJSDocObject(vm, dbgSt, lim, doc, "", "")
		if req.Source.Kind == KindResponseTransformer {
			docObj = newJSDocObject(vm, dbgSt, lim, doc, req.Input.RespStatus, req.Input.RespText)
		}

		var args []goja.Value
		switch {
		case req.Source.Kind == KindScriptSource || req.Target.Role == "source":
			pollCtx := vm.Get("_poll_ctx")
			if pollCtx == nil || goja.IsUndefined(pollCtx) || goja.IsNull(pollCtx) {
				pollCtx = ctxObj
			}
			args = []goja.Value{pollCtx}
		case req.Source.Kind == KindScriptDest || req.Target.Role == "dest":
			args = []goja.Value{docObj, ctxObj}
		case req.Source.Kind == KindFilter || req.Source.Kind == KindTransformer:
			args = []goja.Value{docObj, ctxObj}
		case req.Source.Kind == KindResponseTransformer:
			args = []goja.Value{docObj, ctxObj}
		case req.Source.Kind == KindPreprocessor:
			args = []goja.Value{vm.ToValue(req.Input.RawString), ctxObj}
		case req.Source.Kind == KindPostprocessor || req.Source.Kind == KindDeploy || req.Source.Kind == KindUndeploy:
			args = []goja.Value{ctxObj}
		case req.Source.Kind == KindAckBuilder:
			args = []goja.Value{docObj, ctxObj, vm.ToValue(req.Input.AckCode), vm.ToValue(req.Input.AckText)}
		default:
			args = []goja.Value{docObj, ctxObj}
		}

		ret, err := entryFn(goja.Undefined(), args...)
		if err != nil {
			runErr = e.classifyJSErr(sourceName, ctx, err)
			return
		}

		if req.Source.Kind == KindScriptSource || req.Target.Role == "source" || req.Source.Kind == KindScriptDest || req.Target.Role == "dest" {
			if ret != nil && !goja.IsUndefined(ret) && !goja.IsNull(ret) {
				b, _ := json.Marshal(ret.Export())
				out.RawOutput = b
			}
			out.Document = doc
			out.Metadata = dbgSt.metadata
			out.FlowMap = dbgSt.flowMap
			out.ConnectorMap = dbgSt.connectorMap
			out.Logs = dbgSt.logs
			return
		}

		out, runErr = e.handleJSEntryReturn(vm, dbgSt, req.Source, doc, ret)
		if runErr != nil {
			return
		}
		out.Metadata = dbgSt.metadata
		out.FlowMap = dbgSt.flowMap
		out.ConnectorMap = dbgSt.connectorMap
		out.Logs = dbgSt.logs
	}()

	return out, runErr
}

func captureJSDebugStack(vm *goja.Runtime) []DebugStackFrame {
	raw := vm.CaptureCallStack(32, nil)
	var frames []DebugStackFrame
	lvl := 0
	for _, rf := range raw {
		fnName := rf.FuncName()
		if fnName == dbgProbeGlobal {
			continue
		}
		if fnName == "" {
			fnName = "<script>"
		}
		src := rf.SrcName()
		parsed := parseChunkKey(src)
		lvl++
		frames = append(frames, DebugStackFrame{
			Level:    lvl,
			Function: fnName,
			Source:   src,
			Scope:    parsed.Scope,
			NodeID:   parsed.NodeID,
			EdgeFrom: parsed.EdgeFrom,
			EdgeTo:   parsed.EdgeTo,
			Role:     parsed.Role,
			Line:     rf.Position().Line,
		})
	}
	return frames
}

func captureJSDebugSnapshot(st *runState, chunkKey string, line int, reason string, frames []DebugStackFrame) DebugPauseSnapshot {
	target := parseChunkKey(chunkKey)
	target.Line = line
	target.Enabled = true

	var rawMsg, msgType string
	if st.input.Document != nil {
		if d, ok := st.input.Document.(datatype.Document); ok {
			msgType = d.Type()
			if b, err := d.Serialize(); err == nil {
				if len(b) > 4096 {
					rawMsg = string(b[:4096]) + "..."
				} else {
					rawMsg = string(b)
				}
			}
		}
	} else if st.input.RawString != "" {
		rawMsg = st.input.RawString
		if len(rawMsg) > 4096 {
			rawMsg = rawMsg[:4096] + "..."
		}
	}

	return DebugPauseSnapshot{
		Target:      target,
		CallStack:   frames,
		FlowMap:     cloneAnyMap(st.flowMap),
		NodeMap:     cloneAnyMap(st.connectorMap),
		Metadata:    cloneAnyMap(st.metadata),
		Logs:        append([]LogEntry(nil), st.logs...),
		MessageRaw:  rawMsg,
		MessageType: msgType,
		Reason:      reason,
	}
}

func jsValueToEvalResult(val goja.Value) EvalResult {
	if val == nil || goja.IsUndefined(val) {
		return EvalResult{Type: "undefined", Value: nil}
	}
	if goja.IsNull(val) {
		return EvalResult{Type: "null", Value: nil}
	}
	exported := val.Export()
	switch v := exported.(type) {
	case bool:
		return EvalResult{Type: "boolean", Value: v}
	case int64, int, float64:
		return EvalResult{Type: "number", Value: v}
	case string:
		return EvalResult{Type: "string", Value: v}
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return EvalResult{Type: fmt.Sprintf("%T", exported), Value: fmt.Sprint(exported)}
		}
		var normalized any
		if err := json.Unmarshal(b, &normalized); err != nil {
			return EvalResult{Type: "object", Value: string(b)}
		}
		return EvalResult{Type: "object", Value: normalized}
	}
}
